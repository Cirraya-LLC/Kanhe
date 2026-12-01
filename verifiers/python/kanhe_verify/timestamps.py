# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""RFC 3161 time-stamp tokens over checkpoints (spec sections 10.1 and 11,
step 8).

A token is a DER CMS SignedData whose TSTInfo's messageImprint is the
ledger's hash of a checkpoint's payload. The `openssl` command line verifies
the CMS signature (with the token's own signing certificate) and, for the
roots a verifier trusts, the whole RFC 3161 check: the chain at the token's
time, the critical id-kp-timeStamping usage, and the signing-certificate
attribute (RFC 5816). Only the DER structure is read here, to learn the
token's imprint, time, and accuracy, and its algorithms (v0.21): its
signature's, by its signing certificate's key, and that certificate's own
signature's. OpenSSL's `ts` command reads a token as PKCS #7, which has no
ML-DSA and does not verify SM2, so a token signed with ML-DSA or SM2 is
checked by `cms -verify` with the same conditions of trust (the chain at the
token's time, the time-stamping purpose, the signing-certificate attribute).
"""

from __future__ import annotations

import calendar
import datetime
import hashlib
import os
import subprocess
import tempfile
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import crypto
from .errors import UsageError, VerifyError

# Message imprint algorithms, by the ledger's hash (DER-encoded OIDs).
IMPRINT_OIDS = {
    crypto.SHA256: bytes.fromhex("608648016503040201"),  # 2.16.840.1.101.3.4.2.1
    crypto.SM3: bytes.fromhex("2a811ccf55018311"),  # 1.2.156.10197.1.401
}
OID_SIGNED_DATA = bytes.fromhex("2a864886f70d010702")  # 1.2.840.113549.1.7.2
OID_TSTINFO = bytes.fromhex("2a864886f70d0109100104")  # 1.2.840.113549.1.9.16.1.4

# The clock rule's allowance for two honest clocks (section 10.1).
CLOCK_ALLOWANCE_MS = 60_000


@dataclass
class TokenInfo:
    time_ms: int
    accuracy_ms: int
    authority: str  # the signing certificate's subject (RFC 4514)
    authority_id: bytes  # SHA-256 of its SubjectPublicKeyInfo
    trusted: bool
    # v0.21: (its signature's, its signing certificate's signature's), named
    # as section 11.1 names algorithms.
    algorithms: tuple = ("other", "other")


# Algorithms of certificates (section 11.1), by OID.
_RSA_PREFIX = "1.2.840.113549.1.1."
_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
_ECDSA_PREFIX = "1.2.840.10045.4."
_SM2_CURVE = "1.2.156.10197.1.301"
_SM2_WITH_SM3 = "1.2.156.10197.1.501"
_OID_NAMES = {"1.3.101.112": "ed25519", "2.16.840.1.101.3.4.3.17": "ml-dsa-44",
              "2.16.840.1.101.3.4.3.18": "ml-dsa-65", "2.16.840.1.101.3.4.3.19": "ml-dsa-87",
              _SM2_WITH_SM3: "sm2", _SM2_CURVE: "sm2"}


def _oid_text(value: bytes) -> str:
    """A DER OBJECT IDENTIFIER's content as dotted text."""
    if not value or value[-1] & 0x80:
        raise VerifyError("a certificate holds a malformed OID")
    arcs, n = [], 0
    for b in value:
        n = (n << 7) | (b & 0x7F)
        if not b & 0x80:
            arcs.append(n)
            n = 0
    first = min(arcs[0] // 40, 2)
    return ".".join(str(x) for x in [first, arcs[0] - 40 * first] + arcs[1:])


def _algorithm_name(algorithm: bytes) -> str:
    """The name of an AlgorithmIdentifier's algorithm (section 11.1): an EC
    key on SM2's curve is sm2, on any other curve ecdsa."""
    parts = _children(algorithm)
    if not parts or parts[0][0] != 0x06:
        raise VerifyError("a certificate's algorithm identifier is malformed")
    oid = _oid_text(parts[0][1])
    if oid.startswith(_RSA_PREFIX):
        return "rsa"
    if oid == _EC_PUBLIC_KEY:
        curve = _oid_text(parts[1][1]) if len(parts) > 1 and parts[1][0] == 0x06 else ""
        return "sm2" if curve == _SM2_CURVE else "ecdsa"
    if oid.startswith(_ECDSA_PREFIX):
        return "ecdsa"
    return _OID_NAMES.get(oid, "other")


def subject_public_key_info(der: bytes) -> bytes:
    """A DER certificate's SubjectPublicKeyInfo, as its bytes are: read here,
    since `cryptography` loads no key of some algorithms (an SM2 authority's
    among them) that OpenSSL checks."""
    tag, certificate, _ = _der(der)
    if tag != 0x30:
        raise VerifyError("a time-stamp token's signing certificate is malformed")
    tag, tbs, _ = _der(certificate)
    if tag != 0x30:
        raise VerifyError("a time-stamp token's signing certificate is malformed")
    pos, fields = 0, []
    while pos < len(tbs):
        start = pos
        field_tag, _, pos = _der(tbs, pos)
        fields.append((field_tag, tbs[start:pos]))
    if fields and fields[0][0] == 0xA0:  # the explicit version
        fields = fields[1:]
    # serial, signature, issuer, validity, subject, subjectPublicKeyInfo
    if len(fields) < 6 or fields[5][0] != 0x30:
        raise VerifyError("a time-stamp token's signing certificate is malformed")
    return fields[5][1]


def certificate_algorithms(der: bytes) -> tuple:
    """(its key's algorithm, its own signature's algorithm) of a DER
    certificate."""
    tag, certificate, _ = _der(der)
    parts = _children(certificate) if tag == 0x30 else []
    if len(parts) != 3 or parts[0][0] != 0x30 or parts[1][0] != 0x30:
        raise VerifyError("a time-stamp token's signing certificate is malformed")
    tbs = _children(parts[0][1])
    if tbs and tbs[0][0] == 0xA0:  # the explicit version
        tbs = tbs[1:]
    # serial, signature, issuer, validity, subject, subjectPublicKeyInfo
    if len(tbs) < 6 or tbs[5][0] != 0x30:
        raise VerifyError("a time-stamp token's signing certificate is malformed")
    spki = _children(tbs[5][1])
    if not spki or spki[0][0] != 0x30:
        raise VerifyError("a time-stamp token's signing certificate is malformed")
    return _algorithm_name(spki[0][1]), _algorithm_name(parts[1][1])


# ---------------------------------------------------------------------------
# A small DER reader (X.690), enough for ContentInfo and TSTInfo
# ---------------------------------------------------------------------------

def _der(data: bytes, pos: int = 0):
    """Reads one TLV: returns (tag byte, value, position after it)."""
    if pos + 2 > len(data):
        raise VerifyError("a time-stamp token is truncated")
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        raise VerifyError("a time-stamp token uses a high tag number")
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        width = length & 0x7F
        if width == 0 or width > 4 or pos + width > len(data):
            raise VerifyError("a time-stamp token has a malformed length")
        length = int.from_bytes(data[pos:pos + width], "big")
        pos += width
    if pos + length > len(data):
        raise VerifyError("a time-stamp token is truncated")
    return tag, data[pos:pos + length], pos + length


def _children(value: bytes) -> list:
    out, pos = [], 0
    while pos < len(value):
        tag, inner, pos = _der(value, pos)
        out.append((tag, inner))
    return out


def _econtent(token: bytes) -> bytes:
    """The encapsulated content of a ContentInfo holding SignedData, which
    must be a TSTInfo."""
    tag, content_info, end = _der(token)
    if tag != 0x30 or end != len(token):
        raise VerifyError("a time-stamp token is not a DER ContentInfo")
    parts = _children(content_info)
    if len(parts) != 2 or parts[0] != (0x06, OID_SIGNED_DATA) or parts[1][0] != 0xA0:
        raise VerifyError("a time-stamp token is not CMS SignedData")
    tag, signed_data, sd_end = _der(parts[1][1])
    if sd_end != len(parts[1][1]):
        raise VerifyError("a time-stamp token's SignedData has trailing bytes")
    fields = _children(signed_data)
    if tag != 0x30 or len(fields) < 3 or fields[2][0] != 0x30:
        raise VerifyError("a time-stamp token's SignedData is malformed")
    encap = _children(fields[2][1])
    if len(encap) != 2 or encap[0] != (0x06, OID_TSTINFO) or encap[1][0] != 0xA0:
        raise VerifyError("a time-stamp token does not hold a TSTInfo")
    tag, octets, oct_end = _der(encap[1][1])
    if tag != 0x04 or oct_end != len(encap[1][1]):
        raise VerifyError("a time-stamp token's TSTInfo is not an OCTET STRING")
    return octets


def _integer(value: bytes) -> int:
    if not value:
        raise VerifyError("a TSTInfo integer is empty")
    if len(value) > 1 and (
        (value[0] == 0x00 and not (value[1] & 0x80))
        or (value[0] == 0xFF and (value[1] & 0x80))
    ):
        raise VerifyError("a TSTInfo integer is not minimally DER-encoded")
    return int.from_bytes(value, "big", signed=True)


def _check_extensions(raw: bytes) -> None:
    exts = _children(raw)
    if not exts:
        raise VerifyError("a TSTInfo's extensions list is empty")
    for etag, eval_ in exts:
        if etag != 0x30:
            raise VerifyError("a TSTInfo extension is malformed")
        parts = _children(eval_)
        if len(parts) == 2:
            if parts[0][0] != 0x06 or not parts[0][1] or parts[1][0] != 0x04:
                raise VerifyError("a TSTInfo extension is malformed")
        elif len(parts) == 3:
            if (
                parts[0][0] != 0x06
                or not parts[0][1]
                or parts[1][0] != 0x01
                or len(parts[1][1]) != 1
                or parts[2][0] != 0x04
            ):
                raise VerifyError("a TSTInfo extension is malformed")
            if parts[1][1] != b"\x00":
                raise VerifyError("a TSTInfo has an unrecognized critical extension")
        else:
            raise VerifyError("a TSTInfo extension is malformed")


def _parse_tstinfo(tstinfo: bytes):
    """Returns (imprint OID, imprint, genTime in ms, accuracy in ms)."""
    tag, body, end = _der(tstinfo)
    if tag != 0x30 or end != len(tstinfo):
        raise VerifyError("a TSTInfo is not a DER SEQUENCE")
    fields = _children(body)
    if (
        len(fields) < 5
        or fields[0][0] != 0x02
        or fields[1][0] != 0x06
        or not fields[1][1]
        or fields[2][0] != 0x30
        or fields[3][0] != 0x02
    ):
        raise VerifyError("a TSTInfo is malformed")
    if _integer(fields[0][1]) != 1:
        raise VerifyError("a TSTInfo is not version 1")
    _integer(fields[3][1])  # serialNumber: valid DER INTEGER
    imprint = _children(fields[2][1])
    if len(imprint) != 2 or imprint[0][0] != 0x30 or imprint[1][0] != 0x04:
        raise VerifyError("a TSTInfo's message imprint is malformed")
    algorithm = _children(imprint[0][1])
    if not algorithm or algorithm[0][0] != 0x06 or not algorithm[0][1]:
        raise VerifyError("a TSTInfo's imprint algorithm is malformed")
    gen_time = fields[4]
    if gen_time[0] != 0x18:
        raise VerifyError("a TSTInfo's genTime is not a GeneralizedTime")
    gen_ms = _generalized_time_ms(gen_time[1])

    # Optional fields strictly in RFC 3161 §2.4.2 order:
    # 1: accuracy SEQUENCE, 2: ordering BOOLEAN, 3: nonce INTEGER,
    # 4: tsa [0] GeneralName, 5: extensions [1] IMPLICIT Extensions.
    accuracy_ms = 0
    stage = 0
    for ftag, fval in fields[5:]:
        if ftag == 0x30 and stage < 1:
            stage = 1
            sub = _children(fval)
            if not sub:
                raise VerifyError("a TSTInfo's accuracy states no unit")
            order = {0x02: 0, 0x80: 1, 0x81: 2}
            last_sub = -1
            for stag, sval in sub:
                if stag not in order or order[stag] <= last_sub:
                    raise VerifyError("a TSTInfo's accuracy fields are malformed or out of order")
                last_sub = order[stag]
                n = _integer(sval)
                if stag == 0x02 and n >= 0:
                    accuracy_ms += n * 1000
                elif stag == 0x80 and 1 <= n <= 999:
                    accuracy_ms += n
                elif stag == 0x81 and 1 <= n <= 999:
                    accuracy_ms += -(-n // 1000)  # micros, rounded up
                else:
                    raise VerifyError("a TSTInfo's accuracy is out of RFC 3161's range")
        elif ftag == 0x01 and stage < 2:
            stage = 2
            if fval not in (b"\x00", b"\xff"):
                raise VerifyError("a TSTInfo's ordering is malformed")
        elif ftag == 0x02 and stage < 3:
            stage = 3
            _integer(fval)
        elif ftag == 0xA0 and stage < 4:
            stage = 4
            if not fval:
                raise VerifyError("a TSTInfo's tsa field is empty")
            _, _, g_end = _der(fval)
            if g_end != len(fval):
                raise VerifyError("a TSTInfo's tsa field is malformed")
        elif ftag == 0xA1 and stage < 5:
            stage = 5
            _check_extensions(fval)
        else:
            raise VerifyError("a TSTInfo has an unknown, duplicate, or out-of-order optional field")

    if gen_ms + accuracy_ms > 2**64 - 1:
        raise VerifyError("a TSTInfo's time and accuracy overflow")
    return algorithm[0][1], imprint[1][1], gen_ms, accuracy_ms


def _generalized_time_ms(value: bytes) -> int:
    try:
        text = value.decode("ascii")
    except UnicodeDecodeError as e:
        raise VerifyError("a TSTInfo's genTime is malformed") from e
    if not text.endswith("Z") or len(text) < 15:
        raise VerifyError("a TSTInfo's genTime is not in UTC")
    whole, fraction = text[:14], text[14:-1]
    if not whole.isdigit() or (fraction and not (fraction[0] == "." and fraction[1:].isdigit())):
        raise VerifyError("a TSTInfo's genTime is malformed")
    # A real date and time of day, as OpenSSL reads it: 20260101990000Z is none.
    try:
        when = datetime.datetime(int(whole[0:4]), int(whole[4:6]), int(whole[6:8]), int(whole[8:10]),
                                 int(whole[10:12]), int(whole[12:14]), tzinfo=datetime.timezone.utc)
    except ValueError as e:
        raise VerifyError("a TSTInfo's genTime is not a date and time") from e
    if when.year < 1970:
        raise VerifyError("a TSTInfo's genTime is before 1970")
    seconds = calendar.timegm(when.timetuple())
    millis = int((fraction[1:] + "000")[:3]) if fraction else 0
    return seconds * 1000 + millis


# ---------------------------------------------------------------------------
# Trust roots and tokens
# ---------------------------------------------------------------------------

def load_roots(paths: list[str]) -> bytes:
    """Root certificates (PEM or DER) as one PEM bundle for openssl."""
    pem = b""
    for path in paths:
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError as e:
            raise UsageError(f"cannot read {path}") from e
        try:
            if b"-----BEGIN" in data:
                certs = x509.load_pem_x509_certificates(data)
            else:
                certs = [x509.load_der_x509_certificate(data)]
        except ValueError as e:
            raise UsageError(f"{path} is not a certificate (PEM or DER)") from e
        for cert in certs:
            pem += cert.public_bytes(serialization.Encoding.PEM)
    return pem


def _run(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run([crypto.openssl_binary()] + args, capture_output=True)


def check_token(token: bytes, imprint: bytes, hash_alg: int, roots_pem: bytes) -> TokenInfo:
    """Section 11, step 8: the token verifies with its signing certificate
    and stamps `imprint` under the ledger's hash; it is trusted if it passes
    RFC 3161 verification under one of the roots."""
    tstinfo = _econtent(token)
    oid, stamped, time_ms, accuracy_ms = _parse_tstinfo(tstinfo)
    if oid != IMPRINT_OIDS[hash_alg]:
        raise VerifyError("a time-stamp token's imprint is not under the ledger's hash")
    if stamped != imprint:
        raise VerifyError("a time-stamp token does not stamp its anchor's checkpoint")
    with tempfile.TemporaryDirectory() as tmp:
        token_path, content_path, signer_path, roots_path = (
            os.path.join(tmp, n) for n in ("token.der", "content.der", "signer.pem", "roots.pem"))
        with open(token_path, "wb") as f:
            f.write(token)
        done = _run(["cms", "-verify", "-noverify", "-binary", "-inform", "DER", "-in", token_path,
                     "-out", content_path, "-signer", signer_path])
        if done.returncode != 0 or not os.path.exists(signer_path):
            raise VerifyError("a time-stamp token does not verify with its signing certificate")
        with open(content_path, "rb") as f:
            if f.read() != tstinfo:
                raise VerifyError("a time-stamp token's signed content is not its TSTInfo")
        with open(signer_path, "rb") as f:
            signers = x509.load_pem_x509_certificates(f.read())
        if len(signers) != 1:
            raise VerifyError("a time-stamp token has more than one signer")
        signer = signers[0]
        der = signer.public_bytes(serialization.Encoding.DER)
        algorithms = certificate_algorithms(der)
        # Not signer.public_key(), which raises for a key `cryptography` does
        # not load (SM2's): the authority is the SHA-256 of its key's bytes.
        spki = subject_public_key_info(der)
        trusted = False
        if roots_pem:
            with open(roots_path, "wb") as f:
                f.write(roots_pem)
            if algorithms[0].startswith("ml-dsa-") or algorithms[0] == "sm2":
                # OpenSSL's PKCS #7 code has no ML-DSA (v0.21), and does not
                # verify SM2 signatures: the same checks, through CMS.
                done = _run(["cms", "-verify", "-binary", "-inform", "DER", "-in", token_path, "-CAfile", roots_path,
                             "-purpose", "timestampsign", "-cades", "-attime", str(time_ms // 1000),
                             "-out", os.path.join(tmp, "checked.der")])
            else:
                done = _run(["ts", "-verify", "-token_in", "-in", token_path, "-digest", imprint.hex(),
                             "-CAfile", roots_path, "-attime", str(time_ms // 1000)])
            trusted = done.returncode == 0
    return TokenInfo(time_ms=time_ms, accuracy_ms=accuracy_ms, authority=signer.subject.rfc4514_string(),
                     authority_id=hashlib.sha256(spki).digest(), trusted=trusted, algorithms=algorithms)
