# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""Proof of presence (spec section 7, and the presence-proof notes in the
CDDL).

    challenge = HASH("Kanhe presence v1" || kid || P)

where kid is the statement's COSE kid and P the payload encoded without key
8. A passkey (WebAuthn) proof is an assertion over the challenge; a hardware
key's proof is its signature over the challenge itself.

An approval (v0.20) is proven the same way over its own challenge,
HASH("Kanhe approval v1" || kid || A), A the approval payload without key 5
(approvals.challenge): verify_proof takes any challenge.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass

from . import cbor, crypto, protocol
from .errors import VerifyError

PRESENCE_CONTEXT = b"Kanhe presence v1"
FLAG_USER_PRESENT = 0x01
FLAG_USER_VERIFIED = 0x04

_HOST = re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?")


def _valid_port(rest: str) -> bool:
    if len(rest) < 2 or len(rest) > 6 or rest[0] != ":" or rest[1] == "0":
        return False
    digits = rest[1:]
    if not digits.isascii() or not digits.isdigit():
        return False
    port = int(digits)
    return 1 <= port <= 65535


def _valid_host(host: str) -> bool:
    return bool(_HOST.fullmatch(host)) and ".." not in host


@dataclass
class PresenceResult:
    method: str  # "webauthn" (a passkey) or "hardware-key"
    user_verified: bool
    origin: str
    rp_id: str
    label: str | None
    alg: int = 0  # the credential key's COSE algorithm, whose signature the proof is (v0.21, section 11.1)


def challenge(h, statement: protocol.Statement) -> bytes:
    without_proof = {k: v for k, v in statement.payload.items() if k != 8}
    return h(PRESENCE_CONTEXT + statement.sign1.kid + cbor.encode(without_proof))


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def origin_belongs(origin: str, rp_id: str) -> bool:
    """An origin belongs to the relying party: https and the id or a
    subdomain of it; http or https for "localhost"."""
    if not rp_id:
        return False
    if rp_id == "localhost":
        for scheme in ("http://localhost", "https://localhost"):
            if origin.startswith(scheme):
                rest = origin[len(scheme):]
                return rest == "" or _valid_port(rest)
        return False
    if not origin.startswith("https://"):
        return False
    host = origin[8:]
    colon = host.find(":")
    if colon >= 0:
        if not _valid_port(host[colon:]):
            return False
        host = host[:colon]
    if not _valid_host(host):
        return False
    return host == rp_id or host.endswith("." + rp_id)


def _check_client_data(client_data: bytes, expected_challenge: bytes, rp_id: str, what: str = "statement") -> str:
    """The limited verification algorithm of WebAuthn Level 3, with the byte
    layout the CDDL fixes. Returns the origin."""
    prefix = b'{"type":"webauthn.get","challenge":"' + b64url(expected_challenge).encode() + b'","origin":"'
    if not client_data.startswith(prefix) or not client_data.endswith(b"}"):
        raise VerifyError(f"a passkey assertion is not over this {what}'s challenge")
    rest = client_data[len(prefix):]
    end = rest.find(b'"')
    if end < 0:
        raise VerifyError("a passkey assertion's client data is malformed")
    origin_bytes, tail = rest[:end], rest[end + 1:]
    if b"\\" in origin_bytes or any(b < 0x20 for b in origin_bytes):
        raise VerifyError("a passkey assertion's origin is malformed")
    try:
        origin = origin_bytes.decode("utf-8")
    except UnicodeDecodeError as e:
        raise VerifyError("a passkey assertion's origin is malformed") from e
    if not (
        tail == b"}"
        or tail == b',"crossOrigin":false}'
        or (tail.startswith(b',"crossOrigin":false,') and tail.endswith(b"}"))
    ):
        raise VerifyError("a passkey assertion is cross-origin or its client data is malformed")
    if not origin_belongs(origin, rp_id):
        raise VerifyError(f"a passkey assertion's origin {origin!r} does not belong to {rp_id!r}")
    return origin


def verify(h, statement: protocol.Statement, credentials: list) -> PresenceResult:
    """Checks the statement's proof against the signer's credentials (those
    registered when it is registered)."""
    return verify_proof(statement.presence, credentials, challenge(h, statement))


def verify_proof(proof: protocol.PresenceProof, credentials: list, expected: bytes,
                 what: str = "statement") -> PresenceResult:
    """Checks a proof of presence over the challenge `expected` against a
    person's credentials (section 7): a statement's, or an approval's
    (v0.20)."""
    credential = next((c for c in credentials if c.id == proof.credential_id), None)
    if credential is None:
        raise VerifyError("the proof of presence names a credential the person does not have")
    if credential.hardware:
        if proof.authenticator_data is not None:
            raise VerifyError("a hardware key's proof carries WebAuthn data")
        if not crypto.verify_signature(credential.key, expected, proof.signature):
            raise VerifyError("the hardware key's proof of presence does not verify")
        # A hardware key's proof counts as user-verified (section 7).
        return PresenceResult(method="hardware-key", user_verified=True, origin="", rp_id="",
                              label=credential.label, alg=credential.key.alg)
    if proof.authenticator_data is None:
        raise VerifyError("a passkey's proof lacks its WebAuthn data")
    auth = proof.authenticator_data
    if auth[:32] != crypto.sha256(credential.rp_id.encode("utf-8")):
        raise VerifyError("a passkey assertion is for another relying party")
    flags = auth[32]
    if not flags & FLAG_USER_PRESENT:
        raise VerifyError("a passkey assertion lacks the user-present flag")
    origin = _check_client_data(proof.client_data, expected, credential.rp_id, what)
    signed = auth + crypto.sha256(proof.client_data)
    if credential.key.alg == crypto.ESP256:
        ok = (not crypto.is_weak(credential.key)
              and crypto.verify_es256_der(credential.key.key, signed, proof.signature))
    else:
        ok = crypto.verify_signature(credential.key, signed, proof.signature)
    if not ok:
        raise VerifyError("a passkey assertion's signature does not verify")
    return PresenceResult(method="webauthn", user_verified=bool(flags & FLAG_USER_VERIFIED), origin=origin,
                          rp_id=credential.rp_id, label=credential.label, alg=credential.key.alg)
