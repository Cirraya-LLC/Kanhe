# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""Recipient-side decisions on the independent verifier's record report."""

from __future__ import annotations

import datetime
import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import cbor, credentials, crypto, report
from .errors import UsageError, VerifyError
from .evidence import Report

_LIMIT = 1 << 20
_COUNTS = ("min_witnesses", "min_timestamps")
_CHECKS = ("require_membership", "require_current", "require_attachments")
_LISTS = ("witnesses", "network_witnesses", "timestamp_roots", "distrust")
_FIELDS = {"format", "name", "revoked", "ledger_id", "trust_nodes", *_LISTS, *_CHECKS, *_COUNTS}


def _label(value) -> bool:
    return (isinstance(value, str) and 0 < len(value.encode()) <= 256
            and all(ord(c) >= 32 and ord(c) != 127 for c in value))


def _hex(text) -> bytes:
    if not isinstance(text, str):
        raise ValueError
    data = bytes.fromhex(text)
    if len(text) != 2 * len(data):
        raise ValueError
    return data


def _read_policy(path: str, pin: str | None) -> tuple[dict, str]:
    try:
        with open(path, "rb") as f:
            data = f.read(_LIMIT + 1)
    except OSError as e:
        raise UsageError(f"cannot read {path}") from e
    if not 0 < len(data) <= _LIMIT:
        raise UsageError("a trust policy must be 1 byte to 1 MiB")
    digest = hashlib.sha256(data).hexdigest()
    if pin is not None and pin != digest:
        raise UsageError("trust policy SHA-256 mismatch")
    p = credentials.parse_i_json(data.decode("utf-8"))
    if (not isinstance(p, dict) or p.keys() != _FIELDS or p["format"] != "kanhe.trust-policy/1"
            or not _label(p["name"]) or type(p["revoked"]) is not bool
            or any(type(p[k]) is not bool for k in _CHECKS)
            or any(type(p[k]) is not int or not 0 <= p[k] < 2**53 for k in _COUNTS)
            or any(not isinstance(p[k], list) or len(p[k]) > 256
                   or not all(isinstance(s, str) for s in p[k]) for k in _LISTS)
            or not isinstance(p["trust_nodes"], dict) or len(p["trust_nodes"]) > 256
            or not all(len(_hex(k)) == 32 and _label(v) for k, v in p["trust_nodes"].items())
            or (p["ledger_id"] is not None and len(_hex(p["ledger_id"])) != 32)):
        raise UsageError("unknown, missing or invalid trust policy settings")
    if p["revoked"]:
        raise UsageError("this trust policy has been revoked")
    return p, digest


def configure(args) -> tuple[list, bytes]:
    """Load public inputs once. A policy cannot add a local file to read."""
    if args.policy is None:
        if args.policy_sha256 is not None:
            raise UsageError("--policy-sha256 needs --policy")
        for field in _COUNTS:
            value = getattr(args, field)
            if value is not None and not 0 <= value <= 2**64 - 1:
                raise UsageError("threshold out of range")
            setattr(args, field, value or 0)
        return [], b""
    if (args.witness or args.witness_vkey or args.tsa_root or args.trust_node or args.distrust
            or any(getattr(args, k) is not None for k in _COUNTS)
            or any(getattr(args, k) for k in _CHECKS)):
        raise UsageError("use a single policy without other trust settings")
    try:
        p, digest = _read_policy(args.policy, args.policy_sha256)
        if p["ledger_id"] is not None:
            if args.ledger_id is not None and p["ledger_id"].lower() != args.ledger_id.lower():
                raise UsageError("expected ledger conflicts with this policy")
            args.ledger_id = p["ledger_id"]
        witnesses = [crypto.parse_public_key(cbor.decode(_hex(key))) for key in p["witnesses"]]
        roots = []
        for text in p["timestamp_roots"]:
            der = _hex(text)
            cert = x509.load_der_x509_certificate(der)
            if cert.public_bytes(serialization.Encoding.DER) != der:
                raise UsageError("invalid policy time-stamp root")
            roots.append(cert.public_bytes(serialization.Encoding.PEM))
    except (VerifyError, ValueError) as e:
        raise UsageError(f"invalid trust policy: {e}") from e
    for field in (*_COUNTS, *_CHECKS, "distrust"):
        setattr(args, field, p[field])
    args.trust_node = [f"{k}={v}" for k, v in p["trust_nodes"].items()]
    args.witness_vkey = p["network_witnesses"]
    args.policy_name = p["name"]
    args.policy_sha256 = digest
    return witnesses, b"".join(roots)


def evaluate(args, result: Report | None, *, evaluated_at=None) -> dict:
    """A missing or mismatched proof cannot yield a policy decision."""
    statuses = [status for _, _, _, status in result.attachments] if result else []
    mismatch = "mismatch" in statuses
    usable = result is not None and not mismatch
    reasons = []
    policy = {k: getattr(args, k) for k in (*_COUNTS, *_CHECKS)}
    policy.update(trusted_witnesses=None, trusted_timestamps=None, verified_member_at_record=None,
                  missing_attachments=None)
    if args.policy is not None:
        policy.update(name=args.policy_name, sha256=args.policy_sha256)
    if usable:
        record = result.record
        # The protocol can project the last known standing beyond the proof.
        # Require coverage through registration, comparing the original milliseconds.
        member = any(m.trusted and m.values.verified and m.values.member == result.ledger.id
                     and m.checkpoint_time >= m.record_time and m.at_record == "active"
                     for m in result.memberships)
        missing = statuses.count("not-provided")
        policy.update(trusted_witnesses=result.witnesses_trusted,
                      trusted_timestamps=result.trusted_authorities,
                      verified_member_at_record=member, missing_attachments=missing)
        if policy["trusted_witnesses"] < args.min_witnesses:
            reasons.append("insufficient_witnesses")
        if policy["trusted_timestamps"] < args.min_timestamps:
            reasons.append("insufficient_timestamps")
        if args.require_membership and not member:
            reasons.append("missing_verified_membership")
        if args.require_current:
            if not result.complete:
                reasons.append("incomplete_history")
            if record and record.revoked:
                reasons.append("revoked")
            if record and record.superseded_by:
                reasons.append("superseded")
            claim = record.claim if record else None
            if claim and report.lapsed(result, claim):
                reasons.append("claim_lapsed")
            if claim and report.source_status(result.ledger, claim) != "live":
                reasons.append("claim_source_inactive")
        if args.require_attachments and missing:
            reasons.append("missing_attachments")
    policy.update(status="not_evaluated" if not usable else "unmet" if reasons else "met", reasons=reasons)
    evidence = {"status": "verified" if usable else "failed",
                "reason": "verification_failed" if result is None else "attachment_mismatch" if mismatch else None,
                "ledger_checked": bool(result and result.id_checked)}
    check = {"version": 1, "evidence": evidence, "policy": policy, "authorization": "not_evaluated"}
    if evaluated_at is not None:
        check["evaluated_at"] = evaluated_at.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return check


def decision(args, result: Report | None) -> dict:
    now = datetime.datetime.now(datetime.timezone.utc) if args.preflight or args.policy is not None else None
    return evaluate(args, result, evaluated_at=now)


def describe(check: dict) -> str:
    policy = check["policy"]
    lines = ["Evidence: " + check["evidence"]["status"], "Local policy: " + policy["status"]]
    if "sha256" in policy:
        lines.append(f"Policy file: {policy['name']} (SHA-256 {policy['sha256']})")
    lines.extend(f"  {code}" for code in policy["reasons"])
    if "evaluated_at" in check:
        lines.append("Evaluated at: " + check["evaluated_at"])
    return "\n".join([*lines, "Authorization: not evaluated"])
