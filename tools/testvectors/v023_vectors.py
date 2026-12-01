#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""Generates testvectors/protocol-v0.23.json independently of the C++ code.

Covers Spec v0.23:
  - Section 5.1 (`approval-file` key 8): range openings carried alongside shown
    fields on registrations with provable values (SHA-256 and SM3 ledgers), and
    files refused when openings lack shown fields, appear on a registration
    without provable values, omit a provable value, are out of order, carry a
    bad salt, fail the SHA-256 range commitment, or disagree with the shown
    field's value.
  - Section 9 (`state-leaf`): actor leaves listing the grant and revocation of
    every delegation whose approval rule names the actor.
"""

from __future__ import annotations

import hashlib
import json
import pathlib

import cbor2
from cryptography.hazmat.primitives.asymmetric import ed25519

import generate as g

OUT = pathlib.Path(__file__).resolve().parents[2] / "testvectors" / "protocol-v0.23.json"
APPROVAL_TYPE = "application/kanhe-approval+cbor"
RANGE_DOMAIN = b"Kanhe range v1"
DAY = 86_400_000
MINUTE = 60_000
SECOND = 1_000
T0 = 1_801_000_000_000


def _seed_key(label: str) -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.from_private_bytes(
        hashlib.sha256(f"Kanhe v0.23 vector key: {label}".encode()).digest()
    )


def _range_commitment(salt: bytes, x: int) -> bytes:
    assert len(salt) == 32
    v = (x + (1 << 63)) & ((1 << 64) - 1)
    return hashlib.sha256(RANGE_DOMAIN + salt + v.to_bytes(8, "big")).digest()


def _sign_statement(lg: g.Ledger, key: ed25519.Ed25519PrivateKey, payload: dict) -> tuple[bytes, bytes]:
    return lg.statement(key, payload)


def _sign_approval(lg: g.Ledger, key: ed25519.Ed25519PrivateKey, ledger_id: bytes,
                   approver_id: bytes, statement_id: bytes, approved_at: int) -> bytes:
    payload = g.dcbor({1: ledger_id, 2: approver_id, 3: statement_id, 4: approved_at})
    protected = g.dcbor({1: g.COSE["Ed25519"], 3: APPROVAL_TYPE, 4: lg.kid(key)})
    tbs = g.dcbor(["Signature1", protected, b"", payload])
    return g.dcbor(cbor2.CBORTag(18, [protected, {}, payload, key.sign(tbs)]))


def _approval_file_vectors() -> dict:
    valid = []
    refused = []

    for hash_name, hash_id in (("sha256", g.COSE["SHA-256"]), ("sm3", g.COSE["SM3"])):
        lg = g.Ledger(hash_id)
        issuer_key = _seed_key(f"issuer-{hash_name}")
        approver_key = _seed_key(f"approver-{hash_name}")
        ledger_id = hashlib.sha256(f"ledger-{hash_name}".encode()).digest()
        issuer_id = hashlib.sha256(f"issuer-id-{hash_name}".encode()).digest()
        approver_id = hashlib.sha256(f"approver-id-{hash_name}".encode()).digest()
        delegation_id = hashlib.sha256(f"delegation-{hash_name}".encode()).digest()

        raw_fields = [
            ["born_on", hashlib.sha256(f"fsalt-born-{hash_name}".encode()).digest(), "1995-08-20"],
            ["note", hashlib.sha256(f"fsalt-note-{hash_name}".encode()).digest(), "Senior Engineer"],
            ["salary", hashlib.sha256(f"fsalt-salary-{hash_name}".encode()).digest(), "HKD 45,000.00"],
            ["years", hashlib.sha256(f"fsalt-years-{hash_name}".encode()).digest(), "1,234.5"],
        ]
        leaves = [g.dcbor(f) for f in raw_fields]
        field_root = lg.merkle().mth(leaves)

        # 1995-08-20 is 9362 days after 1970-01-01.
        born_x = 9362
        salary_x = 4_500_000
        years_x = 12_345

        s_born = hashlib.sha256(f"rsalt-born-{hash_name}".encode()).digest()
        s_salary = hashlib.sha256(f"rsalt-salary-{hash_name}".encode()).digest()
        s_years = hashlib.sha256(f"rsalt-years-{hash_name}".encode()).digest()

        provable = [
            ["born_on", ["date"], _range_commitment(s_born, born_x)],
            ["salary", ["money", "HKD", 2], _range_commitment(s_salary, salary_x)],
            ["years", ["number", 1], _range_commitment(s_years, years_x)],
        ]
        openings = [
            ["born_on", s_born, born_x],
            ["salary", s_salary, salary_x],
            ["years", s_years, years_x],
        ]

        reg_body = {
            1: "example.org.employment/1",
            2: field_root,
            3: len(raw_fields),
            8: provable,
        }
        reg_payload = {
            0: 1,
            1: 16,
            2: ledger_id,
            3: issuer_id,
            4: delegation_id,
            5: T0,
            6: bytes([0x11]) * 16,
            7: reg_body,
        }
        signed_reg, reg_id = _sign_statement(lg, issuer_key, reg_payload)
        signed_app = _sign_approval(lg, approver_key, ledger_id, approver_id, reg_id, T0 + 500)

        af_map = {
            1: 1,
            2: signed_reg,
            3: hash_id,
            4: [signed_app],
            6: raw_fields,
            7: "check shown fields and provable commitments",
            8: openings,
        }
        valid.append({
            "name": f"employment-offer-{hash_name}",
            "hash": hash_id,
            "statement_id": reg_id.hex(),
            "encoded": g.dcbor(af_map).hex(),
            "openings": [
                {"name": o[0], "salt": o[1].hex(), "x": o[2]}
                for o in openings
            ],
        })

        if hash_name == "sha256":
            # 1. Key 8 without key 6 (shown fields).
            no_fields = dict(af_map)
            del no_fields[6]
            refused.append({
                "name": "openings-without-shown-fields",
                "why": "range openings require shown fields",
                "encoded": g.dcbor(no_fields).hex(),
            })

            # 2. Key 8 on a registration without provable values.
            plain_body = {1: "example.org.employment/1", 2: field_root, 3: len(raw_fields)}
            plain_payload = {**reg_payload, 7: plain_body}
            signed_plain, _ = _sign_statement(lg, issuer_key, plain_payload)
            refused.append({
                "name": "openings-without-provable-values",
                "why": "the registration has no provable values",
                "encoded": g.dcbor({
                    1: 1,
                    2: signed_plain,
                    3: hash_id,
                    6: raw_fields,
                    8: openings,
                }).hex(),
            })

            # 3. Key 8 omits one provable value.
            refused.append({
                "name": "openings-missing-one",
                "why": "one provable value has no opening",
                "encoded": g.dcbor({**af_map, 8: openings[:2]}).hex(),
            })

            # 4. Key 8 names out of order.
            refused.append({
                "name": "openings-unsorted",
                "why": "openings names are not strictly ascending",
                "encoded": g.dcbor({**af_map, 8: [openings[1], openings[0], openings[2]]}).hex(),
            })

            # 5. Key 8 with a 16-byte salt.
            refused.append({
                "name": "openings-short-salt",
                "why": "a range opening's salt is 32 bytes",
                "encoded": g.dcbor({
                    **af_map,
                    8: [["born_on", s_born[:16], born_x], openings[1], openings[2]],
                }).hex(),
            })

            # 6. Wrong commitment: x agrees with shown field, salt does not match commitment.
            wrong_salt = bytes([s_salary[0] ^ 0xFF]) + s_salary[1:]
            refused.append({
                "name": "openings-wrong-commitment",
                "why": "an opening does not match its provable commitment in the registration",
                "encoded": g.dcbor({
                    **af_map,
                    8: [openings[0], ["salary", wrong_salt, salary_x], openings[2]],
                }).hex(),
            })

            # 7. Commitment commits to HKD 450,000.00 while shown field says HKD 45,000.00.
            lied_provable = [
                provable[0],
                ["salary", ["money", "HKD", 2], _range_commitment(s_salary, 45_000_000)],
                provable[2],
            ]
            lied_reg, _ = _sign_statement(lg, issuer_key, {**reg_payload, 7: {**reg_body, 8: lied_provable}})
            refused.append({
                "name": "openings-disagree-with-shown-field",
                "why": "the provable commitment commits to 450,000.00 while the shown field says 45,000.00",
                "encoded": g.dcbor({
                    1: 1,
                    2: lied_reg,
                    3: hash_id,
                    6: raw_fields,
                    8: [openings[0], ["salary", s_salary, 45_000_000], openings[2]],
                }).hex(),
            })

            # 8. Unknown key 9.
            refused.append({
                "name": "unknown-key-9",
                "why": "approval-file keys are 1 to 8",
                "encoded": g.dcbor({**af_map, 9: True}).hex(),
            })

    return {"valid": valid, "refused": refused}


def _actor_leaf_vectors() -> dict:
    lg = g.Ledger(g.COSE["SHA-256"])
    root_key = _seed_key("leaf-root")
    log_key = _seed_key("leaf-log")
    chan_key = _seed_key("leaf-chan")
    lee_key = _seed_key("leaf-lee")
    clerk_key = _seed_key("leaf-clerk")

    entries: list[bytes] = []
    clock = T0
    nonce = 0

    def emit(signer_key, actor_id, kind: int, body: dict, ledger_id=None) -> tuple[bytes, int]:
        nonlocal clock, nonce
        nonce += 1
        p = {0: 1, 1: kind, 5: clock - SECOND, 6: nonce.to_bytes(16, "big"), 7: body}
        if ledger_id is not None:
            p[2] = ledger_id
            p[3] = actor_id
        signed, sid = _sign_statement(lg, signer_key, p)
        idx = len(entries)
        entries.append(g.dcbor({1: sid, 2: clock, 3: signed}))
        clock += MINUTE
        return sid, idx

    ledger_id, _ = emit(root_key, None, 1, {
        1: g.COSE["SHA-256"],
        2: "Approver Leaf Org",
        3: g.ed_public(root_key),
        4: g.ed_public(log_key),
    })
    chan, i_chan = emit(root_key, ledger_id, 2, {1: 1, 2: "Chan", 3: g.ed_public(chan_key)}, ledger_id)
    lee, i_lee = emit(root_key, ledger_id, 2, {1: 1, 2: "Lee", 3: g.ed_public(lee_key)}, ledger_id)
    clerk, i_clerk = emit(root_key, ledger_id, 2, {1: 1, 2: "Clerk", 3: g.ed_public(clerk_key)}, ledger_id)

    both = sorted([chan, lee])
    d1, i_d1 = emit(root_key, ledger_id, 5, {
        1: clerk,
        2: {1: [16], 10: {1: 1, 2: both, 3: DAY}},
    }, ledger_id)
    _, i_rev1 = emit(root_key, ledger_id, 6, {1: d1, 2: "done"}, ledger_id)
    d2, i_d2 = emit(root_key, ledger_id, 5, {
        1: clerk,
        2: {1: [16], 10: {1: 1, 2: [chan], 3: DAY}},
    }, ledger_id)

    leaves = sorted([
        [1, ledger_id, [0]],
        [1, chan, [i_chan, i_d1, i_rev1, i_d2]],
        [1, lee, [i_lee, i_d1, i_rev1]],
        [1, clerk, [i_clerk]],
        [2, d1, [i_d1, i_rev1]],
        [2, d2, [i_d2]],
    ], key=lambda leaf: leaf[1])

    commit_idx = len(entries)
    commit_id = g.append_state_commitment(lg, log_key, ledger_id, entries, leaves, clock)
    checkpoint, _ = g.sign_log_checkpoint(lg, log_key, ledger_id, entries, clock + SECOND)

    return {
        "ledger_id": ledger_id.hex(),
        "actors": {"chan": chan.hex(), "lee": lee.hex(), "clerk": clerk.hex()},
        "delegations": {"d1": d1.hex(), "d2": d2.hex()},
        "log_entries": [e.hex() for e in entries],
        "state_leaves": [{"kind": k, "id": oid.hex(), "history": h} for k, oid, h in leaves],
        "state_commitment": {"index": commit_idx, "id": commit_id.hex()},
        "checkpoint": checkpoint.hex(),
    }


def generate() -> None:
    document = {
        "description": (
            "Kanhe protocol v0.23 test vectors (spec sections 5.1, 9, and 11): "
            "approval files carrying range openings (key 8) alongside shown fields "
            "for registrations with provable values, valid and refused; and actor "
            "state leaves listing the grant and revocation of delegations whose "
            "approval rules name the actor."
        ),
        "approval_files": _approval_file_vectors(),
        "actor_leaves": _actor_leaf_vectors(),
    }
    OUT.write_text(json.dumps(document, indent=2) + "\n")
    af = document["approval_files"]
    print(f"wrote testvectors/{OUT.name}: {len(af['valid'])} valid & {len(af['refused'])} refused "
          f"approval files, {len(document['actor_leaves']['state_leaves'])} state leaves")


if __name__ == "__main__":
    generate()
