# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""Spec v0.23 tests for the Python verifier: actor state leaves listing
delegation grants and revocations whose approval rules name the actor, and the
v0.23 transitive completeness & protected-approver conformance cases."""

from __future__ import annotations

import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

from kanhe_verify import cose, evidence, protocol, statetree  # noqa: E402
from kanhe_verify.errors import VerifyError  # noqa: E402

from test_vectors import hx, load, replay  # noqa: E402


class ProtocolV23(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v23 = load("protocol-v0.23.json")
        cls.ev = load("evidence-v1.json")

    def test_actor_leaves(self):
        al = self.v23["actor_leaves"]
        ledger = replay(al)
        leaves = sorted(
            [ledger.leaf(oid) for oid in list(ledger.actors) + list(ledger.delegations)],
            key=lambda leaf: leaf[1],
        )
        expected = [[x["kind"], hx(x["id"]), x["history"]] for x in al["state_leaves"]]
        self.assertEqual(leaves, expected)
        commit_idx = al["state_commitment"]["index"]
        self.assertEqual(statetree.root_of(ledger.h, leaves), ledger.commitments[commit_idx].root)
        cp = protocol.parse_tree_head(hx(al["checkpoint"]), cose.CHECKPOINT_TYPE, "checkpoint")
        ledger.check_signed_head(cp, ledger.log_key_for_size(cp.tree_size), "checkpoint")

    def test_v023_conformance_cases(self):
        names = {
            "supporting-signer-revoked-later": True,
            "supporting-signer-revocation-left-out": False,
            "supporting-delegation-revocation-left-out": False,
            "agent-approver-responsible-revocation-left-out": False,
            "protected-approver-delegation-left-out": False,
            "protected-approver-unauthorized-rotation": False,
        }
        by_name = {c["name"]: c for c in self.ev["cases"] if c["name"] in names}
        self.assertEqual(set(by_name), set(names))
        for name, should_verify in names.items():
            case = by_name[name]
            with self.subTest(name):
                raw = hx(case["evidence"])
                expected_ledger = hx(case["options"]["ledger_id"])
                if should_verify:
                    report = evidence.verify_bundle(raw, ledger_id=expected_ledger)
                    self.assertTrue(report.complete)
                else:
                    with self.assertRaises(VerifyError):
                        evidence.verify_bundle(raw, ledger_id=expected_ledger)


if __name__ == "__main__":
    unittest.main()
