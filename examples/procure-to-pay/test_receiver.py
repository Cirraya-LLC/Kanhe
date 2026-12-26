# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya

import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import receiver


class ReceiverTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.db = Path(work.name) / "simulator.sqlite"
        self.params = dict(instruction="match", invoice_id="invoice", verification="check", total=50)
        self.request = dict(id="a" * 64, kind="settle_invoice", reply="result", home="buyer",
                            instance="first", contract="purchase", params=self.params, attempt=1)
        receiver.authorize(self.db, "AP-1", "account-B", "buyer", "purchase", "first", self.params)

    def test_concurrent_retries_get_the_same_receipt(self):
        self.assertEqual(receiver.lookup(self.db, "AP-1"), (None, None))
        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(lambda n: receiver.perform(self.db, dict(self.request, attempt=n)),
                                     range(1, 9)))
        self.assertEqual(sum(created for _, created in outcomes), 1)
        self.assertEqual(len({receipt for receipt, _ in outcomes}), 1)
        self.assertEqual(receiver.lookup(self.db, "AP-1"), (self.request["id"], outcomes[0][0]))

    def test_recovery_requires_the_original_committed_instruction(self):
        self.assertIsNone(receiver.replay(self.db, self.request))
        receipt, _ = receiver.perform(self.db, self.request)
        self.assertEqual(receiver.replay(self.db, dict(self.request, attempt=9)), receipt)
        self.assertIsNone(receiver.replay(self.db, dict(self.request, id="b" * 64)))
        changes = [dict(home="other"), dict(contract="other"), dict(instance="other"),
                   dict(kind="other"), dict(reply="other"), dict(id="bad")]
        changes += [dict(params=dict(self.params, **{field: "other"})) for field in self.params]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                receiver.replay(self.db, dict(self.request, **change))
        self.assertEqual(receiver.lookup(self.db, "AP-1"), (self.request["id"], receipt))

    def test_operator_copy_is_derived_from_the_receiver_and_excludes_private_terms(self):
        directory = self.db.parent / "receipts"
        request = self.request["id"]
        with self.assertRaises(ValueError):
            receiver.export_receipt(self.db, directory, request)
        receipt, _ = receiver.perform(self.db, self.request)
        output = receiver.export_receipt(self.db, directory, request)
        self.assertEqual(output.name, receipt + ".json")
        expected = dict(simulation=True, case="AP-1", currency="CNY", amount_fen=50,
                        receipt=receipt, request=request)
        self.assertEqual(json.loads(output.read_text()), expected)
        output.unlink()
        receiver.export_receipt(self.db, directory, request)
        self.assertEqual(json.loads(output.read_text()), expected)
        self.assertEqual(receiver.lookup(self.db, "AP-1"), (request, receipt))

    def test_another_request_or_instance_cannot_pay_the_same_obligation(self):
        receipt, _ = receiver.perform(self.db, self.request)
        with self.assertRaisesRegex(ValueError, "already paid"):
            receiver.perform(self.db, dict(self.request, id="b" * 64))
        with self.assertRaises(sqlite3.IntegrityError):
            receiver.authorize(self.db, "AP-1", "account-B", "buyer", "purchase", "second", self.params)
        self.assertEqual(receiver.lookup(self.db, "AP-1"), (self.request["id"], receipt))

    def test_a_retry_cannot_change_its_terms_or_move_to_another_obligation(self):
        for change in [dict(home="other"), dict(contract="other"), dict(instance="other"),
                       dict(kind="other"), dict(reply="other"), dict(id=""),
                       dict(params=dict(self.params, verification="other")),
                       dict(params=dict(self.params, total=51))]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                receiver.perform(self.db, dict(self.request, **change))
        self.assertEqual(receiver.lookup(self.db, "AP-1"), (None, None))
        receiver.perform(self.db, self.request)
        receiver.authorize(self.db, "AP-2", "account-B", "buyer", "purchase", "second", self.params)
        with self.assertRaises(sqlite3.IntegrityError):
            receiver.perform(self.db, dict(self.request, instance="second"))
        self.assertEqual(receiver.lookup(self.db, "AP-2"), (None, None))


if __name__ == "__main__":
    unittest.main()
