# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya

"""Run with python3 test_matching.py. All data stays in temporary buyer books."""

import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from matching import Book


class MatchingTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "buyer.db"
        self.book = Book(self.path)
        self.lines = {"laptop": [100, 500_000]}
        self.book.order("PO", "supplier", "original", "CNY", self.lines)

    def test_short_delivery_and_changed_beneficiary_are_separate_holds(self):
        b = self.book
        b.receive("PO", "first", {"laptop": 90})
        held = b.invoice("PO", "A", "I", "new", "CNY", self.lines)
        self.assertEqual(held["amount"], 50_000_000)
        self.assertEqual(held["shortage"], 5_000_000)
        self.assertEqual(held["reasons"], ["beneficiary-change", "short-delivery"])
        self.assertEqual(b.exceptions(), [held])
        b.receive("PO", "second", {"laptop": 10})
        self.assertEqual(b.inspect("A")["reasons"], ["beneficiary-change"])
        with self.assertRaisesRegex(ValueError, "invoice held"):
            b.reserve("A", "I")
        with self.assertRaisesRegex(ValueError, "beneficiary mismatch"):
            b.confirm("A", "I", "another", "check")
        self.assertEqual(b.confirm("A", "I", "new", "check")["status"], "matched")
        self.assertEqual(b.exceptions(), [])
        self.assertEqual(b.reserve("A", "I")["status"], "reserved")
        self.assertEqual([d["kind"] for d in Book(self.path).history("A")],
                         ["order", "receipt", "invoice", "receipt", "confirm", "reserve"])

    def test_installments_and_delivery_retries(self):
        b = self.book
        part = {"laptop": [50, 500_000]}
        self.assertEqual(b.invoice("PO", "A", "I", "original", "CNY", part)["shortage"], 25_000_000)
        for _ in range(2):
            b.receive("PO", "first", {"laptop": 50})
        with self.assertRaisesRegex(ValueError, "conflicting receipt"):
            b.receive("PO", "first", {"laptop": 51})
        b.reserve("A", "I")
        second = b.invoice("PO", "B", "J", "original", "CNY", part)
        self.assertEqual(second["reasons"], ["short-delivery"])
        with self.assertRaisesRegex(ValueError, "receipt outside order"):
            b.receive("PO", "second", {"laptop": 51})
        b.receive("PO", "second", {"laptop": 50})
        self.assertEqual(b.reserve("B", "J")["amount"], 25_000_000)
        extra = b.invoice("PO", "C", "K", "original", "CNY", part)
        self.assertEqual(extra["reasons"], ["over-order"])
        self.assertEqual(b.inspect("A")["status"], "reserved")
        self.assertEqual([d["invoice"] for d in b.history("A") if d["kind"] == "invoice"], ["I"])

    def test_correction_needs_new_confirmation_and_cannot_change_a_reservation(self):
        b = self.book
        b.receive("PO", "all", {"laptop": 100})
        wrong = b.invoice("PO", "A", "I", "new", "USD", {"laptop": [100, 5], "pen": [1, 3]})
        self.assertEqual(wrong["reasons"],
                         ["beneficiary-change", "currency-mismatch", "price-mismatch", "unknown-item"])
        self.assertEqual(b.confirm("A", "I", "new", "check")["status"], "held")
        with self.assertRaisesRegex(ValueError, "conflicting invoice"):
            b.invoice("PO", "A", "I", "new", "CNY", self.lines, replaces="I")
        with self.assertRaisesRegex(ValueError, "conflicting obligation"):
            b.invoice("PO", "A", "J", "new", "CNY", self.lines)
        revised = b.invoice("PO", "A", "J", "new", "CNY", self.lines, replaces="I")
        self.assertEqual(revised["reasons"], ["beneficiary-change"])
        with self.assertRaisesRegex(ValueError, "stale invoice"):
            b.reserve("A", "I")
        with self.assertRaisesRegex(ValueError, "conflicting confirmation"):
            b.confirm("A", "J", "new", "check")
        b.confirm("A", "J", "new", "second-check")
        reserved = b.reserve("A", "J")
        with self.assertRaisesRegex(ValueError, "already reserved"):
            b.invoice("PO", "A", "K", "original", "CNY", self.lines, replaces="J")
        self.assertEqual(b.inspect("A"), reserved)
        self.assertEqual([d["proof"] for d in b.history("A") if d["kind"] == "confirm"],
                         ["check", "second-check"])

    def test_all_lines_must_match_and_a_hold_cannot_displace_a_reservation(self):
        b = self.book
        items = {"screen": [2, 40], "stand": [2, 10]}
        b.order("pair", "supplier", "original", "CNY", items)
        b.receive("pair", "screens", {"screen": 2})
        held = b.invoice("pair", "A", "I", "original", "CNY", items)
        self.assertEqual(held["shortage"], 20)
        b.invoice("pair", "B", "J", "original", "CNY", {"screen": [2, 40]})
        b.reserve("B", "J")
        b.receive("pair", "stands", {"stand": 2})
        self.assertEqual(b.inspect("A")["reasons"], ["over-order"])
        self.assertEqual(b.inspect("B")["status"], "reserved")

    def test_supplier_invoice_number_has_one_meaning_across_orders(self):
        b = self.book
        for _ in range(2):
            b.invoice("PO", "A", "I", "original", "CNY", self.lines)
        self.assertEqual(len(b.history("A")), 2)
        b.order("next", "supplier", "original", "CNY", self.lines)
        with self.assertRaisesRegex(ValueError, "conflicting invoice"):
            b.invoice("next", "B", "I", "original", "CNY", self.lines)
        b.order("other", "another", "original", "CNY", self.lines)
        b.invoice("other", "B", "I", "original", "CNY", self.lines)
        self.assertEqual(len(b.exceptions()), 2)

    def race(self, operation):
        barrier = threading.Barrier(2)

        def attempt(label):
            other = Book(self.path)
            barrier.wait(timeout=10)
            try:
                return operation(other, label)["status"]
            except ValueError as error:
                return str(error)

        with ThreadPoolExecutor(max_workers=2) as pool:
            return list(pool.map(attempt, ["A", "B"]))

    def test_concurrent_source_registration_and_reservation(self):
        self.book.receive("PO", "all", {"laptop": 100})
        results = self.race(lambda b, key: b.invoice("PO", key, "I", "original", "CNY", self.lines))
        self.assertCountEqual(results, ["matched", "conflicting invoice"])
        winner = ["A", "B"][results.index("matched")]
        reservations = self.race(lambda b, _: b.reserve(winner, "I"))
        self.assertCountEqual(reservations, ["reserved", "already reserved"])
        self.assertEqual(sum(e["kind"] == "reserve" for e in self.book.history(winner)), 1)

    def test_competing_corrections_cannot_fork_the_same_obligation(self):
        b = self.book
        b.receive("PO", "all", {"laptop": 100})
        b.invoice("PO", "AP", "I", "original", "USD", self.lines)
        results = self.race(lambda other, ref: other.invoice(
            "PO", "AP", ref, "original", "CNY", self.lines, replaces="I"))
        self.assertCountEqual(results, ["matched", "conflicting obligation"])
        winner = ["A", "B"][results.index("matched")]
        with self.assertRaisesRegex(ValueError, "stale invoice"):
            b.invoice("PO", "AP", "I", "original", "USD", self.lines)
        invoices = [d for d in b.history("AP") if d["kind"] == "invoice"]
        self.assertEqual([(d["invoice"], d["replaces"]) for d in invoices],
                         [("I", None), (winner, "I")])

    def test_reject_non_integer_non_positive_or_out_of_range_amounts(self):
        for bad in (True, 0, -1, 1.0, "1", 2**63):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                self.book.invoice("PO", "A", "I", "original", "CNY", {"laptop": [1, bad]})
        with self.assertRaisesRegex(ValueError, "amount too large"):
            self.book.invoice("PO", "A", "I", "original", "CNY", {"laptop": [2, 2**62]})
        self.assertEqual(self.book.exceptions(), [])


if __name__ == "__main__":
    unittest.main()
