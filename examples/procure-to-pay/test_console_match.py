# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya

"""Test the buyer's policy with synthetic verifier results. The browser test uses signed bundles."""

import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import console_match as bridge
import receiver
from matching import Book


def uid(n):
    return f"{n:064x}"


def person(index):
    return dict(id=uid(index), kind="person", revoked=False)


def encoded(value):
    return bridge.cbor.encode(value).hex()


def outcome(*events):
    return dict(events=[dict(name=name) for name in events])


def record(index):
    return "record-" + uid(index) + ".cbor"


class ConsoleMatchTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        self.args = SimpleNamespace(kanhe=root / "kanhe", evidence=root, ledger_id=uid(11),
                                    contract=uid(12), book=root / "book.sqlite",
                                    receiver=root / "receiver.sqlite")
        params = dict(instruction=uid(26), invoice_id=uid(22), verification=uid(25), total=50000000)
        self.message = dict(protocol=1, home=uid(11), contract=uid(12), instance=uid(13),
                            id=uid(14), kind="settle_invoice", reply="result", params=params,
                            params_cbor=encoded(params), asked_at=1800000000123, deadline=1800086400123)
        self.reports = self.proofs()
        for filename in self.reports:
            (root / filename).write_bytes(b"fixture")

        def report(command, **kwargs):
            contract = command[1] == "contract"
            name = command[-4].name
            self.assertEqual(contract, name == "case.cbor")
            expected = [self.args.kanhe] + (["contract"] if contract else [])
            self.assertEqual(command, expected + ["verify", root / name,
                                                   "--ledger-id", self.args.ledger_id, "--json"])
            self.assertTrue(kwargs["check"])
            return SimpleNamespace(stdout=json.dumps(self.reports[name]))

        verifier = patch.object(bridge.subprocess, "run", side_effect=report)
        self.verify = verifier.start()
        self.addCleanup(verifier.stop)
        clock = patch.object(bridge.time, "time_ns", return_value=1800000001000 * 1_000_000)
        self.clock = clock.start()
        self.addCleanup(clock.stop)

    def proofs(self):
        message = self.message
        ledger = dict(id=message["home"], id_checked=True)
        base = dict(verified=True, complete=True, checkpoint=dict(tree_size=100, root=uid(31)))
        fields = dict(order_record=uid(21), invoice_record=uid(22), pieces=100, unit_cost=500000,
                      operator=bytes.fromhex(uid(1)), clerk=bytes.fromhex(uid(2)),
                      checker=bytes.fromhex(uid(3)), directors=[bytes.fromhex(uid(n)) for n in (4, 5)])
        proposal = dict(match_record=uid(26))
        vote = dict(function="disburse", arguments=proposal)
        history = [
            ("create", 1, dict(fields=fields, parties=dict(we=bytes.fromhex(message["home"])))),
            ("receive_first", 2, dict(units=90, delivery_record=uid(23))),
            ("receive_balance", 2, dict(units=10, delivery_record=uid(24))),
            ("confirm_account", 3, dict(check_record=uid(25))),
            ("disburse", 1, proposal), ("approve", 4, vote), ("approve", 5, vote)]
        calls = [dict(function=name, index=i + 50, creates=i == 0, presence="passkey",
                      reference="AP-1" if i == 0 else None, called_by=person(who),
                      arguments_cbor=encoded(args)) for i, (name, who, args) in enumerate(history)]
        calls[4]["outcome"] = outcome("propose", "approval")
        calls[5]["outcome"] = outcome("approval")
        calls[6]["outcome"] = outcome("approval", "approve", "processing")
        fields.update(first_record=uid(23), balance_record=uid(24), verification_record=uid(25),
                      instruction_record=uid(26), delivered=100, remaining=0, received_value=50000000,
                      receipt_id="")
        state = dict(state="processing", fields=fields, pending=[])
        request = dict(id=message["id"], kind="settle_invoice", reply="result", call=56,
                       params_cbor=message["params_cbor"], asked_at="2027-01-15T08:00:00.123Z",
                       deadline="2027-01-16T08:00:00.123Z", status="open", overdue=False)
        instance = dict(id=message["instance"], contract=dict(id=message["contract"], retired=False),
                        status="processing", final=False, open_requests=[message["id"]],
                        requests=[request], state_cbor=encoded(state))
        reports = {"case.cbor": dict(base, home=ledger, instance=instance, calls=calls)}
        terms = dict(item="laptop", quantity="100", unit_price="500000", currency="CNY")
        documents = [
            ("order", 1, "PO-1", dict(terms, supplier="Supplier", beneficiary="account-A")),
            ("invoice", 1, "INV-1", dict(terms, order="PO-1", beneficiary="account-B")),
            ("delivery", 2, "GR-1", dict(item="laptop", order="PO-1", quantity="90")),
            ("delivery", 2, "GR-2", dict(item="laptop", order="PO-1", quantity="10")),
            ("check", 3, "ACC-1", dict(invoice="INV-1", beneficiary="account-B")),
            ("match", 1, "MATCH-1", dict(order="PO-1", invoice="INV-1", verification="ACC-1",
                                          first="GR-1", balance="GR-2", amount="50000000", currency="CNY"))]
        for n, (kind, who, ref, private) in enumerate(documents, 21):
            event = dict(type="record-register", index=n, actor=person(who),
                         presence=dict(method="webauthn", user_verified=True))
            doc = dict(id=uid(n), type=f"example.buyer.{kind}/1", revoked=False,
                       supersedes=None, superseded_by=None, metadata=dict(reference=ref, case_ref="AP-1"))
            reports[record(n)] = dict(base, ledger=ledger, record=doc, events=[event],
                                      disclosed_fields=private)
        return reports

    def renewed(self, *earlier_votes):
        report = self.proofs()["case.cbor"]
        calls = report["calls"]
        proposal, first, second = calls[4:]
        del calls[4:]
        for count in (*earlier_votes, 2):
            round_calls = deepcopy([proposal, first, second][:1 + count])
            if len(calls) > 4:
                round_calls[0]["outcome"] = outcome("lapse", "propose", "approval")
            calls.extend(round_calls)
        for index, call in enumerate(calls, start=50):
            call["index"] = index
        report["instance"]["requests"][0]["call"] = calls[-1]["index"]
        return report

    def test_repropose_the_same_instruction_after_a_lapse(self):
        # The same director can sign again. Only votes on the new round count.
        self.reports["case.cbor"] = self.renewed(0, 1)
        receipt, created = bridge.execute(self.args, self.message)
        self.assertTrue(created)
        self.assertEqual(receiver.lookup(self.args.receiver, "AP-1"), (self.message["id"], receipt))

    def test_reject_overlapping_changed_or_unproven_rounds(self):
        changed = {"match_record": uid(44)}
        for step, changes in [
            (4, dict(arguments_cbor=encoded(changed))),
            (4, dict(called_by=person(4))),
            (5, dict(arguments_cbor=encoded(dict(function="disburse", arguments=changed)))),
            (5, dict(called_by=person(3))),
            (5, dict(presence=None)),
            (6, dict(called_by=person(2))),
            (6, dict(arguments_cbor=encoded(changed))),
            (6, dict(outcome=outcome("propose", "approval"))),
            (6, dict(outcome=outcome("propose", "lapse", "approval"))),
            (6, dict(outcome=outcome("lapse", "lapse", "propose", "approval"))),
            (8, dict(called_by=person(4))),
            (8, dict(outcome=outcome("approval"))),
        ]:
            with self.subTest(step=step, changes=changes), self.assertRaises(ValueError):
                report = self.renewed(1)
                report["calls"][step].update(changes)
                bridge.case_history(report, self.message)

    def test_old_vote_cannot_complete_a_new_round(self):
        report = self.renewed(1)
        del report["calls"][-2]
        with self.assertRaises(ValueError):
            bridge.case_history(report, self.message)
        report = self.renewed(1)
        report["instance"]["requests"][0]["call"] = report["calls"][5]["index"]
        with self.assertRaises(ValueError):
            bridge.case_history(report, self.message)

    def test_loads_the_six_document_forms_with_only_two_public_fields(self):
        for name, report in self.reports.items():
            if name == "case.cbor":
                continue
            kind = report["record"]["type"].split(".")[-1].split("/")[0]
            sheet = json.loads((Path(__file__).parent / "kinds" / (kind + ".json")).read_text())
            self.assertEqual(sheet["type"], report["record"]["type"])
            self.assertTrue(all(field["required"] for field in sheet["fields"]))
            names = {field["name"]: field.get("private", True) for field in sheet["fields"]}
            self.assertEqual({k for k in names if names[k]}, set(report["disclosed_fields"]))
            self.assertEqual({k for k in names if not names[k]}, {"reference", "case_ref"})

    def test_recover_after_removing_disclosures(self):
        receipt, created = bridge.execute(self.args, self.message)
        self.assertTrue(created)
        self.assertTrue(receipt.startswith("SIM-"))
        self.assertEqual(self.verify.call_count, 7)
        self.assertEqual(Book(self.args.book).inspect("AP-1")["status"], "reserved")
        for name in self.reports:
            (self.args.evidence / name).unlink()
        self.assertEqual(bridge.execute(self.args, dict(self.message, attempt=2)), (receipt, False))
        self.assertEqual(self.verify.call_count, 7)
        self.assertEqual(receiver.lookup(self.args.receiver, "AP-1"), (self.message["id"], receipt))
        for change in [dict(home=uid(32)), dict(contract=uid(32)), dict(instance=uid(32)),
                       dict(kind="other"), dict(reply="other"), dict(params_cbor="00")]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                bridge.execute(self.args, dict(self.message, **change))

    def test_wait_for_missing_or_another_cases_files(self):
        with self.assertRaises(bridge.AwaitingEvidence):
            bridge.execute(self.args, dict(self.message, instance=uid(32)))
        case = self.args.evidence / "case.cbor"
        case.write_bytes(b"")
        with self.assertRaises(bridge.AwaitingEvidence):
            bridge.execute(self.args, self.message)
        case.write_bytes(b"fixture")
        self.reports["case.cbor"]["instance"].update(status="ready_to_release", requests=[])
        with self.assertRaises(bridge.AwaitingEvidence):
            bridge.execute(self.args, self.message)
        self.reports = self.proofs()
        (self.args.evidence / record(26)).unlink()
        with self.assertRaises(bridge.AwaitingEvidence):
            bridge.execute(self.args, self.message)
        self.assertFalse(self.args.book.exists())
        self.assertFalse(self.args.receiver.exists())

    def test_a_missing_account_disclosure_cannot_authorize_a_transfer(self):
        del self.reports[record(25)]["disclosed_fields"]["beneficiary"]
        with self.assertRaises(KeyError):
            bridge.execute(self.args, self.message)
        self.assertFalse(self.args.receiver.exists())

    def test_another_approved_instance_cannot_pay_again(self):
        receipt, _ = bridge.execute(self.args, self.message)
        other = dict(self.message, instance=uid(41), id=uid(42))
        instance = self.reports["case.cbor"]["instance"]
        instance.update(id=other["instance"], open_requests=[other["id"]])
        instance["requests"][0]["id"] = other["id"]
        with self.assertRaisesRegex(ValueError, "already reserved"):
            bridge.execute(self.args, other)
        self.assertEqual(receiver.lookup(self.args.receiver, "AP-1"), (self.message["id"], receipt))

    def test_wrong_pin_expiry_or_unsigned_participant(self):
        for keys, bad in [
            (("home", "id"), uid(32)), (("home", "id_checked"), False),
            (("complete",), False), (("verified",), False),
            (("instance", "contract", "id"), uid(32)), (("instance", "contract", "retired"), True),
            (("instance", "requests", 0, "params_cbor"), "00"),
            (("instance", "requests", 0, "call"), 51), (("instance", "requests", 0, "overdue"), True),
            (("instance", "requests", 0, "deadline"), "2027-01-16T08:00:00.124Z"),
            (("calls", 2, "called_by"), person(1)), (("calls", 3, "presence"), None),
            (("calls", 5, "called_by"), person(5)), (("calls", 6, "called_by"), person(3)),
            (("calls", 6, "arguments_cbor"), encoded(dict(function="disburse", arguments={}))),
        ]:
            with self.subTest(keys=keys), self.assertRaises(ValueError):
                self.reports = self.proofs()
                data = self.reports["case.cbor"]
                for key in keys[:-1]:
                    data = data[key]
                data[keys[-1]] = bad
                bridge.execute(self.args, self.message)
        self.reports = self.proofs()
        self.clock.return_value = self.message["deadline"] * 1_000_000
        with self.assertRaises(ValueError):
            bridge.execute(self.args, self.message)
        self.assertFalse(self.args.receiver.exists())

    def test_reject_replaced_records_and_wrong_disclosures_before_reserving(self):
        for n, key, changes in [
            (21, "ledger", dict(id=uid(32))), (22, "checkpoint", dict(root=uid(32))),
            (21, "record", dict(id=uid(32))), (22, "record", dict(revoked=True)),
            (23, "record", dict(superseded_by=uid(32))), (24, "record", dict(type="other")),
            (25, "events", dict(actor=person(1))), (25, "events", dict(presence=None)),
            (26, "events", dict(index=54)), (21, "metadata", dict(case_ref="other")),
            (24, "metadata", dict(reference="GR-1")),
            (21, "disclosed_fields", dict(unit_price="500001")),
            (22, "disclosed_fields", dict(reference="other")), (22, "disclosed_fields", dict(currency="EUR")),
            (23, "disclosed_fields", dict(quantity="89")), (24, "disclosed_fields", dict(quantity="01")),
            (25, "disclosed_fields", dict(beneficiary="account-C")),
            (26, "disclosed_fields", dict(amount="50000001")), (26, "disclosed_fields", dict(balance="GR-1")),
        ]:
            with self.subTest(n=n, key=key, changes=changes), self.assertRaises(ValueError):
                self.reports = self.proofs()
                data = deepcopy(self.reports[record(n)])
                target = data["record"]["metadata"] if key == "metadata" else data[key]
                (target[0] if key == "events" else target).update(changes)
                self.reports[record(n)] = data
                bridge.execute(self.args, self.message)
        self.assertFalse(self.args.receiver.exists())

    def test_concurrent_reservation_and_crash_before_authorization(self):
        def attempt(n):
            docs = {k: {**self.reports[record(j)]["record"]["metadata"],
                        **self.reports[record(j)]["disclosed_fields"]}
                    for j, k in enumerate(("order", "invoice", "first", "balance",
                                          "verification", "instruction"), 21)}
            fields = dict(pieces=100, unit_cost=500000, verification_record=uid(25))
            try:
                bridge.reserve(Book(self.args.book), "AP-1", docs, fields, 90, 10)
                return n
            except ValueError as error:
                self.assertEqual(str(error), "already reserved")
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(attempt, [1, 2]))
        self.assertEqual(sum(n is not None for n in results), 1)
        self.assertEqual(Book(self.args.book).inspect("AP-1")["status"], "reserved")
        # Simulate a crash between the reservation and authorization. No automatic reissue.
        with self.assertRaisesRegex(ValueError, "already reserved"):
            bridge.execute(self.args, self.message)
        self.assertFalse(self.args.receiver.exists())


if __name__ == "__main__":
    unittest.main()
