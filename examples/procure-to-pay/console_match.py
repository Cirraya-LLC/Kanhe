# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya

"""Buyer's command connector for console.bo. No ledger keys, network or bank."""

import argparse
import json
import os
import re
import sqlite3
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import receiver
from matching import Book

# Read the typed arguments and state from the verifier's machine-readable output.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "verifiers" / "python"))
from kanhe_verify import cbor


class AwaitingEvidence(Exception):
    """The buyer has yet to deliver this request's case folder."""


def require(condition):
    if not condition:
        raise ValueError("rejected")


def identifier(value):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value))
    return value


def reference(value):
    require(isinstance(value, str) and value and value.strip() == value)
    return value


def iso_time(ms):
    require(type(ms) is int and 0 < ms < 2**63)
    instant = datetime.fromtimestamp(ms // 1000, timezone.utc)
    return instant.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms % 1000:03d}Z"


def decode(value):
    return cbor.decode(bytes.fromhex(value), cbor.MAX_PAYLOAD_ITEMS)


def verify(args, filename, *, contract=False):
    """Only the local verifier may turn a proof into an input to the buyer's book."""
    path = args.evidence / filename
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise AwaitingEvidence from None
    require(stat.S_ISREG(info.st_mode))
    # A browser can create an empty directory entry before its writable stream closes.
    if not info.st_size:
        raise AwaitingEvidence
    cmd = [args.kanhe] + (["contract"] if contract else [])
    cmd += ["verify", path, "--ledger-id", args.ledger_id, "--json"]
    proof = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=15, check=True)
    report = json.loads(proof.stdout)
    ledger = report["home" if contract else "ledger"]
    require(report["verified"] is True and report["complete"] is True)
    require(ledger["id_checked"] is True and ledger["id"] == args.ledger_id)
    return report


def signer(actor, presence):
    require(actor["kind"] == "person" and actor["revoked"] is False and presence)
    return identifier(actor["id"])


def check_release(calls, operator, directors, instruction):
    """Count votes on one live proposal, using events from the verifier's replay."""
    proposal = {"match_record": instruction}
    votes = set()
    for index, call in enumerate(calls):
        actor = signer(call["called_by"], call["presence"])
        arguments = decode(call["arguments_cbor"])
        events = [event["name"] for event in call["outcome"]["events"]]
        if call["function"] == "disburse":
            require(actor == operator and arguments == proposal)
            # Only this instruction can be pending here. A new round must
            # lapse its predecessor, even if no director had signed yet.
            require(events == (["lapse"] if index else []) + ["propose", "approval"])
            votes.clear()
            continue
        require(index > 0 and call["function"] == "approve")
        require(actor in directors and actor not in votes)
        require(arguments == {"function": "disburse", "arguments": proposal})
        votes.add(actor)
        if len(votes) == 1:
            require(events == ["approval"])
        else:
            require(index == len(calls) - 1 and events == ["approval", "approve", "processing"])
    require(len(votes) == 2)


def case_history(report, message):
    """Require this example's direct signers and exact approved arguments."""
    case = report["instance"]
    require(case["contract"]["id"] == message["contract"] and case["contract"]["retired"] is False)
    if case["id"] != message["instance"]:
        raise AwaitingEvidence
    if not case["requests"] and case["status"] in (
            "registered", "awaiting_balance", "awaiting_check", "ready_to_release"):
        raise AwaitingEvidence
    require(case["status"] == "processing")
    require(case["final"] is False and case["open_requests"] == [message["id"]])
    request, = case["requests"]
    require(request["status"] == "open" and request["overdue"] is False)
    for key in ("id", "kind", "reply", "params_cbor"):
        require(request[key] == message[key])
    for key in ("asked_at", "deadline"):
        require(request[key] == iso_time(message[key]))

    state = decode(case["state_cbor"])
    require(state["state"] == "processing" and not state.get("pending"))
    fields = state["fields"]
    require(fields["receipt_id"] == "" and fields["remaining"] == 0)
    require(fields["delivered"] == fields["pieces"])
    require(fields["received_value"] == message["params"]["total"])
    require(message["params"] == dict(instruction=fields["instruction_record"],
                                      invoice_id=fields["invoice_record"],
                                      verification=fields["verification_record"],
                                      total=fields["pieces"] * fields["unit_cost"]))

    calls = report["calls"]
    opening = calls[:4]
    require([c["function"] for c in opening] == [
        "create", "receive_first", "receive_balance", "confirm_account"])
    require(calls[0]["creates"] and request["call"] == calls[-1]["index"])
    people = [signer(c["called_by"], c["presence"]) for c in opening]
    operator, clerk, checker = (fields[role].hex() for role in ("operator", "clerk", "checker"))
    directors = {d.hex() for d in fields["directors"]}
    require(len({operator, clerk, checker}) == 3 and len(directors) == len(fields["directors"]))
    require(not directors.intersection({operator, clerk, checker}))
    require(people == [operator, clerk, clerk, checker])
    check_release(calls[4:], operator, directors, fields["instruction_record"])

    creation, first, balance, check = [decode(c["arguments_cbor"]) for c in opening]
    require(creation["parties"]["we"].hex() == message["home"])
    for key in ("order_record", "invoice_record", "pieces", "unit_cost",
                "operator", "clerk", "checker", "directors"):
        require(creation["fields"][key] == fields[key])
    require(first["delivery_record"] == fields["first_record"])
    require(balance["delivery_record"] == fields["balance_record"])
    require(first["units"] > 0 and balance["units"] > 0)
    require(first["units"] + balance["units"] == fields["pieces"])
    require(check == {"check_record": fields["verification_record"]})
    return fields, first["units"], balance["units"]


def documents(args, case, fields):
    """Resolve links from signed state. Each record must predate its use."""
    calls = case["calls"]
    obligation = reference(calls[0]["reference"])
    snapshot = case["checkpoint"]
    docs = {}
    for name, kind, step in (("order", "order", 0), ("invoice", "invoice", 0),
                             ("first", "delivery", 1), ("balance", "delivery", 2),
                             ("verification", "check", 3), ("instruction", "match", 4)):
        record_id = identifier(fields[name + "_record"])
        report = verify(args, f"record-{record_id}.cbor")
        require(all(report["checkpoint"][k] == snapshot[k] for k in ("tree_size", "root")))
        record = report["record"]
        require(record["id"] == record_id and record["type"] == f"example.buyer.{kind}/1")
        require(record["revoked"] is False and record["superseded_by"] is None)
        require(record["supersedes"] is None)
        issued = report["events"][0]
        require(issued["type"] == "record-register" and issued["index"] < calls[step]["index"])
        require(signer(issued["actor"], issued["presence"]) == calls[step]["called_by"]["id"])
        public, private = record["metadata"], report["disclosed_fields"]
        require(set(public) == {"reference", "case_ref"} and public["case_ref"] == obligation)
        require(not public.keys() & private.keys())
        docs[name] = {**public, **private}
        for value in docs[name].values():
            reference(value)
    require(len({d["reference"] for d in docs.values()}) == len(docs))
    return obligation, docs


def reserve(book, obligation, docs, fields, first_units, balance_units):
    """Bind the buyer's business references and disclosed terms before writing."""
    order, bill = docs["order"], docs["invoice"]
    first, balance = docs["first"], docs["balance"]
    check, match = docs["verification"], docs["instruction"]
    po, invoice = order["reference"], bill["reference"]
    item = order["item"]
    units, price = fields["pieces"], fields["unit_cost"]
    for doc in (order, bill):
        require(doc["item"] == item and doc["currency"] == "CNY")
        require(doc["quantity"] == str(units) and doc["unit_price"] == str(price))
    require(bill["order"] == po and bill["beneficiary"] != order["beneficiary"])
    for delivery, count in ((first, first_units), (balance, balance_units)):
        require(delivery["order"] == po and delivery["item"] == item)
        require(delivery["quantity"] == str(count))
    require(check["invoice"] == invoice and check["beneficiary"] == bill["beneficiary"])
    for key in ("order", "invoice", "first", "balance", "verification"):
        require(match[key] == docs[key]["reference"])
    require(match["currency"] == "CNY" and match["amount"] == str(units * price))

    lines = {item: [units, price]}
    book.order(po, order["supplier"], order["beneficiary"], order["currency"], lines)
    book.invoice(po, obligation, invoice, bill["beneficiary"], bill["currency"], lines)
    book.receive(po, first["reference"], {item: first_units})
    book.receive(po, balance["reference"], {item: balance_units})
    book.confirm(obligation, invoice, check["beneficiary"], fields["verification_record"])
    return book.reserve(obligation, invoice)


def execute(args, message):
    require(type(message["protocol"]) is int and message["protocol"] == 1)
    require(identifier(message["home"]) == args.ledger_id)
    require(identifier(message["contract"]) == args.contract)
    identifier(message["instance"])
    params = message["params"]
    require(type(params["total"]) is int and 0 < params["total"] < 2**63)
    require(cbor.encode(params).hex() == message["params_cbor"])
    previous = receiver.replay(args.receiver, message)
    if previous is not None:
        return previous, False

    case = verify(args, "case.cbor", contract=True)
    fields, first, balance = case_history(case, message)
    obligation, docs = documents(args, case, fields)
    require(time.time_ns() // 1_000_000 < message["deadline"])
    reserved = reserve(Book(args.book), obligation, docs, fields, first, balance)
    receiver.authorize(args.receiver, obligation, reserved["beneficiary"], message["home"],
                       message["contract"], message["instance"], params)
    return receiver.perform(args.receiver, message)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipts", type=Path, help="Private folder for simulated receipt copies")
    for flag in ("kanhe", "evidence", "book", "receiver"):
        parser.add_argument("--" + flag, type=Path, required=True)
    for flag in ("ledger-id", "contract"):
        parser.add_argument("--" + flag, type=identifier, required=True)
    args = parser.parse_args()
    try:
        message = json.load(sys.stdin)
        result, created = execute(args, message)
    except (AwaitingEvidence, sqlite3.OperationalError, subprocess.TimeoutExpired):
        return 75
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError,
            cbor.CborError, sqlite3.DatabaseError, subprocess.CalledProcessError, OSError):
        print(json.dumps({"reason": "rejected"}))
        return 1
    if args.receipts:
        try:
            receiver.export_receipt(args.receiver, args.receipts, message["id"])
        except (OSError, sqlite3.Error, ValueError, KeyError, TypeError):
            # A copy can be delivered later. Never report a committed
            # effect as a failed instruction.
            return 75
    if created:
        # Drop the first response only after the simulated effect is durable.
        return 75
    print(json.dumps({"result": result}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
