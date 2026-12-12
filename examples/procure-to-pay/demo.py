# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya

"""A synthetic purchase, from sealed records to a reconciled simulated receipt."""

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import receiver
from matching import Book


HERE = Path(__file__).resolve().parent
DIRECTORS = ("Alice", "Bob", "Carol")


def check(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def module_path():
    if os.getenv("PKCS11_MODULE"):
        return Path(os.environ["PKCS11_MODULE"]).resolve(strict=True)
    for folder in ("/usr/lib/softhsm", "/usr/lib64/softhsm", "/opt/homebrew/lib/softhsm",
                   "/usr/local/lib/softhsm", "/usr/lib/x86_64-linux-gnu/softhsm",
                   "/usr/lib/aarch64-linux-gnu/softhsm"):
        module = Path(folder) / "libsofthsm2.so"
        if module.is_file():
            return module
    raise RuntimeError("Set PKCS11_MODULE to the installed SoftHSM module")


class Buyer:
    def __init__(self, kanhe, work):
        self.work, self.kanhe = work, kanhe
        self.bo = kanhe.with_name("bo")
        self.actors, self.keys = {}, {}
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("KANHE_")}
        pin = secrets.token_hex(8)
        self.env.update(KANHE_PASSPHRASE=secrets.token_hex(24), KANHE_PKCS11_PIN=pin,
                        SOFTHSM2_CONF=str(work / "softhsm2.conf"))
        (work / "tokens").mkdir()
        (work / "softhsm2.conf").write_text(
            f"directories.tokendir = {work}/tokens\nobjectstore.backend = file\nlog.level = ERROR\n")
        self.module = module_path()
        self.run("softhsm2-util", "--init-token", "--free", "--label", "Kanhe",
                 "--pin", pin, "--so-pin", secrets.token_hex(12))
        for key in ("root.key", "log.key"):
            self.run(kanhe, "key", "generate", "--out", key)
        self.home = self.local("init", "--name", "Example buyer", "--root-key", "root.key",
                               "--log-key", "log.key")["ledger_id"]
        self.run(self.bo, "test", HERE / "purchase.bo")
        self.run(self.bo, "build", HERE / "purchase.bo", "--out", "purchase.boc")
        self.contract = self.local("contract", "deploy", "purchase.boc",
                                   "--as", "root.key")["contract"]["id"]

    def run(self, *args):
        result = subprocess.run(args, cwd=self.work, env=self.env, capture_output=True,
                                text=True, timeout=90)
        if result.returncode:
            raise RuntimeError(f"{Path(args[0]).name} {args[1]} failed: {result.stderr}{result.stdout}")
        return result.stdout

    def local(self, *args):
        return json.loads(self.run(self.kanhe, *args, "--ledger", "buyer", "--json"))

    def checkpoint(self):
        self.run(self.kanhe, "checkpoint", "create", "--ledger", "buyer", "--log-key", "log.key")

    def delegate(self, name, functions, records=(), *, person=False):
        self.run(self.kanhe, "key", "generate", "--out", name + ".key")
        actor = self.local("actor", "add", "--name", name, "--kind", "person" if person else "device",
                           "--key", name + ".key", "--as", "root.key")["actor"]["id"]
        self.actors[name] = actor
        grant = ["delegation", "grant", "--to", actor, "--as", "root.key"]
        if person:
            uri = f"pkcs11:token=Kanhe;object={name}-ukey?module-path={self.module}"
            self.keys[name] = uri
            self.run(self.kanhe, "key", "generate", "--pkcs11", uri, "--alg", "esp256",
                     "--out", name + ".pub")
            self.run(self.kanhe, "presence", "enroll", "--pkcs11", uri, "--label", name,
                     "--out", name + ".ukey")
            self.local("actor", "set-presence", actor, "--credential", name + ".ukey",
                       "--as", "root.key")
            grant.append("--require-presence")
        self.local(*grant, "--allow", "contract-call", "--contracts", self.contract,
                   "--functions", functions)
        if records:
            self.local(*grant, "--allow", "record-register", "--record-types",
                       ",".join(f"example.buyer.{kind}/1" for kind in records))

    def signer(self, name):
        args = ["--as", name + ".key"]
        if name in self.keys:
            args.extend(["--presence-key", self.keys[name]])
        return args

    def document(self, name, kind, **fields):
        """Commit the buyer's copy. Read the match inputs back from verified evidence."""
        record_type = f"example.buyer.{kind}/1"
        args = [arg for key, value in fields.items() for arg in ("--field", f"{key}={value}")]
        record = self.local("record", "issue", "--type", record_type, *args,
                            *self.signer(name))["record"]["id"]
        bundle = self.work / (record + ".cbor")
        self.checkpoint()
        self.run(self.kanhe, "export", record, "--disclose", ",".join(fields), "--ledger", "buyer",
                 "--log-key", "log.key", "--out", bundle)
        report = json.loads(self.run(self.kanhe, "verify", bundle, "--ledger-id", self.home, "--json"))
        doc, event = report["record"], report["events"][0]
        check(report["verified"] and report["complete"] and not doc["revoked"]
              and doc["type"] == record_type and doc["id"] == record
              and event["actor"]["id"] == self.actors[name]
              and (name not in self.keys or event["presence"]), "untrusted source document")
        values = report["disclosed_fields"]
        check(values == {k: str(v) for k, v in fields.items()}, "wrong disclosure")
        return record, values

    def create(self, order, invoice, units, price):
        # Actor and ledger ids in the CLI's diagnostic notation are CBOR byte strings.
        directors = ",".join(f"h'{self.actors[d]}'" for d in DIRECTORS)
        args = (f'{{"fields":{{"order_record":"{order}","invoice_record":"{invoice}",'
                f'"pieces":{units},"unit_cost":{price},"directors":[{directors}]}},'
                f'"parties":{{"we":h\'{self.home}\'}}}}')
        self.instance = self.local("contract", "create", self.contract, "create", "--args", args,
                                   *self.signer("Accounts"))["instance"]["id"]

    def call(self, name, action, **args):
        return self.local("contract", "call", self.instance, action, "--args", json.dumps(args),
                          *self.signer(name))

    @contextmanager
    def server(self):
        log = self.work / "server.log"
        with (self.work / "server.json").open("w") as out, log.open("w") as err:
            proc = subprocess.Popen([self.kanhe, "serve", "--ledger", "buyer", "--log-key",
                                     "log.key", "--listen", "127.0.0.1:0", "--json"],
                                    cwd=self.work, env=self.env, stdout=out, stderr=err)
        try:
            end = time.monotonic() + 30
            while proc.poll() is None and time.monotonic() < end:
                try:
                    url = json.loads((self.work / "server.json").read_text())["url"]
                except json.JSONDecodeError:
                    time.sleep(0.05)
                    continue
                yield url
                return
            raise RuntimeError("local ledger did not start: " + log.read_text())
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    def execute(self, request, db):
        worker = self.local("executor", "add", "Worker", "--contract", self.contract,
                            "--kinds", "settle_invoice", "--key-out", "worker.key", "--config-out",
                            "worker.json", "--as", "root.key")["actor"]["id"]
        self.run(self.kanhe, "executor", "connector", "add", "simulator", "--type", "command",
                 "--config", "worker.json", "--kinds", "settle_invoice", "--program", sys.executable,
                 "--arg", HERE / "receiver.py", "--arg", db)
        self.run(self.kanhe, "token", "create", "worker", "--scope", "executor", "--out",
                 "worker.token", "--ledger", "buyer")
        with self.server() as url:
            end = time.monotonic() + 60
            while True:
                self.run(self.kanhe, "executor", "run", "--config", "worker.json", "--as",
                         "worker.key", "--state", "state", "--token-file", "worker.token",
                         "--server", url, "--lease-ttl", "5", "--once", "--json")
                entry = json.loads(self.run(self.kanhe, "executor", "journal", "show", request,
                                            "--state", "state", "--json"))
                if entry["stage"] == "answered":
                    break
                check(time.monotonic() < end, "executor did not recover the lost response")
                time.sleep(0.5)
        check(entry["attempts"] == 2 and entry["digest_checked"] == "SHA-256",
              "expected one retry and a checked response digest")
        answer = self.local("request", "show", request)
        check(answer["status"] == "done" and answer["answer"]["by"]["id"] == worker,
              "missing executor answer")
        return entry["result"]

    def audit(self):
        self.checkpoint()
        self.run(self.kanhe, "contract", "evidence", self.instance, "--ledger", "buyer",
                 "--log-key", "log.key", "--out", "purchase.cbor")
        report = json.loads(self.run(self.kanhe, "contract", "verify", "purchase.cbor", "--ledger-id",
                                     self.home, "--deploy-out", "verified.boc", "--json"))
        self.run(self.bo, "rebuild", "verified.boc")
        self.run(self.kanhe, "audit", "--ledger", "buyer")
        state = report["instance"]
        check(report["verified"] and report["complete"] and state["id"] == self.instance
              and state["contract"]["id"] == self.contract and state["status"] == "reconciled"
              and len(state["requests"]) == 1 and not state["open_requests"], "incomplete purchase")
        people = [(c["function"], c["called_by"]["id"]) for c in report["calls"] if c["presence"]]
        check(people == [("confirm_account", self.actors["Checker"]),
                         ("approve", self.actors["Alice"]), ("approve", self.actors["Bob"])],
              "missing independent check or approvals")


def purchase(buyer):
    book = Book(buyer.work / "book.sqlite")
    buyer.delegate("Accounts", "create,begin_check,disburse,reconcile", ("order", "invoice", "match"))
    buyer.delegate("Warehouse", "receive_goods", ("delivery",))
    buyer.delegate("Checker", "confirm_account", ("check",), person=True)
    for name in DIRECTORS:
        buyer.delegate(name, "approve", person=True)
    po, order = buyer.document("Accounts", "order", order="PO-1", supplier="Supplier",
                               beneficiary="account-A", item="laptop", quantity=100,
                               unit_price=500000, currency="CNY")
    units, price = int(order["quantity"]), int(order["unit_price"])
    book.order(order["order"], order["supplier"], order["beneficiary"], order["currency"],
               {order["item"]: [units, price]})
    inv, bill = buyer.document("Accounts", "invoice", order="PO-1", obligation="AP-1",
                               invoice="INV-1", beneficiary="account-B", item="laptop",
                               quantity=100, unit_price=500000, currency="CNY")
    key = (bill["obligation"], bill["invoice"])
    book.invoice(bill["order"], *key, bill["beneficiary"], bill["currency"],
                 {bill["item"]: [int(bill["quantity"]), int(bill["unit_price"])]})
    receipts = []
    for reference, delivered in (("GR-1", 90), ("GR-2", 10)):
        doc, goods = buyer.document("Warehouse", "delivery", order="PO-1", item="laptop",
                                    receipt=reference, quantity=delivered)
        count = int(goods["quantity"])
        book.receive(goods["order"], goods["receipt"], {goods["item"]: count})
        receipts.append((doc, count))
        held, = book.exceptions()
        if reference == "GR-1":
            check(held["reasons"] == ["beneficiary-change", "short-delivery"]
                  and held["shortage"] == 5000000, "expected a delivery shortfall")
            print("90 of 100 received. CNY 50,000 short. Changed account. Invoice held.")
        else:
            check(held["reasons"] == ["beneficiary-change"] and held["shortage"] == 0,
                  "changed account must still block the invoice")
            print("100 of 100 received. Still held for an independent account check.")

    proof, checked = buyer.document("Checker", "check", invoice=inv, beneficiary=bill["beneficiary"])
    check(checked["invoice"] == inv, "wrong invoice checked")
    book.confirm(*key, checked["beneficiary"], proof)
    reserved = book.reserve(*key)
    match, _ = buyer.document("Accounts", "match", order=po, invoice=inv, verification=proof,
                              deliveries=",".join(doc for doc, _ in receipts),
                              amount=reserved["amount"], currency=reserved["currency"])
    buyer.create(po, inv, units, price)
    buyer.call("Accounts", "begin_check")
    seen = [""]
    for doc, count in receipts:
        seen.append(doc)
        buyer.call("Warehouse", "receive_goods", units=count, delivery_record=doc, seen=seen)
    buyer.call("Checker", "confirm_account", verification=proof)
    proposal = {"match_record": match}
    buyer.call("Accounts", "disburse", **proposal)
    buyer.call("Alice", "approve", function="disburse", arguments=proposal)
    check(not buyer.local("request", "list"), "released before two approvals")
    buyer.call("Bob", "approve", function="disburse", arguments=proposal)
    request, = buyer.local("request", "list", "--kind", "settle_invoice")
    print("Two directors approved CNY 500,000 in person. One simulated payment requested.")

    db = buyer.work / "receiver.sqlite"
    params = dict(instruction=match, invoice_id=inv, verification=proof, total=reserved["amount"])
    receiver.authorize(db, key[0], reserved["beneficiary"], buyer.home, buyer.contract,
                       buyer.instance, params)
    result = buyer.execute(request["id"], db)
    paid, receipt = receiver.lookup(db, key[0])
    check(paid == request["id"] and receipt and receipt == result, "missing or mismatched receipt")
    buyer.call("Accounts", "reconcile", reference_id=receipt)
    buyer.audit()
    print("First reply lost. Two attempts, one receipt. Reconciled and verified offline.")
    print("Buyer ledger id:", buyer.home)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kanhe", nargs="?", default="kanhe", help="kanhe with bo alongside it")
    parser.add_argument("--keep", type=Path, help="save only evidence bundles in a new directory")
    args = parser.parse_args()
    binary = shutil.which(args.kanhe)
    check(binary, "provide the path to kanhe")
    kanhe = Path(binary).resolve()
    if args.keep:
        args.keep.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as work:
        path = Path(work).resolve()
        purchase(Buyer(kanhe, path))
        if args.keep:
            for bundle in path.glob("*.cbor"):
                shutil.copyfile(bundle, args.keep / bundle.name)


if __name__ == "__main__":
    main()
