# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya

"""Simulated payment receiver for the command connector. No network or money."""

import json
import os
import re
import secrets
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from tempfile import NamedTemporaryFile


def authorize(path, obligation, beneficiary, home, contract, instance, params):
    """Register exactly one expected instruction per reserved invoice obligation."""
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS instructions(
            obligation TEXT PRIMARY KEY, beneficiary TEXT NOT NULL,
            home TEXT NOT NULL, contract TEXT NOT NULL, instance TEXT NOT NULL,
            params TEXT NOT NULL, request TEXT UNIQUE, receipt TEXT UNIQUE,
            UNIQUE(home, contract, instance))""")
        db.execute("INSERT INTO instructions(obligation, beneficiary, home, contract, instance, "
                   "params) VALUES(?,?,?,?,?,?)",
                   (obligation, beneficiary, home, contract, instance, json.dumps(params, sort_keys=True)))


def _instruction(message):
    if (message["kind"] != "settle_invoice" or message["reply"] != "result"
            or not re.fullmatch("[0-9a-f]{64}", message["id"])):
        raise ValueError("unexpected request")
    return (message["home"], message["contract"], message["instance"],
            json.dumps(message["params"], sort_keys=True))


def replay(path, message):
    """Recover only a committed receipt, even after the disclosures were removed."""
    expected = _instruction(message)
    if not Path(path).exists():
        return None
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        row = db.execute("SELECT home, contract, instance, params, receipt FROM instructions "
                         "WHERE request=?", (message["id"],)).fetchone()
    if row is None:
        return None
    if row[:4] != expected or not row[4]:
        raise ValueError("conflicting retry")
    return row[4]


def perform(path, message):
    """Commit the simulated effect and the idempotency key in the same transaction."""
    expected = _instruction(message)
    request = message["id"]
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT obligation, request, receipt FROM instructions "
                         "WHERE home=? AND contract=? AND instance=? AND params=?",
                         expected).fetchone()
        if not row:
            raise ValueError("unrecognized instruction")
        obligation, prior, receipt = row
        if prior == request:
            return receipt, False
        if prior is not None:
            raise ValueError("obligation already paid")
        receipt = "SIM-" + secrets.token_hex(16)
        db.execute("UPDATE instructions SET request=?, receipt=? WHERE obligation=?",
                   (request, receipt, obligation))
        return receipt, True


def lookup(path, obligation):
    with closing(sqlite3.connect(path)) as db:
        return db.execute("SELECT request, receipt FROM instructions WHERE obligation=?",
                          (obligation,)).fetchone()


def export_receipt(path, directory, request):
    """Give the operator a copy of the committed effect, without any account details."""
    with closing(sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)) as db:
        row = db.execute("SELECT obligation, params, receipt FROM instructions WHERE request=?",
                         (request,)).fetchone()
    if not row or not re.fullmatch(r"SIM-[0-9a-f]{32}", row[2] or ""):
        raise ValueError("no committed receipt")
    reference, params, receipt = row
    report = {"simulation": True, "case": reference, "currency": "CNY",
              "amount_fen": json.loads(params)["total"], "receipt": receipt, "request": request}
    directory.mkdir(mode=0o700, exist_ok=True)
    # The name comes only from the receiver. A retry can restore a missing
    # copy without modifying the recorded transaction.
    output = directory / (receipt + ".json")
    with NamedTemporaryFile("w", encoding="utf-8", dir=directory, delete=False) as temp:
        try:
            json.dump(report, temp, indent=2)
            temp.write("\n")
            temp.close()
            os.replace(temp.name, output)
        finally:
            Path(temp.name).unlink(missing_ok=True)
    return output


if __name__ == "__main__":
    try:
        result, created = perform(sys.argv[1], json.load(sys.stdin))
    except (ValueError, KeyError, TypeError, sqlite3.IntegrityError):
        print(json.dumps({"reason": "rejected"}))
        sys.exit(1)
    except sqlite3.OperationalError:
        sys.exit(75)
    if created:
        # Lose the first response *after* commit. Retrying must recover this receipt.
        sys.exit(75)
    print(json.dumps({"result": result}))
