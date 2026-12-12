# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya

"""Simulated payment receiver for the command connector. No network or money."""

import json
import re
import secrets
import sqlite3
import sys
from contextlib import closing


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


def perform(path, message):
    """Commit the simulated effect and the idempotency key in the same transaction."""
    request = message["id"]
    if (message["kind"] != "settle_invoice" or message["reply"] != "result"
            or not re.fullmatch("[0-9a-f]{64}", request)):
        raise ValueError("unexpected request")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT obligation, request, receipt FROM instructions "
                         "WHERE home=? AND contract=? AND instance=? AND params=?",
                         (message["home"], message["contract"], message["instance"],
                          json.dumps(message["params"], sort_keys=True))).fetchone()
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
