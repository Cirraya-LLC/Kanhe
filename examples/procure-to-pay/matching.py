# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya

"""The example buyer's local book. Each operation opens its own SQLite connection.

Order and invoice lines map an item ID to [quantity, unit price in minor units].
Receipts map the same IDs to delivered quantities. An obligation ID belongs to
the buyer. Each installment gets its own ID and supplier invoice number.
Supplier invoice numbers are immutable across orders. Corrections use a
fresh number on the same obligation. The caller supplies the independent
check of a changed beneficiary for that specific invoice.
"""

import json
import sqlite3
from collections import Counter
from contextlib import closing, contextmanager


def _ids(*values):
    if any(not isinstance(v, str) or not v or v != v.strip() for v in values):
        raise ValueError("invalid reference")


def _positive(n):
    # In particular, True is not a quantity of one.
    return type(n) is int and 0 < n < 2**63


def _terms(currency, lines):
    _ids(currency)
    if not (len(currency) == 3 and currency.isascii() and currency.isalpha() and currency.isupper()):
        raise ValueError("invalid currency")
    if not isinstance(lines, dict) or not lines:
        raise ValueError("missing lines")
    amount = 0
    for item, pair in lines.items():
        _ids(item)
        if not isinstance(pair, (list, tuple)) or len(pair) != 2 or not all(map(_positive, pair)):
            raise ValueError("invalid quantity or unit price")
        amount += pair[0] * pair[1]
    if amount >= 2**63:
        raise ValueError("amount too large")
    return {"currency": currency, "lines": lines, "amount": amount}


def _append(db, kind, ref, data, scope=""):
    """An identical source document may arrive again. Its ID cannot change meaning."""
    body = json.dumps(dict(data, kind=kind), sort_keys=True)
    old = db.execute("SELECT body FROM events WHERE kind=? AND scope=? AND ref=?",
                     (kind, scope, ref)).fetchone()
    if old:
        if old[0] != body:
            raise ValueError("conflicting " + ("confirmation" if kind == "confirm" else kind))
        return False
    db.execute("INSERT INTO events(kind, scope, ref, po, obligation, body) VALUES(?,?,?,?,?,?)",
               (kind, scope, ref, data["order"], data.get("obligation"), body))
    return True


def _order(db, order):
    row = db.execute("SELECT body FROM events WHERE kind='order' AND po=?", (order,)).fetchone()
    if not row:
        raise ValueError("unknown order")
    return json.loads(row[0])


def _current(db, obligation):
    _ids(obligation)
    row = db.execute("SELECT body FROM events WHERE kind='invoice' AND obligation=? "
                     "ORDER BY seq DESC LIMIT 1", (obligation,)).fetchone()
    return json.loads(row[0]) if row else None


def _match(order, bill, received, used, confirmed):
    reasons = set()
    shortage = 0
    if bill["currency"] != order["currency"]:
        reasons.add("currency-mismatch")
    if bill["beneficiary"] != order["beneficiary"] and not confirmed:
        reasons.add("beneficiary-change")
    for item, (quantity, price) in bill["lines"].items():
        if item not in order["lines"]:
            reasons.add("unknown-item")
            continue
        ordered, agreed = order["lines"][item]
        if price != agreed:
            reasons.add("price-mismatch")
        if used[item] + quantity > ordered:
            reasons.add("over-order")
        elif used[item] + quantity > received[item]:
            reasons.add("short-delivery")
            shortage += (used[item] + quantity - received[item]) * agreed
    return dict(bill, reasons=sorted(reasons), shortage=shortage,
                shortage_currency=order["currency"], status="held" if reasons else "matched")


def _matches(db, order):
    """Allocate reserved quantities first, then whole matching invoices in arrival order."""
    po = _order(db, order)
    received, used = Counter(), Counter()
    bills, confirmed, reserved = {}, set(), set()
    for (body,) in db.execute("SELECT body FROM events WHERE po=? ORDER BY seq", (order,)):
        doc = json.loads(body)
        if doc["kind"] == "receipt":
            received.update(doc["lines"])
        elif doc["kind"] == "invoice":
            # A correction joins the queue at the time of the new invoice.
            bills.pop(doc["obligation"], None)
            bills[doc["obligation"]] = doc
        elif doc["kind"] == "confirm":
            confirmed.add(doc["invoice"])
        elif doc["kind"] == "reserve":
            reserved.add(doc["obligation"])

    for item, count in received.items():
        if item not in po["lines"] or count > po["lines"][item][0]:
            raise ValueError("receipt outside order")
    results = {}
    for key in sorted(bills, key=lambda k: k not in reserved):
        bill = bills[key]
        result = _match(po, bill, received, used, bill["invoice"] in confirmed)
        if key in reserved:
            if result["reasons"]:
                raise ValueError("reservation no longer matches its documents")
            result["status"] = "reserved"
        if not result["reasons"]:
            used.update({item: pair[0] for item, pair in bill["lines"].items()})
        results[key] = result
    return results


def _inspect(db, obligation, invoice=None):
    bill = _current(db, obligation)
    if not bill:
        raise ValueError("unknown obligation")
    if invoice is not None and bill["invoice"] != invoice:
        raise ValueError("stale invoice")
    return _matches(db, bill["order"])[obligation]


class Book:
    def __init__(self, path):
        self.path = path
        with self._transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS events(
                seq INTEGER PRIMARY KEY, kind TEXT NOT NULL, scope TEXT NOT NULL,
                ref TEXT NOT NULL, po TEXT NOT NULL, obligation TEXT, body TEXT NOT NULL,
                UNIQUE(kind, scope, ref))""")
            db.execute("CREATE INDEX IF NOT EXISTS by_order ON events(po, seq)")
            db.execute("CREATE INDEX IF NOT EXISTS by_obligation ON events(obligation, seq)")

    @contextmanager
    def _transaction(self, *, read=False):
        with closing(sqlite3.connect(self.path)) as db, db:
            # Take the write lock before checking any capacity or prior registration.
            db.execute("BEGIN" if read else "BEGIN IMMEDIATE")
            yield db

    def order(self, order, supplier, beneficiary, currency, lines):
        _ids(order, supplier, beneficiary)
        doc = dict(_terms(currency, lines), order=order, supplier=supplier, beneficiary=beneficiary)
        with self._transaction() as db:
            _append(db, "order", order, doc)

    def receive(self, order, receipt, lines):
        _ids(order, receipt)
        if not isinstance(lines, dict) or not lines or not all(map(_positive, lines.values())):
            raise ValueError("invalid receipt quantities")
        _ids(*lines)
        with self._transaction() as db:
            if _append(db, "receipt", receipt, dict(order=order, receipt=receipt, lines=lines)):
                _matches(db, order)  # Roll back an unknown item or excess delivery.

    def invoice(self, order, obligation, invoice, beneficiary, currency, lines, *, replaces=None):
        """Correct an unreserved invoice with a new number naming its immediate predecessor."""
        _ids(order, obligation, invoice, beneficiary)
        if replaces is not None:
            _ids(replaces)
        doc = dict(_terms(currency, lines), order=order, obligation=obligation, invoice=invoice,
                   beneficiary=beneficiary, replaces=replaces)
        with self._transaction() as db:
            supplier = doc["supplier"] = _order(db, order)["supplier"]
            previous = _current(db, obligation)
            if _append(db, "invoice", invoice, doc, scope=supplier):
                if previous and (previous["order"] != order or previous["invoice"] != replaces):
                    raise ValueError("conflicting obligation")
                if not previous and replaces is not None:
                    raise ValueError("unknown predecessor")
                if db.execute("SELECT 1 FROM events WHERE kind='reserve' AND scope='' AND ref=?",
                              (obligation,)).fetchone():
                    raise ValueError("already reserved")
            return _inspect(db, obligation, invoice)

    def confirm(self, obligation, invoice, beneficiary, proof):
        """Bind a reference to the independent check to this exact invoice and account."""
        _ids(invoice, beneficiary, proof)
        with self._transaction() as db:
            bill = _inspect(db, obligation, invoice)
            if bill["beneficiary"] != beneficiary:
                raise ValueError("beneficiary mismatch")
            if beneficiary == _order(db, bill["order"])["beneficiary"]:
                raise ValueError("unchanged beneficiary")
            doc = dict(order=bill["order"], obligation=obligation, invoice=invoice,
                       beneficiary=beneficiary, proof=proof)
            # Reusing the same proof ID on another invoice would bypass its review.
            if _append(db, "confirm", proof, doc) and bill["status"] == "reserved":
                raise ValueError("already reserved")
            return _inspect(db, obligation)

    def reserve(self, obligation, invoice):
        """Exactly one caller can acquire this obligation for issuance."""
        _ids(invoice)
        with self._transaction() as db:
            bill = _inspect(db, obligation, invoice)
            if bill["status"] == "reserved":
                raise ValueError("already reserved")
            if bill["status"] == "held":
                raise ValueError("invoice held")
            _append(db, "reserve", obligation,
                    dict(order=bill["order"], obligation=obligation, invoice=invoice))
            return dict(bill, status="reserved")

    def inspect(self, obligation):
        with self._transaction(read=True) as db:
            return _inspect(db, obligation)

    def exceptions(self):
        with self._transaction(read=True) as db:
            orders = db.execute("SELECT po FROM events WHERE kind='order' ORDER BY seq")
            return [bill for (po,) in orders for bill in _matches(db, po).values()
                    if bill["status"] == "held"]

    def history(self, obligation):
        """Order and receipts, plus this obligation's invoices, checks and reservation."""
        with self._transaction(read=True) as db:
            order = _inspect(db, obligation)["order"]
            rows = db.execute("SELECT body FROM events WHERE po=? AND "
                              "(obligation IS NULL OR obligation=?) ORDER BY seq", (order, obligation))
            return [json.loads(body) for (body,) in rows]
