# From a purchase order to a simulated receipt

A buyer orders 100 laptops at CNY 5,000 each. The invoice is for all 100 and names
a different account. The warehouse receives 90. The buyer holds the whole invoice,
with a delivery shortfall of CNY 50,000. Receiving the last 10 clears only that hold.
A separate employee checks the account. Two of three directors then approve the
same instruction in person. The receiver records the simulated payment and loses
its first reply. A retry retrieves the same receipt.

Everything runs locally with synthetic records, a temporary buyer ledger and SoftHSM
standing in for hardware keys. The receiver has no bank connection and moves no money.

## Run it

Use Python 3 with SQLite, `kanhe` and `bo` in the same directory, and SoftHSM
(`apt install softhsm2` or `brew install softhsm`). Set `PKCS11_MODULE` to the path
of `libsofthsm2.so` if it is outside the usual locations. From the repository root,
run the demo and optionally save its evidence in a new directory.

```sh
bin=build/gcc-release/bin
python3 -B examples/procure-to-pay/demo.py "$bin/kanhe" --keep purchase-evidence
```

Omit `--keep purchase-evidence` for a disposable run. The demo checks each document
before using its disclosed fields, runs the contract tests, checks the journal's
response digest, verifies the final history, rebuilds the code from its source and
audits the ledger. Temporary signing keys, tokens and databases are removed on exit.

## What each check covers

- [The buyer's book](matching.py) matches item, quantity, unit price and currency.
  Prices are integers in minor units. Receipts accumulate by order line. A held
  invoice consumes no stock. Reserved quantities take precedence, followed by whole
  matching invoices in arrival order. `exceptions()`, `inspect(obligation)` and
  `history(obligation)` expose the holds, current result and supporting events.
- An installment gets a stable buyer obligation id and a supplier invoice number.
  Replaying the same document has no additional effect. A correction must use a new
  invoice number, name its predecessor and retain the unreserved obligation id. A
  prior account check cannot authorize a corrected invoice. `reserve` takes a SQLite
  write lock before rechecking the match and recording the reservation. Only one
  caller can proceed to issuance.
- [The Bo contract](purchase.bo) handles one line in CNY, with up to 16 distinct
  delivery records. It rejects prefilled progress, overdelivery and repeated record
  ids. Delegations separate the warehouse, accounts, checker and directors. The
  changed-account case requires the checker's presence and two distinct directors'
  approvals within seven days. Approval releases one request, due within a day.
  Failure, expiry or a missing receipt leads to review. Reconciliation requires
  the receipt returned by the executor.
- [The simulated receiver](receiver.py) is a command connector. It checks the buyer,
  contract, instance and parameters against one authorized instruction per obligation.
  It stores the request id and receipt in the same transaction as the simulated
  effect. The first invocation exits 75 after commit. Only the same request can
  retrieve that receipt. A second request for the obligation is refused.

The buyer attests to its copies of the order, invoice and delivery records. The
checker signs a simulated review. A live deployment would need trusted supplier,
warehouse and bank data to establish the underlying facts. The local reservation
protects one shared buyer database. It cannot detect a debt issued on an unrelated
system. A crash between reservation and creation requires checking the ledger for
the original obligation before resuming issuance.

## Verify offline

The saved directory contains the contract history and six record bundles named by
record id. The bundles disclose synthetic fields, including account aliases.
Use the buyer ledger id printed during the run. In a real exchange obtain that id
independently from the buyer.

```sh
buyer=REPLACE_WITH_BUYER_LEDGER_ID
"$bin/kanhe" contract verify purchase-evidence/purchase.cbor --ledger-id "$buyer" \
    --deploy-out purchase.boc
"$bin/bo" rebuild purchase.boc
for bundle in purchase-evidence/*.cbor; do
    [ "$bundle" = purchase-evidence/purchase.cbor ] && continue
    "$bin/kanhe" verify "$bundle" --ledger-id "$buyer" --json
done
```

Follow the record ids in the calls to the signed documents. The match report links
the order, invoice, both deliveries and the account check. The contract history shows
the separate approvals, executor answer and reconciliation. The verifier replays
the Bo rules. The buyer's allocation of quantities across invoices remains an
application check.

Run the standalone tests without a ledger or SoftHSM, including races between
corrections, reservations and retries.

```sh
python3 -B -m unittest discover -s examples/procure-to-pay
```
