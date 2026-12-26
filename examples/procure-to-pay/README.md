# From a purchase order to a simulated receipt

A buyer orders 100 laptops at CNY 5,000 each. The invoice is for all 100 and names
a different account. The warehouse receives 90. The buyer holds the whole invoice,
with a delivery shortfall of CNY 50,000. Receiving the last 10 clears only that hold.
A separate employee checks the account. Two of three directors then approve the
same instruction in person. The receiver records the simulated payment and loses
its first reply. A retry retrieves the same receipt.

Choose the [command-line demo](#run-it) for a temporary buyer ledger and SoftHSM
or [run a case in the console](#run-a-case-in-the-console) with separate passkeys.
Both use synthetic records. The receiver has no bank connection and moves no money.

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

## Run a case in the console

[PurchaseCase](console.bo) covers one CNY line, exactly two deliveries, a change
of account and two directors' signatures. The [console](../../apps/console/README.md)
shows the signed steps and the next person to act. The buyer's
[command connector](console_match.py) verifies the supporting documents, runs
the same buyer's book and calls the same simulated receiver as the CLI demo.

```mermaid
flowchart TD
    A["AP-1 · order and invoice"] --> B["Clerk receives 90"]
    B -->|Wait for 10| C["Clerk receives the balance"]
    C --> D["Checker confirms the changed account"]
    D --> E["Operator proposes CNY 500,000"]
    E -->|Two directors sign| F{"Seven proofs ready?"}
    F -->|Missing or early| W["Wait for the approved case"]
    W --> F
    F -->|Yes| G{"Verify and reserve once"}
    G -->|Mismatch or refusal| X["Review"]
    G -->|Matched| H["Store SIM receipt, lose first reply"]
    H -->|Retry same request| I{"Signed answer"}
    I -->|Original receipt| K{"Operator compares receipt"}
    K -->|Exact match| J["Reconciled"]
    K -->|Wrong reference| K
    W -->|Deadline| X
    I -->|Empty or failed answer| X
    X -->|Investigate and sign a separate report| Y["Closed as exception"]
```

### Set up a practice ledger

Use a current source build of `kanhe-console`, `kanhe` and `bo` on the same PATH and
Python 3 with SQLite. Keep the complete checkout for the
[CBOR reader](../../verifiers/python/kanhe_verify/cbor.py). The 0.0.7 alpha
packages predate the case screen. Use a fresh, private
directory outside the checkout. From the repository root, run the following
commands and register the owner with a passkey when the console opens.

```sh
umask 077
example="$PWD/examples/procure-to-pay"
practice=$(mktemp -d)
export KANHE_LEDGER="$practice/ledger"
printf 'Practice directory %s\n' "$practice"
bo test "$example/console.bo"
kanhe-console run
```

In a second terminal at the repository root, set `practice` to the printed path.
Use that same console and ledger for the rest of the exercise.

```sh
umask 077
example="$PWD/examples/procure-to-pay"
practice=/absolute/path/to/practice
export KANHE_LEDGER="$practice/ledger"
for form in "$example"/kinds/*.json; do
    kanhe-console kind add "$form"
done
mkdir -m 700 "$practice/worker"
```

In **Rules**, choose **Write rules**, **Open a file** and [console.bo](console.bo).
Review the source, choose **Deploy** and sign. In **People**, invite four more
people as **member**. Each registers their own passkey. With a local console
use a separate browser profile for each invitation on that machine. For a team
on separate machines use your existing HTTPS console and its public address.
The owner plays the operator and retains the owner's wider rights. Use a trusted
operator who checks the selected people against the agreed roster.

When approving each member, clear **endorse documents**, **revoke documents**
and **deploy and retire rules**. For the clerk and checker, enable document
registration and clear **All** under **Which kinds of documents**. Select only
the kinds below. Turn registration off for both directors. Enable **create
and act on things under rules**, clear **All** under **Under which rules**,
choose only `PurchaseCase`, then check the named functions. Confirm the exact
grant with your passkey. A narrower grant leaves any existing grants in force.

| Person | Document kinds to register | Functions used |
|---|---|---|
| Operator | Purchase order, Invoice, Match report, Exception report | `create`, `disburse`, `reconcile`, `close_exception` |
| Clerk | Delivery | `receive_first`, `receive_balance` |
| Checker | Account check, Purchase order, Invoice | `confirm_account` |
| Each director | None | `approve` |

Registration rights also allow reading a kind's private fields. The checker
needs the two account aliases. Only orders and invoices signed by the operator
are accepted by the connector. Directors can inspect the signed proposal
without receiving those aliases. You may include a third director.

### Configure the simulator once

In **Automation**, add an executor named `worker` for `PurchaseCase` and the
request kind `settle_invoice`. Sign the registration and delegation. Choose a
passphrase and **Get its key and token**. Save `worker.key`, `worker.json`
and the token in `worker.token` in the private worker directory. Keep the key
passphrase separately. Use the server URL shown in the console's command.

As the administrator, confirm the full ledger and deployed contract ids
against your own setup. The contract id identifies a specific deployment.
Never take either value from incoming files. The worker needs no ledger
directory or console vault.

```sh
kanhe status --json
kanhe contract list --active --json
buyer=REPLACE_WITH_TRUSTED_LEDGER_ID
rules=REPLACE_WITH_TRUSTED_CONTRACT_ID
server=REPLACE_WITH_EXECUTOR_SERVER_URL
unset KANHE_LEDGER
cd "$practice/worker"
chmod 600 worker.key worker.json worker.token
kanhe executor connector add simulator --type command --config worker.json \
    --contracts "$rules" --kinds settle_invoice --concurrency 1 \
    --program "$(command -v python3)" --arg=-B --arg="$example/console_match.py" \
    --arg=--kanhe --arg="$(command -v kanhe)" \
    --arg=--ledger-id --arg="$buyer" --arg=--contract --arg="$rules" \
    --arg=--evidence --arg="$PWD/inbox" --arg=--book --arg="$PWD/book.sqlite" \
    --arg=--receiver --arg="$PWD/receiver.sqlite" --arg=--receipts --arg="$PWD/receipts"
kanhe executor check --config worker.json
kanhe executor run --config worker.json --state state --as worker.key \
    --server "$server" --token-file worker.token
```

Leave the worker running. It verifies live open requests on the ledger and
retries while it waits for the corresponding files. The remaining steps
can be done in the browser and a file manager.

### Receive, review and approve

Use **Things** → **Register a document** for each row when its signer needs
it. Enter `AP-1` in `case_ref` every time. It and `reference` are public.
Only use synthetic aliases in this exercise. Enter document prices and
amounts as whole **fen**, with no commas or decimal point.

| Signer | Kind | `reference` | Private fields |
|---|---|---|---|
| Operator | [Purchase order](kinds/order.json) | PO-1 | supplier Supplier, beneficiary account-A, item laptop, quantity 100, unit_price 500000, currency CNY |
| Operator | [Invoice](kinds/invoice.json) | INV-1 | order PO-1, beneficiary account-B, item laptop, quantity 100, unit_price 500000, currency CNY |
| Clerk | [Delivery](kinds/delivery.json) | GR-1 | order PO-1, item laptop, quantity 90 |
| Clerk | [Delivery](kinds/delivery.json) | GR-2 | order PO-1, item laptop, quantity 10 |
| Checker | [Account check](kinds/check.json) | ACC-1 | invoice INV-1, beneficiary account-B |
| Operator | [Match report](kinds/match.json) | MATCH-1 | order PO-1, invoice INV-1, verification ACC-1, first GR-1, balance GR-2, amount 50000000, currency CNY |

1. The operator registers the order and invoice. In **Rules**, choose
   **Create a thing under PurchaseCase**, enter `AP-1` in **Case reference**, select
   `PO-1` and `INV-1`, and enter 100 pieces. The contract form uses **yuan**
   for `unit_cost`, so enter **5000**. Select the clerk, checker, operator
   and two directors. Leave the defaults unchanged. Prepare, review and sign.
2. Each person can refresh **Work queue** on **Home**, select **Cases**,
   search for `AP-1` and choose **Open case**.
   The clerk chooses **Register a document** on the case, registers `GR-1`
   under **Delivery**, returns to `AP-1`, selects it for `receive_first`
   and signs for 90. The received value is CNY 450,000 and ten remain.
   Register `GR-2` and sign `receive_balance` for exactly 10. The value
   is now CNY 500,000. The case fills in the public `case_ref` when you
   start a registration there. Double-check the chosen kind and reference.
   The same record cannot be used twice.
3. The checker opens the linked order and invoice and compares the aliases.
   Simulate an independent confirmation of the new account through a known
   supplier contact. Only after confirmation, register `ACC-1` and sign
   `confirm_account` with that document selected.
4. The operator checks the quantities and total, registers `MATCH-1` and
   selects it for `disburse`. Two different directors review and approve the
   same proposal within seven days. Refresh after the first signature.
   The second signature opens one `settle_invoice` request due in one day.
   If the contract reports that approval lapsed, the original operator can
   resubmit the same `MATCH-1` instruction. Both directors must sign again.
   Never change documents between rounds. A different instruction or a
   different proposer needs investigation.

### Hand off the evidence and reconcile

1. After the second approval, open the `processing` case and choose
   **Review proof files**. Check all six references and the fields to share.
   The boxes start unchecked. Use **Select all fields** only for the synthetic
   records above and only for the designated worker. These files reveal the
   selected values, including both account aliases. Keep them out of public
   folders and repositories.
   - When available, **Save to empty folder** writes six `record-<id>.cbor`
     proofs, checks the ledger version again and saves `case.cbor` last.
   - Otherwise download `case.cbor` and all six document proofs individually
     into a fresh private folder. Keep the suggested filenames.
   - Avoid writes to the ledger during collection. All seven files must
     cover the same tree size and root. If the case changes, refresh it and
     export again to a new empty folder. Never mix the two sets.
2. Deliver that complete folder to the worker as `inbox`. To avoid a partial
   delivery, stage it beside the worker's inbox and rename it when complete.
   Use one case at a time. The worker checks the ledger, contract, instance,
   exact request, signers, presence, live records at the checkpoint, references,
   quantities, changed account and amount before reserving the invoice.
3. The simulator stores a receipt and deliberately drops the first reply.
   Leave the worker running. A retry of the identical instruction retrieves
   the original `SIM-` receipt, even after the disclosures have been removed.
   The signed answer moves the case to `ready_to_reconcile`.
4. The operator opens the simulator's `receipts/SIM-….json` copy in a text
   editor. It comes from the receiver database and contains no account aliases.
   Confirm `simulation` is true, the case is `AP-1`, the currency is CNY
   and `amount_fen` is 50000000. Compare the receipt with the one displayed
   in the case. Only if they agree, review the prefilled `reference_id` in
   `reconcile` and sign. This copy is a convenience for practice. It is not
   independently signed evidence of a real transfer. Check for
   `reconciled` and no open requests. Use **Share proof** to save a fresh
   history separately from the earlier approval evidence. The case leaves
   **Home**. To reopen it, use **Things → Under contracts**, enter the exact
   **Case reference** and choose **Search**. Match the full instance ID even
   if only one result has that label.

The administrator can inspect the worker from another terminal in its directory.
Use the request id from the journal to check the response digest. The last command
reads the simulated receipt independently by business reference.

```sh
kanhe executor journal list --state state --json
kanhe executor journal show REPLACE_WITH_REQUEST_ID --state state --json
python3 - <<'PY'
import sqlite3
db = sqlite3.connect("file:receiver.sqlite?mode=ro", uri=True)
print(db.execute("SELECT request, receipt FROM instructions WHERE obligation=?", ("AP-1",)).fetchone())
PY
```

### When to stop and investigate

Missing or empty files, a case exported before approval or another instance of
this deployment cause a retry. Remove the early or unrelated folder from the
inbox and deliver the correct set. An invalid proof, missing disclosure, changed
account without a matching check, different signer or unexpected call sequence
causes refusal. This connector accepts the direct signing order above, including
an exact repeat after a proven lapse. Avoid an operator proposing a clerk's
or checker's step from a separate client. Such a round falls outside this
exercise. Never answer the open request manually to recover a missing reply.
An empty receipt, failure or expiry sends the case to `review`. The operator
keeps it open until the outcome is understood. Compare the worker journal,
the receiver's database and the ledger. Never assume that a missing answer
means nothing happened. After investigating, the operator registers an
[Exception report](kinds/exception.json) with a new reference, the same
`case_ref`, the request ID and private findings. Select this report for
`close_exception` and sign. The case ends as `closed_as_exception`. This
action cannot request settlement, supply a receipt or mark the case as
`reconciled`. A recipient must still check the linked report separately.

A checkpoint proves the recorded facts as of its timestamp. It cannot
establish the truth of a delivery, a supplier's bank details or changes
since export.

Keep one buyer book and receiver database across cases and restarts, together
with the worker's journal. Keep all disclosures and databases private. If a crash
leaves a reservation without a recorded receipt, stop and compare the journal,
receiver and ledger before any further action. The connector will refuse to
reserve it again, even from another instance. Never clear the book or start a
second case to retry an uncertain payment.

### What the browser test demonstrates

The [automated exercise](../../tests/browser/console_case_test.js) runs in a
temporary directory with five separate signers, a read-only profile and
virtual passkeys. It verifies both individual downloads and a folder export.
Only the directory chooser and file handles are simulated for the folder test.
The worker reads the downloaded files using the normal verifier. The test
removes those files and the receipt copy before a retry and checks the
receiver's database again. It also runs a deliberately duplicated invoice
through a second set of approvals. Only the first instance reconciles. The
second stays in review until the operator links an exception report. Looking
up `AP-1` returns both histories, with distinct IDs and one simulated effect.
