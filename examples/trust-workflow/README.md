# Receiving evidence, reviewing changes and running a node

An inspection report arrives with one witness signature. Your organization
requires two. How do you explain the gap to the sender without calling a
genuine report a forgery? What happens when an agent later proposes a different
payment account? Which parts of the history could your team recover tomorrow?

Work through three separate practice environments. All organizations, people,
amounts and files here are synthetic. No exercise transfers money. Use programs
and browser files built from **the same checkout**. An older installed version
may lack these commands or report fields.

| Start here | What you will do | What to keep |
| --- | --- | --- |
| [Receive a report](#1-receive-a-report) | Change one input at a time, then repeat the decision in four interfaces | Original files, exact local policy and check report |
| [Review a replacement](#2-review-a-replacement) | Compare signed values, inspect the request on a second device and collect two approvals | Ledger ID, exact statement ID and recorded outcome |
| [Check the node](#3-check-the-node) | Read validation progress, check one sealed backup and plan a full restore | Checked height, checkpoint, backup coverage and drill result |
| [Review a verifier build](../verify-build/README.md) | Compare independently signed build reports with the file in hand | Pinned source revision, builder identities and artifact hash |

## Watch or step through

Open [tour.html](tour.html) **from a local checkout**. Keep [tour.js](tour.js),
[tour.css](tour.css) and [media](media/) beside it. It works offline in a modern
browser. A repository viewer may show its source instead. Select any chapter,
pause with Space, step with ← and →, or move the time slider. Home returns to
the start and End shows the final step. Use **Full-size screen** to inspect a
recorded frame. A reduced-motion preference starts the tour paused.

The walkthrough lasts about two minutes. It animates typed commands and
pointer movements over recorded application screens. The shell shows selected
output. No command runs, no key is loaded and no passkey prompt is simulated.
The instructions below cover the setup and decisions behind each step.

<details>
<summary>Play the complete animated GIF without JavaScript</summary>

![A report gains a second witness, two people review a proposed amendment and an operator checks recovery coverage.](media/tour.gif)

</details>

## 1. Receive a report

![A verified proof with one witness falls short of the rule. A second witness satisfies the rule. Changing the attachment fails the proof. Permission to act remains separate.](media/accepting.svg)

### Make the practice inbox

Use a shell with Bash, OpenSSL, Python 3 and the [built programs](../../README.md#building).
Start at the repository root. The example uses the `gcc-debug` preset. Change
the binary directory if your build uses a different name. Choose a **new**
destination. The [preparation script](prepare.sh) refuses an existing one.

```sh
ROOT="$PWD"
export PATH="$ROOT/build/gcc-debug/bin:$PATH"
bash examples/trust-workflow/prepare.sh "$ROOT/build/gcc-debug/bin/kanhe" build/inbox
cd build/inbox
kanhe trust policy list . --json
kanhe trust policy show recipient.kanhepolicy --json
```

The script creates an issuer and two witness histories in a temporary
directory. It registers `report.txt` once, closes a checkpoint, collects A's
signature, exports `a.cbor`, collects B's signature on the same checkpoint and
exports `b.cbor`. It removes its temporary keys and ledger on normal exit.
Each run produces new identifiers and keys. Keep these seven files together
for the exercise.

| File | Purpose |
| --- | --- |
| `issuer.id` | The issuer's ledger ID, written as 64 hexadecimal digits |
| `a.pub` and `b.pub` | Two public witness keys |
| `report.txt` | The exact document bytes to compare with the proof |
| `a.cbor` and `b.cbor` | Evidence for the same record at the same checkpoint |
| `recipient.kanhepolicy` | The receiver's local settings, including the issuer, trusted keys and thresholds |

Only this exercise creates both sides together. For real work, confirm the
ledger ID with the intended organization and obtain witness keys, trust nodes
and time-stamp roots through channels you trust. Use a policy approved by
**your** organization. A policy sent with the evidence would let the sender
choose the conditions of acceptance.

### Run three checks

Keep the example shell in `build/inbox`. Obtain the expected policy SHA-256
from the policy owner. For this local rehearsal only, compute it from the
freshly created file. The digest covers every byte, including whitespace.

```sh
PIN="$(openssl dgst -sha256 -r recipient.kanhepolicy | awk '{print $1}')"
check_report() {
    kanhe verify "$1" --policy recipient.kanhepolicy --policy-sha256 "$PIN" \
        --attachment "report.txt=$2" --json
}

check_report a.cbor report.txt > one.json || test "$?" -eq 3
check_report b.cbor report.txt > both.json
printf 'Changed\n' > changed.txt
check_report b.cbor changed.txt > changed.json || test "$?" -eq 3
```

Open the JSON files. Check `record.id` and `checkpoint.tree_size` in the first
two reports. They agree. Look under `preflight` for the separate decisions.

| Inputs | Native exit | `evidence.status` | `policy.status` | What to do |
| --- | ---: | --- | --- | --- |
| A and the report | 3 | `verified` | `unmet` | One trusted witness. Ask the issuer for more evidence. |
| A and B and the report | 0 | `verified` | `met` | Two trusted witnesses. Check business authority and freshness. |
| A and B and changed bytes | 3 | `failed` | `not_evaluated` | `attachment_mismatch`. Request the original file. |
| A and B without the report | 3 | `verified` | `unmet` | `missing_attachments`. Supply the file under its original name. |
| Truncated evidence | 3 | `failed` | `not_evaluated` | `verification_failed`. Obtain a complete copy. |

The top-level `verified` is true only when the evidence and the selected
requirements pass together. Exit 1 denotes command usage, such as conflicting
trust options. Exit 2 denotes an operational or input error, including an
unreadable policy or a wrong policy pin in the native CLI. There may be no
decision object in those cases. Treat any missing report, error, unknown report
version or nonzero exit as a stop.

```sh
kanhe verify b.cbor --policy recipient.kanhepolicy --json || test "$?" -eq 3
head -c 40 b.cbor > short.cbor
check_report short.cbor report.txt || test "$?" -eq 3

# Direct dealing with an independently known issuer, with no policy file.
kanhe verify a.cbor --ledger-id "$(cat issuer.id)" --preflight \
    --attachment report.txt=report.txt --json
```

The last check exercises different requirements. Its success cannot override
your purchasing rule. Direct verification remains available to people who need
only the issuer's identity and the signed history. A proof can also be internally
consistent without any independently confirmed issuer. Check
`preflight.evidence.ledger_checked` and the actual ledger ID. A successful
membership requirement can provide a different basis for accepting the issuer.

### Repeat in the browser and desktop console

1. Open the [standalone verifier](../../README.md#browser-verifier) from
   disk. For this exercise, use a local `.cbor` file. A QR link can load
   evidence from a URL and a credential can fetch issuer information.
2. Under **Recipient policy**, choose `recipient.kanhepolicy`. Under
   **Attachments to check**, choose `report.txt`. Use the original filename.
   The CLI can map a differently named path with `NAME=PATH`.
3. Choose `a.cbor`. Read **Evidence verified · Policy unmet** and the count.
   Check the named policy and its full digest against the trusted copy. If a
   key or certificate was added directly, use **Clear files** for that input
   and remove extra trust settings before using a policy.
4. Replace only the proof with `b.cbor`. Review the issuer, record, checkpoint,
   witnesses and attachment status. **Save check as JSON** includes disclosed
   values. Store it privately alongside the original evidence and exact policy.
5. To reproduce the failed case, put different bytes in another directory in
   a file named `report.txt`. Select it in place of the first. Recover by
   selecting the original again. A failed file read blocks a new decision
   until you reselect or clear the affected input.
6. In the console or its desktop window, open **Verify → Verify a proof**.
   Choose the evidence, policy and attachment. Inspect the result and save
   the check. Use a trusted copy of the standalone page or CLI if you cannot
   rely on the server that supplied the console code.

![The offline verifier finds one trusted witness where the receiver requires two.](media/verify/04-one.png)

The [second proof](media/verify/06-both.png) meets the rule.
The [altered file](media/verify/08-altered.png) fails the evidence check.
Saving a report records an observation. Anyone can edit a JSON file afterwards.
Recheck the original inputs to reproduce a decision.

### Manage the receiving rule

This is the rule used by the exercise. Create your own copy under a new name.

```sh
kanhe trust policy create --name "Receiving desk" --ledger-id "$(cat issuer.id)" \
    --witness a.pub --witness b.pub --min-witnesses 2 \
    --require-current --require-attachments --out desk.kanhepolicy --json
kanhe trust policy show desk.kanhepolicy --json
kanhe trust policy list . --json
kanhe trust policy revoke desk.kanhepolicy --json
kanhe trust policy show desk.kanhepolicy --json
```

Create refuses to overwrite a file. List scans one directory for regular
`.kanhepolicy` files and skips symbolic links. Show displays the settings and
digest. Revoke marks that file revoked and changes its digest. A revoked policy
can still be inspected. It cannot be used to verify a new delivery.

There is no online revocation lookup. Copies and bytes already selected in
a browser are unaffected. When replacing a rule, retain the previous file
and its digest in a restricted audit store, distribute and authenticate the
replacement, withdraw the old pin, restart pinned clients and have browser
users select the new file. Preserve the original pre-revocation bytes for
historical replay. Label any new assessment with the rule used.

#### What the policy means

The UTF-8 JSON format is `kanhe.trust-policy/1`. All fields are required,
including empty lists and null values. The maximum file size is 1 MiB. Each
list or trust-node map allows at most 256 entries. Omitted, unknown and
duplicate object keys are rejected. The [reader](../../chain/verifier/src/preflight.cpp)
and [Python implementation](../../verifiers/python/kanhe_verify/preflight.py)
check the same settings. Use the CLI to encode keys and certificates.

| Fields | Meaning |
| --- | --- |
| `format`, `name`, `revoked` | Format identifier, display name and local withdrawal flag. Names occupy 1–256 UTF-8 bytes and exclude ASCII control characters. |
| `ledger_id` | One expected ledger, or null. An explicit expected ledger may be supplied separately if it does not conflict. |
| `witnesses`, `network_witnesses` | Encoded public keys in hex and network verifier-key strings. Supply `--witness` and `--witness-vkey` when creating the file. |
| `timestamp_roots`, `trust_nodes` | Root certificates in DER hex, and an object mapping ledger IDs to local names. Use `--tsa-root` and `--trust-node LEDGER=NAME`. |
| `distrust` | Algorithm cutoffs written as `ALG@YYYY-MM-DD`. See [renewals and historical signatures](../../README.md#evidence-for-decades). |
| `min_witnesses`, `min_timestamps` | Minimum distinct trusted witnesses and time-stamp authorities. These are non-negative safe integers. Zero disables that minimum. |
| `require_membership` | A trusted node must have verified the issuer. Its membership proof must cover registration, with active standing at that instant. A later suspension is visible separately. |
| `require_current` | Require complete history through the supplied checkpoint, with no revocation or replacement. A claim must be unexpired there and have a live source. Read the claim's answer separately. |
| `require_attachments` | Require bytes for every listed attachment. An empty list satisfies this check. Separately require any particular file your process needs. |

A local decision never changes the proof or ledger. The verifier checks
signatures, authorizations recorded in the history, commitments, receipts,
inclusion and applicable state proofs. A witness signs a checkpoint. A
time-stamp authority provides time evidence. Neither attests to the truth of
the document. Counts use the [protocol's](../../spec/README.md) distinct
trusted identities across the proof, including eligible earlier anchors and
renewals. Do not infer that every counted party signed this exact checkpoint
or saw this particular record. Inspect the individual signatures and their
coverage if your procedure requires that stronger condition.

In `memberships[]`, check `covers_registration` before interpreting `at_record`.
A proof that stops before registration can still project the last known
standing as `active`. It cannot establish that the organization remained a
member until the record was issued. Ask for a later checkpoint. Conversely,
a suspension after registration can coexist with verified membership then.
Check current standing separately before starting a new relationship.

The file replaces direct trust inputs and requirements. Do not add separate
witnesses, roots, trust nodes, distrust dates, thresholds or requirement flags.
Attachments, an expected ledger that agrees, and a [range challenge](../../README.md#range-proofs)
are separate inputs. Apply these policies to **record evidence**. Use the
dedicated commands for contracts and credentials.

#### Read a machine decision

`preflight.version` is 1. The evidence status tells you whether the proof
and supplied bytes checked out. The policy may have **several** unmet reasons.
Branch on `policy.reasons`, independent of translated messages or the first
human-readable error.

| Reason in `policy.reasons` | Follow-up |
| --- | --- |
| `insufficient_witnesses`, `insufficient_timestamps` | Confirm the intended keys and obtain sufficient coverage. |
| `missing_verified_membership` | Ask for a trusted membership history covering the issue time. A proof that ends earlier cannot rule out an intervening suspension. |
| `incomplete_history` | Request complete evidence against a state commitment. |
| `revoked`, `superseded` | Stop using that version. Verify a replacement under its own ID. |
| `claim_lapsed`, `claim_source_inactive` | Obtain a fresh claim and inspect its current source. |
| `missing_attachments` | Request the original bytes for each missing named file. |

A failed proof has no meaningful trust counts. Null means unknown. The CLI
adds `evaluated_at` with `--preflight` or `--policy`. This local clock reading
is separate from the checkpoint and any signed time stamp. Compare results
from different runs without requiring equal wall-clock readings. A complete
history ends at a checkpoint. A newer entry could already exist elsewhere.

`preflight.authorization` remains `not_evaluated`. Before any consequential
action, check the intended counterparty, allowed amount, approved destination,
freshness, operator permissions, outstanding approvals and current ledger
state. A verified negative answer to a claim is still negative.

### Check from Python or an agent

For a second implementation, install the [Python dependencies](../../verifiers/python/README.md)
in a virtual environment. From the practice inbox use the same file and pin.

```sh
PYTHONPATH="$ROOT/verifiers/python" "$ROOT/.venv/bin/python" -m kanhe_verify b.cbor \
    --policy recipient.kanhepolicy --policy-sha256 "$PIN" \
    --attachment report.txt=report.txt --json
```

For MCP, use an enrolled agent and its **own** protected working directory.
In this example `AGENT_LEDGER` is its existing local ledger, `INBOX` contains
only documents the agent may read, and `POLICY` is an operator-controlled
path outside that directory. Keep the private key and any credentials outside
`INBOX`. Supply the key passphrase through the approved local mechanism.

```sh
kanhe mcp --ledger "$AGENT_LEDGER" --as agent.key --files "$INBOX" \
    --policy "$POLICY" --policy-sha256 "$PIN"
```

The client can invoke `kanhe_verify_evidence` with these arguments.

```json
{
  "bundle_path": "b.cbor",
  "attachments": {"report.txt": "report.txt"}
}
```

Read `structuredContent.preflight` and `isError`. The operator pins the exact
policy at startup. Each check rereads it and stops on replacement or revocation.
A tool request cannot point to another policy or relax the fixed requirements.
Unknown argument names and explicit null values are rejected. The
[18-case exercise](../../tests/cli/preflight.sh) varies proof integrity, the
trusted keys and the minimum. The same inputs also run in the
[WebAssembly](../../tests/browser/verifier_node.js) and
[Python](../../tests/verifiers/python_verifier.sh) suites.

## 2. Review a replacement

![One replacement changes the account, amount and public reference. Reviewer A and Reviewer B each check the same statement before it can be registered.](media/approval.svg)

A purchasing agent proposes an amendment. The two reviewers have different
access to the earlier record. Both have to decide whether their evidence is
sufficient. The original purchase order stays in force while the amendment is
pending.

### Set up a disposable organization

Use a separate test directory. Open the [console](../../apps/console/README.md)
on its normal local address. A desktop launcher and a browser connected to that
console use the same ledger. Use separate browser profiles or devices for
the owner, the request desk and each reviewer.

```sh
cd "$ROOT"
export KANHE_LEDGER="$ROOT/build/review-ledger"
kanhe-console run --ledger "$KANHE_LEDGER"
```

1. Complete setup as **Owner**. Store the recovery material privately. Keep
   the one-time setup link, token files and key passphrases out of recordings
   and chat. Leave this process running.
2. Under **People** enroll **Reviewer A**, **Reviewer B** and **Request desk**
   as members. Each person enrolls their own passkey. Confirm the actors,
   credentials and delegations as Owner. Give A the default member rights.
   For B clear **register documents** and **create and act on things under
   rules** to exercise the restricted view.
3. For Request desk, require both A and B to approve within seven days.
   Use the same two-person rule on the agent below. Check the approved list
   and threshold on the confirmation screen before tapping.
4. In a second shell, select the same `KANHE_LEDGER` and put the built
   programs on `PATH`. Save this document kind as `po.json` in a private
   working directory. Register it with `kanhe-console kind add po.json`.

```json
{
  "sheet": 1,
  "kind": "document",
  "type": "example.org.po/1",
  "name": "Purchase order",
  "files": "none",
  "fields": [
    {"name": "item", "label": "Item", "required": true},
    {"name": "account", "label": "Account"},
    {"name": "amount", "label": "Amount"},
    {"name": "counterparty", "label": "Counterparty"},
    {"name": "reference", "label": "Reference", "private": false}
  ]
}
```

Register the **original** column from Request desk. For these synthetic
values choose **Show them its fields**, confirm and send. A and B each open
**Approvals**, read the request and approve with their own passkeys. Copy the
full registered record ID as `FIRST`. Check that it appears under Documents.

| Field | Original | Proposed replacement | Visibility |
| --- | --- | --- | --- |
| Item | Ten chairs | Ten chairs | Private |
| Account | `001` | `002` | Private |
| Amount | `1200 HKD` | `1400 HKD` | Private |
| Counterparty | Example Workshop | Example Workshop | Private |
| Reference | Order 7 | Order 8 | Public metadata |

### Give the agent a narrow delegation

As Owner go to **Automation → Add an AI agent**. Enter `drafter` and
`test-model` and choose the person responsible. Leave only document
registration enabled. Select **Others must approve what they sign**, require
two reviewers, select A and B and set seven days. Confirm registration and
the exact delegation. Verify the actor and granted scope after both operations.
The person responsible for an agent is accountable for it. Naming that person
does not supply their signature or a vote.

![The owner selects two distinct reviewers and an approval window before granting the agent permission.](media/approve/03-rule.png)

The default keeps private fields out of approval requests. For these practice
values only, enable **Include all private fields in this agent’s approval
requests** in the generated MCP configuration. This adds `--show-approval-fields`
at startup. It can reveal every included value and its opening material to
**everyone able to read the pending request**. A tool invocation cannot enable
it. Remove the flag and restart before using private values inappropriate for
that audience.

### Submit the amendment over MCP

On the agent's machine use the encrypted key, token and passphrase files
from its generated configuration. Check `SERVER` and `LEDGER_ID` independently.
Keep these files and the private mirror outside the directory shared with the
agent. Protect this working directory with owner-only permissions. Use the
full hexadecimal `FIRST` from the finished original registration. Python
builds a single JSON line so the item values remain easy to inspect. Run
this in a new shell in the agent's private working directory.

```sh
umask 077
unset KANHE_LEDGER KANHE_SERVER KANHE_TOKEN
mkdir -p drafter-files
python3 - "$FIRST" > draft.jsonl <<'PY'
import json
import re
import sys

first = sys.argv[1]
if not re.fullmatch("[0-9a-f]{64}", first):
    sys.exit("Set FIRST to the original record ID in lowercase hex.")
request = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"},
        "name": "kanhe_issue_record",
        "arguments": {
            "record_type": "example.org.po/1",
            "fields": {
                "item": "Ten chairs",
                "account": "002",
                "amount": "1400 HKD",
                "counterparty": "Example Workshop",
            },
            "metadata": {"reference": "Order 8"},
            "supersedes": first,
        },
    },
}
print(json.dumps(request))
PY
```

Check `draft.jsonl` against the replacement column and confirm that the
original ID matches. If the preparation step failed, correct it before
submitting. The next command sends the request once.

```sh
kanhe mcp --server "$SERVER" --ledger-id "$LEDGER_ID" \
    --token-file drafter.token --as drafter.key \
    --passphrase-file drafter.passphrase --files drafter-files \
    --cache agent-cache --show-approval-fields < draft.jsonl
```

The JSON-RPC line is an example of what a client sends over standard input.
No model service is required for the exercise. The tool should report
`held_for_approval: true`, `recorded: false`, `fields_shown: true` and a new
`statement_id`. Use that ID as `REQUEST`. Confirm that only the original
document is registered. A held request is a proposal, even if an agent tells
you it has finished. The MCP inspection tools do not give the agent a
reviewer's passkey.

### Inspect the exact statement

1. In A's profile, open **Approvals** and the matching registration request.
   Compare the previous account, amount and reference to the new ones.
   Inspect unchanged fields as well. Confirm the signing actor, the machine
   attribution and the responsible party.
2. Expand **Check identifiers on another device**. Match the ledger, actor,
   signing key, delegation, predecessor, field commitment and full statement
   ID against a separate trusted view. Inspect the original files for any
   attachments. A commitment alone cannot tell you what a file contains.
3. If a destination has changed, contact the counterparty through a previously
   established channel. A signed account number proves what was proposed.
   It cannot establish who controls that account.
4. From a trusted device with its own client, use an authorized reader,
   independently confirmed ledger ID and a private mirror directory.

```sh
kanhe approval show "$REQUEST" --server "$SERVER" --ledger-id "$LEDGER_ID" \
    --token-file reviewer.token --cache reviewer-mirror --json
```

![The first reviewer can compare the proposed private values with the verified previous values.](media/approve/07-changes.png)

The browser decodes the statement and recomputes its ID. It checks disclosed
fields against the corresponding signed commitment. For a replacement, the
previous statement must match the signed `supersedes` ID on the same ledger.
The comparison checks the old openings before using the old values. Two
different salts can open to the same value. Private fields and public metadata
are compared in separate groups.

Display names, roles and contextual explanations can come from the console.
A note accompanying a statement is outside its identity. A compromised
server could change the page it delivers. An independent CLI check against a
trusted ledger or verified mirror checks the signature, authority, rules and
earlier approvals without relying on that page. Review the ID and signed
content even when the names look familiar.

### Confirm, defer or decline

A chooses **Approve with your passkey** after review. Where the browser
checker is available, it re-derives the approval challenge for the ledger,
approver and exact statement before opening the authenticator. Leaving the
page discards late preparation or tap results. If a submission may already
have reached the server, refresh the request before retrying.

After A's approval, [one more is required](media/approve/10-waiting.png). B
opens the same ID in a different profile. B can read the proposed values
because they were shared. B sees the previous public reference but cannot
read the earlier private account and amount.

![The restricted reviewer sees a warning where a private comparison cannot be made.](media/approve/11-restricted.png)

**Unknown means the comparison could not be made.** It says nothing about
whether a value changed. When evidence is missing, obtain it separately or
defer. Only acknowledge independent review if you actually performed it.
A mismatch between supplied bytes and the statement blocks confirmation.
If you decline, the requester can see that decision. A decline is not a
ledger-wide veto. A pending request can also expire or be withdrawn.
Copies with enough signatures can remain usable until the applicable
deadline, subject to the ledger's rules.

For the rehearsal, B confirms the synthetic source independently and approves
the same ID. The [registration result](media/approve/13-confirmed.png) gives
the ledger entry. Verify the earlier record's `superseded_by` and inspect
the new record. The change records a revised order. It performs no settlement.

### Review a portable approval offline

Use this route for a separate rehearsal with an existing approval rule,
offline signing keys, an authoritative ledger `L`, and an independent up-to-date
review copy `REVIEW_LEDGER`. Begin with an original record still eligible for
replacement. The first exercise has already replaced its original. The
`--show-fields` option deliberately shares the proposed fields in this file.

```sh
umask 077
kanhe record issue --ledger "$L" --as agent.key --type example.org.po/1 \
    --supersedes "$FIRST" --field 'item=Ten chairs' --field account=002 \
    --field 'amount=1400 HKD' --field 'counterparty=Example Workshop' \
    --meta 'reference=Order 8' --for-approval offer.kanheapproval --show-fields
```

Transfer only the request. On the reviewing device use the reviewer's own
authorized copy of the vault. Treat the comparison and any saved JSON as
private. With `--json`, inspect `field_comparison.changes`. Without the earlier
data or a matching vault key there is no verified private comparison.

```sh
kanhe approval show offer.kanheapproval --ledger "$REVIEW_LEDGER" \
    --compare-previous --vault-key "$VAULT_KEY"
```

Keep the full 64-digit statement ID from that review as `REVIEWED`. Copy it
from the trusted inspection. Re-reading the ID from a newly received file
would defeat the substitution check. The guard checks the ID before opening
the approval signing key.

```sh
kanhe approval give offer.kanheapproval --ledger "$REVIEW_LEDGER" \
    --as reviewer.key --presence --reviewed "$REVIEWED" \
    --out reviewer-a.kanheapproval
```

Use a registered passkey, or the corresponding `--presence-key` option for
an enrolled hardware credential. B independently reviews the same original
offer and creates `reviewer-b.kanheapproval`. Submit both copies on the ledger
that should register the action.

```sh
kanhe approval submit reviewer-a.kanheapproval reviewer-b.kanheapproval --ledger "$L"
kanhe record show "$FIRST" --ledger "$L" --json
```

A change to a signed value, account, predecessor, file commitment, actor or
delegation changes the statement ID. Collect fresh approvals. Older signatures
cannot be carried across. Independently verify any instructions in an unsigned
note even when the ID matches.

## 3. Check the node

Sign in and open **Node and trust**. Start at the top. Confirm the expected
ledger, the update time, whether the node can serve requests, its role and
whether it accepts writes. In a cluster, agree on the current leader before
investigating a failed write. A reported software version alone cannot identify
the provenance of the installed binary.

![Node and trust shows the service, validated history, latest checkpoint, stored attestations, key algorithms and recovery status.](media/node/node.png)

### Read the heights

The **current height** counts entries including genesis. The **validated
height** describes the history checked on this open. A state snapshot permits
a quick start. The server can replay the signed prefix separately, in batches,
and compare the reconstructed state to the starting snapshot. New entries
may arrive while it works. The replay target stays at the starting snapshot.

| State | Interpretation and response |
| --- | --- |
| `replayed` | This process opened from genesis. Compare the root and checkpoint to independently held observations. |
| `unchecked` | This open used a snapshot without completing a comparison. A standalone status query starts no background replay. Run a local audit. |
| `checking` | `replayed_size` reports completed replay progress toward `snapshot_size`. Wait for the comparison result even if both counts are equal. |
| `verified` | The starting snapshot matched the replayed prefix. Read `validated_size` for the checked height, which can include later validated entries. |
| `failed` | Ordinary ledger service stops and the node attempts to remove snapshots. Preserve diagnostic logs and an isolated copy. Investigate the cause and audit the underlying log before resuming. |
| Missing or null | The source could not provide that observation. Check version, sign-in, lock state and permissions. Treat unknown as unknown. |

While a check is active the view refreshes. Returning to the page or finishing
a selection lets it resume. Refresh manually after a connection error.
An unavailable server cannot give a fresh all-clear. The last successful
audit of an earlier process says nothing about a newly opened snapshot.

Under **Witnesses and trust** compare the latest checkpoint to the current
height. Distinguish cosignatures on that checkpoint from all witness keys
or time stamps seen so far. A saved route gives no assurance that the peer
is online or independent. Verify the actual delivery against the recipient's
policy. Inspect the root and log signing algorithms separately from the vault
and console storage algorithms. Check certificate alerts before a planned
renewal. See [long-term evidence](../../README.md#evidence-for-decades).

### Confirm from the CLI or API

Use the directory on the ledger host during an appropriate maintenance
window. Coordinate with its owner before taking a lock or stopping a service.
`LEDGER` names the local ledger directory. For a running remote node, start
with the client command below.

```sh
kanhe status --server "$NODE_URL" --ledger-id "$LEDGER_ID" \
    --token-file "$READER_TOKEN_FILE" --cache ./checked-mirror --json
```

The top-level `entries`, `root` and `validation` describe your local mirror.
`server_report` is what the remote process said when the client connected.
The two observations need not be simultaneous. An older server can omit
validation. Authenticate the endpoint and check the ledger against a trusted
identifier.

```sh
kanhe status --ledger "$LEDGER" --json
kanhe ledger snapshot show --ledger "$LEDGER" --json
kanhe audit --ledger "$LEDGER" --json
```

For an audit, compare the size, log root and state commitment with an
independently retained checkpoint at the **same height**. Examine
`snapshot_checked` when present. Keep the original directory intact while
diagnosing an error. Audit and ordinary opens can run recovery logic. Use a
protected copy when investigating interrupted writes.

| Request | What the caller can see |
| --- | --- |
| `GET /v1/status` | The ledger API's status and `validation`, with its usual read or archive access. |
| `GET /console/api/node` | A signed-in console session can see service, validation, aggregate attestations, signing algorithms and summarized recovery results. Owners and administrators can also inspect saved connection counts and storage readiness. |
| `kanhe-console backup check` | Offline operation on the ledger host. The status page never asks for the recovery code. |

For the console route, reauthenticate a missing session, unlock the console
on 423 and check service initialization on 503. The route accepts GET only.
Counts omit raw connection details, local paths and backup filenames. An
inaccessible configuration can produce an unknown count. Avoid reporting
it as zero.

### Rehearse recovery

![A sealed backup covers the first six entries while the live ledger has seven. The final entry still needs a newer backup.](media/recovery.svg)

Record the **last backup** and the **last successful check** separately.
A completed write says a copy was made. A recovery check tests a particular
file with the recovery code. The check may predate a newer file or survive
deletion of the tested copy. Keep a protected inventory of the archive, time,
ledger ID and checked height.

Work in a planned maintenance window. Locate the intended sealed copy
`SEALED` in `BACKUP_FOLDER`. Stop the local console when safe and coordinate
with any supervisor that automatically restarts it. This check needs
exclusive access to the existing ledger directory.

```sh
kanhe-console backup list --folder "$BACKUP_FOLDER" --json
kanhe-console stop --ledger "$LEDGER"
kanhe-console backup check "$SEALED" --ledger "$LEDGER" --json
kanhe-console activity --ledger "$LEDGER" --json
```

Enter the recovery code at the hidden prompt. For controlled automation
`--recovery-code-file FILE` reads the first line of a protected file. Keep
that file separate from the archive. Do not put the code in command arguments,
screenshots, tickets or shell history.

The sealed file must be a regular file of at most 256 MiB. Allow extra memory
for decryption, decoded files and replay. The check supports the console's
X25519 and ML-KEM-768 storage. In broad terms it performs four steps.

1. Open the sealed envelope with the code. Check the authenticated archive's
   ledger and creation time against the envelope.
2. Validate the file allowlist, public console key and recovery slot. Replay
   the archived signed log in memory.
3. Read the existing local log without restoring into it or trusting a saved
   snapshot. Compare the archived root to the local prefix at the same height.
   A copy ahead of this ledger cannot be confirmed here.
4. On success, save the drill summary and record the administrative activity.
   The ledger and vault are left in place. An incorrect code, altered archive,
   incompatible ledger or mismatched prefix cannot advance the success marker.

Read `ledger_id`, `created`, `at`, `entries`, `local_entries`, `files` and
`in_memory` in the response. In the separate archive example, the file
contains 11 files and six entries. The current ledger has seven entries.
The check succeeded for six. **Entry seven still needs a newer backup.**

![The checked backup and the latest local history have different heights.](media/node/drill.png)

Resume the service with its normal manager, or run
`kanhe-console run --ledger "$LEDGER"` for a foreground console. Refresh
**Node and trust** and check the recovery section.

### Practice a full restore separately

The memory check does not exercise disk capacity, destination ownership,
external dependencies or a real sign-in. Use an isolated host with restricted
network access and a fresh destination for the following commands. This step
**writes a real copy**. Keep it away from the production network, automation,
connectors and active cluster membership.

```sh
kanhe-console restore "$SEALED" --ledger "$NEW_DIRECTORY" --json
kanhe audit --ledger "$NEW_DIRECTORY" --json
```

Read the restore report. Check height, ledger ID, root and checkpoint against
your inventory. Start the isolated console under its intended account. Test
sign-in and open a known document and attachment. Check recovery access,
destination permissions, key availability and backup settings. Record the
elapsed time, any later entries that must be recovered, and who witnessed the
exercise. Protect or retire the test copy under your organization's rules.

## Troubleshooting and maintenance

| Symptom | Check first |
| --- | --- |
| The new command or a policy field is missing | Run `kanhe version` and the relevant command's `--help`. Use a matching CLI, console and browser build. |
| The policy digest changed | Stop. Confirm the exact file with its owner, including its revision and withdrawal status. |
| Evidence passes but the issuer is unconfirmed | Pin the ledger or require verified membership from your chosen node. Confirm the organization separately. |
| A request disappeared after a tap | Query the exact statement again. Look for registration, a partial approval, withdrawal or expiry before repeating anything. |
| A private comparison is unavailable | Check disclosure choices, reviewer access, old vault availability and both signed commitments. Resolve material gaps independently. |
| Replay stops or reports a mismatch | Retain diagnostic material, compare with a trusted independent checkpoint and investigate offline. |
| A drill fails | Verify ledger identity, file and size, available memory, lock ownership and code custody. Preserve the previous successful copy. |

### Where to change a rule or add a test

| Concern | Implementation | Regression coverage |
| --- | --- | --- |
| Reading local policy and reporting outcomes | [C++](../../chain/verifier/src/preflight.cpp), [Python](../../verifiers/python/kanhe_verify/preflight.py) | [CLI and MCP](../../tests/cli/preflight.sh), [malformed input](../../fuzz/trust_policy_fuzz.cpp) |
| Selecting files and saving decisions | [Standalone page](../../chain/verifier/wasm/page.html), [console](../../apps/console/web/console.js) | [Page](../../tests/browser/page_test.js), [console](../../tests/browser/console_documents_test.js) |
| Comparing and approving a replacement | [CLI](../../chain/cli/src/cmd_approvals.cpp), [console](../../apps/console/src/approvals.cpp) | [Offline approvals](../../tests/cli/approvals.sh), [two reviewers](../../tests/browser/console_approvals_test.js) |
| Snapshot replay and recovery | [Ledger](../../chain/ledger/src/ledger.cpp), [backup checks](../../apps/console/src/backups.cpp) | [Snapshot tests](../../tests/ledger/snapshot_test.cpp), [upgrade and interruption tests](../../tools/compat/README.md) |
| Tour timing and captions | [Scenes](tour.js), [layout](tour.css) | [Offline playback](../../tests/browser/guide_test.js) |

The underlying protocol is described in the [specification](../../spec/README.md).
For CPU targeting, resource limits and measurement, use the
[performance guide](../../bench/README.md). For independent builds and
artifact verification, see [rebuilding the browser verifier](../../tools/wasm/README.md).
