# Check two signed reports about a verifier build

You have an unopened `kanhe-verify.html`. Two builders say they produced it
from the same source revision. Check **the actual bytes you received** with
a trusted local `kanhe` executable before you use the page to verify anything.

This exercise combines the existing record, disclosure, attachment and
delegation mechanisms. The example record type has no privileged meaning
in the ledger. The [checking program](check.py) implements this recipient's
rule.

## Run the exercise

From the repository root, use Python 3 and a built copy of `kanhe`.

```sh
python3 -B examples/verify-build/demo.py build/gcc-debug/bin/kanhe
```

The [demo](demo.py) creates two disposable organizations, each with an
operator and a builder agent allowed to register build reports. It uses a
small test page and a synthetic source ID. Each organization creates a
signed record, checkpoints it and exports its own evidence. The demonstration
checks both records and then tries an altered page, a different source
revision, one missing report, a repeated ledger, an unexpected signer and a
substituted report. Each negative case must be refused. The temporary
ledgers and keys are removed on exit.

To exercise the same flow on two [real build outputs](../../tools/wasm/README.md),
use the exact source commit both builders used.

```sh
python3 -B examples/verify-build/demo.py build/gcc-debug/bin/kanhe \
    --builds build/first/kanhe-verify.html build/second/kanhe-verify.html \
    --commit "$COMMIT"
```

The demo still creates both identities locally. Independent custody must
come from a real arrangement between the organizations.

## Prepare a builder's report

Each builder first checks out the agreed source revision, checks the build
environment and produces its own page. Use a dedicated ledger and a narrowly
delegated actor. Protect the checkpoint key separately. In the commands below
the builder has `KANHE_LEDGER` set to its own ledger. Run in the directory
containing the finished `kanhe-verify.html`. Place keys outside it.

```sh
umask 077
COMMIT="$(git -C "$SOURCE" rev-parse HEAD)"
DIGEST="$(openssl dgst -sha256 -r kanhe-verify.html | awk '{print $1}')"
kanhe record issue --type example.org.verifier-build/1 --as "$BUILDER_KEY" \
    --field "source=$COMMIT" --field "sha256=$DIGEST" \
    --attach kanhe-verify.html --json
```

Confirm both fields and take `RECORD` from `record.id`. The ledger operator
creates the checkpoint and exports the evidence.

```sh
kanhe checkpoint create --log-key "$LOG_KEY"
kanhe export "$RECORD" --log-key "$LOG_KEY" --disclose source,sha256 \
    --with-attachments --out build.cbor
```

The evidence lets the reader compare a separately obtained page with the
signed attachment commitment. Exchange the evidence files under distinct
names. The reviewer should already know the required ledger and actor IDs.
Authenticate those pins and the expected revision independently of the
builder's delivery.

## Check the delivered page

Use the full commit in lowercase hex, the expected ledger IDs and the
expected **actor** IDs. Each ID is 64 hex digits. A source commit is 40 or
64 hex digits. Use a protected copy of the delivered file that cannot be
replaced between the check and opening it.

```sh
python3 -B examples/verify-build/check.py \
    --kanhe "$TRUSTED_KANHE" --page kanhe-verify.html --commit "$COMMIT" \
    --proof "$NORTH_LEDGER" "$NORTH_ACTOR" North.cbor \
    --proof "$SOUTH_LEDGER" "$SOUTH_ACTOR" South.cbor
```

Every supplied proof is mandatory. Any failure gives a nonzero exit. A
success prints the expected source revision, local SHA-256 and sorted ledger
IDs. Keep that result with the proofs, original file and pin inventory.

| Check | Why it matters |
| --- | --- |
| At least two distinct pinned ledgers | A second copy of one builder's evidence adds no independent statement. |
| Ledger ID checked, intended registering actor and no actor revocation at the supplied checkpoint | A different operator on the same ledger cannot substitute a report. |
| Complete, active record of type `example.org.verifier-build/1` | A superseded or revoked record cannot describe the currently accepted build at that checkpoint. |
| Exactly the disclosed fields `source` and `sha256` match local expectations | Correct page bytes for a different claimed revision still fail. |
| Exactly one matching attachment named `kanhe-verify.html` | The commitment binds the page in hand, even if a displayed checksum was copied from elsewhere. |

A trusted ledger ID identifies a history. Independent organizations, key
custody, verified build procedures and fresh checkpoints require separate
checks. Two accountable builders can still use the same flawed compiler or
source. For a published release also verify the [release provenance and
comparison manifest](../../tools/wasm/README.md#review-an-existing-release).
