#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
#
# Prepare a disposable issuer, two witnesses and a receiver's local rule.
# Usage: bash prepare.sh PATH_TO_KANHE NEW_DIRECTORY
# Only the public inputs, example document and evidence leave the workspace.
set -euo pipefail
if [ "$#" -ne 2 ]; then
    echo "usage: bash prepare.sh PATH_TO_KANHE NEW_DIRECTORY" >&2
    exit 1
fi
umask 077
KANHE="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
mkdir -- "$2"
OUT="$(cd "$2" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"
unset KANHE_SERVER KANHE_TOKEN
export KANHE_LEDGER="$WORK/ledger"
KANHE_PASSPHRASE="$(openssl rand -hex 32)"
export KANHE_PASSPHRASE
run() { "$KANHE" "$@"; }
id_from() { grep -oE '[0-9a-f]{64}' | sed -n 1p; }

for key in root log a b; do run key generate --out "$key.key" > /dev/null; done
ID="$(run init --org "Example Works" --root-key root.key --log-key log.key | id_from)"
run ledger genesis --out genesis.entry > /dev/null
printf 'Inspection report 123\n' > report.txt
RECORD="$(run record issue --as root.key --type example.document/1 --field number=123 \
    --attach report.txt | id_from)"
run checkpoint create --log-key log.key > /dev/null

# The checkpoint stays fixed. Each witness keeps its own copy of the log.
for name in a b; do
    run key public "$name.key" --out "$name.pub" > /dev/null
    run witness add-log --dir "$name" --genesis genesis.entry --ledger-id "$ID" > /dev/null
    run checkpoint cosign-request --witness "$name.pub" --out request > /dev/null
    run witness cosign request --dir "$name" --key "$name.key" --out signature > /dev/null
    run checkpoint add-cosignature signature --witness "$name.pub" > /dev/null
    run export "$RECORD" --log-key log.key --with-attachments --out "$name.cbor" > /dev/null
done

# Only for this rehearsal, obtain all inputs locally. In use, the receiver
# authenticates the ledger ID and witness keys through independent channels.
printf '%s\n' "$ID" > issuer.id
run trust policy create --name "Two witnesses" --ledger-id "$ID" --witness a.pub --witness b.pub \
    --min-witnesses 2 --require-current --require-attachments --out recipient.kanhepolicy > /dev/null
cp issuer.id report.txt a.pub b.pub a.cbor b.cbor recipient.kanhepolicy "$OUT/"
echo "Prepared a.cbor (one witness), b.cbor (two), report.txt and local trust inputs."
