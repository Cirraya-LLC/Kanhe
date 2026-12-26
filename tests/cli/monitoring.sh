#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
# No running node or live credential required.
set -euo pipefail
dir=$(cd "$(dirname "$0")/../../deploy/monitoring/collector" && pwd)
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
source "$dir/kanhe-collect.bash"
for command in node backup; do
    python3 -IB "$dir/collect.py" "$command" --help | grep -q -- '--json'
    COMP_WORDS=(kanhe-collect "$command" --led)
    COMP_CWORD=2
    _kanhe_collect
    [[ "${COMPREPLY[*]}" == --ledger-id ]]
    if [[ $command == node ]]; then flag=--token-file; else flag=--file; fi
    if python3 -IB "$dir/collect.py" "$command" --ledger-id "$(printf '%064d' 0)" \
        --output-dir "$out" "$flag" "$out/missing" --json > "$out/result"; then
        echo 'Unexpectedly accepted a missing private input' >&2
        exit 1
    fi
    jq -e --arg command "$command" '.ok == false and .command == $command and .error' "$out/result" >/dev/null
done
grep -qx 'kanhe_collect_success 0' "$out/kanhe.prom"
grep -qx 'kanhe_backup_verify_success 0' "$out/kanhe-backup.prom"
