# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya

_kanhe_collect() {
    local current="${COMP_WORDS[COMP_CWORD]}" options
    case "${COMP_WORDS[COMP_CWORD-1]}" in
        --token-file|--ca-file|--file|--kanhe|--output-dir)
            COMPREPLY=()
            compopt -o default
            return ;;
        --ledger-id|--member-id|--url) COMPREPLY=(); return ;;
    esac
    options='--ledger-id --output-dir --json --help'
    case "${COMP_WORDS[1]-}" in
        node) options+=' --url --token-file --ca-file --member-id' ;;
        backup) options+=' --file --kanhe' ;;
        *) options='node backup --help' ;;
    esac
    mapfile -t COMPREPLY < <(compgen -W "$options" -- "$current")
}
complete -F _kanhe_collect kanhe-collect collect.py
