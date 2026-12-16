#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""Exercise two disposable builder identities without using any live ledger."""

import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile

from check import PAGE, RECORD_TYPE, check, fields


def record(kanhe, directory, source, commit):
    directory.mkdir()
    page = directory / PAGE
    shutil.copyfile(source, page)
    env = dict(os.environ, KANHE_LEDGER=str(directory / "ledger"), KANHE_PASSPHRASE=secrets.token_hex())
    for name in ("KANHE_SERVER", "KANHE_TOKEN"):
        env.pop(name, None)

    def run(*args):
        return json.loads(subprocess.check_output([kanhe, *args, "--json"], cwd=directory, env=env))

    for key in ("root", "log", "operator", "builder"):
        run("key", "generate", "--out", key + ".key")
    ledger = run("init", "--org", directory.name, "--root-key", "root.key", "--log-key", "log.key")
    operator = run("actor", "add", "--as", "root.key", "--kind", "person",
                   "--name", "Operator", "--key", "operator.key")
    actor = run("actor", "add", "--as", "root.key", "--kind", "agent", "--name", "Builder",
                "--key", "builder.key", "--responsible", operator["actor"]["id"], "--model", "demo")
    signer = actor["actor"]["id"]
    run("delegation", "grant", "--as", "root.key", "--to", signer, "--allow", "record-register",
        "--record-types", RECORD_TYPE, "--days", "1")
    digest = fields(page, commit)["sha256"]
    result = run("record", "issue", "--as", "builder.key", "--type", RECORD_TYPE,
                 "--field", f"source={commit}", "--field", f"sha256={digest}", "--attach", PAGE)
    run("checkpoint", "create", "--log-key", "log.key")
    run("export", result["record"]["id"], "--log-key", "log.key", "--disclose", "source,sha256",
        "--with-attachments", "--out", "build.cbor")
    return ledger["ledger_id"], signer, directory / "build.cbor"


def exercise(kanhe, work, first, second, commit):
    a = record(kanhe, work / "North", first, commit)
    b = record(kanhe, work / "South", second, commit)
    result = check(kanhe, first, commit, [a, b])
    print(f"Two signed reports agree on {result['sha256']}")

    def reject(reason, page, source, proofs):
        try:
            check(kanhe, page, source, proofs)
        except ValueError:
            print("Rejected", reason)
            return
        raise RuntimeError(f"accepted {reason}")

    changed = work / "changed.html"
    changed.write_bytes(first.read_bytes() + b" ")
    other_commit = ("a" if commit[0] != "a" else "b") + commit[1:]
    reject("an altered page", changed, commit, [a, b])
    reject("a different commit", first, other_commit, [a, b])
    reject("one report", first, commit, [a])
    reject("the same ledger twice", first, commit, [a, a])
    reject("another signer", first, commit, [a, (b[0], a[1], b[2])])
    reject("a substituted report", first, commit, [a, (b[0], b[1], a[2])])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kanhe", type=Path)
    parser.add_argument("--builds", type=Path, nargs=2, metavar=("FIRST", "SECOND"))
    parser.add_argument("--commit", help="full source commit of the two provided builds")
    args = parser.parse_args()
    if bool(args.builds) != bool(args.commit):
        parser.error("--builds and --commit go together")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        if args.builds:
            first, second = args.builds
            commit = args.commit
        else:
            first = second = work / PAGE
            first.write_text("<!doctype html><title>Test fixture</title>", encoding="ascii")
            commit = "ab" * 20
        exercise(args.kanhe.resolve(), work, first, second, commit)
