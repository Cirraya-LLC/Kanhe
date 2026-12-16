#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""Check signed build reports against a page and independently supplied identities."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

RECORD_TYPE = "example.org.verifier-build/1"
PAGE = "kanhe-verify.html"


def fields(page, commit):
    if not re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", commit):
        raise ValueError("use a full source commit in lowercase hex")
    digest = hashlib.sha256()
    with page.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
        if not stream.tell():
            raise ValueError("empty verifier page")
    return {"source": commit, "sha256": digest.hexdigest()}


def check(kanhe, page, commit, proofs):
    """Every supplied builder is required. Only local pins identify them."""
    expected = fields(page, commit)
    ledgers = set()
    for ledger, builder, bundle in proofs:
        if not all(re.fullmatch("[a-f0-9]{64}", value) for value in (ledger, builder)):
            raise ValueError("pin each full ledger and actor ID in lowercase hex")
        if ledger in ledgers:
            raise ValueError("each builder needs its own ledger")
        args = [kanhe, "verify", bundle, "--ledger-id", ledger, "--require-current",
                "--require-attachments", "--attachment", f"{PAGE}={page}", "--json"]
        result = subprocess.run(args, capture_output=True, text=True)
        if result.returncode:
            raise ValueError(f"evidence failed for ledger {ledger}")
        report = json.loads(result.stdout)
        signer = report["events"][0]["actor"]
        files = report["attachments"]
        if not (report["verified"] and report["ledger"]["id_checked"]
                and report["ledger"]["id"] == ledger and signer["id"] == builder
                and not signer["revoked"] and report["record"]["type"] == RECORD_TYPE
                and report["disclosed_fields"] == expected and len(files) == 1
                and files[0]["name"] == PAGE and files[0]["status"] == "verified"):
            raise ValueError(f"unexpected signer, record or build for ledger {ledger}")
        ledgers.add(ledger)
    if len(ledgers) < 2:
        raise ValueError("require reports from at least two ledgers")
    return {**expected, "ledgers": sorted(ledgers)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kanhe", default="kanhe", help="trusted local Kanhe executable")
    parser.add_argument("--page", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--proof", nargs=3, metavar=("LEDGER", "BUILDER", "BUNDLE"),
                        action="append", required=True, help="repeat for each required builder")
    args = parser.parse_args()
    try:
        print(json.dumps(check(args.kanhe, args.page, args.commit, args.proof), indent=2))
    except (ValueError, OSError) as error:
        parser.exit(1, f"Build check failed. {error}\n")
