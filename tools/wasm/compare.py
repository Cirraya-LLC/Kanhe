#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""Compare the four files published by two independent WebAssembly builds."""

import argparse
import hashlib
import json
from pathlib import Path

FILES = ("kanhe-verify.html", "kanhe-verifier.js", "kanhe-console.mjs", "kanhe-console.wasm")


def compare(left, right):
    """Read both files once, checking their bytes, even if their sizes match."""
    if left.is_symlink() or right.is_symlink() or not left.is_file() or not right.is_file():
        raise ValueError(f"expected two regular files named {left.name}")
    if left.samefile(right):
        raise ValueError(f"both paths refer to the same build of {left.name}")
    digest = hashlib.sha256()
    size = 0
    with left.open("rb") as first, right.open("rb") as second:
        while True:
            chunk = first.read(65536)
            if chunk != second.read(65536):
                raise ValueError(f"different build outputs for {left.name} in block at offset {size}")
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    if not size:
        raise ValueError(f"empty output for {left.name}")
    return {"bytes": size, "sha256": digest.hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument("--commit", help="source revision supplied by the builder")
    args = parser.parse_args()
    try:
        files = {name: compare(args.first / name, args.second / name) for name in FILES}
    except (OSError, ValueError) as error:
        parser.exit(1, f"Build comparison failed. {error}\n")
    print(json.dumps({"commit": args.commit, "builds_compared": 2, "files": files}, indent=2))


if __name__ == "__main__":
    main()
