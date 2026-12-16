# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya

"""Exercise disk benchmarks without giving them any real user data."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


def run(*args, fail=False):
    result = subprocess.run([sys.argv[1], *args, "--json"], capture_output=True, text=True,
                            timeout=90)
    if result.returncode != int(fail):
        raise RuntimeError(f"{args}: exit {result.returncode}\n{result.stderr}")
    if not fail:
        json.loads(result.stdout)
    return result.stderr


def kept(parent, *args):
    before = set(parent.iterdir())
    report = run(*args)
    (child,) = set(parent.iterdir()) - before
    if not child.name.startswith("kanhe-bench-") or str(child) not in report or not any(child.iterdir()):
        raise RuntimeError(f"missing retained run in {parent}\n{report}")
    return child


def check(root):
    volume = root / "test volume"
    state = root / "other volume"
    # Include paths used by earlier versions as well as an unrelated sibling.
    markers = []
    for directory in (volume, volume / "small", volume / "10", state / "executor-bench-state"):
        directory.mkdir(parents=True)
        marker = directory / "existing"
        marker.write_text("untouched")
        markers.append(marker)

    ledger = ("ledger", "--entries", "12", "--checkpoint-every", "4", "--disk")
    run(*ledger, markers[0], fail=True)
    first = kept(volume, *ledger, volume)
    kept(volume, *ledger, volume)
    if not any(first.iterdir()):
        raise RuntimeError("a second run emptied the first")

    http = ("http", "--mode", "health", "--requests", "4", "--connections", "1",
            "--client-threads", "1", "--server-threads", "1", "--dir", volume)
    kept(volume, *http, "--keep")
    if "--bo" in sys.argv[2:]:
        kept(volume, "contracts", "--contract", "small", "--instances", "4", "--calls", "2",
             "--disk", volume)

    before = set(root.rglob("*"))
    run(*http)
    executor = ("executor", "--dir", volume, "--state", state, "--connector")
    run(*executor, "webhook", "--requests", "2", "--in-process")
    run(*executor, "unknown", fail=True)
    if "--bo" in sys.argv[2:]:
        run("keeper", "--record", "--instances", "10", "--dir", volume)
        run("registrar", "--instances", "4", "--calls", "2", "--dir", volume)
    if before != set(root.rglob("*")) or any(p.read_text() != "untouched" for p in markers):
        raise RuntimeError("a temporary benchmark changed its parent directory")


if __name__ == "__main__":
    with TemporaryDirectory() as work:
        check(Path(work))
