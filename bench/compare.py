#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""Compare two kanhe-bench executables in alternating order on one machine."""

import argparse
import json
import math
import os
from pathlib import Path
from statistics import median
import subprocess
import sys


# Use memory-backed fixtures only. No command needs a ledger directory.
SCENARIOS = {
    "ledger": (["--entries", "4096", "--batch", "128", "--checkpoint-every", "512"],
               ["submit throughput", "checkpoint (average)", "open (full replay)", "open (from snapshot)"]),
    "evidence": (["--history", "256", "--entries", "1024", "--repeat", "8"],
                 ["small instance: verify on all cores", "long history: verify (contract evidence)",
                  "long history: verify on all cores", "long history: verify on all cores, remembered"]),
    "projects": (["--tasks", "2048", "--repeat", "20"],
                 ["independent validate p50", "chain validate p50",
                  "independent parse and validate p50", "chain parse and validate p50"]),
}


def compare(args):
    options, metrics = SCENARIOS[args.scenario]
    command = [args.scenario, *options, "--json"]
    paths = {"baseline": args.baseline.resolve(), "candidate": args.candidate.resolve()}
    env = os.environ.copy()
    if args.threads is not None:
        env["KANHE_THREADS"] = str(args.threads)

    def sample(name):
        raw = subprocess.check_output([paths[name], *command], env=env)
        data = json.loads(raw)
        for key in ["threads", *metrics, "process CPU", "peak memory"]:
            if key in ("process CPU", "peak memory") and key not in data:
                continue
            if not math.isfinite(data[key]) or data[key] < 0:
                raise ValueError(f"invalid {name} measurement for {key}")
        if data["threads"] < 1 or int(data["threads"]) != data["threads"]:
            raise ValueError(f"invalid {name} worker budget")
        return data

    # Exclude the first process of each build, then balance which runs first.
    for name in paths:
        sample(name)
    pairs = []
    for i in range(args.rounds):
        order = reversed(paths) if i % 2 else paths
        pairs.append({name: sample(name) for name in order})
    threads = {run["threads"] for pair in pairs for run in pair.values()}
    if len(threads) != 1 or (args.threads is not None and args.threads not in threads):
        raise ValueError("different worker budgets, set --threads explicitly on both builds")

    summary = {}
    for key in [*metrics, "process CPU", "peak memory"]:
        # Older executables may lack process totals. Never infer a zero.
        if not all(key in run for pair in pairs for run in pair.values()):
            continue
        rows = [(pair["baseline"][key], pair["candidate"][key]) for pair in pairs]
        summary[key] = {
            "baseline": median(a for a, _ in rows),
            "candidate": median(b for _, b in rows),
            "paired_change_pct": median(100 * (b / a - 1) for a, b in rows)
            if all(a > 0 for a, _ in rows) else None,
        }
    return {"command": command, "threads": int(threads.pop()), "summary": summary, "pairs": pairs}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="path to the baseline kanhe-bench")
    parser.add_argument("candidate", type=Path, help="path to the candidate kanhe-bench")
    parser.add_argument("--scenario", choices=SCENARIOS, default="ledger")
    parser.add_argument("--rounds", type=int, default=8, help="even number of measured pairs")
    parser.add_argument("--threads", type=int, help="set KANHE_THREADS for both executables")
    parser.add_argument("--json", action="store_true", help="include all raw paired results")
    args = parser.parse_args()
    if args.rounds < 2 or args.rounds % 2:
        parser.error("--rounds must be even and at least 2")
    if args.threads is not None and not 1 <= args.threads <= 256:
        parser.error("--threads must be between 1 and 256")
    result = compare(args)
    if args.json:
        print(json.dumps(result, indent=2, allow_nan=False))
        return
    print(f"{args.scenario}, {args.rounds} pairs, {result['threads']} threads")
    print(f"{'Median':48} {'Baseline':>12} {'Candidate':>12} {'Paired':>10}")
    for metric, row in result["summary"].items():
        change = row["paired_change_pct"]
        text = "n/a" if change is None else f"{change:+.1f}%"
        print(f"{metric:48} {row['baseline']:12.3f} {row['candidate']:12.3f} {text:>10}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"comparison failed: {error}")
