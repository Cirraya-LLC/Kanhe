#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""Fuzz the telemetry boundary. With no files, mutate valid replies for CI."""

import json
from pathlib import Path
import random
import sys

from test_collector import LEDGER, METRICS, collect, status
from test_guard import backup, guard, status as voter
from node_probe import ProbeError, decode_json


def fuzz_input(data):
    try:
        native = collect.native_metrics(data)
    except ProbeError:
        pass
    else:
        normalized = collect.render(native).encode("ascii")
        assert collect.native_metrics(normalized) == native
        assert len(native) <= 516
    try:
        body = decode_json(data)
    except ProbeError:
        return
    if isinstance(body, dict):
        try:
            collect.status_metrics(body, LEDGER, None)
        except ProbeError:
            pass
        try:
            guard.summarize(body, LEDGER)
        except ProbeError:
            pass
    try:
        guard.check(body)
    except ProbeError:
        pass


def mutate(seed, rng):
    start = rng.randrange(len(seed))
    end = min(len(seed), start + rng.randrange(20))
    insert = rng.choice([b"", b"[]", b"{}", b"null", b"false", b'"label"', b"1e99999",
                         b'{"x":0,"x":0}', rng.randbytes(rng.randrange(16))])
    return seed[:start] + insert + seed[end:]


if __name__ == "__main__":
    if sys.argv[1:]:
        for path in sys.argv[1:]:
            fuzz_input(Path(path).read_bytes())
    else:
        generator = random.Random(7)
        group = [guard.summarize(voter(i), LEDGER, i) for i in (1, 2, 3)]
        seeds = [METRICS, *(json.dumps(item).encode() for item in (status(), backup(), group))]
        for seed in seeds:
            fuzz_input(seed)
            for _ in range(1000):
                fuzz_input(mutate(seed, generator))
        print(f"Checked {len(seeds) * 1000} deterministic mutations")
