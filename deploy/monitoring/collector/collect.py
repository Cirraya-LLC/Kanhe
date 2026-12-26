#!/usr/bin/python3 -IB
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""Publish one Kanhe observation for node_exporter's textfile collector."""

import argparse
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here if (here / "node_probe.py").is_file() else here.parent.parent))
from node_probe import (Node, NodeUnusable, ProbeError, created_seconds, digest,
                        require, uint, verify_backup)


GAUGES = {"kanhe_ledger_usable", "kanhe_log_entries", "kanhe_checkpoint_tree_size",
          "kanhe_checkpoint_timestamp_seconds", "kanhe_unchecked_entries"}
COUNTERS = {
    "kanhe_auto_checkpoints_total": None,
    "kanhe_http_responses_total": ("code", {str(code) for code in range(100, 600)}),
    "kanhe_statements_total": ("result", {"duplicate", "refused", "registered"}),
    "kanhe_keeper_calls_total": ("kind", {"expiry", "refused", "rule"}),
    "kanhe_timestamps_total": ("outcome", {"kept", "failed"}),
    "kanhe_network_cosignatures_total": ("outcome", {"kept", "failed"}),
}
FILES = {"node": "kanhe.prom", "backup": "kanhe-backup.prom"}


def _families(body):
    # The client parser can include attacker-controlled text in exceptions
    # and raises IndexError for a truncated TYPE declaration in version 0.21.
    try:
        from prometheus_client.parser import text_string_to_metric_families
        yield from text_string_to_metric_families(body.decode("ascii"))
    except ImportError:
        raise ProbeError("install the Python Prometheus client") from None
    except (ValueError, LookupError, TypeError, ArithmeticError, RuntimeError):
        raise ProbeError("invalid Prometheus response") from None


def native_metrics(body):
    """Rebuild an allowlist. Never forward HELP, timestamps, free text or unknown labels."""
    values = {}
    for family in _families(body):
        for sample in family.samples:
            name = sample.name
            require(name in GAUGES or name in COUNTERS, "unexpected metric")
            require(family.type == ("gauge" if name in GAUGES else "counter")
                    and sample.timestamp is None, "unexpected metric type or timestamp")
            label = COUNTERS.get(name)
            key = name
            if label:
                field, allowed = label
                require(len(sample.labels) == 1 and sample.labels.get(field) in allowed,
                        "unexpected metric label")
                key += f'{{{field}="{sample.labels[field]}"}}'
            else:
                require(not sample.labels, "unexpected metric labels")
            require((uint(sample.value) or (type(sample.value) is float and sample.value.is_integer()
                                             and 0 <= sample.value < 2**64)) and key not in values,
                    "invalid or duplicate sample")
            values[key] = int(sample.value)
    require(GAUGES.union({"kanhe_auto_checkpoints_total"}) <= values.keys(),
            "incomplete node metrics")
    require(values["kanhe_ledger_usable"] in (0, 1)
            and values["kanhe_log_entries"] == values["kanhe_checkpoint_tree_size"]
            + values["kanhe_unchecked_entries"], "inconsistent node metrics")
    return values


def status_metrics(body, ledger_id, member_id):
    require(digest(ledger_id) and body.get("ledger_id") == ledger_id, "unexpected ledger")
    size = body.get("size")
    require(uint(size, 1) and "cluster" in body and body.get("role") in ("primary", "replica"),
            "incomplete node status")
    result = {"kanhe_is_replica": int(body["role"] == "replica")}
    # 0.0.6 did not report validation. Missing data must never suggest success.
    if "validation" in body or body.get("version") != "0.0.6":
        progress = body.get("validation")
        require(isinstance(progress, dict), "missing validation status")
        if progress.get("state") in ("replayed", "verified"):
            validated = progress.get("validated_size")
            require(uint(validated) and validated == size, "invalid validation size")
        else:
            require(progress.get("state") in ("unchecked", "checking")
                    and progress.get("validated_size") is None, "ledger validation failed")
            # Snapshot replay is provisional until the complete prefix agrees.
            validated = 0
        result["kanhe_validation_pending_entries"] = size - validated

    cluster = body["cluster"]
    if member_id is None:
        require(cluster is None, "cluster requires an expected member ID")
        return result
    require(body["role"] == "primary" and uint(member_id, 1)
            and isinstance(cluster, dict) and uint(cluster.get("id"), 1)
            and cluster["id"] == member_id, "unexpected member")
    members = cluster.get("members")
    require(isinstance(members, list) and all(isinstance(m, dict) and uint(m.get("id"), 1)
                                             for m in members), "invalid membership")
    ids = {m["id"] for m in members}
    leader = cluster.get("leader")
    require(len(ids) == len(members) and member_id in ids and "leader" in cluster
            and (leader is None or (uint(leader, 1) and leader in ids))
            and type(cluster.get("leads")) is bool, "invalid member status")
    result.update(kanhe_cluster_members=len(ids), kanhe_cluster_leader_known=int(leader is not None),
                  kanhe_cluster_is_leader=int(cluster["leads"]))
    for key in ("term", "committed", "applied"):
        require(uint(cluster.get(key)), "invalid cluster index")
        result["kanhe_cluster_" + key] = cluster[key]
    require(cluster["committed"] >= cluster["applied"], "inconsistent cluster indices")
    return result


def collect(args):
    if args.command == "backup":
        report = verify_backup(args.kanhe, args.file, args.ledger_id)
        return {"kanhe_backup_verified_timestamp_seconds": created_seconds(report["created"])}
    node = Node(args.url, args.token_file, args.ca_file)
    node.health()
    values = status_metrics(node.status(), args.ledger_id, args.member_id)
    # Requests are independent snapshots. A legitimate append can occur between them.
    values.update(native_metrics(node.get("/metrics")))
    return values


def render(values):
    lines = []
    previous = None
    for sample, value in sorted(values.items()):
        name = sample.partition("{")[0]
        if name != previous:
            kind = "counter" if name in COUNTERS else "gauge"
            lines.append(f"# TYPE {name} {kind}\n")
            previous = name
        lines.append(f"{sample} {value}\n")
    return "".join(lines)


def publish(directory, filename, values):
    directory = Path(directory)
    info = directory.lstat()
    shared = info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o1775
    require(directory.is_absolute() and stat.S_ISDIR(info.st_mode)
            and (shared or not info.st_mode & 0o022), "expected a protected output directory")
    # Only the rename is visible to the textfile collector, even on interruption.
    out = tempfile.NamedTemporaryFile(dir=directory, mode="w", encoding="ascii",
                                      prefix=".kanhe-", delete=False)
    try:
        with out:
            out.write(render(values))
            out.flush()
            os.fchmod(out.fileno(), 0o644)
        os.replace(out.name, directory / filename)
    except BaseException:
        Path(out.name).unlink(missing_ok=True)
        raise


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--ledger-id", required=True, help="independently known ledger ID")
    common.add_argument("--output-dir", default="/var/lib/kanhe-monitor/metrics",
                        help="existing, absolute textfile directory")
    common.add_argument("--json", action="store_true", help="print a machine-readable result")
    node = commands.add_parser("node", parents=[common], allow_abbrev=False,
                               help="check health, status and native metrics")
    node.add_argument("--url", default="http://127.0.0.1:8080", help="loopback HTTP or HTTPS origin")
    node.add_argument("--token-file", required=True, help="absolute path to a private read token")
    node.add_argument("--ca-file", help="trusted CA bundle for HTTPS")
    node.add_argument("--member-id", type=int, help="required for a Raft member")
    backup = commands.add_parser("backup", parents=[common], allow_abbrev=False,
                                 help="replay a signed core backup with the installed CLI")
    backup.add_argument("--file", required=True, help="absolute path to a private backup")
    backup.add_argument("--kanhe", default="/usr/bin/kanhe", help="absolute path to the trusted CLI")
    return parser.parse_args(argv)


def main(argv=None):
    args = arguments(argv)
    error = None
    try:
        values = collect(args)
    except NodeUnusable as exc:
        # No authenticated ledger identity is available when /healthz fails.
        values, error = {"kanhe_node_unusable": 1}, str(exc)
    except ProbeError as exc:
        values, error = {}, str(exc)

    now = int(time.time())
    if args.command == "node":
        values.update(kanhe_collect_success=int(error is None), kanhe_collect_timestamp_seconds=now)
    else:
        values.update(kanhe_backup_verify_success=int(error is None),
                      kanhe_backup_check_timestamp_seconds=now)
    try:
        publish(args.output_dir, FILES[args.command], values)
    except (ProbeError, OSError, ValueError):
        error = "cannot publish textfile"

    if args.json:
        print(json.dumps({"ok": error is None, "command": args.command, "error": error}))
    elif error:
        print(error, file=sys.stderr)
    return int(error is not None)


if __name__ == "__main__":
    sys.exit(main())
