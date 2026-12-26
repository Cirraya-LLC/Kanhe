#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""Gate a serial rollout using read-only observations, not a Raft connectivity test."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

# Ansible stages both files together. The controller runs this file in the checkout.
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here if (here / "node_probe.py").is_file() else here.parent.parent))
from node_probe import (Node, ProbeError, created_seconds, decode_json, digest, require,
                        uint, verify_backup)


def member_id(value):
    return uint(value, 1) and value <= 1000


def cluster_summary(cluster, expected_id):
    if expected_id is None:
        require(cluster is None, "expected a standalone primary")
        return None

    require(member_id(expected_id) and isinstance(cluster, dict)
            and member_id(cluster.get("id")) and cluster["id"] == expected_id,
            "unexpected cluster member")
    leader = cluster.get("leader")
    require(member_id(leader) and cluster.get("leads") is (leader == expected_id),
            "no stable leader")
    members = cluster.get("members")
    require(isinstance(members, list), "missing cluster membership")
    endpoints = []
    for member in members:
        require(isinstance(member, dict) and member_id(member.get("id"))
                and member.get("leader") is (member["id"] == leader),
                "inconsistent cluster membership")
        for key in ("raft", "api"):
            require(isinstance(member.get(key), str) and member[key].strip(),
                    "missing member endpoint")
        endpoints.append((member["id"], member["raft"], member["api"]))
    require(len({m[1] for m in endpoints}) == len({m[2] for m in endpoints}) == len(members),
            "duplicate member endpoint")
    endpoints.sort()
    # Compare all advertised addresses without sending them to the controller.
    configuration = json.dumps(endpoints, separators=(",", ":")).encode()
    return {"leader": leader, "term": cluster.get("term"), "committed": cluster.get("committed"),
            "applied": cluster.get("applied"), "members": [m[0] for m in endpoints],
            "configuration": hashlib.sha256(configuration).hexdigest()}


def validate_state(state):
    """Check both the local sample and each summary supplied to the controller."""
    require(isinstance(state, dict) and "id" in state and "cluster" in state
            and "checkpoint" in state and digest(state.get("ledger_id"))
            and uint(state.get("size"), 1), "invalid node summary")
    version = state.get("version")
    require(isinstance(version, str) and re.fullmatch(r"[0-9]{1,5}(\.[0-9]{1,5}){2}", version),
            "invalid node version")
    validation = state.get("validation")
    require(validation in ("replayed", "verified")
            or (validation == "legacy" and version == "0.0.6"),
            "ledger validation incomplete")
    cp = state["checkpoint"]
    if cp is None:
        require(state["size"] == 1 and state["id"] is None and state.get("backup") is None,
                "checkpoint required for this ledger")
    else:
        require(isinstance(cp, dict) and uint(cp.get("tree_size")) and cp["tree_size"] == state["size"]
                and digest(cp.get("root"))
                and uint(cp.get("timestamp"), 1), "checkpoint does not cover the ledger head")

    cluster = state["cluster"]
    if state["id"] is None:
        require(cluster is None, "standalone node reported cluster state")
        return
    require(member_id(state["id"]) and isinstance(cluster, dict) and member_id(cluster.get("leader"))
            and uint(cluster.get("term"), 1) and uint(cluster.get("committed"), 1)
            and uint(cluster.get("applied")) and cluster["applied"] == cluster["committed"],
            "member is electing a leader or has not applied all commits")
    members = cluster.get("members")
    require(isinstance(members, list) and all(member_id(i) for i in members)
            and sorted(set(members)) == members and state["id"] in members
            and cluster["leader"] in members and digest(cluster.get("configuration")),
            "invalid cluster configuration")
    # Removing one member must leave at least a majority of the original voters.
    require(len(members) - 1 >= len(members) // 2 + 1, "cannot spare a member and retain quorum")


def summarize(body, ledger_id, expected_id=None, version=None, backup=None):
    require(isinstance(body, dict) and digest(ledger_id) and body.get("ledger_id") == ledger_id,
            "unexpected ledger")
    require(body.get("role") == "primary" and body.get("writable") is True
            and body.get("receipts") is True, "expected a writable primary with a log key")
    require(version is None or body.get("version") == version, "unexpected node version")
    if "validation" not in body and body.get("version") == "0.0.6":
        validation = "legacy"
    else:
        progress = body.get("validation")
        require(isinstance(progress, dict) and progress.get("state") in ("replayed", "verified")
                and uint(progress.get("validated_size")) and progress["validated_size"] == body.get("size"),
                "ledger validation incomplete")
        validation = progress["state"]
    require("cluster" in body and "checkpoint" in body, "incomplete node status")
    cp = body["checkpoint"]
    if cp is not None:
        require(isinstance(cp, dict), "invalid checkpoint")
        cp = {key: cp.get(key) for key in ("tree_size", "root", "timestamp")}
    state = {"ledger_id": ledger_id, "id": expected_id, "version": body.get("version"),
             "size": body.get("size"), "checkpoint": cp, "validation": validation,
             "cluster": cluster_summary(body["cluster"], expected_id), "backup": None}
    validate_state(state)
    if backup is not None:
        head = backup["head"]
        sealed = head["checkpoint"]
        require(cp is not None and sealed is not None and head["size"] == sealed["size"] == state["size"]
                and head["root"] == sealed["root"] == cp["root"], "backup does not cover the live head")
        state["backup"] = {"created": created_seconds(backup["created"])}
    return state


def fleet(states):
    require(isinstance(states, list) and states, "missing node summaries")
    for state in states:
        validate_state(state)
    first = states[0]
    members = {state["id"]: state for state in states}
    expected = first["cluster"]["members"] if first["cluster"] else [None]
    require(len(states) == len(members) and set(members) == set(expected),
            "inventory must include each member exactly once")
    for state in states[1:]:
        for key in ("ledger_id", "size", "checkpoint", "cluster"):
            require(state[key] == first[key], "members disagree on ledger, checkpoint or Raft state")
    return members


def check(payload, target=None, version=None):
    current = payload.get("current") if isinstance(payload, dict) else payload
    baseline = payload.get("baseline", []) if isinstance(payload, dict) else []
    members = fleet(current)
    require(target is None or (member_id(target) and target in members), "unknown rollout target")
    if version is not None:
        selected = members.values() if target is None else [members[target]]
        require(all(state["version"] == version for state in selected), "unexpected node version")
    if baseline == []:
        return
    previous = fleet(baseline)
    require(members.keys() == previous.keys(), "cluster membership changed")
    before, after = baseline[0], current[0]
    require(before["ledger_id"] == after["ledger_id"] and before["size"] <= after["size"],
            "ledger changed or regressed")
    old, new = before["checkpoint"], after["checkpoint"]
    if old is not None:
        require(new is not None and old["timestamp"] <= new["timestamp"]
                and (before["size"] != after["size"] or old["root"] == new["root"]),
                "checkpoint regressed or changed root")
    old, new = before["cluster"], after["cluster"]
    if old is not None:
        require(old["configuration"] == new["configuration"] and old["committed"] <= new["committed"]
                and old["term"] <= new["term"]
                and (old["term"] != new["term"] or old["leader"] == new["leader"]),
                "Raft configuration changed or progress regressed")


def check_stopped_ledger(ledger_id):
    """Check the packaged loopback layout before enabling an API listener."""
    require(digest(ledger_id), "invalid expected ledger ID")
    try:
        result = subprocess.run(
            ["/usr/sbin/runuser", "-u", "kanhe", "--", "/usr/bin/kanhe",
             "status", "--ledger", "/var/lib/kanhe/ledger", "--json"],
            cwd="/var/lib/kanhe", env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            check=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        raise ProbeError("cannot inspect the stopped ledger") from None
    report = decode_json(result.stdout)
    require(isinstance(report, dict) and report.get("ledger_id") == ledger_id,
            "unexpected stopped ledger")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    stopped = commands.add_parser("stopped", help="verify the default ledger before first startup")
    stopped.add_argument("--ledger-id", required=True)
    probe = commands.add_parser("probe", help="emit a sanitized node summary")
    probe.add_argument("--url", required=True)
    probe.add_argument("--token-file", required=True)
    probe.add_argument("--ca-file")
    probe.add_argument("--ledger-id", required=True)
    probe.add_argument("--member-id", type=int)
    probe.add_argument("--version")
    probe.add_argument("--kanhe", default="/usr/bin/kanhe")
    probe.add_argument("--backup")
    probe.add_argument("--max-backup-age", type=int, metavar="SECONDS")
    compare = commands.add_parser("check", help="check current and optional baseline summaries on stdin")
    compare.add_argument("--target", type=int)
    compare.add_argument("--version")
    args = parser.parse_args()

    if args.command == "stopped":
        check_stopped_ledger(args.ledger_id)
        return {"ok": True}
    if args.command == "check":
        check(decode_json(sys.stdin.buffer.read()), args.target, args.version)
        return {"ok": True}

    require((args.backup is None) == (args.max_backup_age is None),
            "supply --backup and --max-backup-age together")
    backup = None
    if args.backup is not None:
        backup = verify_backup(args.kanhe, args.backup, args.ledger_id, args.max_backup_age)
    node = Node(args.url, args.token_file, args.ca_file)
    node.health()
    return summarize(node.status(), args.ledger_id, args.member_id, args.version, backup)


if __name__ == "__main__":
    try:
        print(json.dumps(main(), separators=(",", ":")))
    except ProbeError as exc:
        sys.exit(f"Kanhe rollout blocked: {exc}")
