#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
#
# One checkpoint and two independent witnesses. Verify identical bytes
# under different recipient rules and compare each result with MCP.
set -euo pipefail
KANHE="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
SOURCE="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
bash "$SOURCE/examples/trust-workflow/prepare.sh" "$KANHE" "$WORK/inbox"
cd "$WORK/inbox"
ID="$(cat issuer.id)"
unset KANHE_SERVER KANHE_TOKEN
export KANHE_LEDGER="$WORK/ledger" KANHE_PASSPHRASE="preflight test"
run() { "$KANHE" "$@"; }
id_from() { grep -oE '[0-9a-f]{64}' | sed -n 1p; }

for key in root log person agent; do run key generate --out "$key.key" > /dev/null; done
run init --org "Recipient" --root-key root.key --log-key log.key > /dev/null
PERSON="$(run actor add --as root.key --kind person --name "Reviewer" --key person.key | id_from)"
run actor add --as root.key --kind agent --name "Reader" --key agent.key --responsible "$PERSON" \
    --model test-model > /dev/null
printf 'changed' > wrong.txt

python3 -I - "$KANHE" "$ID" <<'PY'
import hashlib
import json
from pathlib import Path
import subprocess
import sys

kanhe, ledger = sys.argv[1:]
profile = Path("recipient.kanhepolicy")
Path("broken.cbor").write_bytes(Path("a.cbor").read_bytes()[:-1])


def run(*args, code=0):
    proc = subprocess.run([kanhe, *args, "--json"], capture_output=True, text=True)
    assert proc.returncode == code, (args, proc.returncode, proc.stdout, proc.stderr)
    return json.loads(proc.stdout) if code in (0, 3) else None


def check(bundle, *settings, code=0):
    output = run("verify", bundle, *settings, code=code)
    assert output["verified"] is (code == 0)
    assert output["preflight"]["authorization"] == "not_evaluated"
    return output["preflight"]


def call(i, args):
    meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"}}
    return json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                       "params": {"_meta": meta, "name": "kanhe_verify_evidence", "arguments": args}})


def mcp(requests, *settings):
    lines = [call(i, args) for i, args in enumerate(requests)]
    proc = subprocess.run([kanhe, "mcp", "--as", "agent.key", *settings], input="\n".join(lines) + "\n",
                          text=True, capture_output=True, check=True)
    replies = [json.loads(line)["result"] for line in proc.stdout.splitlines()]
    assert len(replies) == len(lines)
    return replies


requests, expected = [], []
for file, signed in [("a.cbor", "a"), ("b.cbor", "ab"), ("broken.cbor", None)]:
    for trusted in ("ab", "b"):
        files = [key + ".pub" for key in trusted]
        witnesses = [part for name in files for part in ("--witness", name)]
        count = len(set(trusted).intersection(signed)) if signed else None
        for threshold in range(3):
            accepted = signed and count >= threshold
            decision = check(file, "--ledger-id", ledger, *witnesses, "--min-witnesses", str(threshold),
                             code=0 if accepted else 3)
            assert decision["evidence"]["status"] == ("verified" if signed else "failed")
            policy = decision["policy"]
            assert policy["trusted_witnesses"] == count
            assert policy["status"] == ("not_evaluated" if not signed else "met" if accepted else "unmet")
            assert policy["reasons"] == (["insufficient_witnesses"] if signed and not accepted else [])
            requests.append({"bundle_path": file, "expected_ledger_id": ledger,
                             "witness_paths": files, "min_witnesses": threshold})
            expected.append(decision)
for reply, decision in zip(mcp(requests), expected):
    actual = reply["structuredContent"]["preflight"]
    assert actual.pop("evaluated_at").endswith("Z")
    assert reply["isError"] == (decision["policy"]["status"] != "met")
    assert actual == decision

# Invalid inputs must not silently turn into the default, permissive check.
invalid = {"min_witness": 1, "policy": "vendor.kanhepolicy", "min_witnesses": None,
           "require_current": None, "expected_ledger_id": None}
for name, reply in zip(invalid, mcp([{"bundle_path": "b.cbor", k: v} for k, v in invalid.items()])):
    assert reply["isError"] and name in reply["content"][0]["text"]

digest = hashlib.sha256(profile.read_bytes()).hexdigest()
# Two local administrators must not silently replace each other's policy.
create = ("trust", "policy", "create", "--name", "Another rule", "--out")
run(*create, profile, code=2)
link = Path("linked.kanhepolicy")
link.symlink_to(profile)
run(*create, link, code=2)
run("trust", "policy", "revoke", link, code=1)
assert link.is_symlink()
link.unlink()
assert run("trust", "policy", "show", profile)["sha256"] == digest
assert run("trust", "policy", "list", ".")["policies"][0]["name"] == "Two witnesses"
settings = ("--policy", profile, "--policy-sha256", digest)
complete = ("--attachment", "report.txt=report.txt")
assert check("b.cbor", *settings, *complete)["policy"]["sha256"] == digest
assert check("a.cbor", *settings, code=3)["policy"]["reasons"] == ["insufficient_witnesses", "missing_attachments"]
bad = check("b.cbor", *settings, "--attachment", "report.txt=wrong.txt", code=3)
assert bad["evidence"]["reason"] == "attachment_mismatch" and bad["policy"]["status"] == "not_evaluated"
assert check("b.cbor", "--min-timestamps", "1", "--require-membership", code=3)["policy"]["reasons"] == [
    "insufficient_timestamps", "missing_verified_membership"]
assert check("b.cbor", "--preflight")["evaluated_at"].endswith("Z")
run("verify", "b.cbor", *settings, "--min-witnesses", "0", code=1)
run("verify", "b.cbor", *settings, "--ledger-id", "00" * 32, code=1)
run("verify", "b.cbor", "--policy", profile, "--policy-sha256", "00" * 32, code=2)
request = {"bundle_path": "b.cbor", "attachments": {"report.txt": "report.txt"}}
good, forgery, bypass = mcp([request, {"bundle_path": "b.cbor", "attachments": {"report.txt": "wrong.txt"}},
                             dict(request, min_witnesses=0)], "--policy", profile)
assert good["structuredContent"]["verified"] and not good["isError"]
assert forgery["isError"] and not forgery["structuredContent"]["verified"]
assert bypass["isError"] and "cannot be overridden" in bypass["content"][0]["text"]
document = profile.read_text()
Path("zero.kanhepolicy").write_text(document.replace('"min_witnesses": 2', '"min_witnesses": -0'))
assert check("a.cbor", "--policy", "zero.kanhepolicy", *complete)["policy"]["min_witnesses"] == 0
for content in [document.replace('"min_witnesses": 2', '"min_witnesses": -1'),
                '{"revoked": false,' + document[1:], '{"ignore": true,' + document[1:],
                document.replace('"require_current": true,', ''), document.replace('/1"', '/2"'),
                "", " " * (1048576 + 1)]:
    Path("invalid.kanhepolicy").write_text(content)
    run("verify", "b.cbor", "--policy", "invalid.kanhepolicy", code=2)
# An open MCP session must recheck its pinned policy before every decision.
with subprocess.Popen([kanhe, "mcp", "--as", "agent.key", *settings], text=True,
                      stdin=subprocess.PIPE, stdout=subprocess.PIPE) as server:
    def check_live(i):
        print(call(i, request), file=server.stdin, flush=True)
        return json.loads(server.stdout.readline())["result"]

    assert not check_live(1)["isError"]
    profile.write_text(document + " ")
    changed = check_live(2)
    assert changed["isError"] and "SHA-256 mismatch" in changed["content"][0]["text"]
    profile.write_text(document)
    assert run("trust", "policy", "revoke", profile)["revoked"]
    revoked = check_live(3)
    assert revoked["isError"] and "revoked" in revoked["content"][0]["text"]
    server.stdin.close()
    assert server.wait(timeout=10) == 0
assert run("trust", "policy", "show", profile)["revoked"]
run("verify", "b.cbor", "--policy", profile, code=2)
print("Recipient preflight, local policy and MCP checks passed")
PY
