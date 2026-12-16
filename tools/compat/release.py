#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""Check a Linux release candidate against the v0.0.6-alpha release.

Run with the independent verifier's Python environment and the candidate's bin
directory. Use --previous-packages DIR for an entirely offline run. Each case
starts with fresh local data. Nothing is installed or run as a service.
"""

import argparse
from contextlib import chdir
import hashlib
from http.client import IncompleteRead
import io
import json
import os
from pathlib import Path
import platform
import resource
import secrets
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import urllib.request


ROOT = Path(__file__).resolve().parents[2]
RELEASE = "0.0.6"
URL = f"https://github.com/Cirraya-LLC/Kanhe/releases/download/v{RELEASE}-alpha"
# Pin both archives in the checkout. Never download a checksum alongside an
# executable and use it to decide whether to run that executable.
SHA256 = {
    "kanhe": "78aeb0771e050c9eba99594a6e52c9a1485c23f815ee989e41c18d161b94e3f5",
    "kanhe-console": "f1bfc14e6ed9673be0c4c8e8da43bc154d2266ee611497f4082dfbd4bcdcdd1a",
}
ORIGINAL = Path("original")
PREVIOUS = Path("previous")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def archive_bytes(packages, filename):
    limit = 32 * 1024 * 1024
    if packages:
        with (packages / filename).open("rb") as source:
            return source.read(limit)
    for attempt in range(2):
        try:
            with urllib.request.urlopen(f"{URL}/{filename}", timeout=45) as source:
                return source.read(limit)
        except (OSError, IncompleteRead):
            if attempt:
                raise
            print(f"Retrying download of {filename}")


def unpack_previous(packages):
    PREVIOUS.mkdir()
    for name, expected in SHA256.items():
        filename = f"{name}-{RELEASE}-linux-x86_64.tar.gz"
        data = archive_bytes(packages, filename)
        require(hashlib.sha256(data).hexdigest() == expected, f"{filename} SHA-256 mismatch")
        # Write just the pinned executable at a path we control.
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            member = archive.getmember("usr/bin/" + name)
            require(member.isfile(), f"{name} is not a regular file")
            target = PREVIOUS / name
            with archive.extractfile(member) as src, target.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            target.chmod(0o700)


def run(program, *args, expected=0, limit=None, passphrase=None):
    # The kernel stops the writer at exactly this offset, independently of
    # timing, the system load and the number of write() calls.
    def interrupt():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))

    result = subprocess.run(
        [program, *args, "--json"], capture_output=True, stdin=subprocess.DEVNULL,
        timeout=60, preexec_fn=interrupt if limit is not None else None,
        env=None if passphrase is None else dict(os.environ, KANHE_PASSPHRASE=passphrase),
    )
    # A command may return a recovery code. Keep the output out of CI logs.
    require(result.returncode == expected,
            f"{Path(program).name} {args[0]} expected exit {expected}, got {result.returncode}")
    if expected in (0, 3):
        return json.loads(result.stdout)


def issue():
    previous = PREVIOUS / "kanhe"
    for name in SHA256:
        require(run(PREVIOUS / name, "version")["version"] == RELEASE, "wrong release")
    for key in ("root.key", "log.key"):
        run(previous, "key", "generate", "--out", key)
    run(previous, "init", "--ledger", ORIGINAL, "--name", "Example",
        "--root-key", "root.key", "--log-key", "log.key")
    Path("form.bin").write_bytes(bytes(range(256)) * 256)
    record = run(previous, "record", "issue", "--ledger", ORIGINAL, "--as", "root.key",
                 "--type", "example.org.form/1", "--field", "tag=RELEASE-FIXTURE",
                 "--attach", "form.bin", "--keep-files")["record"]["id"]
    run(previous, "checkpoint", "create", "--ledger", ORIGINAL, "--log-key", "log.key")
    run(previous, "export", record, "--ledger", ORIGINAL, "--disclose", "tag",
        "--with-attachments", "--log-key", "log.key", "--out", "proof.cbor")
    status = run(previous, "status", "--ledger", ORIGINAL)
    require(status["unchecked_entries"] == 0 and status["records"] == 1, "uncovered record")
    return record, status


def check_evidence(candidate, record, baseline):
    proof = Path("proof.cbor").read_bytes()
    require(proof.count(b"RELEASE-FIXTURE") == 1, "missing field opening")
    Path("changed.cbor").write_bytes(proof.replace(b"RELEASE-FIXTURE", b"RELEASE-CHANGED"))
    Path("short.cbor").write_bytes(proof[:-1])
    Path("changed.bin").write_bytes(Path("form.bin").read_bytes()[::-1])
    for verifier in ((PREVIOUS / "kanhe", "verify"), (candidate, "verify"),
                     (sys.executable, "-B", "-m", "kanhe_verify")):
        def verify(bundle, attachment="form.bin", ledger=baseline["ledger_id"], expected=0):
            result = run(*verifier, bundle, "--ledger-id", ledger, "--attachment",
                         f"form.bin={attachment}", expected=expected)
            require(result["verified"] is (expected == 0), f"wrong verdict for {bundle}")
            return result

        verified = verify("proof.cbor")
        require(verified["ledger"]["id_checked"] and verified["ledger"]["id"] == baseline["ledger_id"]
                and verified["record"]["id"] == record
                and verified["checkpoint"] == baseline["checkpoint"]
                and verified["state_commitment"]["state_root"] == baseline["state_commitment"]["state_root"]
                and verified["disclosed_fields"] == {"tag": "RELEASE-FIXTURE"}
                and verified["attachments"][0]["status"] == "verified", "evidence facts changed")
        verify("short.cbor", expected=3)
        verify("changed.cbor", expected=3)
        verify("proof.cbor", attachment="changed.bin", expected=3)
        verify("proof.cbor", ledger="0" * 64, expected=3)
    require(Path("proof.cbor").read_bytes() == proof, "original evidence was modified")
    print("PASS historical evidence, disclosed field, attachment and ledger pin in both CLIs and Python")


def replay(program, directory, baseline, snapshot=None):
    audit = run(program, "audit", "--ledger", directory)
    require(audit["ok"] and audit["snapshot_checked"] == snapshot, f"{directory} replay failed")
    status = run(program, "status", "--ledger", directory)
    for field in ("ledger_id", "entries", "root", "checkpoint", "state_commitment", "records"):
        require(status[field] == baseline[field], f"{directory} changed {field}")


def check_recovery(candidate, baseline):
    replay(candidate, ORIGINAL, baseline)
    snapshot = shutil.copytree(ORIGINAL, Path("snapshot"))
    run(PREVIOUS / "kanhe", "ledger", "snapshot", "create", "--ledger", snapshot)
    replay(candidate, snapshot, baseline, baseline["entries"])

    log = (ORIGINAL / "statements").read_bytes()
    sync = (ORIGINAL / "statements.synced").read_bytes()
    for case, offset in (("header", 1), ("payload", 17), ("before-sync", None), ("torn-sync", None)):
        work = shutil.copytree(ORIGINAL, Path(case))
        statements = work / "statements"
        synced = work / "statements.synced"
        command = (candidate, "record", "issue", "--as", "root.key", "--ledger", work,
                   "--type", "example.org.note/1", "--field", "item=next")
        if offset:
            end = len(log) + offset
            run(*command, limit=end, expected=-signal.SIGXFSZ)
            require(statements.stat().st_size == end and synced.read_bytes() == sync,
                    f"{case} interrupted the wrong write")
        else:
            # Model a full append with none or only part of its sync record
            # durable. Use real bytes from the candidate's own successful write.
            run(*command)
            tail = synced.read_bytes()[len(sync):]
            require(len(tail) > 1 and statements.stat().st_size > len(log), "expected an append")
            synced.write_bytes(sync if case == "before-sync" else sync + tail[:-1])
        replay(candidate, work, baseline)
        require(statements.read_bytes() == log and synced.read_bytes() == sync,
                f"{case} did not recover the exact acknowledged prefix")
        run(*command)
        run(candidate, "checkpoint", "create", "--ledger", work, "--log-key", "log.key")
        audit = run(candidate, "audit", "--ledger", work)
        require(audit["ok"] and audit["records"] == 2 and audit["unchecked_entries"] == 0,
                f"{case} could not commit a new record")

    damaged = shutil.copytree(ORIGINAL, Path("damaged"))
    (damaged / "statements").write_bytes(log[:-1])
    run(candidate, "status", "--ledger", damaged, expected=2)
    require((damaged / "statements.synced").read_bytes() == sync, "silently lost a committed entry")
    print("PASS historical snapshot, two writer interruptions, two sync tails and committed damage")


def check_vault_restart(candidate, record, baseline):
    # Use real vaults on either side of the upgrade. Recreate the on-disk
    # states at the completion marker and both directory renames.
    upgraded = shutil.copytree(ORIGINAL, Path("rekeyed"))
    result = run(candidate, "vault", "rekey", "--ledger", upgraded, "--vault-kem", "ml-kem-768")
    require(result["reopened"] and result["files"] == 1, "failed to reopen the upgraded vault")
    previous = Path(result["previous_vault"]).name
    for case in ("partial", "ready", "between-renames", "published"):
        work = shutil.copytree(upgraded, Path(case))
        active = work / "vault"
        staged = work / "vault.next"
        (active / "COMPLETE").write_bytes(b"complete\n")
        if case != "published":
            active.rename(staged)
        if case in ("partial", "ready"):
            (work / previous).rename(active)
        if case == "partial":
            (staged / "COMPLETE").unlink()
            (staged / "vault.pub").unlink()
        replay(candidate, work, baseline)
        require(not staged.exists(), f"{case} left a staged vault")
        new = case in ("between-renames", "published")
        expected = "ML-KEM-768" if new else "X25519"
        require(run(candidate, "vault", "status", "--ledger", work)["algorithm"] == expected,
                f"{case} chose the wrong vault")
        copy = Path(case + ".bin")
        run(candidate, "record", "file", "get", "--ledger", work, record, "form.bin", "--out", copy,
            passphrase=os.environ["KANHE_NEW_PASSPHRASE"] if new else None)
        require(copy.read_bytes() == Path("form.bin").read_bytes(), f"{case} lost the attachment")
    print("PASS all four vault restart states recover the original attachment")


def check_backups(current, record, baseline):
    old = PREVIOUS / "kanhe-console"
    new = current / "kanhe-console"

    def check_in_memory(archive, recovery_code, directory):
        checked = run(new, "backup", "check", archive, "--recovery-code-file", recovery_code,
                      "--ledger", directory)
        require(checked["in_memory"] is True and checked["ledger_id"] == baseline["ledger_id"]
                and checked["entries"] == checked["local_entries"] == baseline["entries"]
                and checked["files"] > 0, "backup check did not match the original ledger")

    source = shutil.copytree(ORIGINAL, Path("console"))
    code = run(old, "key", "init", "--ledger", source)["recovery_code"]
    Path("old.code").write_text(code)
    for name in ("root", "log", "vault"):
        key = source / "vault/vault.key" if name == "vault" else name + ".key"
        run(old, "key", "import", name, key, "--ledger", source)
    keys = run(old, "key", "list", "--ledger", source)["keys"]
    backup = Path(run(old, "backup", "now", "--ledger", source, "--unlock-file", "old.code",
                      "--folder", "backups")["file"])
    original = backup.read_bytes()
    check_in_memory(backup, "old.code", source)
    restore = ("restore", backup, "--recovery-code-file", "old.code", "--ledger")
    run(new, *restore, "restored")
    replay(current / "kanhe", "restored", baseline)
    upgraded = run(new, *restore, "upgraded", "--post-quantum")
    require(upgraded["storage"] == "ML-KEM-768" and upgraded["records"] == 1
            and upgraded["attachments"] == 1, "incomplete storage upgrade")
    require(run(new, "key", "list", "--ledger", "upgraded")["keys"] == keys, "key identity changed")
    replay(current / "kanhe", "upgraded", baseline)
    Path("new.code").write_text(upgraded["recovery_code"])
    fresh = run(new, "backup", "now", "--ledger", "upgraded", "--unlock-file", "new.code",
                "--folder", "new-backups")["file"]
    check_in_memory(fresh, "new.code", "upgraded")
    run(new, "restore", fresh, "--ledger", "wrong", "--recovery-code-file", "old.code", expected=2)
    run(old, "restore", fresh, "--ledger", "unsupported", "--recovery-code-file", "new.code", expected=2)
    require(not Path("wrong").exists() and not Path("unsupported").exists(), "partial restore")
    run(new, "restore", fresh, "--ledger", "reopened", "--recovery-code-file", "new.code")
    replay(current / "kanhe", "reopened", baseline)

    require(backup.read_bytes() == original, "original backup changed")
    run(old, *restore, "rollback")
    replay(PREVIOUS / "kanhe", "rollback", baseline)
    run(PREVIOUS / "kanhe", "record", "file", "get", "--ledger", "rollback", record, "form.bin",
        "--out", "rollback.bin")
    require(Path("rollback.bin").read_bytes() == Path("form.bin").read_bytes(), "rollback lost data")
    print("PASS in-memory backup checks, storage upgrade, recovery codes, old reader refusal and rollback")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path, help="directory containing kanhe and kanhe-console")
    parser.add_argument("--previous-packages", type=Path, help="use local release tarballs")
    args = parser.parse_args()
    require(sys.platform == "linux" and platform.machine() == "x86_64", "requires Linux x86_64")
    current = args.candidate.resolve()
    packages = args.previous_packages.resolve() if args.previous_packages else None
    for name in SHA256:
        require(os.access(current / name, os.X_OK), f"missing candidate executable {name}")
    os.umask(0o077)
    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as work, chdir(work):
        unpack_previous(packages)
        os.environ.clear()
        os.environ.update(HOME=work, PATH=os.defpath, PYTHONPATH=str(ROOT / "verifiers/python"),
                          KANHE_PASSPHRASE=secrets.token_hex(32), KANHE_NEW_PASSPHRASE=secrets.token_hex(32))
        record, baseline = issue()
        check_evidence(current / "kanhe", record, baseline)
        check_recovery(current / "kanhe", baseline)
        check_vault_restart(current / "kanhe", record, baseline)
        check_backups(current, record, baseline)


if __name__ == "__main__":
    main()
