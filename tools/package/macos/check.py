#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""Check the macOS package and tarball on clean and upgraded runners."""

import argparse
import filecmp
import json
import os
from pathlib import Path
import plistlib
import re
import secrets
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[3]
WASM = ROOT / "build/wasm"
PREVIOUS = ROOT / "build/upgrade"
BIN = Path("/usr/local/bin")
SHARE = Path("/usr/local/share")
APP = Path("/Applications/Kanhe.app")
LAUNCHER = APP / "Contents/MacOS/Kanhe"
PROGRAMS = ("kanhe", "kanhe-console", "kanhe-index", "bo")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*args, **options):
    return subprocess.run(args, check=True, timeout=45, stdout=subprocess.PIPE,
                          stdin=subprocess.DEVNULL, **options).stdout


def check_binary(path):
    run("lipo", path, "-verify_arch", "arm64")
    libraries = run("otool", "-L", path).decode().splitlines()[1:]
    require(libraries, f"No linked libraries reported for {path}")
    for line in libraries:
        require(line.strip().startswith(("/usr/lib/", "/System/Library/")),
                f"{path} needs a non-system library: {line.strip()}")


def check_payload(work, version):
    receipt = plistlib.loads(run("pkgutil", "--pkg-info-plist", "com.cirraya.kanhe"))
    require(receipt["pkg-version"] == version, "Wrong installer receipt version")
    run("codesign", "--verify", "--strict", APP)
    info = plistlib.loads((APP / "Contents/Info.plist").read_bytes())
    require(info["CFBundleExecutable"] == LAUNCHER.name and
            info["CFBundleIdentifier"] == "com.cirraya.kanhe.desktop" and
            info["CFBundleShortVersionString"] == info["CFBundleVersion"] == version,
            "Incorrect desktop launcher metadata")
    require((APP / "Contents/Resources" / info["CFBundleIconFile"]).stat().st_size,
            "Empty desktop icon")
    check_binary(LAUNCHER)

    archive = ROOT / "build/packages" / f"kanhe-{version}-macos-arm64.tar.gz"
    unpacked = work / "unpacked"
    unpacked.mkdir()
    run("tar", "-xzf", archive, "-C", unpacked)
    files = set()
    for name in PROGRAMS:
        run("codesign", "--verify", "--strict", BIN / name)
        check_binary(BIN / name)
        for program in (BIN / name, unpacked / "usr/local/bin" / name):
            reported = json.loads(run(program, "version", "--json"))["version"]
            require(reported == version, f"{program} reported {reported}, expected {version}")
        completion = SHARE / "zsh/site-functions" / f"_{name}"
        require(completion.read_bytes() == run(BIN / name, "completion", "zsh"),
                f"Stale completion for {name}")
        files.update((BIN / name, completion))
    for notice in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
        require((SHARE / "doc/kanhe" / notice).read_bytes() == (ROOT / notice).read_bytes(),
                f"Incorrect {notice}")
    require((SHARE / "kanhe/kanhe-verify.html").read_bytes() ==
            (WASM / "kanhe-verify.html").read_bytes(), "Incorrect offline verifier")

    # Check every installed file against the archive, including the signed app.
    for directory in (SHARE / "doc/kanhe", SHARE / "kanhe", APP):
        files.update(p for p in directory.rglob("*") if p.is_file())
    archived = {Path("/") / p.relative_to(unpacked) for p in unpacked.rglob("*") if p.is_file()}
    require(files == archived, f"Different files in the tarball: {sorted(files ^ archived)}")
    for path in sorted(files):
        copy = unpacked / path.relative_to("/")
        require(filecmp.cmp(path, copy, shallow=False), f"Tarball differs at {path}")
        require(os.access(copy, os.X_OK) == os.access(path, os.X_OK),
                f"Tarball changes executable permission on {path}")
    return unpacked


def check_portable(unpacked):
    # Use only the unpacked programs. An explicit ledger must leave the
    # default desktop ledger alone, even when the path contains spaces.
    programs = unpacked / "usr/local/bin"
    console = programs / "kanhe-console"
    ledger = unpacked / "Practice ledger"
    state = ledger / "console"
    env = dict(os.environ, PATH=f"{programs}:{os.environ['PATH']}")
    run(programs / "bo", "check", ROOT / "examples/procure-to-pay/purchase.bo",
        cwd=unpacked, env=env)
    with subprocess.Popen([console, "run", "--ledger", ledger, "--no-browser", "--quiet"],
                          cwd=unpacked, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL) as process:
        try:
            deadline = time.monotonic() + 30
            while not (state / "pid").exists():
                require(process.poll() is None, "The portable console exited during setup")
                require(time.monotonic() < deadline, "The portable console did not start")
                time.sleep(0.1)
            status = json.loads(run(console, "status", "--ledger", ledger, "--json", env=env))
            require(status["running"] and status["pid"] == process.pid and not status["owner"]
                    and re.fullmatch(r"http://localhost:\d+/console/", status["url"]),
                    "Unexpected portable console status")
            require((state / "setup.html").is_file(), "Missing portable setup page")
            require(not (Path.home() / "Library/Application Support/Kanhe/ledger").exists(),
                    "The portable console created a desktop ledger")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    process.kill()
                    raise
    require(process.returncode == 0 and not (state / "pid").exists(),
            "The portable console did not shut down cleanly")


def check_desktop(home):
    # Capture the browser handoff without opening Safari or printing a setup link.
    opener = home / "open"
    opener.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$HOME/opened"\n')
    opener.chmod(0o700)
    console = BIN / "kanhe-console"
    state = home / "Library/Application Support/Kanhe/ledger/console"
    try:
        run(LAUNCHER, env=dict(os.environ, PATH=f"{home}:{os.environ['PATH']}"))
        setup = state / "setup.html"
        require(setup.is_file() and (home / "opened").read_text().strip() == str(setup),
                "The desktop launcher did not open the first-run page")
        status = json.loads(run(console, "status", "--json"))
        require(status["running"] and re.fullmatch(r"http://localhost:\d+/console/", status["url"]),
                "The installed console is not running locally")

        def get(path):
            return run("curl", "-q", "-4fsS", "--noproxy", "*", status["url"] + path)

        require(json.loads(get("api/start"))["first_run"], "Expected a new console")
        run(sys.executable, "-B", ROOT / "tools/compat/console_web.py",
            str(urlsplit(status["url"]).port), "--wasm", WASM)
    finally:
        if (state / "pid").is_file():
            run(console, "stop")


def create_ledger(work):
    os.environ.update(KANHE_LEDGER=str(work / "ledger"), KANHE_PASSPHRASE=secrets.token_hex(24))
    for key in ("root.key", "log.key"):
        run(BIN / "kanhe", "key", "generate", "--out", key, cwd=work)
    run(BIN / "kanhe", "init", "--name", "Package check", "--root-key", "root.key",
        "--log-key", "log.key", cwd=work)


def prepare_upgrade(version):
    # Keep the fixture outside the installed files and the package artifacts.
    PREVIOUS.mkdir(mode=0o700)
    cli = BIN / "kanhe"
    require(json.loads(run(cli, "version", "--json"))["version"] == version,
            "Unexpected previous version")
    create_ledger(PREVIOUS)
    (PREVIOUS / "order.txt").write_bytes(b"PO-042\n12 units\n")
    issued = json.loads(run(cli, "record", "issue", "--as", "root.key", "--type",
                            "example.org.order/1", "--field", "order=PO-042", "--attach",
                            "order.txt", "--json", cwd=PREVIOUS))
    run(cli, "checkpoint", "create", "--log-key", "log.key", cwd=PREVIOUS)
    run(cli, "export", issued["record"]["id"], "--disclose", "order", "--with-attachments",
        "--log-key", "log.key", "--out", "order.cbor", cwd=PREVIOUS)
    run(BIN / "kanhe-index", "rebuild")
    (PREVIOUS / "status.json").write_bytes(run(cli, "status", "--json"))
    print(f"Prepared a checkpoint, index and order with Kanhe {version}")


def check_upgrade():
    os.environ["KANHE_LEDGER"] = str(PREVIOUS / "ledger")
    before = json.loads((PREVIOUS / "status.json").read_bytes())
    after = json.loads(run(BIN / "kanhe", "status", "--json"))
    for field in ("ledger_id", "entries", "root", "checkpoint", "state_commitment", "records"):
        require(before[field] == after[field], f"Upgrade changed {field}")
    indexed = json.loads(run(BIN / "kanhe-index", "status", "--json"))["indexed"]
    require(after["records"] == 1 and indexed == after["entries"], "Old index does not match")
    proof = json.loads(run(BIN / "kanhe", "verify", "order.cbor", "--ledger-id", before["ledger_id"],
                           "--attachment", "order.txt=order.txt", "--json", cwd=PREVIOUS))
    require(proof["verified"] and proof["ledger"]["id_checked"] and
            proof["disclosed_fields"] == {"order": "PO-042"} and
            proof["attachments"][0]["status"] == "verified", "Previous order failed verification")
    print("Existing ledger, checkpoint, index, evidence and attachment passed after upgrade")


def main(version, mode):
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory).resolve()
        os.environ.clear()
        os.environ.update(HOME=str(work), PATH="/usr/bin:/bin:/usr/sbin:/sbin")
        if mode == "prepare":
            prepare_upgrade(version)
            return
        unpacked = check_payload(work, version)
        print(f"Both arm64 distributions match the installed Kanhe {version}")
        check_portable(unpacked)
        print("Portable compiler, separate ledger, setup and shutdown passed")
        check_desktop(work)
        print("Desktop handoff, first-run API and embedded console assets passed")

        if mode == "upgrade":
            check_upgrade()
        create_ledger(work)
        entries = json.loads(run(BIN / "kanhe", "status", "--json"))["entries"]
        run(BIN / "kanhe-index", "rebuild")
        indexed = json.loads(run(BIN / "kanhe-index", "status", "--json"))["indexed"]
        require(entries > 0 and indexed == entries, "The index does not cover the new ledger")
        run(BIN / "bo", "check", ROOT / "examples/procure-to-pay/purchase.bo")
        print("Ledger creation, indexing and purchase contract checks passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("mode", choices=("fresh", "prepare", "upgrade"))
    args = parser.parse_args()
    main(args.version, args.mode)
