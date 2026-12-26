# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""Exercise the node probe and rolling-upgrade checks without a running ledger."""

from copy import deepcopy
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

DEPLOY = Path(__file__).resolve().parents[2] / "deploy"
sys.path.insert(0, str(DEPLOY / "ansible" / "files"))
import guard
from node_probe import (Node, NodeUnusable, ProbeError, _credential_copy, created_seconds,
                        decode_json, verify_backup)

LEDGER = "ab" * 32
ROOT = "cd" * 32
TOKEN = "kht_" + "T" * 43
STAMP = "2026-01-01 00:00:00 UTC"
NOW = 1767225600


def status(member=None, voters=(1, 2, 3)):
    cluster = None
    if member is not None:
        cluster = {"id": member, "term": 7, "committed": 11, "applied": 11,
                   "leader": 1, "leads": member == 1,
                   "members": [{"id": i, "leader": i == 1, "raft": f"node{i}:7001",
                                "api": f"http://node{i}:8080"} for i in voters]}
    return {"ledger_id": LEDGER, "version": "0.0.7", "role": "primary", "receipts": True,
            "writable": True, "size": 4, "organization": "private organization",
            "validation": {"state": "replayed", "validated_size": 4}, "cluster": cluster,
            "checkpoint": {"tree_size": 4, "root": ROOT, "timestamp": NOW * 1000}}


def backup():
    return {"ok": True, "signed": True, "ledger_id": LEDGER, "entries": 4, "created": STAMP,
            "unknown_files": 0, "skipped_entries": 0, "skipped_files": 0,
            "head": {"size": 4, "root": ROOT,
                     "checkpoint": {"size": 4, "root": ROOT, "timestamp": STAMP}}}


class ProbeTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.file = Path(folder.name) / "private"
        self.file.write_text(TOKEN + "\n", encoding="ascii")
        self.file.chmod(0o400)

    def test_direct_requests_and_credential_boundaries(self):
        requests = []
        status_code = 200
        content = b"ok\n"

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append((self.path, self.headers.get("Authorization")))
                self.send_response(status_code)
                if status_code == 302:
                    self.send_header("Location", "/redirected")
                self.end_headers()
                self.wfile.write(content)

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        node = Node(f"http://127.0.0.1:{server.server_port}/", self.file)
        with patch.dict(os.environ, {"http_proxy": "http://127.0.0.1:1", "no_proxy": ""}):
            node.health()
            content = json.dumps(status()).encode()
            self.assertEqual(node.status(), status())
            self.assertEqual(node.get("/metrics"), content)
        self.assertEqual(requests, [("/healthz", None), ("/v1/status", "Bearer " + TOKEN),
                                    ("/metrics", "Bearer " + TOKEN)])
        with self.assertRaises(ProbeError):
            node.get("/admin")
        for status_code, content in ((302, b""), (401, TOKEN.encode()), (200, b"null"),
                                     (200, b"{" + TOKEN.encode()), (200, b"x" * (1024**2 + 1))):
            with self.assertRaises(ProbeError) as error:
                node.status()
            self.assertNotIn(TOKEN, str(error.exception))
        self.assertEqual(len(requests), 8)
        status_code, content = 503, b"unusable: " + TOKEN.encode()
        with self.assertRaises(NodeUnusable) as error:
            node.health()
        self.assertNotIn(TOKEN, str(error.exception))
        content = b"proxy unavailable"
        with self.assertRaises(ProbeError) as error:
            node.health()
        self.assertNotIsInstance(error.exception, NodeUnusable)

    def test_origin_and_json_restrictions(self):
        for url in ("http://localhost", "http://192.0.2.1", "http://[::]", "http://127.0.0.1:0",
                    "http://127.0.0.1:", "https://user@node", "https://node/path",
                    "https://node?token", "https://node#hash", "file:///tmp/status", "\nhttps://node"):
            with self.subTest(url=url), self.assertRaises(ProbeError):
                Node(url, self.file)
        self.assertEqual(Node("http://[::1]", self.file).port, 80)
        self.assertTrue(Node("https://node", self.file).context.check_hostname)
        with self.assertRaises(ProbeError):
            Node("http://127.0.0.1", self.file, ca_file=self.file)
        for raw in (b'{"ok":false,"ok":true}', b'{"size":NaN}', b'\xff'):
            with self.assertRaises(ProbeError):
                decode_json(raw)

    @patch("node_probe.http.client.HTTPSConnection")
    def test_https_checks_actual_peer_before_sending_credentials(self, connection):
        node = Node("https://node.example:8443", self.file)
        self.assertEqual(node.context.verify_mode, ssl.CERT_REQUIRED)
        client = connection.return_value
        client.sock.getsockname.return_value = ("192.0.2.1", 35000)
        client.sock.getpeername.return_value = ("192.0.2.2", 8443)
        with self.assertRaisesRegex(ProbeError, "on this host"):
            node.status()
        connection.assert_called_once_with("node.example", 8443, timeout=5, context=node.context)
        client.connect.assert_called_once_with()
        client.request.assert_not_called()
        client.close.assert_called_once_with()

        client.sock.getpeername.return_value = ("192.0.2.1", 8443)
        response = client.getresponse.return_value.__enter__.return_value
        response.status, response.length = 200, 0
        response.read.return_value = b"{}"
        self.assertEqual(node.status(), {})
        client.request.assert_called_once_with("GET", "/v1/status",
                                               headers={"Authorization": "Bearer " + TOKEN})
        self.assertFalse(client.auto_open)

    @patch("node_probe.os.fstatvfs")
    def test_credential_acl_is_limited_to_the_read_only_unit_copy(self, filesystem):
        path = "/run/credentials/kanhe-monitor-node.service/token"
        info = SimpleNamespace(st_uid=0, st_gid=0, st_mode=0o440)
        filesystem.return_value.f_flag = os.ST_RDONLY
        self.assertTrue(_credential_copy(3, path, info))
        for other in ("/etc/kanhe/ops.token", path.replace("node", "backup"), path + ".other"):
            self.assertFalse(_credential_copy(3, other, info))
        for field, value in (("st_uid", 1000), ("st_gid", 1000), ("st_mode", 0o444)):
            changed = SimpleNamespace(**{**vars(info), field: value})
            self.assertFalse(_credential_copy(3, path, changed))
        filesystem.return_value.f_flag = 0
        self.assertFalse(_credential_copy(3, path, info))

    def test_private_files(self):
        symlink = self.file.with_name("alias")
        symlink.symlink_to(self.file)
        fifo = self.file.with_name("pipe")
        os.mkfifo(fifo, 0o600)
        self.file.chmod(0o644)
        for path in ("relative", self.file, symlink, fifo, self.file.parent):
            with self.assertRaises(ProbeError):
                Node("http://127.0.0.1", path).status()
            with self.assertRaises(ProbeError):
                verify_backup("/usr/bin/kanhe", path, LEDGER)
        self.file.chmod(0o440)
        with self.assertRaisesRegex(ProbeError, "private regular file"):
            Node("http://127.0.0.1", self.file).status()
        with self.assertRaisesRegex(ProbeError, "private regular file"):
            verify_backup("/usr/bin/kanhe", self.file, LEDGER)
        self.file.chmod(0o600)
        self.file.write_text(TOKEN + "\r\nAnother: header")
        with self.assertRaisesRegex(ProbeError, "invalid token"):
            Node("http://127.0.0.1", self.file).status()

    @patch("node_probe.time.time", return_value=NOW + 60)
    @patch("node_probe.subprocess.run")
    def test_signed_backup_and_age(self, run, _clock):
        def verify(argv, **kwargs):
            fd, = kwargs["pass_fds"]
            self.assertEqual(argv, ["/usr/bin/kanhe", "backup", "verify", f"/proc/self/fd/{fd}", "--json"])
            self.assertEqual(os.fstat(fd).st_ino, self.file.stat().st_ino)
            self.assertTrue(kwargs["check"])
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(backup()).encode())

        run.side_effect = verify
        self.assertEqual(created_seconds(STAMP), NOW)
        self.assertEqual(verify_backup("/usr/bin/kanhe", self.file, LEDGER, 60), backup())
        self.assertEqual(verify_backup("/usr/bin/kanhe", self.file, LEDGER), backup())
        with self.assertRaises(ProbeError):
            verify_backup("/usr/bin/kanhe", self.file, LEDGER, 59)
        run.side_effect = subprocess.CalledProcessError(2, [TOKEN])
        with self.assertRaises(ProbeError) as error:
            verify_backup("/usr/bin/kanhe", self.file, LEDGER)
        self.assertNotIn(TOKEN, str(error.exception))

    @patch("node_probe.time.time", return_value=NOW)
    @patch("node_probe.subprocess.run")
    def test_incomplete_wrong_or_future_backup(self, run, _clock):
        for change in ({"ok": 1}, {"signed": False}, {"ledger_id": "ef" * 32}, {"skipped_entries": 1},
                       {"skipped_files": False}, {"unknown_files": 1}, {"entries": 3}, {"head": None},
                       {"created": "2026-01-01 00:00:01 UTC"}, {"created": "not a date"}):
            run.return_value.stdout = json.dumps({**backup(), **change})
            with self.subTest(change=change), self.assertRaises(ProbeError):
                verify_backup("/usr/bin/kanhe", self.file, LEDGER)


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.states = [guard.summarize(status(i), LEDGER, i) for i in (1, 2, 3)]

    def test_standalone_genesis_and_legacy(self):
        node = status()
        node.update(size=1, checkpoint=None, validation={"state": "verified", "validated_size": 1})
        first = guard.summarize(node, LEDGER)
        guard.check({"current": [first], "baseline": []}, version="0.0.7")
        with self.assertRaises(ProbeError):
            guard.check([first], version="0.0.6")
        with self.assertRaises(ProbeError):
            guard.summarize(node, LEDGER, backup=backup())
        del node["validation"]
        with self.assertRaises(ProbeError):
            guard.summarize(node, LEDGER)
        node["version"] = "0.0.6"
        self.assertEqual(guard.summarize(node, LEDGER)["validation"], "legacy")
        node["validation"] = None
        with self.assertRaises(ProbeError):
            guard.summarize(node, LEDGER)

    def test_status_and_validation_must_be_complete(self):
        for change in ({"role": "replica"}, {"receipts": False}, {"writable": 1}, {"checkpoint": None},
                       {"ledger_id": ROOT}, {"version": "unknown"}, {"size": True}, {"cluster": {}},
                       {"validation": {"state": "verified", "validated_size": 3}}):
            with self.subTest(change=change), self.assertRaises(ProbeError):
                guard.summarize({**status(), **change}, LEDGER)
        for state in ("checking", "failed", "unchecked", None):
            node = status()
            node["validation"]["state"] = state
            with self.assertRaises(ProbeError):
                guard.summarize(node, LEDGER)
        for field, value in (("tree_size", 3), ("root", ""), ("timestamp", None)):
            node = status()
            node["checkpoint"][field] = value
            with self.assertRaises(ProbeError):
                guard.summarize(node, LEDGER)

    def test_backup_must_cover_live_head(self):
        result = guard.summarize(status(1), LEDGER, 1, backup=backup())
        self.assertEqual(result["backup"], {"created": NOW})
        for field, value in (("size", 3), ("root", LEDGER), ("checkpoint", None)):
            saved = backup()
            saved["head"][field] = value
            with self.assertRaises(ProbeError):
                guard.summarize(status(), LEDGER, backup=saved)

    def test_identity_election_and_lag(self):
        for change in ({"id": 2}, {"leader": None}, {"leads": False}, {"term": 0},
                       {"applied": 10}, {"members": []}):
            node = status(1)
            node["cluster"].update(change)
            with self.subTest(change=change), self.assertRaises(ProbeError):
                guard.summarize(node, LEDGER, 1)
        for change in ({"id": 2}, {"leader": True}, {"raft": "node1:7001"}, {"api": ""}):
            node = status(1)
            node["cluster"]["members"][2].update(change)
            with self.assertRaises(ProbeError):
                guard.summarize(node, LEDGER, 1)
        for node, expected in ((status(), 1), (status(1), None)):
            with self.assertRaises(ProbeError):
                guard.summarize(node, LEDGER, expected)
        node = status(1)
        node["cluster"]["members"].pop()
        with self.assertRaisesRegex(ProbeError, "quorum"):
            guard.summarize(node, LEDGER, 1)

    def test_five_voters_need_every_id_even_when_a_majority_is_healthy(self):
        voters = (1, 4, 9, 13, 20)
        fleet = [guard.summarize(status(i, voters), LEDGER, i) for i in voters]
        guard.check(fleet[::-1], target=13, version="0.0.7")
        for subset in (fleet[:3], fleet[:4], fleet[:4] + [fleet[0]]):
            with self.assertRaises(ProbeError):
                guard.check(subset)
        fleet[-1]["cluster"]["applied"] -= 1
        with self.assertRaises(ProbeError):
            guard.check(fleet)

    @patch("guard.subprocess.run")
    def test_stopped_ledger_is_inspected_locally_as_the_service_account(self, run):
        run.return_value.stdout = json.dumps(status()).encode()
        guard.check_stopped_ledger(LEDGER)
        self.assertEqual(run.call_args.args[0][:5], ["/usr/sbin/runuser", "-u", "kanhe", "--",
                                                    "/usr/bin/kanhe"])
        with self.assertRaisesRegex(ProbeError, "unexpected stopped ledger"):
            guard.check_stopped_ledger(ROOT)
        run.side_effect = subprocess.TimeoutExpired("status", 120)
        with self.assertRaisesRegex(ProbeError, "cannot inspect"):
            guard.check_stopped_ledger(LEDGER)

    def test_private_metadata_stays_local(self):
        node = status(1)
        node["cluster"]["members"].reverse()
        node["checkpoint"]["extra"] = TOKEN
        result = guard.summarize(node, LEDGER, 1)
        self.assertEqual(result, self.states[0])
        for private in (TOKEN, "private organization", "node1"):
            self.assertNotIn(private, json.dumps(result))

    def test_complete_fleet_and_target_version(self):
        self.states[1].update(version="0.0.6", validation="legacy")
        guard.check(self.states, target=1, version="0.0.7")
        for target in (None, 2, 4):
            with self.assertRaises(ProbeError):
                guard.check(self.states, target=target, version="0.0.7")
        for current in ([], self.states[:2], self.states + [self.states[0]], [None]):
            with self.assertRaises(ProbeError):
                guard.check(current)
        for key, new in (("leader", 2), ("committed", 12), ("configuration", ROOT), ("term", 8)):
            current = deepcopy(self.states)
            current[0]["cluster"][key] = new
            with self.assertRaises(ProbeError):
                guard.check(current)

    def test_baseline_blocks_regression_and_divergence(self):
        def compare(change):
            current = deepcopy(self.states)
            for item in current:
                change(item)
            guard.check({"current": current[::-1], "baseline": self.states})

        compare(lambda s: s["cluster"].update(term=8, leader=2))
        for change in (lambda s: s.update(ledger_id=ROOT),
                       lambda s: s["checkpoint"].update(root=LEDGER),
                       lambda s: s["checkpoint"].update(timestamp=1),
                       lambda s: s["cluster"].update(term=6),
                       lambda s: s["cluster"].update(leader=2),
                       lambda s: s["cluster"].update(configuration=ROOT),
                       lambda s: s["cluster"].update(committed=10, applied=10)):
            with self.assertRaises(ProbeError):
                compare(change)
        for baseline in (None, self.states[1:]):
            with self.assertRaises(ProbeError):
                guard.check({"current": self.states, "baseline": baseline})

    def test_controller_json_stdin(self):
        command = [sys.executable, "-B", "-E", "-s", guard.__file__, "check", "--target", "1"]
        result = subprocess.run(command, input=json.dumps(self.states), text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"ok": True})
        result = subprocess.run(command, input=TOKEN, text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(TOKEN, result.stderr)
        self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
