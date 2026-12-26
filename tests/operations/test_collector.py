# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""The only data leaving a node should be predefined numeric observations."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "deploy/monitoring/collector"))
import collect
from node_probe import ProbeError


LEDGER = "ab" * 32
METRICS = b"""# HELP kanhe_ledger_usable private content
# TYPE kanhe_ledger_usable gauge
kanhe_ledger_usable 1
# TYPE kanhe_log_entries gauge
kanhe_log_entries 20
# TYPE kanhe_checkpoint_tree_size gauge
kanhe_checkpoint_tree_size 19
# TYPE kanhe_checkpoint_timestamp_seconds gauge
kanhe_checkpoint_timestamp_seconds 1767225600
# TYPE kanhe_unchecked_entries gauge
kanhe_unchecked_entries 1
# TYPE kanhe_statements_total counter
kanhe_statements_total{result="registered"} 4
# TYPE kanhe_http_responses_total counter
kanhe_http_responses_total{code="200"} 300
kanhe_http_responses_total{code="500"} 1
# TYPE kanhe_keeper_calls_total counter
kanhe_keeper_calls_total{kind="refused"} 0
# TYPE kanhe_timestamps_total counter
kanhe_timestamps_total{outcome="failed"} 1
# TYPE kanhe_network_cosignatures_total counter
kanhe_network_cosignatures_total{outcome="kept"} 6
# TYPE kanhe_auto_checkpoints_total counter
kanhe_auto_checkpoints_total 3
"""


def status():
    return {"ledger_id": LEDGER, "organization": "private content", "size": 20, "cluster": None,
            "role": "primary",
            "version": "0.0.7", "validation": {"state": "replayed", "validated_size": 20}}


class Metrics(unittest.TestCase):
    def test_emit_only_bounded_names_and_labels(self):
        values = collect.native_metrics(METRICS)
        public = collect.render(values)
        self.assertNotIn("private", public)
        self.assertEqual(public.count("# TYPE kanhe_http_responses_total counter"), 1)
        self.assertEqual(values['kanhe_http_responses_total{code="500"}'], 1)
        self.assertEqual(collect.native_metrics(public.encode()), values)

    def test_bad_input_never_becomes_a_sample(self):
        for old, new in [
            (b'code="200"', b'code="private"'), (b'code="500"', b'code="200"'),
            (b'code="200"', b'code="200",actor="private"'),
            (b'kind="refused"', b'kind="private"'), (b'kept"', b'other"'),
            (b"kanhe_log_entries 20", b"kanhe_log_entries 20 123"),
            (b"kanhe_log_entries 20", b"kanhe_log_entries 123"),
            (b"kanhe_log_entries 20", b"kanhe_log_entries -10"),
            (b"kanhe_ledger_usable 1", b"kanhe_ledger_usable 2"),
            (b"kanhe_ledger_usable 1", b"kanhe_ledger_usable NaN"),
            (b"kanhe_ledger_usable 1", b"kanhe_ledger_usable 0.5"),
            (b"kanhe_log_entries gauge", b"kanhe_log_entries counter"),
            (b"kanhe_log_entries gauge", b"kanhe_log_entries"),
            (b"kanhe_auto_checkpoints_total 3", b""),
            (b"kanhe_auto_checkpoints_total 3", b"kanhe_auto_checkpoints_total 3\nprivate 7"),
        ]:
            with self.subTest(new=new), self.assertRaises(ProbeError):
                collect.native_metrics(METRICS.replace(old, new))

    def test_ledger_identity_and_validation(self):
        report = status()
        key = "kanhe_validation_pending_entries"
        self.assertEqual(collect.status_metrics(report, LEDGER, None)[key], 0)
        self.assertEqual(collect.status_metrics(report, LEDGER, None)["kanhe_is_replica"], 0)
        report["role"] = "replica"
        self.assertEqual(collect.status_metrics(report, LEDGER, None)["kanhe_is_replica"], 1)
        with self.assertRaises(ProbeError):
            collect.status_metrics(report, "cd" * 32, None)
        for state in ("checking", "unchecked"):
            report["validation"] = {"state": state, "validated_size": None, "replayed_size": 18}
            self.assertEqual(collect.status_metrics(report, LEDGER, None)[key], 20)
        for state in ("verified", "failed", "unknown"):
            report["validation"] = {"state": state, "validated_size": 18}
            with self.assertRaises(ProbeError):
                collect.status_metrics(report, LEDGER, None)
        del report["validation"]
        with self.assertRaises(ProbeError):
            collect.status_metrics(report, LEDGER, None)
        report["version"] = "0.0.6"
        self.assertNotIn(key, collect.status_metrics(report, LEDGER, None))
        report["role"] = "unknown"
        with self.assertRaises(ProbeError):
            collect.status_metrics(report, LEDGER, None)

    def test_election_and_lag_are_valid_observations(self):
        report = status()
        cluster = report["cluster"] = {
            "id": 1, "term": 11, "committed": 13, "applied": 10, "leads": False, "leader": None,
            "members": [{"id": i, "api": "private address"} for i in (1, 2, 3)],
        }
        values = collect.status_metrics(report, LEDGER, 1)
        self.assertEqual(values["kanhe_cluster_leader_known"], 0)
        self.assertEqual(values["kanhe_cluster_members"], 3)
        self.assertEqual(values["kanhe_cluster_applied"], 10)
        self.assertNotIn("private", collect.render(values))
        cluster.update(leader=1, leads=True)
        self.assertEqual(collect.status_metrics(report, LEDGER, 1)["kanhe_cluster_is_leader"], 1)
        for member in (None, True, 2):
            with self.assertRaises(ProbeError):
                collect.status_metrics(report, LEDGER, member)
        for key, value in (("term", True), ("members", [{"id": 1}] * 3), ("applied", 14)):
            with self.assertRaises(ProbeError):
                collect.status_metrics(dict(report, cluster=dict(cluster, **{key: value})), LEDGER, 1)


class Publication(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        self.node = self.path / "kanhe.prom"
        self.backup = self.path / "kanhe-backup.prom"

    def run_job(self, command, expected):
        option = "--token-file" if command == "node" else "--file"
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = collect.main([command, "--ledger-id", LEDGER, "--output-dir", str(self.path),
                               option, "/private", "--json"])
        self.assertEqual(rc, expected, out.getvalue())
        self.assertIs(json.loads(out.getvalue())["ok"], rc == 0)
        self.assertNotIn("private", out.getvalue())
        self.assertEqual(err.getvalue(), "")

    @patch("collect.Node")
    def test_failed_attempt_replaces_good_data(self, node):
        node.return_value.status.return_value = status()
        node.return_value.get.return_value = METRICS
        self.run_job("node", 0)
        self.assertIn("kanhe_ledger_usable 1", self.node.read_text())
        self.assertEqual(self.node.stat().st_mode & 0o777, 0o644)
        node.return_value.get.return_value = METRICS + b"private content\n"
        self.run_job("node", 1)
        failure = self.node.read_text()
        self.assertIn("kanhe_collect_success 0", failure)
        self.assertIn("kanhe_collect_timestamp_seconds ", failure)
        self.assertNotIn("kanhe_ledger_usable", failure)
        self.assertNotIn("private", failure)
        self.assertFalse(self.backup.exists())

    @patch("collect.verify_backup")
    def test_backup_created_time_and_failure_are_independent(self, verify):
        self.node.write_text("unchanged\n")
        verify.return_value = {"created": "2026-01-01 00:00:00 UTC"}
        self.run_job("backup", 0)
        self.assertIn("kanhe_backup_verified_timestamp_seconds 1767225600", self.backup.read_text())
        verify.side_effect = ProbeError("bad backup")
        self.run_job("backup", 1)
        self.assertIn("kanhe_backup_verify_success 0", self.backup.read_text())
        self.assertNotIn("verified_timestamp", self.backup.read_text())
        self.assertEqual(self.node.read_text(), "unchanged\n")

    @patch("collect.Node")
    def test_node_failure_does_not_identify_a_ledger(self, node):
        node.return_value.health.side_effect = collect.NodeUnusable("node unusable")
        self.run_job("node", 1)
        self.assertIn("kanhe_node_unusable 1", self.node.read_text())
        self.assertNotIn("kanhe_ledger_usable", self.node.read_text())
        node.return_value.status.assert_not_called()
        node.return_value.health.side_effect = ProbeError("node unreachable")
        self.run_job("node", 1)
        self.assertNotIn("kanhe_node_unusable", self.node.read_text())

    def test_atomic_replace_and_protected_directory(self):
        self.node.symlink_to(self.backup)
        collect.publish(self.path, self.node.name, {"kanhe_collect_success": 1})
        self.assertFalse(self.backup.exists())
        self.assertFalse(self.node.is_symlink())
        with patch("collect.os.replace", side_effect=OSError()):
            with self.assertRaises(OSError):
                collect.publish(self.path, self.node.name, {"kanhe_collect_success": 0})
        self.assertIn("kanhe_collect_success 1", self.node.read_text())
        self.assertEqual(list(self.path.iterdir()), [self.node])
        self.path.chmod(0o777)
        with self.assertRaises(ProbeError):
            collect.publish(self.path, self.node.name, {})
