# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya

import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from compare import compare


class ComparisonTests(unittest.TestCase):
    args = SimpleNamespace(baseline=Path("before"), candidate=Path("after"),
                           threads=2, scenario="ledger", rounds=2)

    @staticmethod
    def report(rate, threads=2):
        return json.dumps({"threads": threads, "submit throughput": rate, "checkpoint (average)": 0,
                           "open (full replay)": 5, "open (from snapshot)": 2, "peak memory": 13})

    @patch("compare.subprocess.check_output")
    def test_warmups_order_and_pairing(self, run):
        run.side_effect = [self.report(rate) for rate in [900, 999, 10, 20, 25, 100]]
        result = compare(self.args)
        self.assertEqual([c.args[0][0].name for c in run.call_args_list],
                         ["before", "after", "before", "after", "after", "before"])
        self.assertEqual(run.call_args.kwargs["env"]["KANHE_THREADS"], "2")
        self.assertNotIn("--disk", result["command"])
        self.assertEqual(len(result["pairs"]), 2)
        summary = result["summary"]
        self.assertEqual(summary["submit throughput"],
                         {"baseline": 55, "candidate": 22.5, "paired_change_pct": 12.5})
        self.assertIsNone(summary["checkpoint (average)"]["paired_change_pct"])
        self.assertNotIn("process CPU", summary)

    @patch("compare.subprocess.check_output")
    def test_project_measurements(self, run):
        run.return_value = json.dumps({
            "threads": 1, "independent validate p50": 11, "chain validate p50": 13,
            "independent parse and validate p50": 31, "chain parse and validate p50": 39,
        })
        args = SimpleNamespace(baseline=self.args.baseline, candidate=self.args.candidate,
                               threads=1, scenario="projects", rounds=2)
        result = compare(args)
        self.assertEqual(result["command"], ["projects", "--tasks", "2048", "--repeat", "20", "--json"])
        self.assertEqual(result["summary"]["chain parse and validate p50"]["baseline"], 39)
        self.assertEqual(result["summary"]["independent validate p50"]["candidate"], 11)

    @patch("compare.subprocess.check_output")
    def test_inconsistent_threads(self, run):
        run.side_effect = [self.report(1)] * 5 + [self.report(1, threads=1)]
        with self.assertRaisesRegex(ValueError, "worker budgets"):
            compare(self.args)

    @patch("compare.subprocess.check_output")
    def test_invalid_measurement(self, run):
        run.return_value = self.report(float("nan"))
        with self.assertRaisesRegex(ValueError, "measurement"):
            compare(self.args)


if __name__ == "__main__":
    unittest.main()
