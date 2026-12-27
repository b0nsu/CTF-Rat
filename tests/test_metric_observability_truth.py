import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "bin"))

from ratlib.metrics import aggregate

ROOT = os.path.join(os.path.dirname(__file__), "..")
D = "sha256:" + "a" * 64


def invocation(tool_name, invocation_id):
    return {
        "schema": "rat.tool-result/v1",
        "tool": {"name": tool_name, "version": "1", "build_digest": D},
        "run_id": invocation_id,
        "invocation_id": invocation_id,
        "status": "ok",
        "started_at": "2026-08-29T00:00:00Z",
        "finished_at": "2026-08-29T00:00:01Z",
        "duration_ms": 1,
        "inputs": [],
        "parameters": {},
        "summary": {},
        "artifacts": [],
        "findings": [],
        "diagnostics": [],
        "exit": {"code": 0, "signal": None, "timed_out": False, "cancelled": False},
        "provenance": {
            "platform": {},
            "dependency_versions": {},
            "policy_digest": D,
            "cache": {"state": "miss", "key": D},
        },
        "cache_state": "miss",
    }


class SessionMetricObservabilityTruthTests(unittest.TestCase):
    def test_decomp_invocation_is_not_promoted_to_function_count_or_ghidra_run(self):
        metrics = aggregate([
            invocation("decomp", "invoke_decomp"),
            invocation("revq", "invoke_revq"),
        ])

        self.assertEqual(metrics["decomp_invocations"], 1)
        self.assertEqual(metrics["revq_runs"], 1)
        self.assertIsNone(metrics["functions_decompiled"])
        self.assertIsNone(metrics["ghidra_runs"])

    def test_no_semantic_invocations_still_leave_stronger_work_metrics_unknown(self):
        metrics = aggregate([])
        self.assertEqual(metrics["decomp_invocations"], 0)
        self.assertIsNone(metrics["functions_decompiled"])
        self.assertIsNone(metrics["ghidra_runs"])

    def test_envelope_scoped_counts_name_their_scope_and_coverage(self):
        # F6: a 0 in tool_calls / revq_runs / decomp_invocations must not read as
        # "no call happened"; the observability block names the envelope-only
        # scope and reports coverage=none when nothing was observed.
        empty = aggregate([])["observability"]
        self.assertEqual(empty["scope"], "tool-result-envelopes-only")
        self.assertEqual(empty["coverage"], "none")
        self.assertEqual(empty["envelope_count"], 0)
        for field in ("tool_calls", "revq_runs", "decomp_invocations"):
            self.assertIn(field, empty["envelope_scoped_fields"])

        observed = aggregate([invocation("revq", "invoke_revq")])["observability"]
        self.assertEqual(observed["coverage"], "observed")
        self.assertEqual(observed["envelope_count"], 1)

    def test_cli_execve_trace_is_separate_scope_not_merged_into_envelope_counts(self):
        # F6: the process-execve-trace metrics are a different observation scope;
        # they appear under process_trace and never overwrite the envelope-scoped
        # run-wide counts.
        with tempfile.TemporaryDirectory() as d:
            kit = os.path.abspath(ROOT)
            chal = os.path.join(d, "chal")
            os.makedirs(chal)
            trace = os.path.join(d, "execve.log")
            with open(trace, "w", encoding="utf-8") as fh:
                fh.write(
                    f'100 execve("{kit}/bin/revq", ["revq", "{chal}/x"], 0x0) = 0\n'
                    f'101 execve("{kit}/bin/revq", ["revq", "{chal}/x"], 0x0) = 0\n')
            proc = subprocess.run(
                [sys.executable, os.path.join(kit, "bin", "rat-metrics"),
                 "--root", os.path.join(d, ".rat"), "--state-dir", d,
                 "--execve-trace", trace],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            m = json.loads(proc.stdout)
            # envelope scope saw nothing (no artifact store)
            self.assertEqual(m["observability"]["coverage"], "none")
            self.assertEqual(m["tool_calls"], 0)
            self.assertEqual(m["revq_runs"], 0)
            # process scope is separate and did observe the two revq execs
            self.assertEqual(m["process_trace"]["scope"], "process-execve-trace")
            self.assertEqual(m["process_trace"]["tool_calls"], 2)
            self.assertEqual(m["process_trace"]["tool_name_counts"].get("revq"), 2)


if __name__ == "__main__":
    unittest.main()
