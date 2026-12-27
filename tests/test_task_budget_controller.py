import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "bin"))

from ratlib.artifact import get
from ratlib.orchestration import (
    DEFAULT_BUDGET, GateError, enforce_task_budget, enter, finish_task,
    invalidate, monitor_task, record_provider_failure, record_provider_usage,
    record_task_captured_bytes, record_task_tool_call, repair_task, start_task,
)
from ratlib.runner import EXIT_TIMEOUT, run
from ratlib.state_v2 import Stream
from tests.direct_evidence_helper import direct_evidence_envelope


def contract(**budget_overrides):
    budgets = dict(DEFAULT_BUDGET)
    budgets.update(budget_overrides)
    return {
        "schema": "rat.role-contract/v1", "role": "orchestrator", "phase": "solve-P0",
        "objective": "controller budget fixture", "allowed_inputs": [], "required_outputs": [],
        "forbidden_actions": [], "state_write_scope": [],
        "capabilities": {"network_write": False, "repository_write": False,
                         "evidence_promote": False, "tool_allowlist": ["rat-profile"]},
        "budgets": budgets, "stop_conditions": ["budget"],
    }


def observation(stream, oid="obs"):
    digest = direct_evidence_envelope(
        root=stream.root, producer="gdbq", measurement=("measurement:" + oid).encode(), summary=oid)
    stream.append("observation.recorded", {
        "observation_id": oid, "quality": {"level": "direct"},
        "validity": {"state": "active"}, "evidence": [digest],
    })


def valid_output(task):
    return {"schema": "rat.task-output/v1", "task_id": task["task_id"],
            "status": "completed", "outputs": {}, "evidence_ids": ["obs"]}


def terminal_events(root, task_id):
    return [event for event in Stream(root).read()
            if event["task_id"] == task_id
            and event["type"] in {"task.finished", "task.cancelled"}]


def process_is_live(pid):
    try:
        with open("/proc/%d/stat" % pid, encoding="ascii") as source:
            return source.read().split()[2] != "Z"
    except (OSError, IndexError):
        return False


class ControllerBudgetTests(unittest.TestCase):
    def start(self, root, *, child=None, provider_request_id=None, dependencies=(), **budgets):
        checkpoint = enter(root, "solve-P0")
        return start_task(root, contract(**budgets), checkpoint_id=checkpoint["checkpoint_id"],
                          inputs=[], dependencies=dependencies,
                          child_pid=child.pid if child else None,
                          provider_request_id=provider_request_id)

    def sleeping_child(self, *, ignore_term=False):
        code = ("import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(60)"
                if ignore_term else "import time; time.sleep(60)")
        child = subprocess.Popen([sys.executable, "-c", code],
                                 start_new_session=True)
        self.addCleanup(lambda: child.poll() is None and child.kill())
        if ignore_term: time.sleep(.05)
        return child

    def test_wall_deadline_is_monotonic_and_terminal_is_idempotent(self):
        with tempfile.TemporaryDirectory() as root:
            child = self.sleeping_child()
            task = self.start(root, child=child, wall_seconds=1)
            attempt = task["attempts"][-1]
            self.assertEqual(attempt["deadline_monotonic_ns"] - attempt["started_monotonic_ns"],
                             1_000_000_000)
            finished = monitor_task(root, task["task_id"], poll_seconds=.01)
            child.wait(timeout=4)
            self.assertEqual((finished["status"], finished["terminal"]["reason"]),
                             ("cancelled", "budget-exhausted:wall_seconds"))
            enforce_task_budget(root, task["task_id"])
            self.assertEqual(len(terminal_events(root, task["task_id"])), 1)

    def test_tool_call_cap_terminates_registered_process_group(self):
        with tempfile.TemporaryDirectory() as root:
            child = self.sleeping_child(); task = self.start(root, child=child, tool_calls=1)
            first = record_task_tool_call(root, task["task_id"])
            self.assertEqual(first["attempts"][-1]["tool_calls"], 1)
            with self.assertRaisesRegex(GateError, "tool_calls"):
                record_task_tool_call(root, task["task_id"])
            child.wait(timeout=4)
            self.assertEqual(len(terminal_events(root, task["task_id"])), 1)

    def test_output_cap_preserves_late_artifact_without_merge(self):
        with tempfile.TemporaryDirectory() as root:
            child = self.sleeping_child(ignore_term=True)
            task = self.start(root, child=child, inline_bytes=32)
            with self.assertRaisesRegex(GateError, "inline_bytes"):
                record_task_captured_bytes(root, task["task_id"], 33)
            late = {"late": "worker result after cancellation"}
            with self.assertRaisesRegex(GateError, "not running"):
                finish_task(root, task["task_id"], "completed", late,
                            {"inline_bytes": 0, "output_tokens": 0})
            with open(os.path.join(root, ".rat", "tasks", task["task_id"] + ".json"),
                      encoding="utf-8") as source:
                stored = json.load(source)
            self.assertNotIn("output", stored)
            self.assertIsNotNone(stored["process_cleanup"]["forced_at"])
            self.assertEqual(stored["budget_used"], {"inline_bytes": 0, "output_tokens": 0})
            events = [event for event in Stream(root).read()
                      if event["type"] == "task.late_output" and event["task_id"] == task["task_id"]]
            self.assertEqual(len(events), 1)
            self.assertEqual(json.loads(get(events[0]["payload"]["artifact"], root=Stream(root).root)), late)

    def test_worker_usage_report_cannot_override_provider_usage(self):
        with tempfile.TemporaryDirectory() as root:
            task = self.start(root, provider_request_id="req-1", output_tokens=1)
            with self.assertRaisesRegex(GateError, "output_tokens"):
                record_provider_usage(root, task["task_id"], "req-1", output_tokens=2,
                                      usage_event_id="usage-1")
            with self.assertRaises(GateError):
                finish_task(root, task["task_id"], "failed", {"reason": "late"},
                            {"output_tokens": 0})
            with open(os.path.join(root, ".rat", "tasks", task["task_id"] + ".json"),
                      encoding="utf-8") as source:
                stored = json.load(source)
            self.assertEqual(stored["attempts"][-1]["provider_usage"]["output_tokens"], 2)
            self.assertEqual(stored["attempts"][-1]["worker_budget_report"]["output_tokens"], 0)
            self.assertEqual(stored["terminal"]["reason"], "budget-exhausted:output_tokens")

    def test_large_worker_report_is_diagnostic_not_authority(self):
        with tempfile.TemporaryDirectory() as root:
            task = self.start(root, output_tokens=1)
            observation(Stream(root))
            finished = finish_task(root, task["task_id"], "completed", valid_output(task),
                                   {"output_tokens": 999999})
            self.assertEqual(finished["status"], "completed")
            usage = finished["attempts"][-1]["provider_usage"]
            self.assertTrue(usage["estimated"])
            self.assertEqual(usage["source"], "captured-bytes-estimate")

    def test_provider_failure_and_invalidation_each_emit_one_terminal_event(self):
        with tempfile.TemporaryDirectory() as root:
            child = self.sleeping_child(); task = self.start(root, child=child,
                                                             provider_request_id="req-fail")
            record_provider_failure(root, task["task_id"], "req-fail", "fixture")
            with self.assertRaisesRegex(GateError, "not running"):
                record_provider_failure(root, task["task_id"], "req-fail", "duplicate")
            child.wait(timeout=4)
            self.assertEqual(len(terminal_events(root, task["task_id"])), 1)

        with tempfile.TemporaryDirectory() as root:
            checkpoint = enter(root, "solve-P0"); stream = Stream(root); observation(stream, "dep")
            task = start_task(root, contract(), checkpoint_id=checkpoint["checkpoint_id"],
                              inputs=[], dependencies=["dep"])
            invalidate(root, ["dep"], "fixture")
            invalidate(root, ["dep"], "duplicate")
            self.assertEqual(len(terminal_events(root, task["task_id"])), 1)

    def test_schema_repair_exhaustion_emits_one_terminal_event(self):
        with tempfile.TemporaryDirectory() as root:
            task = self.start(root)
            with self.assertRaisesRegex(GateError, "one repair"):
                finish_task(root, task["task_id"], "completed", {})
            with self.assertRaisesRegex(GateError, "cancelled after repair"):
                repair_task(root, task["task_id"], {})
            with self.assertRaisesRegex(GateError, "no permitted repair"):
                repair_task(root, task["task_id"], {})
            self.assertEqual(len(terminal_events(root, task["task_id"])), 1)

    def test_orphan_descendant_is_killed_with_process_group(self):
        with tempfile.TemporaryDirectory() as root:
            pid_path = os.path.join(root, "descendant.pid")
            code = ("import subprocess,sys,time; "
                    "p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)']); "
                    "open(sys.argv[1],'w').write(str(p.pid)); time.sleep(60)")
            child = subprocess.Popen([sys.executable, "-c", code, pid_path], start_new_session=True)
            self.addCleanup(lambda: child.poll() is None and child.kill())
            for _ in range(100):
                if os.path.exists(pid_path): break
                time.sleep(.02)
            with open(pid_path, encoding="ascii") as source:
                descendant = int(source.read())
            task = self.start(root, child=child, tool_calls=1)
            record_task_tool_call(root, task["task_id"])
            with self.assertRaises(GateError): record_task_tool_call(root, task["task_id"])
            child.wait(timeout=4)
            for _ in range(100):
                if not process_is_live(descendant): break
                time.sleep(.02)
            self.assertFalse(process_is_live(descendant))

    def test_runner_terminates_output_flood_and_caps_capture(self):
        result = run([sys.executable, "-c",
                      "import os,time;os.write(1,b'x'*1048576);time.sleep(60)"],
                     timeout_seconds=5, grace_seconds=.05, max_output_bytes=1024,
                     terminate_on_output_limit=True)
        self.assertTrue(result.output_limited)
        self.assertEqual(result.exit_code, EXIT_TIMEOUT)
        self.assertLessEqual(len(result.stdout.preview) + len(result.stderr.preview), 1024)
        self.assertGreater(result.stdout.total_bytes, 1024)


if __name__ == "__main__":
    unittest.main()
