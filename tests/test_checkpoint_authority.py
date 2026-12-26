import json
import os
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "bin"))

from ratlib.artifact import get, put_bytes
from ratlib.checkpoint import CheckpointError, load_checkpoint
from ratlib.orchestration import (
    DEFAULT_BUDGET, GateError, enter, finish_phase, rollback, start_task,
)
from ratlib.schema import ValidationError, validate
from ratlib.state_v2 import Stream
from tests.direct_evidence_helper import direct_evidence_envelope


def contract(phase="solve-P0", allowed=()):
    return {"schema": "rat.role-contract/v1", "role": "orchestrator",
            "phase": phase, "objective": "authority test",
            "allowed_inputs": list(allowed), "required_outputs": [],
            "forbidden_actions": [], "state_write_scope": [],
            "capabilities": {"network_write": False, "repository_write": False,
                             "evidence_promote": False},
            "budgets": dict(DEFAULT_BUDGET), "stop_conditions": ["budget"]}


def artifact(root, data=b"input"):
    return put_bytes(data, kind="task-input", media_type="application/octet-stream",
                     logical_name="input.bin", root=os.path.join(root, ".rat"))["digest"]


def object_path(root, digest):
    value=digest.removeprefix("sha256:")
    return os.path.join(root, ".rat", "objects", "sha256", value[:2], value[2:])


def rewrite_checkpoint(root, checkpoint_id, mutate):
    path=os.path.join(root, ".rat", "checkpoints", checkpoint_id + ".json")
    with open(path, encoding="utf-8") as source:
        checkpoint=json.load(source)
    mutate(checkpoint)
    with open(path, "w", encoding="utf-8") as target:
        json.dump(checkpoint, target, sort_keys=True)
    stream=Stream(root)
    events=stream.read()
    for event in events:
        if (event["type"] == "checkpoint.created"
                and event["payload"]["checkpoint_id"] == checkpoint_id):
            event["payload"]=dict(checkpoint)
    with open(stream.path, "w", encoding="utf-8") as target:
        for event in events:
            target.write(json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n")
    return checkpoint


class ArtifactInputAuthorityTests(unittest.TestCase):
    def test_non_digest_input_is_rejected_before_task_event(self):
        with tempfile.TemporaryDirectory() as root:
            checkpoint=enter(root, "solve-P0")
            before=len(Stream(root).read())
            with self.assertRaisesRegex(GateError, "canonical sha256"):
                start_task(root, contract(), checkpoint_id=checkpoint["checkpoint_id"],
                           inputs=["one"])
            self.assertEqual(len(Stream(root).read()), before)

    def test_digest_outside_contract_allowlist_is_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            checkpoint=enter(root, "solve-P0")
            allowed=artifact(root, b"allowed")
            denied=artifact(root, b"denied")
            with self.assertRaisesRegex(GateError, "outside the role allowlist"):
                start_task(root, contract(allowed=[allowed]),
                           checkpoint_id=checkpoint["checkpoint_id"], inputs=[denied])

    def test_missing_and_corrupt_artifacts_are_rejected(self):
        missing="sha256:" + "a" * 64
        with tempfile.TemporaryDirectory() as root:
            checkpoint=enter(root, "solve-P0")
            with self.assertRaisesRegex(GateError, "missing or corrupt"):
                start_task(root, contract(allowed=[missing]),
                           checkpoint_id=checkpoint["checkpoint_id"], inputs=[missing])
        with tempfile.TemporaryDirectory() as root:
            checkpoint=enter(root, "solve-P0")
            digest=artifact(root)
            with open(object_path(root, digest), "wb") as target:
                target.write(b"tampered")
            with self.assertRaisesRegex(GateError, "missing or corrupt"):
                start_task(root, contract(allowed=[digest]),
                           checkpoint_id=checkpoint["checkpoint_id"], inputs=[digest])

    def test_current_checkpoint_and_allowed_artifact_start_task(self):
        with tempfile.TemporaryDirectory() as root:
            checkpoint=enter(root, "solve-P0")
            digest=artifact(root)
            task=start_task(root, contract(allowed=[digest]),
                            checkpoint_id=checkpoint["checkpoint_id"], inputs=[digest])
            self.assertEqual(task["inputs"], [digest])
            self.assertEqual(task["phase_attempt_id"], checkpoint["phase_attempt_id"])


class CheckpointAuthorityTests(unittest.TestCase):
    def test_checkpoint_reference_schema_matches_runtime_nested_shapes(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema is not installed")
        with tempfile.TemporaryDirectory() as root:
            checkpoint=enter(root, "solve-P0")
            schema_path=os.path.abspath(os.path.join(
                os.path.dirname(__file__), "..", "schemas", "rat.checkpoint.v1.json"))
            with open(schema_path, encoding="utf-8") as source:
                reference=json.load(source)
            jsonschema.validate(checkpoint, reference)
            malformed=deepcopy(checkpoint)
            malformed["event_cursor"]={"stream_id": "s"}
            with self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate(malformed, reference)

    def test_checkpoint_schema_rejects_malformed_nested_fields(self):
        with tempfile.TemporaryDirectory() as root:
            checkpoint=enter(root, "solve-P0")
            cases=(
                ("checkpoint id", lambda value: value.update(checkpoint_id="checkpoint_bad")),
                ("event cursor", lambda value: value.update(event_cursor={"stream_id": "s"})),
                ("invalidation cursor", lambda value: value.update(invalidation_cursor=[])),
                ("active", lambda value: value.update(active=[])),
                ("budgets", lambda value: value.update(budgets=[])),
                ("verified findings", lambda value: value.update(verified_findings=[1])),
                ("next probes", lambda value: value.update(next_probes={})),
                ("supersedes", lambda value: value.update(supersedes="checkpoint_bad")),
                ("overflow artifact", lambda value: value.update(overflow_artifact="not-a-digest")),
                ("extensions", lambda value: value.update(extensions=[])),
            )
            for name, mutate in cases:
                with self.subTest(name=name):
                    candidate=deepcopy(checkpoint)
                    mutate(candidate)
                    with self.assertRaises(ValidationError):
                        validate(candidate, "rat.checkpoint/v1")

    def test_checkpoint_event_uses_full_schema_validation(self):
        with tempfile.TemporaryDirectory() as root:
            checkpoint=enter(root, "solve-P0")
            malformed=deepcopy(checkpoint)
            malformed["active"]=[]
            with self.assertRaisesRegex(ValueError, "checkpoint active"):
                Stream(root).append("checkpoint.created", malformed)

    def test_symlinked_checkpoint_directory_is_rejected(self):
        # Review finding: if .rat/checkpoints itself is a symlink, realpath() would
        # adopt the link target as the confinement boundary, so a checkpoint from
        # another location would pass the commonpath check. The directory link
        # must be rejected before confinement is computed.
        with tempfile.TemporaryDirectory() as root:
            real=os.path.join(root, "elsewhere", "checkpoints")
            os.makedirs(real)
            os.makedirs(os.path.join(root, ".rat"))
            os.symlink(real, os.path.join(root, ".rat", "checkpoints"))
            with self.assertRaisesRegex(CheckpointError, "directory must not be a symlink"):
                load_checkpoint(root, "checkpoint_" + "a" * 32)

    def test_traversal_symlink_malformed_schema_and_id_mismatch_are_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            checkpoint=enter(root, "solve-P0")
            with self.assertRaisesRegex(GateError, "invalid checkpoint id"):
                start_task(root, contract(), checkpoint_id="../escape", inputs=[])

            directory=os.path.join(root, ".rat", "checkpoints")
            symlink_id="checkpoint_" + "b" * 32
            os.symlink(checkpoint["checkpoint_id"] + ".json",
                       os.path.join(directory, symlink_id + ".json"))
            with self.assertRaisesRegex(CheckpointError, "non-symlink"):
                load_checkpoint(root, symlink_id)

            malformed_id="checkpoint_" + "c" * 32
            with open(os.path.join(directory, malformed_id + ".json"), "w",
                      encoding="utf-8") as target:
                target.write("{")
            with self.assertRaisesRegex(CheckpointError, "valid JSON"):
                load_checkpoint(root, malformed_id)

            schema_id="checkpoint_" + "d" * 32
            with open(os.path.join(directory, schema_id + ".json"), "w",
                      encoding="utf-8") as target:
                json.dump({"schema": "wrong"}, target)
            with self.assertRaisesRegex(CheckpointError, "schema"):
                load_checkpoint(root, schema_id)

            mismatch_id="checkpoint_" + "e" * 32
            with open(os.path.join(directory, checkpoint["checkpoint_id"] + ".json"),
                      encoding="utf-8") as source:
                payload=json.load(source)
            with open(os.path.join(directory, mismatch_id + ".json"), "w",
                      encoding="utf-8") as target:
                json.dump(payload, target)
            with self.assertRaisesRegex(CheckpointError, "payload id"):
                load_checkpoint(root, mismatch_id)

    def test_wrong_run_phase_lineage_and_attempt_are_rejected(self):
        cases=(
            ("run", {"run_id": "other-run"}, "run does not match"),
            ("phase", {"phase": "solve-P1"}, "phase is not active"),
            ("lineage", {"lineage_id": "lineage_other"}, "lineage is stale"),
            ("attempt", {"phase_attempt_id": "attempt_other"}, "phase attempt is stale"),
        )
        for name, override, message in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as root:
                current=enter(root, "solve-P0")
                values={"phase": "solve-P0", "lineage_id": current["lineage_id"],
                        "phase_attempt_id": current["phase_attempt_id"]}
                values.update(override)
                if "run_id" in override:
                    with open(os.path.join(root, "run.json"), "w", encoding="utf-8") as target:
                        json.dump({"run_id": override["run_id"]}, target)
                candidate=Stream(root).checkpoint(
                    phase=values["phase"], task_id="test", role="orchestrator",
                    reason=name, lineage_id=values["lineage_id"],
                    phase_attempt_id=values["phase_attempt_id"])
                if "run_id" in override:
                    os.unlink(os.path.join(root, "run.json"))
                with self.assertRaisesRegex(GateError, message):
                    start_task(root, contract(), checkpoint_id=candidate["checkpoint_id"],
                               inputs=[])

    def test_pre_rollback_checkpoint_is_stale(self):
        with tempfile.TemporaryDirectory() as root:
            stale=enter(root, "solve-P0")
            finish_phase(root, "solve-P0")
            enter(root, "solve-P1")
            stream=Stream(root)
            evidence=direct_evidence_envelope(root=stream.root, producer="gdbq",
                                              measurement=b"rollback", summary="rollback")
            stream.append("observation.recorded", {
                "observation_id": "rollback-evidence", "quality": {"level": "direct"},
                "validity": {"state": "active"}, "evidence": [evidence],
            })
            rollback(root, "solve-P0", "test rollback", ["rollback-evidence"])
            with self.assertRaisesRegex(GateError, "lineage is stale"):
                start_task(root, contract(), checkpoint_id=stale["checkpoint_id"], inputs=[])

    def test_disallowed_status_and_invalid_cursor_are_rejected(self):
        cases=(
            ("status", lambda checkpoint: checkpoint.update(status="open"),
             "status is not allowed"),
            ("stream", lambda checkpoint: checkpoint["event_cursor"].update(
                stream_id="stream_other"), "cursor stream mismatch"),
            ("sequence", lambda checkpoint: checkpoint["event_cursor"].update(
                seq=10_000), "cursor exceeds"),
            ("invalidation-sequence", lambda checkpoint: checkpoint[
                "invalidation_cursor"].update(seq=10_000), "cursor exceeds"),
        )
        for name, mutate, message in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as root:
                checkpoint=enter(root, "solve-P0")
                rewrite_checkpoint(root, checkpoint["checkpoint_id"], mutate)
                with self.assertRaisesRegex(GateError, message):
                    start_task(root, contract(), checkpoint_id=checkpoint["checkpoint_id"],
                               inputs=[])

    def test_missing_and_corrupt_context_artifacts_are_rejected(self):
        for mode in ("missing", "corrupt"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as root:
                checkpoint=enter(root, "solve-P0")
                path=object_path(root, checkpoint["context_artifact"])
                if mode == "missing":
                    os.unlink(path)
                else:
                    with open(path, "wb") as target:
                        target.write(b"tampered")
                with self.assertRaisesRegex(GateError, "missing or corrupt"):
                    start_task(root, contract(), checkpoint_id=checkpoint["checkpoint_id"],
                               inputs=[])

    def test_context_snapshot_must_match_state_at_checkpoint_cursor(self):
        with tempfile.TemporaryDirectory() as root:
            checkpoint=enter(root, "solve-P0")
            context=json.loads(get(checkpoint["context_artifact"],
                                   root=os.path.join(root, ".rat")))
            context["events"]=[]
            forged=put_bytes(
                json.dumps(context, sort_keys=True, separators=(",", ":")).encode(),
                kind="state-context", media_type="application/json",
                logical_name="forged-context.json", root=os.path.join(root, ".rat"))
            rewrite_checkpoint(
                root, checkpoint["checkpoint_id"],
                lambda payload: payload.update(context_artifact=forged["digest"]))

            with self.assertRaisesRegex(CheckpointError, "snapshot does not match"):
                load_checkpoint(root, checkpoint["checkpoint_id"])

    def test_overflow_snapshot_must_match_state_at_checkpoint_cursor(self):
        with tempfile.TemporaryDirectory() as root:
            stream=Stream(root)
            for index in range(20):
                stream.append("note.recorded", {"note_id": "n%d" % index,
                                                 "text": "x" * 200})
            checkpoint=stream.checkpoint(phase="P1", task_id="manual", role="local",
                                         reason="overflow", max_bytes=128)
            self.assertIn("overflow_artifact", checkpoint)
            self.assertEqual(load_checkpoint(root, checkpoint["checkpoint_id"]), checkpoint)

            forged_overflow=put_bytes(
                b'{"active":{},"cursor":{"seq":0,"stream_id":""},"events":[]}',
                kind="state-delta-overflow", media_type="application/json",
                logical_name="forged-overflow.json", root=os.path.join(root, ".rat"))
            context=json.loads(get(checkpoint["context_artifact"], root=stream.root))
            context["overflow_artifact"]=forged_overflow["digest"]
            forged_context=put_bytes(
                json.dumps(context, sort_keys=True, separators=(",", ":")).encode(),
                kind="state-context", media_type="application/json",
                logical_name="forged-context.json", root=stream.root)

            def replace_snapshot(payload):
                payload["overflow_artifact"]=forged_overflow["digest"]
                payload["context_artifact"]=forged_context["digest"]

            rewrite_checkpoint(root, checkpoint["checkpoint_id"], replace_snapshot)
            with self.assertRaisesRegex(CheckpointError, "overflow snapshot does not match"):
                load_checkpoint(root, checkpoint["checkpoint_id"])

    def test_historical_checkpoint_without_attempt_is_read_only(self):
        with tempfile.TemporaryDirectory() as root:
            checkpoint=enter(root, "solve-P0")
            checkpoint=rewrite_checkpoint(
                root, checkpoint["checkpoint_id"],
                lambda payload: payload.pop("phase_attempt_id"))

            self.assertEqual(load_checkpoint(root, checkpoint["checkpoint_id"]), checkpoint)
            with self.assertRaisesRegex(GateError, "phase attempt is stale"):
                start_task(root, contract(), checkpoint_id=checkpoint["checkpoint_id"],
                           inputs=[])

    def test_state_show_and_materialize_use_loader_for_genesis_checkpoint(self):
        with tempfile.TemporaryDirectory() as root:
            checkpoint=Stream(root).checkpoint(phase="P0", task_id="manual",
                                               role="local", reason="genesis")
            tool=os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "bin", "state"))
            for operation in ("show", "materialize"):
                process=subprocess.run([sys.executable, tool, "--dir", root, "checkpoint",
                                        operation, checkpoint["checkpoint_id"]],
                                       capture_output=True, text=True)
                self.assertEqual(process.returncode, 0, process.stderr)
                self.assertEqual(json.loads(process.stdout)["checkpoint_id"],
                                 checkpoint["checkpoint_id"])

            os.unlink(object_path(root, checkpoint["context_artifact"]))
            process=subprocess.run([sys.executable, tool, "--dir", root, "checkpoint",
                                    "show", checkpoint["checkpoint_id"]],
                                   capture_output=True, text=True)
            self.assertEqual(process.returncode, 2)
            self.assertIn("missing or corrupt", process.stderr)


if __name__ == "__main__":
    unittest.main()
