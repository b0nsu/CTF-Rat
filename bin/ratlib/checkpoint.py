"""Authoritative checkpoint loading and integrity validation."""
from __future__ import annotations

import json
import os
import re
import stat
from typing import Iterable

from .artifact import get, is_digest
from .schema import ValidationError, validate
from .state_v2 import Stream


_CHECKPOINT_ID = re.compile(r"checkpoint_[0-9a-f]{32}\Z")


class CheckpointError(ValueError):
    pass


def _json_object(data: bytes, label: str) -> dict:
    def object_without_duplicates(pairs):
        value={}
        for key,item in pairs:
            if key in value:
                raise ValueError("duplicate key %s" % key)
            value[key]=item
        return value
    try:
        value=json.loads(data.decode("utf-8"), object_pairs_hook=object_without_duplicates)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise CheckpointError("checkpoint %s is not valid JSON" % label) from exc
    if not isinstance(value, dict):
        raise CheckpointError("checkpoint %s must be a JSON object" % label)
    return value


def _checkpoint_path(root: str, checkpoint_id: str) -> str:
    if not isinstance(checkpoint_id, str) or not _CHECKPOINT_ID.fullmatch(checkpoint_id):
        raise CheckpointError("invalid checkpoint id")
    directory=os.path.join(os.path.abspath(root), ".rat", "checkpoints")
    # Reject a symlinked checkpoints directory: otherwise realpath() would adopt
    # the link target as the confinement boundary, so a checkpoint from outside
    # the challenge's own directory would pass the commonpath check (review
    # finding). The file itself is checked for symlinks below.
    if os.path.islink(directory):
        raise CheckpointError("checkpoint directory must not be a symlink")
    directory_real=os.path.realpath(directory)
    path=os.path.join(directory, checkpoint_id + ".json")
    try:
        info=os.lstat(path)
    except OSError as exc:
        raise CheckpointError("checkpoint not found") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise CheckpointError("checkpoint must be a regular non-symlink file")
    path_real=os.path.realpath(path)
    try:
        confined=os.path.commonpath([directory_real, path_real]) == directory_real
    except ValueError:
        confined=False
    if not confined:
        raise CheckpointError("checkpoint path escapes checkpoint directory")
    return path


def _cursor(checkpoint: dict, field: str, events: list[dict], *, allow_genesis: bool) -> None:
    value=checkpoint.get(field)
    if (not isinstance(value, dict) or set(value) != {"stream_id", "seq"}
            or not isinstance(value.get("stream_id"), str)
            or not isinstance(value.get("seq"), int) or isinstance(value.get("seq"), bool)
            or value["seq"] < 0):
        raise CheckpointError("checkpoint has an invalid %s" % field)
    if not events:
        raise CheckpointError("checkpoint has no state stream")
    if allow_genesis and value == {"stream_id": "", "seq": 0}:
        return
    if value["stream_id"] != events[0]["stream_id"]:
        raise CheckpointError("checkpoint cursor stream mismatch")
    if value["seq"] > events[-1]["seq"]:
        raise CheckpointError("checkpoint cursor exceeds current stream")


def load_checkpoint(root: str, checkpoint_id: str, *,
                    expected_run_id: str | None = None,
                    expected_phase: str | None = None,
                    expected_lineage_id: str | None = None,
                    expected_phase_attempt_id: str | None = None,
                    allowed_statuses: Iterable[str] | None = None,
                    require_current_epoch: bool = False) -> dict:
    """Load one checkpoint through the shared trust boundary.

    Read-only historical callers leave ``require_current_epoch`` false. Runtime
    callers set it and provide the current run/phase/lineage/attempt, which also
    makes pre-upgrade checkpoints without ``phase_attempt_id`` ineligible to
    start new work.
    """
    root=os.path.abspath(root)
    path=_checkpoint_path(root, checkpoint_id)
    try:
        with open(path, "rb") as source:
            checkpoint_bytes=source.read()
    except OSError as exc:
        raise CheckpointError("checkpoint is not valid JSON") from exc
    checkpoint=_json_object(checkpoint_bytes, "document")
    try:
        validate(checkpoint, "rat.checkpoint/v1")
    except (ValidationError, TypeError, ValueError) as exc:
        raise CheckpointError("invalid checkpoint schema") from exc
    if checkpoint.get("checkpoint_id") != checkpoint_id:
        raise CheckpointError("checkpoint filename and payload id differ")

    stream=Stream(root)
    try:
        events=stream.read()
    except (OSError, ValueError) as exc:
        raise CheckpointError("checkpoint state stream is invalid") from exc
    _cursor(checkpoint, "event_cursor", events,
            allow_genesis=not require_current_epoch)
    _cursor(checkpoint, "invalidation_cursor", events,
            allow_genesis=not require_current_epoch)
    recorded=[event for event in events
              if event.get("type") == "checkpoint.created"
              and event.get("payload", {}).get("checkpoint_id") == checkpoint_id]
    if len(recorded) != 1 or recorded[0].get("payload") != checkpoint:
        raise CheckpointError("checkpoint does not match its state event")
    checkpoint_event=recorded[0]
    if checkpoint_event.get("seq") != checkpoint["event_cursor"]["seq"] + 1:
        raise CheckpointError("checkpoint event is not adjacent to its snapshot cursor")
    if (checkpoint["event_cursor"]["seq"] > 0
            and checkpoint_event.get("stream_id") != checkpoint["event_cursor"]["stream_id"]):
        raise CheckpointError("checkpoint event stream does not match its snapshot cursor")
    if checkpoint_event.get("task_id") != checkpoint.get("task_id"):
        raise CheckpointError("checkpoint event task does not match its payload")
    if checkpoint["invalidation_cursor"] != checkpoint["event_cursor"]:
        raise CheckpointError("checkpoint invalidation cursor does not match its snapshot cursor")

    context=checkpoint.get("context_artifact")
    if not is_digest(context):
        raise CheckpointError("checkpoint context artifact is not a canonical digest")
    try:
        context_bytes=get(context, root=stream.root)
    except CheckpointError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise CheckpointError("checkpoint context artifact is missing or corrupt") from exc
    context_snapshot=_json_object(context_bytes, "context snapshot")

    history=events[:checkpoint["event_cursor"]["seq"]]
    try:
        expected_snapshot,view=stream._checkpoint_snapshot(history)
    except (KeyError, TypeError, ValueError) as exc:
        raise CheckpointError("checkpoint state snapshot cannot be materialized") from exc
    if checkpoint.get("active") != expected_snapshot["active"]:
        raise CheckpointError("checkpoint active snapshot does not match its state cursor")

    expected_fields={
        "verified_findings":[item for item,value in view["findings"].items()
                             if value.get("state") in ("confirmed","verified")],
        "supported_hypotheses":list(view["hypotheses"]),
        "ruled_out":list(view["ruled_out"]),
        "unresolved_unknowns":list(view["unknowns"]),
        "next_probes":view["next_probes"],
        "supersedes":next((event["payload"].get("checkpoint_id")
                           for event in reversed(history)
                           if event.get("type") == "checkpoint.created"), None),
    }
    for field,expected in expected_fields.items():
        if field in checkpoint and checkpoint[field] != expected:
            raise CheckpointError("checkpoint %s does not match its state cursor" % field)

    overflow=checkpoint.get("overflow_artifact")
    if overflow is None:
        if context_snapshot != expected_snapshot:
            raise CheckpointError("checkpoint context snapshot does not match its state cursor")
    else:
        if not is_digest(overflow):
            raise CheckpointError("checkpoint overflow artifact is not a canonical digest")
        try:
            overflow_bytes=get(overflow, root=stream.root)
        except (OSError, ValueError, RuntimeError) as exc:
            raise CheckpointError("checkpoint overflow artifact is missing or corrupt") from exc
        overflow_snapshot=_json_object(overflow_bytes, "overflow snapshot")
        if overflow_snapshot != expected_snapshot:
            raise CheckpointError("checkpoint overflow snapshot does not match its state cursor")
        compact_snapshot={**expected_snapshot,
                          "events":expected_snapshot["events"][-10:],
                          "overflow_artifact":overflow}
        if context_snapshot != compact_snapshot:
            raise CheckpointError("checkpoint context snapshot does not match its state cursor")

    if allowed_statuses is not None and checkpoint.get("status") not in set(allowed_statuses):
        raise CheckpointError("checkpoint status is not allowed")
    if require_current_epoch:
        expected=(expected_run_id, expected_phase, expected_lineage_id,
                  expected_phase_attempt_id)
        if any(not isinstance(value, str) or not value for value in expected):
            raise CheckpointError("current checkpoint epoch is unavailable")
        if checkpoint.get("run_id") != expected_run_id:
            raise CheckpointError("checkpoint run does not match current run")
        if checkpoint.get("phase") != expected_phase:
            raise CheckpointError("checkpoint phase is not active")
        if checkpoint.get("lineage_id") != expected_lineage_id:
            raise CheckpointError("checkpoint lineage is stale")
        if checkpoint.get("phase_attempt_id") != expected_phase_attempt_id:
            raise CheckpointError("checkpoint phase attempt is stale")
    return checkpoint
