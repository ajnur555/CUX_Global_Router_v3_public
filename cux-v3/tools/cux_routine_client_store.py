"""Routine's view of an attested handoff and its separate operation journal."""
from contextlib import contextmanager
import json

import cux_artifacts_migration as migration
import cux_artifacts_project as project
import cux_handoff as handoff
from cux_routine_client_device_grants import RoutineError, _same, _uuid, _unique_fields


@contextmanager
def locked(source):
    """Use the lifecycle writer and operation locks, in that order."""
    with handoff._routine_locked(source, RoutineError):
        yield


def _pair(source):
    return handoff._routine_pair(source, RoutineError)


def journal_unit(source, operation):
    return "tasks/routine-" + _uuid(source) + "/" + _uuid(operation)


def grant_members(operation):
    operation = _uuid(operation)
    return {f"routine-{operation}-grant-{event}.json": None
            for event in ("stage", "confirmed")}


def grant_record_path(context, event):
    if event not in ("stage", "confirmed"):
        raise RoutineError("invalid device-grant proof event")
    op = _current_pair(context)
    name = f"routine-{context.receipt['operation_id']}-grant-{event}.json"
    if name not in grant_members(context.receipt["operation_id"]):
        raise RoutineError("invalid device-grant proof member")
    return op.ctx.project_root / ".cux" / journal_unit(op.source, context.receipt["operation_id"]) / name


def _grant_event_actor(ctx, source, operation, event):
    op, receipt = _pair(source)
    expected_actor = source if event == "stage" else receipt.get("successor_thread_id")
    if (op.ctx != ctx or receipt.get("operation_id") != operation or ctx.thread_id != expected_actor):
        raise RoutineError("device-grant proof writer is outside its confirmed operation role")
    return receipt


def checkpoint(source):
    op, receipt = _pair(source)
    root = op.ctx.project_root / ".cux" / journal_unit(source, receipt.get("operation_id"))
    return root, receipt, op.files["HANDOFF.md"]


def _current_pair(context):
    try:
        op, receipt = _pair(context.receipt["source_thread_id"])
    except handoff.HandoffError:
        raise RoutineError("Routine creation receipt is unavailable or invalid") from None
    if (op.ctx.thread_id != context.actor or not _same(receipt, context.receipt)
            or context.root != op.ctx.project_root / ".cux" / journal_unit(op.source, receipt["operation_id"])):
        raise RoutineError("Routine creation receipt changed")
    return op


def receipt_bytes(context):
    return _current_pair(context).files["CREATION-RECEIPT.json"]


def bind_stage(context, stage, remember):
    """Called under locked() after the caller has revalidated the source."""
    op = _current_pair(context)
    if context.role != "source" or context.actor != op.source:
        raise RoutineError("only the current source can bind a device stage")
    updated = dict(context.receipt, device_grant_rotation=stage)
    updated["routine_device_grant_receipt_revisions"] = remember(
        context.receipt, op.files["CREATION-RECEIPT.json"], stage)
    handoff._routine_update_receipt(op, updated)
    return updated


def members(operation):
    """Fixed operation composition, including the grant proof pair from first attestation."""
    return {**_base_members(operation), **grant_members(operation)}


def _base_members(operation):
    operation = _uuid(operation)
    events = ("", "-result", "-readback-pending", "-readback-confirmed", "-readback-unavailable")
    routine = [role + event for role in ("source", "successor") for event in events]
    groups = {
        "routine": [*routine, "successor-token-pin", "successor-r4"],
        "APP4": ("pregrant", "binding", "bound", "intent", "denied", "verified"),
        "roles": ("binding", "members", "verified", "source-reader", "source-author",
                  "successor-reader", "successor-author"),
    }
    return {f"{kind}-{operation}-{event}.json": None
            for kind, names in groups.items() for event in names}


def _journal(path):
    ctx = project.resolve_project_context()
    operation = path.parent.name
    source = path.parent.parent.name.removeprefix("routine-")
    unit = journal_unit(source, operation)
    names = members(operation)
    old_names = _base_members(operation)
    grants = grant_members(operation)
    if path != ctx.project_root / ".cux" / unit / path.name or path.name not in names:
        raise RoutineError("unexpected Routine journal path")
    migration._unit(ctx, unit)
    if path.name in grants:
        op, receipt = _pair(source)
        if (op.ctx != ctx or receipt.get("operation_id") != operation
                or ctx.thread_id not in (source, receipt.get("successor_thread_id"))):
            raise RoutineError("device-grant proof reader is outside its confirmed operation pair")
    marker, _ = migration._read_marker(ctx, unit)
    if (marker.get("thread_id") != source or not isinstance(marker.get("sources"), dict)
            or marker["sources"].keys() not in (names.keys(), old_names.keys())):
        raise RoutineError("Routine journal identity or composition mismatch")
    attested = set(marker["sources"])
    revision = migration.read_unit(ctx, unit, allow_new=True)
    if revision is not None and set(revision) != attested:
        raise RoutineError("Routine journal composition changed")
    if path.name in grants and attested != set(names):
        raise RoutineError("device-grant proof was not independently included in this operation composition")
    current = {name: None for name in marker["sources"]} if revision is None else revision
    return ctx, unit, revision, current


def record_bytes(path, *, missing=False):
    try:
        raw = _journal(path)[3][path.name]
        if raw is not None or missing:
            return raw
    except handoff._ROUTINE_STORAGE_ERRORS:
        pass
    raise RoutineError("Routine journal is unavailable or invalid")


def exists(path):
    return record_bytes(path, missing=True) is not None


def write_record(path, data, encoded, idempotent):
    try:
        ctx, unit, revision, current = _journal(path)
        grants = grant_members(path.parent.name)
        if path.name in grants:
            event = "stage" if path.name == f"routine-{path.parent.name}-grant-stage.json" else "confirmed"
            source = path.parent.parent.name.removeprefix("routine-")
            receipt = _grant_event_actor(ctx, source, path.parent.name, event)
        raw = current[path.name]
        if raw is not None:
            if (idempotent and len(raw) <= 16384
                    and _same(json.loads(raw, object_pairs_hook=_unique_fields), data)):
                return
            raise RoutineError("Routine record already exists; only exact-operation readback is allowed")
        if path.name in grants:
            stage_name = f"routine-{path.parent.name}-grant-stage.json"
            if (path.name == stage_name and revision is not None
                    and (receipt.get("device_grant_rotation") is not None
                         or current.get(f"routine-{path.parent.name}-grant-confirmed.json") is not None)):
                raise RoutineError("missing device-grant stage proof cannot be reconstructed")
            if path.name != stage_name and current.get(stage_name) is None:
                raise RoutineError("device-grant confirmation cannot precede its stage proof")
        if revision is not None and migration.migrate_unit(ctx, unit) != revision:
            raise RoutineError("Routine journal revision changed")
        migration.write_unit(ctx, unit, {**current, path.name: encoded}, expected=revision)
    except RoutineError:
        raise
    except (OSError, ValueError):
        raise RoutineError("Routine journal storage is unavailable or changed") from None
