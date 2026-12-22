"""Durable, local checkpoint lifecycle for explicit CUX chat succession.

This helper records handoff state only. The calling main chat must create,
archive, and navigate chats with the official app tools and feed their actual
responses back here; this module never calls a provider or app API.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import ntpath
import os
from pathlib import Path
import posixpath
import re
import sqlite3
import sys
import time
import tomllib
from urllib.parse import quote
import uuid

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)


MAX_REQUEST_BYTES = 32_000
MAX_HANDOFF_BYTES = 32_000
MAX_HANDOFF_CHARS = 8_000
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HASH = re.compile(r"^[0-9a-fA-F]{64}$")
_TRAILING_VERSION = re.compile(r"^(.*?)(?:\s+v)(\d+)\.(\d+)$", re.IGNORECASE)
_CORRELATION_SOURCE = "CUX_ROTATION_SOURCE_THREAD_ID="
_CORRELATION_OPERATION = "CUX_ROTATION_OPERATION_ID="
_CREATE_RECONCILE_DELAY_MS = 15_000
_CREATE_LOCK_TTL_SECONDS = 240
_CREATE_LOCK_FIELDS = {"source_thread_id", "operation_id", "owner_thread_id", "acquired_at", "ttl_seconds"}
_SUCCESSOR_MODELS = {"gpt-6.2-sol", "gpt-6.3-astra"}
_SECRET_MARKERS = re.compile(
    r"(?i)(?:-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|"
    r"\b(?:api[_ -]?key|access[_ -]?token|refresh[_ -]?token|token|password|passwd|secret)\s*[:=]|"
    r"\bbearer\s+[A-Za-z0-9._~+/-]{12,}|\bAKIA[0-9A-Z]{16}\b|"
    r"https?://[^/\s:@]+:[^@\s/]+@|"
    r"\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{16,}|xox[baprs]-[A-Za-z0-9-]{12,})\b)"
)

_COMMON = {"action", "source_thread_id"}
_DRAIN_FIELDS = {
    "admission_closed", "main_current_context_reviewed", "work_inventory_complete", "drain_evidence_ref", "drain_status",
    "active_dev_assignments", "open_started_work", "completed_work", "unstarted_backlog", "transferred_waits",
}
_DRAIN_GATE_FIELDS = _DRAIN_FIELDS | {
    "clean_checkpoint", "cleanup_confirmed", "active_subagents", "pending_operations",
}
_SUCCESSOR_ACCESS_PREFLIGHT_FIELDS = {
    "project_id", "canonical_direction", "access_mode", "access_evidence_ref",
    "continuation_evidence_ref",
}
_PREPARE_FIELDS = _COMMON | {
    "successor_thinking",
    "project_id", "source_title", "goal", "status", "active_dev_assignments",
    "evidence_hashes", "next_action", "user_constraints", "non_goals",
    "exact_checkout", "changed_files", "dirty_state", "clean_checkpoint",
    "cleanup_confirmed", "active_subagents", "pending_operations",
    *_DRAIN_FIELDS,
    "project_connection", "canonical_direction", "project_readback_confirmed", "project_readback_ref",
}
_OPTIONAL_FIELDS = {"transferred_waits", "successor_access_preflight", "successor_thinking"}
_OPTIONAL_TRANSITION_FIELDS = {
    "successor_profile": {"successor_thinking"},
    "accept_ownership": {"operation_id"},
    "mark_pending_creation": {"native_identity", "successor_profile", "native_list"},
    "mark_creation_unknown": {"operation_id"},
    "record_creation_error": {"completion_kind"},
    "record_created": {"operation_id", "reconciliation_ref"},
    "reconcile_creation": {"cwd_migration", "archived_project_proof"},
    "record_post_dedup": {"archived_project_proof"},
}
_EXTERNAL_WAIT_TARGETS = {"another chat", "server", "provider", "human"}
_BIND_FIELDS = _COMMON | {"successor_thread_id", "project_id", "operation_id", "handoff_sha256", "native_list"}
_BEGIN = {"mark_pending_creation", "bind_existing_successor"}
_TRANSITIONS = {
    "bind_existing_successor": _BIND_FIELDS | _DRAIN_GATE_FIELDS | {"native_identity", "native_thread", "successor_access_preflight"},
    "confirm_existing_successor": _BIND_FIELDS,
    "correct_prepared_project": _COMMON | {"operation_id", "handoff_sha256", "project_correction"},
    "successor_profile": _COMMON | {"successor_thinking"},
    "refresh_checkpoint": _PREPARE_FIELDS,
    "mark_pending_creation": _COMMON | _DRAIN_GATE_FIELDS | {"successor_access_preflight", "native_identity", "successor_profile", "native_list"},
    "release_ownership": _COMMON | _DRAIN_GATE_FIELDS | {"checkpoint_sha256", "successor_thread_id", "project_id"},
    "accept_ownership": _COMMON | {"successor_thread_id", "project_id", "release_id", "handoff_sha256", "operation_id"},
    "mark_creation_unknown": _COMMON | {"operation_id"},
    "record_creation_error": _COMMON | {"operation_id", "error_ref", "error_reason", "completion_kind"},
    "record_no_creation": _COMMON | {"no_successor_confirmed", "reconciliation_ref"},
    "reconcile_creation": _COMMON | {"native_list", "cwd_migration", "archived_project_proof"},
    "record_post_dedup": _COMMON | {"native_list", "archived_orphans", "archived_project_proof"},
    "mark_project_connected": _COMMON | {"successor_thread_id", "project_id", "canonical_direction", "project_readback_confirmed", "tool_ref"},
    "record_created": _COMMON | {"successor_thread_id", "successor_id_kind", "project_id", "tool_ref", "operation_id", "reconciliation_ref"},
    "record_archived": _COMMON | {"archived_thread_id", "tool_ref", "release_id"},
    "record_navigated": _COMMON | {"navigated_thread_id", "tool_ref"},
    "bootstrap_status": _COMMON | {"successor_thread_id", "project_id", "operation_id", "handoff_sha256"},
    "status": _COMMON,
}


class HandoffError(ValueError):
    """Invalid input or an unsafe lifecycle transition."""


def _uuid(value: object, field: str) -> str:
    if not isinstance(value, str) or not _UUID.fullmatch(value):
        raise HandoffError(f"{field} must be a UUID")
    return str(uuid.UUID(value))


def _current_thread_id() -> str:
    value = os.environ.get("CODEX_THREAD_ID")
    if not value:
        raise HandoffError("actual CODEX_THREAD_ID is unavailable; lifecycle ownership transition is blocked")
    return _uuid(value, "CODEX_THREAD_ID")


def _text(value: object, field: str, limit: int, *, optional: bool = False) -> str:
    if optional and (value is None or (isinstance(value, str) and not value.strip())):
        return ""
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise HandoffError(f"{field} must be non-empty text of at most {limit} characters")
    if _SECRET_MARKERS.search(value):
        raise HandoffError(f"{field} appears to contain a credential; remove it")
    return value.strip()


def next_successor_title(source_title: str) -> str:
    """Advance one trailing vX.Y, or append v1.1 when no version is present."""
    title = _text(source_title, "source_title", 200)
    match = _TRAILING_VERSION.fullmatch(title)
    if not match:
        return f"{title} v1.1"
    prefix, major, minor = match.groups()
    return f"{prefix.rstrip()} v{int(major)}.{int(minor) + 1}"


_STALE_VERSION_RIGHTS_CLAUSE = re.compile(
    r"(?i)^(?:сохран\w*\s+(?:все\s+)?прав\w*\s+v(\d+)\.(\d+)|прав\w*\s+v(\d+)\.(\d+)\s+сохран\w*)[\s.!]*$"
)


def _filter_stale_version_constraints(lines: list[str], source_title: str) -> list[str]:
    match = _TRAILING_VERSION.fullmatch(source_title.strip())
    if not match:
        return lines
    source_ver = (int(match.group(2)), int(match.group(3)))
    filtered: list[str] = []
    for line in lines:
        m = _STALE_VERSION_RIGHTS_CLAUSE.fullmatch(line.strip())
        if m:
            maj = int(m.group(1) or m.group(3))
            min_ = int(m.group(2) or m.group(4))
            if (maj, min_) < source_ver:
                continue
        filtered.append(line)
    return filtered


def _lines(value: object, field: str, *, hashes: bool = False) -> list[str]:
    if not isinstance(value, list) or len(value) > 40:
        raise HandoffError(f"{field} must be a list of at most 40 items")
    result = []
    for item in value:
        line = _text(item, field, 500)
        if hashes and not _HASH.fullmatch(line):
            raise HandoffError(f"{field} entries must be SHA-256 hex digests")
        result.append(line.lower() if hashes else line)
    return result


def _transferred_waits(value: object) -> list[dict[str, str]]:
    if not isinstance(value, list) or len(value) > 40:
        raise HandoffError("transferred_waits must be a list of at most 40 entries")
    result = []
    seen_items = set()
    expected_fields = {"item", "waiting_on", "evidence_ref", "next_step"}
    for index, raw in enumerate(value):
        if not isinstance(raw, dict) or set(raw) != expected_fields:
            raise HandoffError(
                f"transferred_waits entry {index + 1} must contain exactly item, waiting_on, evidence_ref, and next_step"
            )
        item = _text(raw["item"], f"transferred_waits[{index}].item", 500)
        if item in seen_items:
            raise HandoffError("transferred_waits contains a duplicate item")
        seen_items.add(item)
        waiting_on = _text(raw["waiting_on"], f"transferred_waits[{index}].waiting_on", 64).casefold()
        if waiting_on not in _EXTERNAL_WAIT_TARGETS:
            raise HandoffError("transferred_waits waiting_on must be another chat, server, provider, or human")
        result.append({
            "item": item,
            "waiting_on": waiting_on,
            "evidence_ref": _text(raw["evidence_ref"], f"transferred_waits[{index}].evidence_ref", 512),
            "next_step": _text(raw["next_step"], f"transferred_waits[{index}].next_step", 500),
        })
    return result


def _successor_access_preflight(value: object, *, project_id: str, canonical_direction: str) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != _SUCCESSOR_ACCESS_PREFLIGHT_FIELDS:
        raise HandoffError(
            "successor_access_preflight must contain exactly project_id, canonical_direction, "
            "access_mode, access_evidence_ref, and continuation_evidence_ref"
        )
    supplied_project = _text(value["project_id"], "successor_access_preflight.project_id", 256)
    supplied_direction = _text(value["canonical_direction"], "successor_access_preflight.canonical_direction", 500)
    access_mode = _text(value["access_mode"], "successor_access_preflight.access_mode", 64)
    if access_mode not in {"existing_credential", "authorized_binder"}:
        raise HandoffError("successor_access_preflight.access_mode must be existing_credential or authorized_binder")
    access_evidence_ref = _text(value["access_evidence_ref"], "successor_access_preflight.access_evidence_ref", 512)
    continuation_evidence_ref = _text(value["continuation_evidence_ref"], "successor_access_preflight.continuation_evidence_ref", 512)
    if supplied_project != project_id:
        raise HandoffError("successor_access_preflight project_id does not match the checkpoint project")
    if supplied_direction != canonical_direction:
        raise HandoffError("successor_access_preflight canonical_direction does not match the checkpoint direction")
    return {
        "project_id": supplied_project,
        "canonical_direction": supplied_direction,
        "access_mode": access_mode,
        "access_evidence_ref": access_evidence_ref,
        "continuation_evidence_ref": continuation_evidence_ref,
    }


def _validate_wait_classifications(data: dict) -> None:
    wait_items = {wait["item"] for wait in data.get("transferred_waits", [])}
    for field in ("active_dev_assignments", "open_started_work", "completed_work", "unstarted_backlog"):
        if wait_items.intersection(data.get(field, [])):
            raise HandoffError(f"transferred_waits item has a conflicting {field} classification")


def _refresh_drain(data: dict, previous_drain: dict) -> None:
    previous_completed = _lines(previous_drain.get("completed_work"), "previous completed_work")
    supplied_completed = list(data["completed_work"])
    current_evidence_ref = data["drain_evidence_ref"]
    previous_evidence_ref = _text(previous_drain.get("drain_evidence_ref"), "previous drain_evidence_ref", 512)
    previous_open = _lines(previous_drain.get("open_started_work"), "previous open_started_work")
    previous_active = _lines(previous_drain.get("active_dev_assignments"), "previous active_dev_assignments")
    previous_waits = _transferred_waits(previous_drain.get("transferred_waits", []))
    supplied_waits = data["transferred_waits"]
    previous_by_item = {wait["item"]: wait for wait in previous_waits}
    supplied_by_item = {wait["item"]: wait for wait in supplied_waits}

    previous_inventory = {
        "active_dev_assignments": previous_active,
        "open_started_work": previous_open,
        "completed_work": previous_completed,
        "unstarted_backlog": _lines(previous_drain.get("unstarted_backlog"), "previous unstarted_backlog"),
        "transferred_waits": previous_waits,
    }
    _validate_wait_classifications(previous_inventory)

    previous_backlog = previous_inventory["unstarted_backlog"]
    for item in supplied_by_item:
        prior_classes = [
            field for field, items in (
                ("open_started_work", previous_open),
                ("active_dev_assignments", previous_active),
                ("completed_work", previous_completed),
                ("unstarted_backlog", previous_backlog),
                ("transferred_waits", list(previous_by_item)),
            )
            if item in items
        ]
        if len(prior_classes) > 1:
            raise HandoffError("refresh transferred_waits item has conflicting prior classifications")
        if not prior_classes or prior_classes[0] not in ("open_started_work", "active_dev_assignments", "transferred_waits"):
            raise HandoffError("refresh transferred_waits item must exactly match prior open work, a DEV assignment, or a transferred wait")

    current_wait_classifications = {
        "transferred_waits": set(supplied_by_item),
        "active_dev_assignments": set(data["active_dev_assignments"]),
        "open_started_work": set(data["open_started_work"]),
        "completed_work": set(supplied_completed),
        "unstarted_backlog": set(data["unstarted_backlog"]),
    }
    for item in previous_by_item:
        classifications = [field for field, items in current_wait_classifications.items() if item in items]
        if len(classifications) > 1:
            raise HandoffError("prior transferred wait has conflicting classifications")

    prior_work_transferred = set(supplied_by_item).intersection(previous_open + previous_active)
    prior_work_completed = set(supplied_completed).intersection(previous_open + previous_active)
    prior_waits_completed = set(supplied_completed).intersection(previous_by_item)
    prior_waits_returned = set(data["open_started_work"] + data["active_dev_assignments"]).intersection(previous_by_item)
    reattested_waits = {
        item for item, wait in supplied_by_item.items()
        if item in previous_by_item and wait != previous_by_item[item]
    }
    if prior_work_transferred or prior_work_completed or prior_waits_completed or prior_waits_returned or reattested_waits:
        if current_evidence_ref == previous_evidence_ref:
            raise HandoffError("transferring or resolving prior work requires a fresh drain_evidence_ref")
    for item in reattested_waits:
        if supplied_by_item[item]["evidence_ref"] == previous_by_item[item]["evidence_ref"]:
            raise HandoffError("updating a transferred wait requires a fresh evidence_ref")

    resolved_items = set(supplied_completed)
    transferred_items = set(supplied_by_item)
    data["open_started_work"] = _lines(
        list(dict.fromkeys(
            [item for item in previous_open if item not in resolved_items and item not in transferred_items]
            + data["open_started_work"]
        )),
        "open_started_work",
    )
    data["active_dev_assignments"] = _lines(
        list(dict.fromkeys(
            [item for item in previous_active if item not in resolved_items and item not in transferred_items]
            + data["active_dev_assignments"]
        )),
        "active_dev_assignments",
    )
    data["completed_work"] = _lines(list(dict.fromkeys(previous_completed + supplied_completed)), "completed_work")

    carried_waits = [
        wait for wait in previous_waits
        if wait["item"] not in resolved_items
        and wait["item"] not in supplied_by_item
        and wait["item"] not in prior_waits_returned
    ]
    data["transferred_waits"] = _transferred_waits(supplied_waits + carried_waits)

    classified = set(
        data["completed_work"] + data["open_started_work"] + data["active_dev_assignments"]
        + [wait["item"] for wait in data["transferred_waits"]]
    )
    carried_backlog = [item for item in previous_backlog if item not in classified]
    data["unstarted_backlog"] = _lines(
        list(dict.fromkeys(carried_backlog + data["unstarted_backlog"])),
        "unstarted_backlog",
    )
    _validate_wait_classifications(data)


def _drain_snapshot(data: dict) -> dict:
    snapshot = {key: data[key] for key in sorted(_DRAIN_FIELDS - {"transferred_waits"})}
    # Omitting the empty optional field keeps pre-v3.3 request and receipt shapes valid.
    if data.get("transferred_waits"):
        snapshot["transferred_waits"] = data["transferred_waits"]
    return snapshot


def _require_drained(data: dict, context: str) -> None:
    if data.get("admission_closed") is not True:
        raise HandoffError(f"cannot {context}: admission_closed must be true")
    if data.get("main_current_context_reviewed") is not True:
        raise HandoffError(f"cannot {context}: main_current_context_reviewed must be true")
    try:
        _text(data.get("drain_evidence_ref"), "drain_evidence_ref", 512)
    except HandoffError as exc:
        raise HandoffError(f"cannot {context}: drain_evidence_ref must reference current completion evidence") from exc
    if data.get("work_inventory_complete") is not True:
        raise HandoffError(f"cannot {context}: work_inventory_complete must be true; unknown is not zero")
    if data.get("drain_status") != "complete":
        raise HandoffError(f"cannot {context}: drain_status must be complete")
    if data.get("open_started_work") != []:
        raise HandoffError(f"cannot {context}: open_started_work must be empty")
    if data.get("active_dev_assignments") != []:
        raise HandoffError(f"cannot {context}: active_dev_assignments must be empty")
    if data.get("clean_checkpoint") is not True:
        raise HandoffError(f"cannot {context}: clean_checkpoint must be true")
    if data.get("cleanup_confirmed") is not True:
        raise HandoffError(f"cannot {context}: cleanup_confirmed must be true")
    if type(data.get("active_subagents")) is not int or data["active_subagents"] != 0:
        raise HandoffError(f"cannot {context}: active_subagents must be 0")
    if data.get("pending_operations") != []:
        raise HandoffError(f"cannot {context}: pending_operations must be empty")

def _successor_binding_valid(receipt: dict) -> bool:
    attempts = receipt.get("creation_attempts")
    if "existing_successor_binding" in receipt:
        import cux_existing_successor as existing
        return existing.confirmed(receipt)
    if not isinstance(attempts, list) or not attempts or not isinstance(attempts[-1], dict):
        return True  # Legacy receipts have no durable successor binding.
    attempt = attempts[-1]
    return "successor_thread_id" not in attempt or attempt["successor_thread_id"] == receipt.get("successor_thread_id")

def _ownership_released(receipt: dict) -> bool:
    release = receipt.get("ownership_release")
    snapshot = receipt.get("drain_snapshot")
    if isinstance(snapshot, dict):
        try:
            _validate_wait_classifications({
                **snapshot,
                "transferred_waits": _transferred_waits(snapshot.get("transferred_waits", [])),
            })
        except HandoffError:
            return False
    return bool(
        _successor_binding_valid(receipt)
        and receipt.get("state") in {"created", "archived", "navigated"}
        and receipt.get("schema_version") == 2
        and isinstance(release, dict)
        and isinstance(release.get("release_id"), str)
        and _UUID.fullmatch(release["release_id"])
        and release.get("source_thread_id") == receipt.get("source_thread_id")
        and release.get("project_id") == receipt.get("project_id")
        and release.get("checkpoint_sha256") == receipt.get("handoff_sha256")
        and release.get("successor_thread_id") == receipt.get("successor_thread_id")
        and isinstance(snapshot, dict)
        and release.get("drain_snapshot") == snapshot
        and snapshot.get("admission_closed") is True
        and snapshot.get("main_current_context_reviewed") is True
        and isinstance(snapshot.get("drain_evidence_ref"), str)
        and bool(snapshot.get("drain_evidence_ref", "").strip())
        and snapshot.get("work_inventory_complete") is True
        and snapshot.get("drain_status") == "complete"
        and snapshot.get("active_dev_assignments") == []
        and snapshot.get("open_started_work") == []
        and release.get("clean_checkpoint") is True
        and release.get("cleanup_confirmed") is True
        and release.get("active_subagents") == 0
        and release.get("pending_operations") == []
        and release.get("source_may_continue_work") is False
        and (
            receipt.get("project_connection") != "connected"
            or receipt.get("succession_readback_confirmed") is True
        )
        and (
            int(receipt.get("creation_attempt", 0)) < 2
            or _post_dedup_valid(receipt)
        )
    )

def _archive_ready(receipt: dict) -> bool:
    return _ownership_released(receipt)

def _successor_accepted(receipt: dict) -> bool:
    acceptance = receipt.get("successor_acceptance")
    release = receipt.get("ownership_release")
    return bool(
        _ownership_released(receipt)
        and isinstance(acceptance, dict)
        and isinstance(release, dict)
        and acceptance.get("successor_thread_id") == receipt.get("successor_thread_id")
        and acceptance.get("project_id") == receipt.get("project_id")
        and acceptance.get("release_id") == release.get("release_id")
        and acceptance.get("handoff_sha256") == receipt.get("handoff_sha256")
        and acceptance.get("handoff_hash_validated") is True
    )


def _epoch_ms(value: object, field: str) -> int:
    if type(value) is not int or value <= 0:
        raise HandoffError(f"{field} must be positive Unix milliseconds")
    return value


def _native_identity(value: object, project_id: str) -> dict:
    if not isinstance(value, dict) or set(value) != {"host_id", "project_id", "cwd"}:
        raise HandoffError("native_identity must contain host_id, project_id, and cwd from source readback")
    normalized = {
        "host_id": _text(value["host_id"], "native_identity.host_id", 256),
        "project_id": _text(value["project_id"], "native_identity.project_id", 256),
        "cwd": _text(value["cwd"], "native_identity.cwd", 1024),
    }
    if normalized["project_id"] != project_id:
        raise HandoffError("native_identity project_id does not match the prepared project")
    return normalized


def _project_correction(value: object, receipt: dict) -> dict:
    """Validate caller-supplied native and owner readbacks, never infer authority.

    Main/owner must verify the authenticity and completeness of the referenced
    native responses and prior/current author/reader scopes before calling.
    """
    def fields(item, names, label):
        if not isinstance(item, dict) or set(item) != set(names.split()):
            raise HandoffError(f"{label} requires the exact evidence fields")
        return item

    def fresh(item, label):
        observed = _epoch_ms(item["observed_at_epoch_ms"], label + ".observed_at_epoch_ms")
        now = time.time_ns() // 1_000_000
        if not 0 <= now - observed <= _CREATE_LOCK_TTL_SECONDS * 1000:
            raise HandoffError(f"{label} evidence is stale or in the future")

    def path_key(path):
        if ntpath.splitdrive(path)[0] and ntpath.isabs(path):
            return ("windows", ntpath.normcase(ntpath.normpath(path)))
        if posixpath.isabs(path):
            return ("posix", posixpath.normpath(path))
        raise HandoffError("project correction cwd must be absolute")

    def scopes(items):
        if not isinstance(items, list) or len(items) > 100:
            raise HandoffError("owner readback requires bounded author/reader scopes")
        result = set()
        for item in items:
            fields(item, "role principal scope", "owner scope")
            role = item["role"]
            if role not in ("author", "reader"):
                raise HandoffError("owner scope role must be author or reader")
            entry = (role, _text(item["principal"], "principal", 256), _text(item["scope"], "scope", 512))
            if entry in result:
                raise HandoffError("duplicate owner scope")
            result.add(entry)
        return result

    proof = fields(value, "old_project_id current_project_id source_readback native_projects owner_readback", "project_correction")
    old = _text(proof["old_project_id"], "old_project_id", 256)
    current = _text(proof["current_project_id"], "current_project_id", 256)
    if current != proof["current_project_id"] or any(c in current for c in "\r\n"):
        raise HandoffError("current project ID must be a single canonical line")
    if old != receipt.get("project_id") or current == old:
        raise HandoffError("project correction must replace the exact obsolete project ID")
    source = fields(proof["source_readback"], "thread_id host_id project_id cwd observed_at_epoch_ms tool_ref", "source_readback")
    identity = _native_identity({k: source[k] for k in ("host_id", "project_id", "cwd")}, current)
    if _uuid(source["thread_id"], "source_readback.thread_id") != receipt["source_thread_id"]:
        raise HandoffError("source readback does not match the runtime source")
    if "read_thread" not in _text(source["tool_ref"], "source_readback.tool_ref", 512).lower():
        raise HandoffError("source readback requires native read_thread evidence")
    fresh(source, "source_readback")
    cwd = path_key(identity["cwd"])
    projects = fields(proof["native_projects"], "host_id observed_at_epoch_ms tool_ref complete projects", "native_projects")
    if (projects["host_id"] != identity["host_id"] or projects["complete"] is not True
            or "list_projects" not in _text(projects["tool_ref"], "native_projects.tool_ref", 512).lower()):
        raise HandoffError("complete same-host native list_projects evidence is required")
    fresh(projects, "native_projects")
    rows = projects["projects"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= 1000:
        raise HandoffError("native_projects requires a complete bounded project list")
    ids, matches = set(), []
    for row in rows:
        fields(row, "project_id cwd", "native project")
        project = _text(row["project_id"], "native project ID", 256)
        if project in ids:
            raise HandoffError("duplicate native project ID")
        ids.add(project)
        if path_key(_text(row["cwd"], "native project cwd", 1024)) == cwd:
            matches.append(project)
    if old in ids or matches != [current]:
        raise HandoffError("obsolete ID or ambiguous same-cwd native projects")
    owner = fields(proof["owner_readback"], (
        "previous_identity current_identity source_thread_id operation_id handoff_sha256 project_connection canonical_direction "
        "previous_project_readback_ref project_readback_ref observed_at_epoch_ms tool_ref complete "
        "previous_scopes current_scopes"
    ), "owner_readback")
    previous = _native_identity(owner["previous_identity"], old)
    if _native_identity(owner["current_identity"], current) != identity:
        raise HandoffError("owner readback does not match the current source identity")
    if previous["host_id"] != identity["host_id"] or path_key(previous["cwd"]) != cwd:
        raise HandoffError("owner readback must confirm the same prior host and cwd")
    if (owner["complete"] is not True
            or _uuid(owner["source_thread_id"], "owner source") != receipt["source_thread_id"]
            or _uuid(owner["operation_id"], "owner operation") != receipt["operation_id"]
            or owner["handoff_sha256"] != receipt["handoff_sha256"]
            or owner["project_connection"] != receipt["project_connection"]
            or owner["canonical_direction"] != (receipt.get("canonical_direction") or "")
            or owner["previous_project_readback_ref"] != (receipt.get("project_readback_ref") or "")):
        raise HandoffError("owner readback does not match the prior operation and project bindings")
    _text(owner["tool_ref"], "owner_readback.tool_ref", 512)
    fresh(owner, "owner_readback")
    new_ref = _text(owner["project_readback_ref"], "project_readback_ref", 512, optional=True)
    if new_ref != owner["project_readback_ref"] or any(c in new_ref for c in "\r\n"):
        raise HandoffError("project readback reference must be a single canonical line")
    previous_scopes = scopes(owner["previous_scopes"])
    current_scopes = scopes(owner["current_scopes"])
    if receipt["project_connection"] == "connected":
        if receipt.get("project_readback_confirmed") is not True:
            raise HandoffError("connected correction requires a confirmed prior project readback")
        _text(receipt.get("project_readback_ref"), "previous project_readback_ref", 512)
        if not new_ref or new_ref == owner["previous_project_readback_ref"]:
            raise HandoffError("connected correction requires a current project readback")
        if not previous_scopes:
            raise HandoffError("connected correction requires prior author/reader scopes")
    elif new_ref or previous_scopes or current_scopes:
        raise HandoffError("not_connected correction cannot claim connected readback or scopes")
    if previous_scopes != current_scopes:
        raise HandoffError("project correction cannot change author/reader scopes")
    return proof


def _cwd_migration(value: object) -> dict:
    fields = {
        "source_cwd", "successor_cwd", "host_id", "project_id", "operation_id",
        "successor_thread_id", "project_list_tool_ref",
    }
    if not isinstance(value, dict) or set(value) != fields:
        raise HandoffError("cwd_migration must contain the exact source, successor, project, operation, candidate, and list_projects fields")
    normalized = {
        "source_cwd": _text(value["source_cwd"], "cwd_migration.source_cwd", 1024),
        "successor_cwd": _text(value["successor_cwd"], "cwd_migration.successor_cwd", 1024),
        "host_id": _text(value["host_id"], "cwd_migration.host_id", 256),
        "project_id": _text(value["project_id"], "cwd_migration.project_id", 256),
        "operation_id": _uuid(value["operation_id"], "cwd_migration.operation_id"),
        "successor_thread_id": _uuid(value["successor_thread_id"], "cwd_migration.successor_thread_id"),
        "project_list_tool_ref": _text(value["project_list_tool_ref"], "cwd_migration.project_list_tool_ref", 512),
    }
    if "list_projects" not in normalized["project_list_tool_ref"].lower():
        raise HandoffError("cwd_migration project reference must identify a native list_projects readback")
    return normalized


def _validate_cwd_migration(value: dict, *, source_id: str, project_id: str,
                            identity: dict, attempt: dict) -> dict:
    migration = _cwd_migration(value)
    if attempt.get("creation_attempt") != 2:
        raise HandoffError("cwd_migration is accepted only for an existing second-attempt candidate")
    if migration["source_cwd"] != identity.get("cwd"):
        raise HandoffError("cwd_migration source_cwd does not exactly match the confirmed source identity")
    if migration["host_id"] != identity.get("host_id"):
        raise HandoffError("cwd_migration host does not match the confirmed source identity")
    source_drive, _ = ntpath.splitdrive(migration["source_cwd"])
    successor_drive, _ = ntpath.splitdrive(migration["successor_cwd"])
    if (migration["host_id"] != "local"
            or not ntpath.isabs(migration["source_cwd"])
            or not ntpath.isabs(migration["successor_cwd"])
            or source_drive.upper() not in {"D:", "E:"}
            or successor_drive.upper() != "F:"
            or ntpath.normcase(ntpath.normpath(migration["successor_cwd"]))
            == ntpath.normcase(ntpath.normpath(migration["source_cwd"]))):
        raise HandoffError("cwd_migration is limited to distinct local Windows absolute D:/E: to F: project paths")
    if migration["project_id"] != project_id or migration["project_id"] != identity.get("project_id"):
        raise HandoffError("cwd_migration project does not match the checkpoint project")
    if migration["operation_id"] != attempt.get("operation_id"):
        raise HandoffError("cwd_migration operation does not match the active second attempt")
    if migration["successor_thread_id"] == source_id:
        raise HandoffError("cwd_migration candidate must be a distinct thread")
    return migration


def _merge_local_creation_evidence(scans: list[dict], *, guardian_scan: dict) -> dict:
    candidates: dict[str, str] = {}
    superseded_candidates: dict[str, str] = {}
    foreign_source_ids: set[str] = set()
    confirmed_worker_ids: set[str] = set()
    ambiguous_ids: set[str] = set()
    source_refs = []
    guardian_decision_complete = True
    for scan in scans:
        for item in scan["candidates"]:
            thread_id = item["thread_id"]
            operation_id = item["operation_id"]
            previous = candidates.get(thread_id)
            if previous is not None and previous != operation_id:
                ambiguous_ids.add(thread_id)
            else:
                candidates[thread_id] = operation_id
        for item in scan.get("superseded_candidates", []):
            thread_id = item["thread_id"]
            operation_id = item["operation_id"]
            previous = superseded_candidates.get(thread_id)
            if previous is not None and previous != operation_id:
                ambiguous_ids.add(thread_id)
            else:
                superseded_candidates[thread_id] = operation_id
        foreign_source_ids.update(scan.get("foreign_source_thread_ids", []))
        confirmed_worker_ids.update(scan.get("confirmed_worker_ids", []))
        ambiguous_ids.update(scan["ambiguous_thread_ids"])
        source_refs.extend(scan["source_refs"])
        guardian_decision_complete = (
            guardian_decision_complete and scan.get("guardian_decision_complete", True) is True
        )
    ambiguous_ids.update(set(candidates) & set(superseded_candidates))
    ambiguous_ids.update(set(candidates) & foreign_source_ids)
    ambiguous_ids.update(set(superseded_candidates) & foreign_source_ids)
    for thread_id in ambiguous_ids:
        candidates.pop(thread_id, None)
        superseded_candidates.pop(thread_id, None)
        foreign_source_ids.discard(thread_id)
    return {
        "complete": all(scan["complete"] is True for scan in scans),
        "observed_at_epoch_ms": max(scan["observed_at_epoch_ms"] for scan in scans),
        "candidates": [
            {"thread_id": thread_id, "operation_id": operation_id}
            for thread_id, operation_id in sorted(candidates.items())
        ],
        "ambiguous_thread_ids": sorted(ambiguous_ids),
        "foreign_source_thread_ids": sorted(foreign_source_ids),
        "confirmed_worker_ids": sorted(confirmed_worker_ids),
        "guardian_decision_complete": guardian_decision_complete,
        "superseded_candidates": [
            {"thread_id": thread_id, "operation_id": operation_id}
            for thread_id, operation_id in sorted(superseded_candidates.items())
        ],
        "guardian_allowed_attempts": guardian_scan.get("guardian_allowed_attempts", []),
        "source_refs": list(dict.fromkeys(source_refs)),
    }

def _normalized_native_list(value: object) -> dict:
    fields = {"observed_at_epoch_ms", "complete", "tool_ref", "threads"}
    if not isinstance(value, dict) or set(value) not in (fields, fields | {"active_complete", "archived_complete"}):
        raise HandoffError("native_list must contain observed_at_epoch_ms, complete, tool_ref, and threads")
    if not isinstance(value["complete"], bool):
        raise HandoffError("native_list.complete must be boolean")
    observed_at = _epoch_ms(value["observed_at_epoch_ms"], "native_list.observed_at_epoch_ms")
    tool_ref = _text(value["tool_ref"], "native_list.tool_ref", 512)
    rows = value["threads"]
    if not isinstance(rows, list) or len(rows) > 500:
        raise HandoffError("native_list.threads must be a complete list of at most 500 normalized rows")
    normalized = []
    seen = set()
    row_fields = {"thread_id", "host_id", "project_id", "title", "created_at_epoch_ms", "archived"}
    for row in rows:
        if not isinstance(row, dict) or set(row) != row_fields:
            raise HandoffError("native_list thread rows must contain the exact normalized identity fields")
        thread_id = _uuid(row["thread_id"], "native_list.thread_id")
        if thread_id in seen:
            raise HandoffError("native_list contains a duplicate thread_id")
        seen.add(thread_id)
        if not isinstance(row["archived"], bool):
            raise HandoffError("native_list.archived must be boolean")
        project_id = row["project_id"]
        if project_id is not None:
            project_id = _text(project_id, "native_list.project_id", 256)
        title = row["title"]
        if title is not None:
            title = _text(title, "native_list.title", 200)
        normalized.append({
            "thread_id": thread_id,
            "host_id": _text(row["host_id"], "native_list.host_id", 256),
            "project_id": project_id,
            "title": title,
            "created_at_epoch_ms": _epoch_ms(row["created_at_epoch_ms"], "native_list.created_at_epoch_ms"),
            "archived": row["archived"],
        })
    return {
        "observed_at_epoch_ms": observed_at,
        "complete": value["complete"],
        "active_complete": value.get("active_complete") is True,
        "archived_complete": value.get("archived_complete") is True,
        "tool_ref": tool_ref,
        "threads": normalized,
    }


def _normalized_archived_project_proof(value: object) -> dict:
    fields = {"read_thread", "list_projects"}
    if not isinstance(value, dict) or set(value) != fields:
        raise HandoffError("archived_project_proof must contain read_thread and list_projects")
    thread = value["read_thread"]
    thread_fields = {
        "thread_id", "host_id", "project_id", "title", "cwd", "observed_at_epoch_ms", "tool_ref",
    }
    if not isinstance(thread, dict) or set(thread) != thread_fields:
        raise HandoffError("archived_project_proof.read_thread has invalid fields")
    if thread["project_id"] is not None:
        raise HandoffError("archived_project_proof requires native project_id=null")
    thread_ref = _text(thread["tool_ref"], "archived_project_proof.read_thread.tool_ref", 512)
    if "read_thread" not in thread_ref.lower():
        raise HandoffError("archived_project_proof readback reference must identify read_thread")
    normalized_thread = {
        "thread_id": _uuid(thread["thread_id"], "archived_project_proof.read_thread.thread_id"),
        "host_id": _text(thread["host_id"], "archived_project_proof.read_thread.host_id", 256),
        "project_id": None,
        "title": None if thread["title"] is None else _text(
            thread["title"], "archived_project_proof.read_thread.title", 200,
        ),
        "cwd": _text(thread["cwd"], "archived_project_proof.read_thread.cwd", 1024),
        "observed_at_epoch_ms": _epoch_ms(
            thread["observed_at_epoch_ms"], "archived_project_proof.read_thread.observed_at_epoch_ms",
        ),
        "tool_ref": thread_ref,
    }
    projects = value["list_projects"]
    project_fields = {"host_id", "complete", "observed_at_epoch_ms", "tool_ref", "projects"}
    if not isinstance(projects, dict) or set(projects) != project_fields:
        raise HandoffError("archived_project_proof.list_projects has invalid fields")
    if projects["complete"] is not True:
        raise HandoffError("archived_project_proof requires a complete native list_projects readback")
    projects_ref = _text(projects["tool_ref"], "archived_project_proof.list_projects.tool_ref", 512)
    if "list_projects" not in projects_ref.lower():
        raise HandoffError("archived_project_proof reference must identify list_projects")
    rows = projects["projects"]
    if not isinstance(rows, list) or not rows or len(rows) > 500:
        raise HandoffError("archived_project_proof.list_projects.projects must be a non-empty full list")
    normalized_projects = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"project_id", "cwd"}:
            raise HandoffError("archived_project_proof project rows require project_id and cwd")
        normalized_projects.append({
            "project_id": _text(row["project_id"], "archived_project_proof.project_id", 256),
            "cwd": _text(row["cwd"], "archived_project_proof.cwd", 1024),
        })
    return {
        "read_thread": normalized_thread,
        "list_projects": {
            "host_id": _text(projects["host_id"], "archived_project_proof.list_projects.host_id", 256),
            "complete": True,
            "observed_at_epoch_ms": _epoch_ms(
                projects["observed_at_epoch_ms"], "archived_project_proof.list_projects.observed_at_epoch_ms",
            ),
            "tool_ref": projects_ref,
            "projects": normalized_projects,
        },
    }


def _correlation_identity(text: object) -> tuple[str | None, str | None] | None:
    if not isinstance(text, str):
        return None
    lines = {line.strip() for line in text.splitlines()}
    source_lines = [line[len(_CORRELATION_SOURCE):] for line in lines if line.startswith(_CORRELATION_SOURCE)]
    operation_lines = [line[len(_CORRELATION_OPERATION):] for line in lines
                       if line.startswith(_CORRELATION_OPERATION)]
    if not source_lines and not operation_lines:
        return None
    source_value = None
    operation_value = None
    if len(source_lines) == 1:
        try:
            source_value = _uuid(source_lines[0], "local start-message source_thread_id")
        except HandoffError:
            pass
    if len(operation_lines) == 1:
        try:
            operation_value = _uuid(operation_lines[0], "local start-message operation_id")
        except HandoffError:
            pass
    return source_value, operation_value


def _marker_operation(text: object, source_id: str, operation_id: str) -> str | None:
    correlation = _correlation_identity(text)
    if correlation != (source_id, operation_id):
        return None
    return operation_id


def _local_marker_classification(texts: tuple[object, ...], source_id: str,
                                 operation_ids: list[str],
                                 superseded_operation_ids: list[str]) -> tuple[str, str | None]:
    evidence = set()
    for text in texts:
        correlation = _correlation_identity(text)
        if correlation is None:
            if isinstance(text, str) and any(
                line.strip().startswith((_CORRELATION_SOURCE, _CORRELATION_OPERATION))
                for line in text.splitlines()
            ):
                evidence.add(("ambiguous", None))
            continue
        candidate_source, candidate_operation = correlation
        if candidate_source is None:
            evidence.add(("ambiguous", candidate_operation))
        elif candidate_source != source_id:
            evidence.add(("foreign_source", candidate_source))
        elif candidate_operation in operation_ids:
            evidence.add(("active_operation", candidate_operation))
        elif candidate_operation in superseded_operation_ids:
            evidence.add(("superseded_operation", candidate_operation))
        else:
            evidence.add(("ambiguous", candidate_operation))
    if not evidence:
        return "no_marker", None
    if len(evidence) == 1:
        category, value = next(iter(evidence))
        if category != "ambiguous":
            return category, value
    return "ambiguous", None


def _record_create_thread_prompt(record: object) -> str | None:
    if not isinstance(record, dict) or record.get("type") != "response_item":
        return None
    payload = record.get("payload")
    if (
        not isinstance(payload, dict)
        or payload.get("type") != "function_call_output"
        or payload.get("name") != "create_thread"
        or payload.get("namespace") != "codex_app"
    ):
        return None
    output = payload.get("output")
    return output if isinstance(output, str) else None


def _confirmed_rollout_path(root: Path, rollout_path: object, thread_id: str, *, archived: bool) -> Path | None:
    """Accept only an exact thread rollout path in the registered sessions tree."""
    if not _UUID.fullmatch(thread_id) or not isinstance(rollout_path, str) or not rollout_path:
        return None
    candidate = Path(rollout_path)
    if not candidate.is_absolute():
        return None
    try:
        resolved_root = root.resolve(strict=True)
        resolved_path = candidate.resolve(strict=True)
        relative = resolved_path.relative_to(resolved_root)
    except (OSError, ValueError):
        return None
    parts = relative.parts
    expected_tree = "archived_sessions" if archived else "sessions"
    expected_depth = 2 if archived else 5
    if len(parts) != expected_depth or parts[0] != expected_tree:
        return None
    filename = parts[-1]
    suffix = f"-{thread_id}.jsonl"
    if not filename.startswith("rollout-") or not filename.endswith(suffix):
        return None
    try:
        from datetime import datetime
        datetime.strptime(filename[len("rollout-"):-len(suffix)], "%Y-%m-%dT%H-%M-%S")
    except ValueError:
        return None
    if not archived:
        year, month, day = parts[1:4]
        try:
            from datetime import date
            date(int(year), int(month), int(day))
        except ValueError:
            return None
        if (year, month, day) != tuple(filename[len("rollout-"):len("rollout-") + 10].split("-")):
            return None
    return resolved_path


def _read_rollout_identity(path: Path, expected_thread_id: str) -> tuple[dict | None, str | None]:
    """Read only the session header and first create_thread output for an exact rollout."""
    meta = None
    create_output = None
    with path.open("r", encoding="utf-8") as stream:
        for line in stream:
            record = json.loads(line)
            if isinstance(record, dict) and record.get("type") == "session_meta":
                payload = record.get("payload")
                if isinstance(payload, dict) and meta is None:
                    meta = payload
                    if meta.get("id") != expected_thread_id:
                        return None, None
            if create_output is None:
                create_output = _record_create_thread_prompt(record)
            if meta is not None and create_output is not None:
                break
    return meta, create_output


def _guardian_create_thread_request(record: object, *, source_id: str,
                                    operation_ids: list[str], project_id: str) -> str | None:
    if not isinstance(record, dict) or record.get("type") != "response_item":
        return None
    payload = record.get("payload")
    if not isinstance(payload, dict) or payload.get("type") != "message" or payload.get("role") != "user":
        return None
    content = payload.get("content")
    if not isinstance(content, list):
        return None
    match = None
    for block in content:
        if not isinstance(block, dict) or not isinstance(block.get("text"), str):
            continue
        try:
            request = json.loads(block["text"])
        except json.JSONDecodeError:
            continue
        if not isinstance(request, dict) or set(request) != {"server", "tool", "tool_name", "arguments"}:
            continue
        if (request.get("server") != "codex_app" or request.get("tool") != "mcp_tool_call"
                or request.get("tool_name") != "create_thread"):
            continue
        arguments = request.get("arguments")
        if not isinstance(arguments, dict):
            continue
        target = arguments.get("target")
        prompt = arguments.get("prompt")
        if not isinstance(target, dict) or target.get("projectId") != project_id or not isinstance(prompt, str):
            continue
        for operation_id in operation_ids:
            if _marker_operation(prompt, source_id, operation_id):
                match = operation_id
                break
    return match


def _guardian_outcome(record: object) -> str | None:
    if not isinstance(record, dict) or record.get("type") != "response_item":
        return None
    payload = record.get("payload")
    if (not isinstance(payload, dict) or payload.get("type") != "message"
            or payload.get("role") != "assistant" or payload.get("phase") != "final_answer"):
        return None
    content = payload.get("content")
    if not isinstance(content, list):
        return None
    for block in content:
        if not isinstance(block, dict) or not isinstance(block.get("text"), str):
            continue
        try:
            result = json.loads(block["text"])
        except json.JSONDecodeError:
            continue
        if isinstance(result, dict) and isinstance(result.get("outcome"), str):
            return result["outcome"]
    return None


def _scan_guardian_rollout(path: Path, *, source_id: str, operation_ids: list[str],
                           identity: dict, started_at_epoch_ms: int) -> dict:
    result = {"relevant": False, "complete": True, "allowed_attempts": []}
    try:
        with path.open("r", encoding="utf-8") as stream:
            first = json.loads(next(stream))
            meta = first.get("payload") if isinstance(first, dict) and first.get("type") == "session_meta" else None
            if not isinstance(meta, dict):
                return result
            source = meta.get("source")
            subagent = source.get("subagent") if isinstance(source, dict) else None
            cwd = meta.get("cwd")
            if (meta.get("thread_source") != "guardian_review"
                    or meta.get("parent_thread_id") != source_id
                    or not isinstance(subagent, dict) or subagent.get("other") != "guardian"
                    or not isinstance(cwd, str)
                    or not _same_windows_path(cwd, identity["cwd"])):
                return result
            result["relevant"] = True
            guardian_id = meta.get("id")
            if not isinstance(guardian_id, str) or guardian_id == source_id:
                result["complete"] = False
                return result
            pending = None
            for line in stream:
                try:
                    record = json.loads(line)
                except (UnicodeError, json.JSONDecodeError):
                    result["complete"] = False
                    continue
                if not isinstance(record, dict) or record.get("type") != "response_item":
                    continue
                payload = record.get("payload")
                if not isinstance(payload, dict) or payload.get("type") != "message":
                    continue
                if payload.get("role") == "user":
                    operation_id = _guardian_create_thread_request(
                        record, source_id=source_id, operation_ids=operation_ids,
                        project_id=identity["project_id"],
                    )
                    request_at = _timestamp_ms(record.get("timestamp"))
                    pending = ((operation_id, request_at) if operation_id is not None else None)
                    if operation_id is not None and (request_at is None or request_at < started_at_epoch_ms):
                        result["complete"] = False
                        pending = None
                elif payload.get("role") == "assistant" and pending is not None:
                    allowed_at = _timestamp_ms(record.get("timestamp"))
                    if (payload.get("phase") == "final_answer"
                            and _guardian_outcome(record) == "allow"):
                        operation_id, request_at = pending
                        if allowed_at is None or request_at is None or allowed_at < request_at:
                            result["complete"] = False
                        else:
                            result["allowed_attempts"].append({
                                "guardian_thread_id": guardian_id,
                                "source_thread_id": source_id,
                                "operation_id": operation_id,
                                "project_id": identity["project_id"],
                                "request_at_epoch_ms": request_at,
                                "allowed_at_epoch_ms": allowed_at,
                            })
                    else:
                        result["complete"] = False
                    pending = None
            if pending is not None:
                result["complete"] = False
    except StopIteration:
        return result
    except (OSError, UnicodeError, json.JSONDecodeError):
        if result["relevant"]:
            result["complete"] = False
    return result

def _sqlite_internal_service_kind(source: object, thread_source: object) -> str | None:
    """Classify only the exact internal SQLite source variants."""
    if isinstance(thread_source, str) and thread_source == "guardian_review":
        return "guardian_review"
    if isinstance(thread_source, str) and thread_source == "subagent":
        if isinstance(source, str):
            try:
                source = json.loads(source)
            except json.JSONDecodeError:
                source = None
        if (isinstance(source, dict) and set(source) == {"subagent"}
                and isinstance(source["subagent"], dict)
                and set(source["subagent"]) == {"other"}
                and source["subagent"].get("other") == "guardian"):
            return "guardian_review"
        return "subagent"
    if thread_source is not None:
        return None
    if isinstance(source, str):
        try:
            source = json.loads(source)
        except json.JSONDecodeError:
            return None
    if not isinstance(source, dict) or set(source) != {"subagent"}:
        return None
    subagent = source["subagent"]
    if not isinstance(subagent, dict):
        return None
    if set(subagent) == {"other"} and subagent.get("other") == "guardian":
        return "guardian_review"
    if set(subagent) != {"thread_spawn"}:
        return None
    spawn = subagent.get("thread_spawn")
    if (not isinstance(spawn, dict)
            or not isinstance(spawn.get("parent_thread_id"), str)
            or not _UUID.fullmatch(spawn["parent_thread_id"])
            or type(spawn.get("depth")) is not int or spawn["depth"] <= 0
            or not isinstance(spawn.get("agent_path"), str)
            or not spawn["agent_path"].startswith("/root/")
            or len(spawn["agent_path"]) == len("/root/")):
        return None
    return "subagent"

def _timestamp_ms(value: object) -> int | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        number = int(value)
        return number if number > 10_000_000_000 else number * 1000
    if isinstance(value, str):
        try:
            from datetime import datetime
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                return None
            return int(parsed.timestamp() * 1000)
        except (ValueError, OverflowError):
            return None
    return None


def _same_windows_path(left: str, right: str) -> bool:
    """Compare Windows paths, aliasing only the standard extended drive prefix."""
    def normalized(value: str) -> tuple[str, str]:
        candidate = value
        extended_drive = (len(candidate) >= 7 and candidate.startswith("\\\\?\\")
                          and candidate[4] in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                          and candidate[5] == ":" and candidate[6] == "\\")
        if extended_drive:
            components = candidate[4:].replace("/", "\\").split("\\")
            if any(component in {".", ".."} for component in components):
                # Extended paths do not receive Win32 dot-segment normalization.
                return "extended-literal", ntpath.normcase(candidate)
            candidate = candidate[4:]
        drive, tail = ntpath.splitdrive(candidate)
        if re.fullmatch(r"[A-Za-z]:", drive) and tail.startswith(("\\", "/")):
            return "windows", ntpath.normcase(ntpath.normpath(candidate))
        return "other", os.path.normcase(os.path.normpath(value))

    return normalized(left) == normalized(right)


def _codex_data_root() -> Path:
    configured = os.environ.get("CODEX_HOME")
    return Path(configured).expanduser() if configured else Path.home() / ".codex"


def _source_runtime_profile(source_id: str) -> tuple[object, object] | None:
    """Read the latest turn context only from an identity-confirmed source rollout."""
    if not _UUID.fullmatch(source_id):
        return None
    root = _codex_data_root()
    try:
        candidates = list(root.glob(f"sessions/*/*/*/rollout-*-{source_id}.jsonl"))
        candidates.extend(root.glob(f"archived_sessions/rollout-*-{source_id}.jsonl"))
        profiles = []
        for candidate in candidates:
            path = _confirmed_rollout_path(
                root, str(candidate.absolute()), source_id,
                archived=candidate.parent.name == "archived_sessions",
            )
            if path is None:
                continue
            with path.open("r", encoding="utf-8") as stream:
                header = json.loads(stream.readline())
                if (not isinstance(header, dict) or header.get("type") != "session_meta"
                        or not isinstance(header.get("payload"), dict)
                        or header["payload"].get("id") != source_id):
                    continue
                latest = None
                for line in stream:
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        if not line.endswith("\n"):
                            break
                        return None
                    if isinstance(record, dict) and record.get("type") == "turn_context":
                        latest = record
                if latest is None:
                    continue
                if not isinstance(latest.get("payload"), dict):
                    return None
                payload = latest["payload"]
                profiles.append(((payload.get("model"), payload.get("effort", payload.get("reasoning_effort"))),
                                 _timestamp_ms(latest.get("timestamp"))))
        if not profiles:
            return None
        latest_profiles = [profile for profile, _ in profiles]
        if all(timestamp is not None for _, timestamp in profiles):
            newest = max(timestamp for _, timestamp in profiles)
            latest_profiles = [profile for profile, timestamp in profiles if timestamp == newest]
        model, effort = latest_profiles[0]
        if any(candidate_model != model for candidate_model, _ in latest_profiles):
            return None
        if any(candidate_effort != effort for _, candidate_effort in latest_profiles):
            effort = None
        return model, effort
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None


def _successor_profile(source_id: str, thinking: object = None, *, hint: bool = False) -> dict:
    """Inherit the source runtime profile, falling back to root config if unavailable."""
    if thinking is not None and thinking not in ("xhigh", "max"):
        raise HandoffError("successor_thinking must be xhigh or max")
    runtime = _source_runtime_profile(source_id)
    if runtime and isinstance(runtime[0], str) and runtime[0] in _SUCCESSOR_MODELS:
        model, effort = runtime
        if effort in ("xhigh", "max"):
            if not hint and thinking is not None and thinking != effort:
                raise HandoffError("successor_thinking conflicts with the confirmed source effort")
            return {"successor_model": model, "successor_thinking": effort}
        return {"successor_model": model, "successor_thinking": thinking or "xhigh"}
    try:
        with (_codex_data_root() / "config.toml").open(encoding="utf-8-sig") as stream:
            settings = tomllib.loads(stream.read())
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise HandoffError("cannot read root model settings from config.toml") from exc
    model = settings.get("model")
    if not isinstance(model, str) or model not in _SUCCESSOR_MODELS:
        raise HandoffError("config.toml must select gpt-6.2-sol or gpt-6.3-astra")
    return {"successor_model": model, "successor_thinking": thinking or (
        "max" if settings.get("model_reasoning_effort") == "max" else "xhigh"
    )}

def _scan_local_creation_evidence(
    *, source_id: str, operation_ids: list[str], identity: dict, successor_title: str,
    started_at_epoch_ms: int, superseded_operation_ids: list[str] | None = None,
    migration_target_cwd: str | None = None, read_guardian_decisions: bool = True,
    verified_ui_rollout: Path | None = None,
) -> dict:
    """Read only the local metadata needed to correlate fresh successor sessions."""
    root = _codex_data_root()
    db_path = root / "state_5.sqlite"
    sessions_root = root / "sessions"
    index_path = root / "session_index.jsonl"
    candidates: dict[str, str] = {}
    ambiguous_ids: set[str] = set()
    foreign_source_ids: set[str] = set()
    superseded_candidates: dict[str, str] = {}
    marker_evidence: dict[str, set[tuple[str, str | None]]] = {}
    index_ambiguous_ids: set[str] = set()
    unclassified_db_ids: set[str] = set()
    unmarked_db_ids: set[str] = set()
    explicit_target_cwd_ids: set[str] = set()
    exact_identity_cwd_ids: set[str] = set()
    database_identity: dict[str, set[tuple[str | None, str | None]]] = {}
    rollout_identity: dict[str, set[tuple[str | None, str | None]]] = {}
    internal_service_kinds: dict[str, str] = {}
    superseded_operation_ids = superseded_operation_ids or []
    guardian_allowed_attempts = []
    guardian_decision_complete = True
    source_refs = []
    complete = True

    def record_runtime_identity(records: dict[str, set[tuple[str | None, str | None]]],
                                thread_id: str, cwd: object, project_id: object) -> None:
        cwd_value = cwd if isinstance(cwd, str) and cwd else None
        project_value = project_id if isinstance(project_id, str) and project_id else None
        records.setdefault(thread_id, set()).add((cwd_value, project_value))

    if not db_path.is_file():
        complete = False
    else:
        try:
            db_uri = "file:" + quote(db_path.resolve().as_posix(), safe="/:") + "?mode=ro"
            connection = sqlite3.connect(db_uri, uri=True)
            try:
                columns = {row[1] for row in connection.execute("PRAGMA table_info(threads)")}
                required = {
                    "id", "created_at", "created_at_ms", "cwd", "title", "archived",
                    "project_id", "first_user_message", "preview", "rollout_path",
                }
                if not required.issubset(columns):
                    complete = False
                else:
                    has_source = "source" in columns
                    has_thread_source = "thread_source" in columns
                    if has_source or has_thread_source:
                        source_columns = ["id"]
                        if has_source:
                            source_columns.append("source")
                        if has_thread_source:
                            source_columns.append("thread_source")
                        for source_row in connection.execute(
                                "SELECT " + ", ".join(source_columns) + " FROM threads"):
                            source_index = 1 if has_source else None
                            thread_source_index = 2 if has_source else 1
                            thread_id = source_row[0] if isinstance(source_row[0], str) else ""
                            kind = _sqlite_internal_service_kind(
                                source_row[source_index] if source_index is not None else None,
                                source_row[thread_source_index] if has_thread_source else None,
                            )
                            if kind is None:
                                continue
                            if not thread_id or thread_id.casefold() == source_id.casefold():
                                continue
                            internal_service_kinds[thread_id.casefold()] = kind

                    select_columns = (
                        "SELECT id, created_at, created_at_ms, cwd, title, archived, project_id, "
                        "first_user_message, preview, rollout_path"
                    )
                    source_index = None
                    if has_source:
                        source_index = 10
                        select_columns += ", source"
                    thread_source_index = None
                    if has_thread_source:
                        thread_source_index = len(select_columns.split(", ")) - 1
                        select_columns += ", thread_source"
                    rows = connection.execute(
                        select_columns + " FROM threads "
                        "WHERE (created_at_ms >= ? OR (created_at_ms IS NULL AND created_at * 1000 >= ?))",
                        (started_at_epoch_ms, started_at_epoch_ms),
                    )
                    for row in rows:
                        thread_id = row[0] if isinstance(row[0], str) else ""
                        kind = _sqlite_internal_service_kind(
                            row[source_index] if source_index is not None else None,
                            row[thread_source_index] if thread_source_index is not None else None,
                        )
                        if kind is not None:
                            if thread_id and thread_id.casefold() != source_id.casefold():
                                internal_service_kinds[thread_id.casefold()] = kind
                            continue
                        if thread_id and thread_id.casefold() in internal_service_kinds:
                            continue
                        created_at = _timestamp_ms(row[2] if row[2] is not None else row[1])
                        if not thread_id or created_at is None or created_at < started_at_epoch_ms:
                            complete = False
                            continue
                        if thread_id == source_id:
                            continue
                        project_id = row[6] if isinstance(row[6], str) else ""
                        cwd = row[3] if isinstance(row[3], str) else ""
                        title = row[4] if isinstance(row[4], str) else ""
                        record_runtime_identity(database_identity, thread_id, cwd, project_id)
                        if project_id and project_id != identity["project_id"]:
                            continue
                        if (migration_target_cwd and cwd
                                and _same_windows_path(cwd, migration_target_cwd)):
                            explicit_target_cwd_ids.add(thread_id)
                        if cwd and not _same_windows_path(cwd, identity["cwd"]):
                            continue
                        if cwd:
                            exact_identity_cwd_ids.add(thread_id)
                        classification = _local_marker_classification(
                            (row[7], row[8]), source_id, operation_ids, superseded_operation_ids,
                        )
                        if classification[0] == "no_marker":
                            unclassified_db_ids.add(thread_id)
                            if (cwd and _same_windows_path(cwd, identity["cwd"])
                                    and title != successor_title and row[5] == 0):
                                unmarked_db_ids.add(thread_id)
                        else:
                            marker_evidence.setdefault(thread_id, set()).add(classification)
            finally:
                connection.close()
            source_refs.append("state_5.sqlite")
        except (OSError, sqlite3.Error, ValueError):
            complete = False

    recent_index_ids: dict[str, str] = {}
    if index_path.is_file():
        try:
            with index_path.open("r", encoding="utf-8") as stream:
                for line in stream:
                    entry = json.loads(line)
                    if not isinstance(entry, dict):
                        complete = False
                        continue
                    updated = _timestamp_ms(entry.get("updated_at"))
                    thread_id = entry.get("id")
                    title = entry.get("thread_name")
                    if updated is not None and updated >= started_at_epoch_ms and isinstance(thread_id, str):
                        if thread_id.casefold() in internal_service_kinds:
                            continue
                        recent_index_ids[thread_id] = title if isinstance(title, str) else ""
                        if thread_id != source_id and title == successor_title:
                            index_ambiguous_ids.add(thread_id)
            source_refs.append("session_index.jsonl")
        except (OSError, UnicodeError, json.JSONDecodeError):
            complete = False

    rollout_paths: set[Path] = set()
    if not sessions_root.is_dir():
        complete = False
    else:
        try:
            from datetime import date, timedelta
            start_day = date.fromtimestamp(started_at_epoch_ms / 1000)
            end_day = date.fromtimestamp(time.time())
            days = (end_day - start_day).days
            if days < 0 or days > 7:
                complete = False
            else:
                for offset in range(days + 1):
                    day = start_day + timedelta(days=offset)
                    day_dir = sessions_root / day.strftime("%Y") / day.strftime("%m") / day.strftime("%d")
                    if day_dir.is_dir():
                        rollout_paths.update(day_dir.glob("rollout-*.jsonl"))
            source_refs.append("sessions/YYYY/MM/DD/rollout-*.jsonl")
        except OSError:
            complete = False

    for rollout_path in sorted(rollout_paths, key=str):
        try:
            if int(rollout_path.stat().st_mtime * 1000) < started_at_epoch_ms - 60_000:
                continue
            filename_thread_id = rollout_path.stem[-36:]
            internal_kind = (
                internal_service_kinds.get(filename_thread_id.casefold())
                if _UUID.fullmatch(filename_thread_id) else None
            )
            if internal_kind is not None:
                if internal_kind == "guardian_review" and read_guardian_decisions:
                    guardian = _scan_guardian_rollout(
                        rollout_path, source_id=source_id, operation_ids=operation_ids,
                        identity=identity, started_at_epoch_ms=started_at_epoch_ms,
                    )
                    if guardian["relevant"]:
                        guardian_allowed_attempts.extend(guardian["allowed_attempts"])
                        if not guardian["complete"]:
                            guardian_decision_complete = False
                continue
            else:
                guardian = _scan_guardian_rollout(
                    rollout_path, source_id=source_id, operation_ids=operation_ids,
                    identity=identity, started_at_epoch_ms=started_at_epoch_ms,
                )
                if guardian["relevant"]:
                    guardian_allowed_attempts.extend(guardian["allowed_attempts"])
                    if not guardian["complete"]:
                        complete = False
            meta = None
            create_prompt = None
            first_record_time = None
            with rollout_path.open("r", encoding="utf-8") as stream:
                for line in stream:
                    record = json.loads(line)
                    if first_record_time is None and isinstance(record, dict):
                        first_record_time = _timestamp_ms(record.get("timestamp"))
                    if isinstance(record, dict) and record.get("type") == "session_meta":
                        payload = record.get("payload")
                        if isinstance(payload, dict):
                            meta = payload
                            meta_id = meta.get("id")
                            meta_project = meta.get("project_id")
                            meta_cwd = meta.get("cwd")
                            meta_created = _timestamp_ms(meta.get("created_at") or meta.get("timestamp")) or first_record_time
                            if meta_id == source_id:
                                break
                            if (isinstance(meta_id, str) and meta_created is not None
                                    and meta_created >= started_at_epoch_ms):
                                record_runtime_identity(
                                    rollout_identity, meta_id, meta_cwd, meta_project,
                                )
                            if isinstance(meta_project, str) and meta_project and meta_project != identity["project_id"]:
                                break
                            if isinstance(meta_cwd, str) and meta_cwd and not _same_windows_path(meta_cwd, identity["cwd"]):
                                break
                            if meta_created is not None and meta_created < started_at_epoch_ms:
                                break
                    if create_prompt is None:
                        create_prompt = _record_create_thread_prompt(record)
                    if meta is not None and create_prompt is not None:
                        break
            if meta is None:
                complete = False
                continue
            thread_id = meta.get("id")
            if not isinstance(thread_id, str) or thread_id == source_id:
                continue
            project_id = meta.get("project_id") if isinstance(meta.get("project_id"), str) else ""
            cwd = meta.get("cwd") if isinstance(meta.get("cwd"), str) else ""
            if project_id and project_id != identity["project_id"]:
                continue
            created_at = _timestamp_ms(meta.get("created_at") or meta.get("timestamp")) or first_record_time
            if (migration_target_cwd and cwd
                    and created_at is not None and created_at >= started_at_epoch_ms
                    and _same_windows_path(cwd, migration_target_cwd)):
                explicit_target_cwd_ids.add(thread_id)
            if cwd and not _same_windows_path(cwd, identity["cwd"]):
                continue
            if created_at is None:
                if thread_id in recent_index_ids and recent_index_ids[thread_id] == successor_title:
                    index_ambiguous_ids.add(thread_id)
                else:
                    complete = False
                continue
            if created_at < started_at_epoch_ms:
                continue
            if cwd:
                exact_identity_cwd_ids.add(thread_id)
            if create_prompt is None:
                # An incomplete same-project rollout may hide the initial
                # create_thread output; do not treat it as proven absence.
                if thread_id not in marker_evidence and rollout_path != verified_ui_rollout:
                    complete = False
                continue
            classification = _local_marker_classification(
                (create_prompt,), source_id, operation_ids, superseded_operation_ids,
            )
            if classification[0] != "no_marker":
                marker_evidence.setdefault(thread_id, set()).add(classification)
        except (OSError, UnicodeError, json.JSONDecodeError):
            complete = False

    for thread_id, evidence in marker_evidence.items():
        if len(evidence) != 1:
            ambiguous_ids.add(thread_id)
            continue
        category, value = next(iter(evidence))
        if category == "active_operation" and isinstance(value, str):
            candidates[thread_id] = value
        elif category == "foreign_source" and isinstance(value, str):
            foreign_source_ids.add(thread_id)
        elif category == "superseded_operation" and isinstance(value, str):
            superseded_candidates[thread_id] = value
        else:
            ambiguous_ids.add(thread_id)
    index_added_ambiguous_ids = index_ambiguous_ids - set(marker_evidence)
    non_index_ambiguous_ids = set(ambiguous_ids) | (unclassified_db_ids - set(marker_evidence))
    migration_conflict_ids = set(database_identity) | set(rollout_identity)
    migration_conflict_ids = {
        thread_id for thread_id in migration_conflict_ids
        if any(project_id and project_id != identity["project_id"]
               for _, project_id in database_identity.get(thread_id, set()) | rollout_identity.get(thread_id, set()))
    }
    for thread_id in set(database_identity) & set(rollout_identity):
        if any(database_cwd and rollout_cwd and not _same_windows_path(database_cwd, rollout_cwd)
               for database_cwd, _ in database_identity[thread_id]
               for rollout_cwd, _ in rollout_identity[thread_id]):
            migration_conflict_ids.add(thread_id)
    ambiguous_ids.update(index_added_ambiguous_ids)
    ambiguous_ids.update(unclassified_db_ids - set(marker_evidence))
    unmarked_db_ids.difference_update(marker_evidence)
    unmarked_db_ids.difference_update(index_ambiguous_ids)
    return {
        "complete": complete,
        "observed_at_epoch_ms": time.time_ns() // 1_000_000,
        "candidates": [{"thread_id": thread_id, "operation_id": operation_id}
                       for thread_id, operation_id in sorted(candidates.items())],
        "ambiguous_thread_ids": sorted(ambiguous_ids),
        "index_only_ambiguous_thread_ids": sorted(index_added_ambiguous_ids - non_index_ambiguous_ids),
        "unmarked_database_thread_ids": sorted(unmarked_db_ids),
        "migration_target_cwd_thread_ids": sorted(explicit_target_cwd_ids),
        "exact_identity_cwd_thread_ids": sorted(exact_identity_cwd_ids),
        "migration_conflicting_thread_ids": sorted(migration_conflict_ids),
        "foreign_source_thread_ids": sorted(foreign_source_ids),
        "confirmed_worker_ids": [],
        "guardian_decision_complete": guardian_decision_complete,
        "superseded_candidates": [
            {"thread_id": thread_id, "operation_id": operation_id}
            for thread_id, operation_id in sorted(superseded_candidates.items())
        ],
        "guardian_allowed_attempts": guardian_allowed_attempts,
        "source_refs": source_refs,
    }


def _index_only_ambiguities_without_conflicts(local_scans: list[tuple[dict, str]],
                                               candidate_ids: set[str]) -> set[str]:
    ignored = set()
    for thread_id in candidate_ids:
        found_index_only = False
        has_real_ambiguity = False
        has_migration_conflict = False
        has_superseded_marker = False
        has_other_marker = False
        for local, _ in local_scans:
            index_only = set(local.get("index_only_ambiguous_thread_ids", []))
            if thread_id in index_only:
                found_index_only = True
            if (thread_id in local.get("ambiguous_thread_ids", [])
                    and thread_id not in index_only):
                has_real_ambiguity = True
            if thread_id in local.get("migration_conflicting_thread_ids", []):
                has_migration_conflict = True
            if any(item.get("thread_id") == thread_id for item in local.get("superseded_candidates", [])
                   if isinstance(item, dict)):
                has_superseded_marker = True
            if (any(item.get("thread_id") == thread_id for item in local.get("candidates", [])
                    if isinstance(item, dict))
                    or thread_id in local.get("foreign_source_thread_ids", [])):
                has_other_marker = True
        if (found_index_only and not has_real_ambiguity and not has_migration_conflict
                and not (has_superseded_marker and has_other_marker)):
            ignored.add(thread_id)
    return ignored


def _superseded_candidates_from_scans(local_scans: list[tuple[dict, str]]) -> dict[str, str]:
    operation_ids: dict[str, set[str]] = {}
    for local, _ in local_scans:
        for item in local.get("superseded_candidates", []):
            if (isinstance(item, dict) and isinstance(item.get("thread_id"), str)
                    and isinstance(item.get("operation_id"), str)):
                operation_ids.setdefault(item["thread_id"], set()).add(item["operation_id"])
    return {
        thread_id: next(iter(values))
        for thread_id, values in operation_ids.items() if len(values) == 1
    }


def _confirmed_unmarked_database_noise_ids(
    local_scans: list[tuple[dict, str]], native_list: dict, *, identity: dict,
    successor_title: str, created_not_before: int, excluded_ids: set[str] | None = None,
) -> set[str]:
    if (not local_scans or not native_list.get("complete")
            or any(local.get("complete") is not True for local, _ in local_scans)):
        return set()
    excluded_ids = excluded_ids or set()
    potential_ids = set().union(*(
        set(local.get("unmarked_database_thread_ids", [])) for local, _ in local_scans
    ))
    native_by_id: dict[str, list[dict]] = {}
    for row in native_list.get("threads", []):
        if isinstance(row, dict) and isinstance(row.get("thread_id"), str):
            native_by_id.setdefault(row["thread_id"], []).append(row)
    candidates = set()
    superseded = set()
    foreign = set()
    for local, _ in local_scans:
        candidates.update(
            item["thread_id"] for item in local.get("candidates", [])
            if isinstance(item, dict) and isinstance(item.get("thread_id"), str)
        )
        superseded.update(
            item["thread_id"] for item in local.get("superseded_candidates", [])
            if isinstance(item, dict) and isinstance(item.get("thread_id"), str)
        )
        foreign.update(local.get("foreign_source_thread_ids", []))
    confirmed = set()
    for thread_id in potential_ids - excluded_ids:
        if thread_id in candidates | superseded | foreign:
            continue
        conflicted = False
        has_exact_local_cwd = False
        for local, _ in local_scans:
            unmarked = set(local.get("unmarked_database_thread_ids", []))
            index_only = set(local.get("index_only_ambiguous_thread_ids", []))
            if thread_id in unmarked and thread_id in local.get("exact_identity_cwd_thread_ids", []):
                has_exact_local_cwd = True
            if (thread_id in local.get("migration_conflicting_thread_ids", [])
                    or thread_id in index_only
                    or (thread_id in local.get("ambiguous_thread_ids", [])
                        and thread_id not in unmarked)):
                conflicted = True
                break
        rows = native_by_id.get(thread_id, [])
        if (conflicted or not has_exact_local_cwd or len(rows) != 1):
            continue
        row = rows[0]
        if (row.get("host_id") != identity.get("host_id")
                or row.get("project_id") != identity.get("project_id")
                or type(row.get("created_at_epoch_ms")) is not int
                or row["created_at_epoch_ms"] < created_not_before
                or row.get("archived") is not False
                or not isinstance(row.get("title"), str) or not row["title"]
                or row["title"] == successor_title):
            continue
        confirmed.add(thread_id)
    return confirmed


def _verified_archived_attempt1_project_proof(
    value: dict | None, *, receipt: dict, native_list: dict,
    local_scans: list[tuple[dict, str]], migration: dict | None,
) -> dict | None:
    null_rows = [row for row in native_list["threads"] if row["project_id"] is None]
    null_title_rows = [row for row in native_list["threads"] if row["title"] is None]
    if not null_rows:
        if value is not None:
            raise HandoffError("archived_project_proof does not match a native null-project thread")
        if null_title_rows:
            raise HandoffError("native title=null is accepted only for the verified archived attempt 1 row")
        return None
    if len(null_rows) != 1:
        raise HandoffError("only one archived attempt 1 may have native project_id=null")
    if value is None:
        raise HandoffError("native project_id=null requires archived_project_proof for the archived attempt 1")
    attempts = receipt.get("creation_attempts")
    identity = receipt.get("native_identity")
    superseded = receipt.get("superseded_operation_ids")
    if (not isinstance(attempts, list) or len(attempts) != 2 or not isinstance(identity, dict)
            or not isinstance(superseded, list)):
        raise HandoffError("archived_project_proof requires exactly two attempts and a valid source identity")
    first = attempts[0]
    second = attempts[1]
    first_operation = first.get("operation_id") if isinstance(first, dict) else None
    second_started = second.get("started_at_epoch_ms") if isinstance(second, dict) else None
    first_started = receipt.get("first_create_started_at_epoch_ms")
    if (not isinstance(first_operation, str) or superseded != [first_operation]
            or type(second_started) is not int or type(first_started) is not int):
        raise HandoffError("archived_project_proof does not identify superseded attempt 1")

    thread = value["read_thread"]
    projects = value["list_projects"]
    thread_id = thread["thread_id"]
    row = next((item for item in null_rows if item["thread_id"] == thread_id), None)
    if row is None:
        raise HandoffError("archived_project_proof thread_id does not match the native archived row")
    identity_cwd = migration["successor_cwd"] if migration is not None else identity["cwd"]
    if (identity["host_id"] != "local" or thread["host_id"] != "local"
            or thread["host_id"] != identity["host_id"] or thread["project_id"] is not None
            or thread["title"] not in {None, receipt.get("successor_title")}
            or not _same_windows_path(thread["cwd"], identity_cwd)
            or _has_windows_dot_segment(thread["cwd"])
            or _has_windows_dot_segment(identity_cwd)
            or projects["host_id"] != identity["host_id"]):
        raise HandoffError("archived_project_proof host or exact cwd conflicts with the registered project")
    if any(item["thread_id"] != thread_id for item in null_title_rows):
        raise HandoffError("native title=null is accepted only for the verified archived attempt 1 row")
    if (row["host_id"] != thread["host_id"] or row["archived"] is not True
            or row["title"] not in {None, receipt.get("successor_title")}
            or (thread["title"] is not None and row["title"] is not None
                and thread["title"] != row["title"])
            or row["created_at_epoch_ms"] < (first_started // 1000) * 1000):
        raise HandoffError("native null-project row is not the exact archived attempt 1 duplicate")
    now_ms = time.time_ns() // 1_000_000
    if (thread["observed_at_epoch_ms"] < second_started
            or projects["observed_at_epoch_ms"] < second_started
            or thread["observed_at_epoch_ms"] > now_ms
            or projects["observed_at_epoch_ms"] > now_ms
            or native_list["observed_at_epoch_ms"] > now_ms
            or now_ms - thread["observed_at_epoch_ms"] > _CREATE_LOCK_TTL_SECONDS * 1000
            or now_ms - projects["observed_at_epoch_ms"] > _CREATE_LOCK_TTL_SECONDS * 1000
            or now_ms - native_list["observed_at_epoch_ms"] > _CREATE_LOCK_TTL_SECONDS * 1000):
        raise HandoffError("archived_project_proof requires fresh native read_thread and list_projects evidence")
    matching_projects = [
        item for item in projects["projects"]
        if _same_windows_path(item["cwd"], identity_cwd)
    ]
    if any(_has_windows_dot_segment(item["cwd"]) for item in matching_projects):
        raise HandoffError("archived_project_proof list_projects contains a dotted cwd match")
    if len(matching_projects) != 1 or matching_projects[0]["project_id"] != receipt.get("project_id"):
        raise HandoffError("archived_project_proof requires exactly one matching project in the complete list_projects readback")

    matching_scans = []
    for local, scan_cwd in local_scans:
        if (not _same_windows_path(scan_cwd, identity_cwd)
                or _has_windows_dot_segment(scan_cwd)):
            continue
        marker = any(
            isinstance(item, dict) and item.get("thread_id") == thread_id
            and item.get("operation_id") == first_operation
            for item in local.get("superseded_candidates", [])
        )
        if (local.get("complete") is True and marker
                and thread_id in local.get("exact_identity_cwd_thread_ids", [])
                and thread_id not in local.get("ambiguous_thread_ids", [])
                and thread_id not in local.get("migration_conflicting_thread_ids", [])):
            matching_scans.append(local)
    if not matching_scans:
        raise HandoffError("archived_project_proof lacks complete local cwd and superseded source/operation evidence")
    local_refs = sorted({
        ref for local in matching_scans for ref in local.get("source_refs", [])
        if isinstance(ref, str)
    })
    if not local_refs:
        raise HandoffError("archived_project_proof lacks local SQLite or rollout source references")
    return {
        "thread_id": thread_id,
        "source_thread_id": receipt["source_thread_id"],
        "superseded_operation_id": first_operation,
        "bound_project_id": receipt["project_id"],
        "read_thread": thread,
        "local_marker": {
            "thread_id": thread_id,
            "source_thread_id": receipt["source_thread_id"],
            "operation_id": first_operation,
            "cwd": identity_cwd,
            "source_refs": local_refs,
        },
        "native_archive_readback": {
            "thread_id": row["thread_id"],
            "host_id": row["host_id"],
            "project_id": None,
            "title": row["title"],
            "archived": row["archived"],
            "observed_at_epoch_ms": native_list["observed_at_epoch_ms"],
            "tool_ref": native_list["tool_ref"],
        },
        "list_projects": projects,
        "local_source_refs": local_refs,
    }


def _has_windows_dot_segment(value: str) -> bool:
    return any(part in {".", ".."} for part in value.replace("/", "\\").split("\\"))


def _corroborate_cwd_migration_index_id(source_local: dict, target_local: dict,
                                        native_list: dict, identity: dict, candidate_id: str,
                                        operation_id: str, created_not_before: int) -> None:
    """Clear only the old-root title-index ambiguity confirmed at the registered target root."""
    target_candidates = {
        item["thread_id"]: item["operation_id"] for item in target_local["candidates"]
    }
    native_candidate = next((
        item for item in native_list["threads"] if item["thread_id"] == candidate_id
    ), None)
    if (
        source_local["complete"] and target_local["complete"]
        and target_candidates.get(candidate_id) == operation_id
        and candidate_id in target_local["exact_identity_cwd_thread_ids"]
        and candidate_id in source_local["migration_target_cwd_thread_ids"]
        and candidate_id in source_local["index_only_ambiguous_thread_ids"]
        and candidate_id not in source_local.get("migration_conflicting_thread_ids", [])
        and candidate_id not in target_local.get("migration_conflicting_thread_ids", [])
        and isinstance(native_candidate, dict)
        and native_candidate["host_id"] == identity["host_id"]
        and native_candidate["project_id"] == identity["project_id"]
        and native_candidate["created_at_epoch_ms"] >= created_not_before
        and native_candidate["archived"] is False
    ):
        source_local["ambiguous_thread_ids"] = sorted(
            set(source_local["ambiguous_thread_ids"]) - {candidate_id}
        )


def _bootstrap_status_result(request: dict, receipt: dict) -> dict:
    state = receipt.get("state")
    if state not in {"created", "archived", "navigated"}:
        raise HandoffError("bootstrap requires a confirmed created successor")
    if request["successor_thread_id"] != receipt.get("successor_thread_id"):
        raise HandoffError("bootstrap successor UUID does not match the recorded successor")
    if request["project_id"] != receipt.get("project_id"):
        raise HandoffError("bootstrap project does not match the handoff project")
    requested_operation_id = _uuid(request["operation_id"], "operation_id")
    receipt_operation_id = _uuid(receipt.get("operation_id"), "receipt operation_id")
    if requested_operation_id != receipt_operation_id:
        raise HandoffError("bootstrap operation_id does not match the create receipt")
    validated_hash = receipt["handoff_sha256"].lower()
    revisions = receipt.get("checkpoint_revisions")
    if (
        not isinstance(revisions, list)
        or len(revisions) > 40
        or any(not isinstance(value, str) or not _HASH.fullmatch(value) for value in revisions)
    ):
        raise HandoffError("checkpoint revision history is invalid; reconcile manually")
    create_hash = request["handoff_sha256"].lower()
    if create_hash != validated_hash and create_hash not in {value.lower() for value in revisions}:
        raise HandoffError("bootstrap create hash is not in the checkpoint revision history")
    release = receipt.get("ownership_release")
    ownership_released = _ownership_released(receipt)
    if release is not None and not ownership_released:
        raise HandoffError("nested ownership release is invalid; reconcile manually")
    return {
        "status": state,
        "ownership_released": ownership_released,
        "successor_accepted": _successor_accepted(receipt),
        "release_id": release["release_id"] if ownership_released else None,
        "handoff_sha256": validated_hash,
    }

def _orphan_bootstrap_result(request: dict, receipt: dict) -> dict | None:
    if not _successor_binding_valid(receipt):
        raise HandoffError("bootstrap successor UUID does not match the durable creation attempt")
    if receipt.get("ownership_release") is not None and not _ownership_released(receipt):
        raise HandoffError("nested ownership release is invalid; reconcile manually")
    if receipt.get("successor_acceptance") is not None and not _successor_accepted(receipt):
        raise HandoffError("nested successor acceptance is invalid; reconcile manually")
    requested_operation_id = _uuid(request["operation_id"], "operation_id")
    if request["project_id"] != receipt.get("project_id"):
        raise HandoffError("bootstrap project does not match the handoff project")
    superseded = receipt.get("superseded_operation_ids", [])
    if not isinstance(superseded, list) or any(not isinstance(value, str) or not _UUID.fullmatch(value) for value in superseded):
        raise HandoffError("superseded operation history is invalid; reconcile manually")
    attempt_ids = receipt.get("creation_attempts", [])
    known_operations = set()
    if isinstance(attempt_ids, list):
        for attempt in attempt_ids:
            if isinstance(attempt, dict) and isinstance(attempt.get("operation_id"), str) and _UUID.fullmatch(attempt["operation_id"]):
                known_operations.add(attempt["operation_id"].lower())
    if requested_operation_id in {value.lower() for value in superseded}:
        return {
            "status": "orphan_duplicate",
            "canonical_successor_thread_id": receipt.get("successor_thread_id"),
            "action": "self_archive_and_exit",
        }
    canonical = receipt.get("successor_thread_id")
    if (
        canonical is not None
        and request["successor_thread_id"] != canonical
        and requested_operation_id in known_operations | {str(receipt.get("operation_id", "")).lower()}
    ):
        return {
            "status": "orphan_duplicate",
            "canonical_successor_thread_id": canonical,
            "action": "self_archive_and_exit",
        }
    return None

def _reconciliation_record(receipt: dict, native_list: dict, local: dict, result: str,
                           native_ids: list[str], local_ids: list[str],
                           cwd_migration: dict | None = None,
                           archived_project_proof: dict | None = None,
                           canonical_successor_thread_id: str | None = None) -> dict:
    attempts = receipt.get("creation_attempts")
    attempt = attempts[-1]
    record = {
        "reconciliation_id": str(uuid.uuid4()),
        "creation_attempt": attempt["creation_attempt"],
        "operation_id": attempt["operation_id"],
        "result": result,
        "canonical_successor_thread_id": canonical_successor_thread_id,
        "observed_at_epoch_ms": time.time_ns() // 1_000_000,
        "native": {
            "complete": native_list["complete"],
            "active_complete": native_list.get("active_complete") is True,
            "archived_complete": native_list.get("archived_complete") is True,
            "observed_at_epoch_ms": native_list["observed_at_epoch_ms"],
            "tool_ref": native_list["tool_ref"],
            "candidate_thread_ids": native_ids,
        },
        "local": {
            "complete": local["complete"],
            "observed_at_epoch_ms": local["observed_at_epoch_ms"],
            "source_refs": local["source_refs"],
            "candidate_thread_ids": local_ids,
            "ambiguous_thread_ids": local["ambiguous_thread_ids"],
            "foreign_source_thread_ids": local.get("foreign_source_thread_ids", []),
            "superseded_candidate_thread_ids": [
                item["thread_id"] for item in local.get("superseded_candidates", [])
            ],
            "ignored_archived_superseded_thread_ids": local.get("ignored_archived_superseded_thread_ids", []),
            "ignored_unmarked_db_thread_ids": local.get("ignored_unmarked_db_thread_ids", []),
            "guardian_allowed_attempts": local.get("guardian_allowed_attempts", []),
            "confirmed_worker_ids": local.get("confirmed_worker_ids", []),
        },
    }
    if cwd_migration is not None:
        record["cwd_migration"] = dict(cwd_migration)
    if archived_project_proof is not None:
        record["archived_project_proof"] = archived_project_proof
    return record

def _fresh_guardian_allow(local: dict, *, source_id: str, project_id: str,
                          operation_id: str, started_at_epoch_ms: int,
                          newer_than_epoch_ms: int = 0, now_ms: int | None = None) -> bool:
    now_ms = time.time_ns() // 1_000_000 if now_ms is None else now_ms
    return any(
        isinstance(item, dict)
        and item.get("source_thread_id") == source_id
        and item.get("project_id") == project_id
        and item.get("operation_id") == operation_id
        and type(item.get("request_at_epoch_ms")) is int
        and item["request_at_epoch_ms"] >= started_at_epoch_ms
        and type(item.get("allowed_at_epoch_ms")) is int
        and item["allowed_at_epoch_ms"] >= item["request_at_epoch_ms"]
        and item["allowed_at_epoch_ms"] > newer_than_epoch_ms
        and 0 <= now_ms - item["allowed_at_epoch_ms"] <= _CREATE_LOCK_TTL_SECONDS * 1000
        for item in local.get("guardian_allowed_attempts", [])
    )

def _reconcile_creation(receipt: dict, native_list: dict, cwd_migration: dict | None = None,
                        archived_project_proof: dict | None = None) -> dict:
    attempt_number = int(receipt.get("creation_attempt", 0))
    attempts = receipt.get("creation_attempts")
    if not isinstance(attempts, list) or not attempts or len(attempts) != attempt_number:
        raise HandoffError("durable creation attempt history is invalid; reconcile manually")
    if attempt_number < 1:
        raise HandoffError("creation reconciliation requires an attempt")
    terminal = receipt.get("state") == "creation_error"
    if terminal and (attempts[-1].get("completion_kind") not in {"rpc_error", "rpc_timeout"}
                     or attempts[-1].get("terminal_result", "creation_error") != "creation_error"):
        raise HandoffError("recorded terminal RPC outcome is required")
    if not terminal and attempt_number == 1 and receipt.get("manual_reconciliation_required") is True:
        return {"status": "creation_unknown", "stop_to_human": True,
                "operation_id": receipt.get("operation_id"), "creation_attempt": attempt_number}
    attempt = attempts[-1]
    if terminal:
        attempt.setdefault("terminal_result", "creation_error")
    unknown_at = attempt.get("failed_at_epoch_ms") if terminal else attempt.get("unknown_at_epoch_ms")
    if type(unknown_at) is not int:
        raise HandoffError("creation_unknown has no durable timestamp")
    now_ms = time.time_ns() // 1_000_000
    if (not terminal and (now_ms - unknown_at < _CREATE_RECONCILE_DELAY_MS
            or native_list["observed_at_epoch_ms"] - unknown_at < _CREATE_RECONCILE_DELAY_MS)
            or native_list["observed_at_epoch_ms"] > now_ms):
        raise HandoffError("creation reconciliation requires a native observation at least 15 seconds after creation_unknown")
    if terminal and (native_list["observed_at_epoch_ms"] - attempt["started_at_epoch_ms"] < 60_000
                     or native_list["observed_at_epoch_ms"] < unknown_at):
        raise HandoffError("terminal attempt requires a fresh observation after 60 seconds")
    previous = receipt.get("creation_reconciliations")
    if not isinstance(previous, list):
        previous = []
    if previous and previous[-1].get("operation_id") == attempt["operation_id"]:
        latest = previous[-1]
        if latest.get("result") == "manual_reconciliation_required" and attempt_number == 1 and not terminal:
            return {"status": "creation_unknown", "stop_to_human": True,
                    "operation_id": attempt["operation_id"], "creation_attempt": attempt_number,
                    "receipt": receipt}
    identity = receipt.get("native_identity")
    if not isinstance(identity, dict):
        return {"status": "reconciliation_incomplete", "stop_to_human": False,
                "retry_action": "reconcile_creation", "reason": "confirmed source native_identity is missing"}
    first_started = receipt.get("first_create_started_at_epoch_ms")
    if type(first_started) is not int:
        return {"status": "reconciliation_incomplete", "stop_to_human": False,
                "retry_action": "reconcile_creation", "reason": "first create start time is missing"}
    if not native_list["complete"] or terminal and not (
            native_list["active_complete"] and native_list["archived_complete"]
            and now_ms - native_list["observed_at_epoch_ms"] <= _CREATE_LOCK_TTL_SECONDS * 1000):
        return {"status": "reconciliation_incomplete", "stop_to_human": False,
                "retry_action": "reconcile_creation", "reason": "native list observation is incomplete"}
    superseded_operation_ids = receipt.get("superseded_operation_ids", [])
    if (not isinstance(superseded_operation_ids, list)
            or any(not isinstance(value, str) or not _UUID.fullmatch(value)
                   for value in superseded_operation_ids)
            or attempt["operation_id"] in superseded_operation_ids):
        raise HandoffError("superseded operation history is invalid; reconcile manually")
    if attempt_number == 1 and not terminal and not receipt.get("aborted_timeout_attempts"):
        superseded_operation_ids = []
    migration = None
    source_local = None
    target_local = None
    if cwd_migration is not None:
        migration = _validate_cwd_migration(
            cwd_migration, source_id=receipt["source_thread_id"],
            project_id=receipt["project_id"], identity=identity, attempt=attempt,
        )
        source_local = _scan_local_creation_evidence(
            source_id=receipt["source_thread_id"],
            operation_ids=[attempt["operation_id"]],
            identity=identity,
            successor_title=receipt["successor_title"],
            started_at_epoch_ms=first_started,
            superseded_operation_ids=superseded_operation_ids,
            migration_target_cwd=migration["successor_cwd"],
            read_guardian_decisions=(attempt_number == 1 or terminal),
        )
        target_identity = {**identity, "cwd": migration["successor_cwd"]}
        target_local = _scan_local_creation_evidence(
            source_id=receipt["source_thread_id"],
            operation_ids=[attempt["operation_id"]],
            identity=target_identity,
            successor_title=receipt["successor_title"],
            started_at_epoch_ms=first_started,
            superseded_operation_ids=superseded_operation_ids,
            read_guardian_decisions=(attempt_number == 1 or terminal),
        )
        target_candidates = {
            item["thread_id"]: item["operation_id"] for item in target_local["candidates"]
        }
        source_candidate_ids = {item["thread_id"] for item in source_local["candidates"]}
        candidate_id = migration["successor_thread_id"]
        _corroborate_cwd_migration_index_id(
            source_local, target_local, native_list, identity, candidate_id,
            attempt["operation_id"], (first_started // 1000) * 1000,
        )
        if (not source_local["complete"] or not target_local["complete"]
                or target_candidates.get(migration["successor_thread_id"]) != attempt["operation_id"]
                or migration["successor_thread_id"] in source_local["ambiguous_thread_ids"]
                or migration["successor_thread_id"] in source_local.get("migration_conflicting_thread_ids", [])
                or migration["successor_thread_id"] in target_local.get("migration_conflicting_thread_ids", [])
                or migration["successor_thread_id"] in source_candidate_ids):
            return {"status": "reconciliation_incomplete", "stop_to_human": False,
                    "retry_action": "reconcile_creation",
                    "reason": "cwd migration requires the exact active candidate in complete target-root local evidence"}
        local = _merge_local_creation_evidence(
            [source_local, target_local], guardian_scan=source_local,
        )
        proof_scans = [
            (source_local, identity["cwd"]),
            (target_local, migration["successor_cwd"]),
        ]
    else:
        local = _scan_local_creation_evidence(
            source_id=receipt["source_thread_id"],
            operation_ids=[attempt["operation_id"]],
            identity=identity,
            successor_title=receipt["successor_title"],
            started_at_epoch_ms=first_started,
            superseded_operation_ids=superseded_operation_ids,
            read_guardian_decisions=(attempt_number == 1 or terminal),
        )
        proof_scans = [(local, identity["cwd"])]
    archived_project_proof = _verified_archived_attempt1_project_proof(
        archived_project_proof, receipt=receipt, native_list=native_list,
        local_scans=proof_scans, migration=migration,
    )
    native_by_id = {row["thread_id"]: row for row in native_list["threads"]}
    ignored_archived_superseded_ids = set()
    superseded_candidates = _superseded_candidates_from_scans(proof_scans)
    for thread_id, operation_id in superseded_candidates.items():
        row = native_by_id.get(thread_id)
        if (not terminal and operation_id in superseded_operation_ids and isinstance(row, dict)
                and row["host_id"] == identity["host_id"]
                and (row["project_id"] == identity["project_id"]
                     or (row["project_id"] is None
                         and thread_id == (archived_project_proof or {}).get("thread_id")))
                and row["created_at_epoch_ms"] >= (first_started // 1000) * 1000
                and row["archived"] is True):
            index_only = _index_only_ambiguities_without_conflicts(proof_scans, {thread_id})
            if (thread_id not in local["ambiguous_thread_ids"] or thread_id in index_only):
                ignored_archived_superseded_ids.add(thread_id)
        else:
            local["ambiguous_thread_ids"] = sorted(set(local["ambiguous_thread_ids"]) | {thread_id})
    local["ignored_archived_superseded_thread_ids"] = sorted(ignored_archived_superseded_ids)
    local_candidates = {item["thread_id"]: item["operation_id"] for item in local["candidates"]}
    lower_bound = (first_started // 1000) * 1000
    native_candidates = []
    native_conflicts = []
    migration_native_candidate = None
    if migration is not None:
        migration_native_candidate = next((
            row for row in native_list["threads"]
            if row["thread_id"] == migration["successor_thread_id"]
        ), None)
        if migration_native_candidate is not None and (
            migration_native_candidate["host_id"] != identity["host_id"]
            or migration_native_candidate["project_id"] != identity["project_id"]
        ):
            raise HandoffError("cwd migration native candidate does not match the confirmed host and project")
        if (migration_native_candidate is None
                or migration_native_candidate["created_at_epoch_ms"] < lower_bound
                or migration_native_candidate["archived"]):
            return {"status": "reconciliation_incomplete", "stop_to_human": False,
                    "retry_action": "reconcile_creation",
                    "reason": "cwd migration requires the exact active candidate in native list_threads evidence"}
    for row in native_list["threads"]:
        if row["thread_id"] == receipt["source_thread_id"] or row["created_at_epoch_ms"] < lower_bound:
            continue
        if row["thread_id"] in local.get("foreign_source_thread_ids", []):
            if row["host_id"] != identity["host_id"] or row["project_id"] != identity["project_id"]:
                native_conflicts.append(row["thread_id"])
            continue
        if row["thread_id"] in ignored_archived_superseded_ids:
            continue
        if row["thread_id"] not in local_candidates and row["title"] != receipt["successor_title"]:
            continue
        if row["host_id"] != identity["host_id"] or row["project_id"] != identity["project_id"]:
            if (row["thread_id"] in local_candidates
                    or (row["archived"] and row["title"] == receipt["successor_title"])):
                native_conflicts.append(row["thread_id"])
            continue
        native_candidates.append(row)
    native_ids = sorted(row["thread_id"] for row in native_candidates)
    local_ids = sorted(local_candidates)
    positive_candidate_match = (
        len(native_ids) == 1 and len(local_ids) == 1 and native_ids[0] == local_ids[0]
        and native_candidates[0]["archived"] is False and not native_conflicts
        and local["complete"] and all(scan["complete"] is True for scan, _ in proof_scans)
    )
    if positive_candidate_match:
        ignored_archived_index_ids = _index_only_ambiguities_without_conflicts(
            proof_scans, ignored_archived_superseded_ids,
        )
        local["ambiguous_thread_ids"] = sorted(
            set(local["ambiguous_thread_ids"]) - ignored_archived_index_ids
        )
    ignored_unmarked_db_ids = set()
    if positive_candidate_match:
        ignored_unmarked_db_ids = (
            _confirmed_unmarked_database_noise_ids(
                proof_scans, native_list, identity=identity,
                successor_title=receipt["successor_title"], created_not_before=lower_bound,
                excluded_ids={local_ids[0]},
            ) & set(local["ambiguous_thread_ids"])
        )
        local["ambiguous_thread_ids"] = sorted(
            set(local["ambiguous_thread_ids"]) - ignored_unmarked_db_ids
        )
    result = "manual_reconciliation_required"
    canonical = None
    if not local["ambiguous_thread_ids"] and not native_conflicts:
        if (len(native_ids) == 1 and len(local_ids) == 1 and native_ids[0] == local_ids[0]
                and native_candidates[0]["archived"] is False):
            result = "successor_found"
            canonical = native_ids[0]
        elif not native_ids and not local_ids:
            if (attempt_number == 1 or terminal) and local.get("guardian_decision_complete") is not True:
                return {"status": "reconciliation_incomplete", "stop_to_human": False,
                        "retry_action": "reconcile_creation",
                        "reason": "relevant Guardian decision evidence is incomplete"}
            guardian_in_flight = _fresh_guardian_allow(
                local, source_id=receipt["source_thread_id"], project_id=receipt["project_id"],
                operation_id=attempt["operation_id"], started_at_epoch_ms=attempt["started_at_epoch_ms"],
                newer_than_epoch_ms=unknown_at if terminal else 0,
            )
            result = "in_flight_guardian_allowed" if guardian_in_flight else "no_successor_found"
    if migration is not None and (
        result != "successor_found"
        or canonical != migration["successor_thread_id"]
        or not local["complete"]
    ):
        return {"status": "reconciliation_incomplete", "stop_to_human": False,
                "retry_action": "reconcile_creation",
                "reason": "cwd migration did not prove the same exact candidate in native and local evidence"}
    if not local["complete"] and result != "successor_found":
        return {"status": "reconciliation_incomplete", "stop_to_human": False,
                "retry_action": "reconcile_creation", "reason": "local Codex evidence is incomplete"}
    if attempt_number == 2:
        for earlier in previous:
            if (not isinstance(earlier, dict) or earlier.get("creation_attempt") != 2
                    or earlier.get("operation_id") != attempt["operation_id"]
                    or earlier.get("archived_project_proof") is None):
                continue
            prior = earlier["archived_project_proof"]
            if not _stored_archived_project_proof_valid(prior, receipt):
                raise HandoffError("saved reconciliation archive project proof is invalid")
            if (archived_project_proof is None
                    or any(prior.get(key) != archived_project_proof.get(key)
                           for key in ("thread_id", "superseded_operation_id"))):
                raise HandoffError("reconciliation requires the saved archive project proof again")
    local["ignored_unmarked_db_thread_ids"] = (
        sorted(ignored_unmarked_db_ids) if result == "successor_found" else []
    )
    proof = _reconciliation_record(
        receipt, native_list, local, result, native_ids, local_ids, migration,
        archived_project_proof, canonical_successor_thread_id=canonical,
    )
    previous.append(proof)
    receipt["creation_reconciliations"] = previous
    attempt["reconciled_at_epoch_ms"] = proof["observed_at_epoch_ms"]
    if result == "successor_found":
        if attempt_number == 2:
            attempt["result"] = "reconciled_successor_found"
            attempt["successor_thread_id"] = canonical
            return {"status": "record_created_ready", "next_action": "record_created",
                    "reconciled": True, "successor_thread_id": canonical,
                    "reconciliation_ref": proof["reconciliation_id"], "receipt": receipt}
        attempt["result"] = "created"
        attempt["successor_thread_id"] = canonical
        receipt.update(
            state="created",
            successor_thread_id=canonical,
            successor_id_kind="thread_id",
            successor_client_thread_id=None,
            tool_ref=native_list["tool_ref"],
            creation_confirmed_at_epoch_ms=proof["observed_at_epoch_ms"],
        )
        return {"status": "created", "reconciled": True, "successor_thread_id": canonical,
                "archive_ready": _archive_ready(receipt), "receipt": receipt}
    if result == "no_successor_found":
        if terminal:
            attempt["result"] = attempt["terminal_result"]
            receipt["manual_reconciliation_required"] = receipt["stop_to_human"] = False
        if not terminal and attempt_number == 1:
            return {"status": "creation_unknown", "stop_to_human": True, "receipt": receipt,
                    "operation_id": attempt["operation_id"], "creation_attempt": 1}
        if attempt_number == 2 and not terminal:
            attempt["result"] = "manual_reconciliation_required"
            receipt["manual_reconciliation_required"] = True
            return {"status": "creation_unknown", "stop_to_human": True,
                    "operation_id": attempt["operation_id"], "creation_attempt": attempt_number,
                    "receipt": receipt}
        return {"status": "record_no_creation_ready", "next_action": "record_no_creation",
                "reconciliation_ref": proof["reconciliation_id"], "receipt": receipt}
    if result == "in_flight_guardian_allowed":
        attempt["result"] = result
        return {"status": "creation_unknown", "stop_to_human": True,
                "in_flight_guardian_allowed": True, "operation_id": attempt["operation_id"],
                "creation_attempt": attempt_number, "reconciliation_ref": proof["reconciliation_id"],
                "receipt": receipt}
    attempt["result"] = "manual_reconciliation_required"
    receipt["manual_reconciliation_required"] = True
    return {"status": "creation_unknown", "stop_to_human": True,
            "operation_id": attempt["operation_id"], "creation_attempt": attempt_number,
            "receipt": receipt}


def _stored_archived_project_proof_valid(value: object, receipt: dict) -> bool:
    fields = {
        "thread_id", "source_thread_id", "superseded_operation_id", "bound_project_id",
        "read_thread", "local_marker", "native_archive_readback", "list_projects", "local_source_refs",
    }
    if not isinstance(value, dict) or set(value) != fields:
        return False
    attempts = receipt.get("creation_attempts")
    identity = receipt.get("native_identity")
    superseded = receipt.get("superseded_operation_ids")
    read_thread = value.get("read_thread")
    local_marker = value.get("local_marker")
    archived = value.get("native_archive_readback")
    projects = value.get("list_projects")
    local_refs = value.get("local_source_refs")
    if not isinstance(attempts, list) or len(attempts) != 2 or not isinstance(identity, dict):
        return False
    if not isinstance(superseded, list) or not isinstance(read_thread, dict):
        return False
    if not isinstance(local_marker, dict):
        return False
    if not isinstance(archived, dict) or not isinstance(projects, dict):
        return False
    if (value.get("source_thread_id") != receipt.get("source_thread_id")
            or value.get("superseded_operation_id") != attempts[0].get("operation_id")
            or superseded != [attempts[0].get("operation_id")]
            or value.get("bound_project_id") != receipt.get("project_id")
            or value.get("thread_id") != read_thread.get("thread_id")
            or value.get("thread_id") != local_marker.get("thread_id")
            or local_marker.get("source_thread_id") != receipt.get("source_thread_id")
            or local_marker.get("operation_id") != attempts[0].get("operation_id")
            or not isinstance(local_marker.get("cwd"), str)
            or not isinstance(read_thread.get("cwd"), str)
            or not _same_windows_path(local_marker.get("cwd"), read_thread.get("cwd"))
            or _has_windows_dot_segment(local_marker.get("cwd", ""))
            or value.get("thread_id") != archived.get("thread_id")
            or read_thread.get("project_id", "missing") is not None
            or archived.get("project_id", "missing") is not None
            or not (read_thread.get("title") is None or isinstance(read_thread.get("title"), str))
            or not (archived.get("title") is None or isinstance(archived.get("title"), str))
            or read_thread.get("title") not in {None, receipt.get("successor_title")}
            or archived.get("title") not in {None, receipt.get("successor_title")}
            or (read_thread.get("title") is not None and archived.get("title") is not None
                and read_thread["title"] != archived["title"])
            or archived.get("archived") is not True
            or archived.get("host_id") != identity.get("host_id")
            or read_thread.get("host_id") != identity.get("host_id")
            or identity.get("host_id") != "local"
            or projects.get("host_id") != "local"
            or projects.get("complete") is not True):
        return False
    try:
        migration = _current_cwd_migration(receipt)
    except HandoffError:
        return False
    expected_cwd = migration["successor_cwd"] if migration is not None else identity.get("cwd")
    if (not isinstance(expected_cwd, str) or not isinstance(read_thread.get("cwd"), str)
            or not _same_windows_path(read_thread["cwd"], expected_cwd)
            or _has_windows_dot_segment(read_thread["cwd"])
            or _has_windows_dot_segment(expected_cwd)):
        return False
    project_rows = projects.get("projects")
    if not isinstance(project_rows, list):
        return False
    matches = [item for item in project_rows
               if isinstance(item, dict) and isinstance(item.get("cwd"), str)
               and _same_windows_path(item["cwd"], expected_cwd)]
    if any(_has_windows_dot_segment(item["cwd"]) for item in matches):
        return False
    if len(matches) != 1 or matches[0].get("project_id") != receipt.get("project_id"):
        return False
    if (not isinstance(local_refs, list) or not local_refs
            or any(not isinstance(item, str) or not item for item in local_refs)):
        return False
    if local_marker.get("source_refs") != local_refs:
        return False
    return bool(
        isinstance(read_thread.get("tool_ref"), str)
        and "read_thread" in read_thread["tool_ref"].lower()
        and isinstance(archived.get("tool_ref"), str)
        and bool(archived["tool_ref"])
        and isinstance(projects.get("tool_ref"), str)
        and "list_projects" in projects["tool_ref"].lower()
        and type(projects.get("observed_at_epoch_ms")) is int
        and type(archived.get("observed_at_epoch_ms")) is int
    )


def _post_dedup_valid(receipt: dict) -> bool:
    proof = receipt.get("post_dedup")
    attempts = receipt.get("creation_attempts")
    if not isinstance(proof, dict) or not isinstance(attempts, list) or len(attempts) != 2:
        return False
    current = attempts[-1]
    duplicates = receipt.get("orphan_duplicates")
    if not isinstance(duplicates, list):
        return False
    try:
        cwd_migration = _current_cwd_migration(receipt)
    except HandoffError:
        return False
    if cwd_migration is not None and proof.get("cwd_migration") != cwd_migration:
        return False
    if cwd_migration is None and "cwd_migration" in proof:
        return False
    ignored_foreign = proof.get("ignored_foreign_source_thread_ids", [])
    if (not isinstance(ignored_foreign, list)
            or any(not isinstance(value, str) or not _UUID.fullmatch(value) for value in ignored_foreign)
            or len(ignored_foreign) != len(set(ignored_foreign))):
        return False
    ignored_unmarked = proof.get("ignored_unmarked_db_thread_ids", [])
    if (not isinstance(ignored_unmarked, list)
            or any(not isinstance(value, str) or not _UUID.fullmatch(value) for value in ignored_unmarked)
            or len(ignored_unmarked) != len(set(ignored_unmarked))):
        return False
    known_ids = {item.get("operation_id") for item in attempts if isinstance(item, dict)}
    archived_project_proofs = proof.get("archived_project_proofs", [])
    nested_archived_proofs = [
        item["archived_project_proof"] for item in duplicates
        if isinstance(item, dict) and "archived_project_proof" in item
    ]
    if (not isinstance(archived_project_proofs, list)
            or archived_project_proofs != nested_archived_proofs
            or any(not _stored_archived_project_proof_valid(item, receipt)
                   for item in archived_project_proofs)):
        return False
    return bool(
        proof.get("creation_attempt") == 2
        and proof.get("operation_id") == current.get("operation_id")
        and proof.get("canonical_successor_thread_id") == receipt.get("successor_thread_id")
        and type(proof.get("verified_at_epoch_ms")) is int
        and proof["verified_at_epoch_ms"] >= current.get("started_at_epoch_ms", 0)
        and proof.get("native_complete") is True
        and proof.get("local_complete") is True
        and isinstance(proof.get("native_tool_ref"), str)
        and bool(proof.get("native_tool_ref"))
        and isinstance(proof.get("local_source_refs"), list)
        and bool(proof.get("local_source_refs"))
        and proof.get("orphan_thread_ids") == [item.get("thread_id") for item in duplicates]
        and all(
            isinstance(item, dict)
            and item.get("thread_id") != receipt.get("successor_thread_id")
            and item.get("operation_id") in known_ids
            and item.get("status") == "archived"
            and item.get("archive_evidence") in {"archive_thread", "native_archived_readback"}
            and isinstance(item.get("archive_tool_ref"), str)
            and bool(item.get("archive_tool_ref"))
            for item in duplicates
        )
    )


def _current_cwd_migration(receipt: dict) -> dict | None:
    reconciliations = receipt.get("creation_reconciliations")
    latest = reconciliations[-1] if isinstance(reconciliations, list) and reconciliations else None
    if not isinstance(latest, dict) or "cwd_migration" not in latest:
        return None
    attempts = receipt.get("creation_attempts")
    identity = receipt.get("native_identity")
    if not isinstance(attempts, list) or len(attempts) != 2 or not isinstance(identity, dict):
        raise HandoffError("cwd migration reconciliation has no valid second-attempt identity")
    migration = _validate_cwd_migration(
        latest["cwd_migration"], source_id=receipt.get("source_thread_id", ""),
        project_id=receipt.get("project_id", ""), identity=identity, attempt=attempts[-1],
    )
    native = latest.get("native")
    local = latest.get("local")
    if (latest.get("result") != "successor_found"
            or latest.get("creation_attempt") != 2
            or latest.get("operation_id") != attempts[-1].get("operation_id")
            or migration["successor_thread_id"] != receipt.get("successor_thread_id")
            or not isinstance(native, dict)
            or migration["successor_thread_id"] not in native.get("candidate_thread_ids", [])
            or native.get("complete") is not True
            or not isinstance(local, dict)
            or migration["successor_thread_id"] not in local.get("candidate_thread_ids", [])
            or local.get("complete") is not True):
        raise HandoffError("cwd migration reconciliation no longer matches the durable successor")
    return migration


def _record_post_dedup(receipt: dict, native_list: dict, archived_orphans: list[dict],
                       archived_project_proof: dict | None = None) -> dict:
    if receipt.get("ownership_release") is not None:
        raise HandoffError("post-dedup cannot be changed after ownership release")
    attempts = receipt.get("creation_attempts")
    if not isinstance(attempts, list) or len(attempts) != 2 or attempts[-1].get("result") != "created":
        raise HandoffError("post-dedup proof requires two durable attempts and a created second successor")
    identity = receipt.get("native_identity")
    first_started = receipt.get("first_create_started_at_epoch_ms")
    if not isinstance(identity, dict) or type(first_started) is not int:
        raise HandoffError("confirmed source identity or first create time is missing")
    if not native_list["complete"] or native_list["observed_at_epoch_ms"] < attempts[-1].get("started_at_epoch_ms", 0):
        raise HandoffError("post-dedup native list must be complete and observed after attempt 2 started")
    operation_ids = [attempts[-1]["operation_id"]]
    superseded_operation_ids = receipt.get("superseded_operation_ids", [])
    if (not isinstance(superseded_operation_ids, list)
            or any(not isinstance(value, str) or not _UUID.fullmatch(value)
                   for value in superseded_operation_ids)
            or superseded_operation_ids != [attempts[0]["operation_id"]]
            or attempts[-1]["operation_id"] in superseded_operation_ids):
        raise HandoffError("post-dedup superseded operation history is invalid")
    reconciliations = receipt.get("creation_reconciliations")
    latest_reconciliation = (
        reconciliations[-1]
        if isinstance(reconciliations, list) and reconciliations
        and isinstance(reconciliations[-1], dict)
        else None
    )
    if (latest_reconciliation is not None
            and latest_reconciliation.get("creation_attempt") == 2
            and latest_reconciliation.get("operation_id") == attempts[-1]["operation_id"]
            and latest_reconciliation.get("archived_project_proof") is not None):
        reconciled_native = latest_reconciliation.get("native")
        if (not isinstance(reconciled_native, dict)
                or reconciled_native.get("complete") is not True
                or type(reconciled_native.get("observed_at_epoch_ms")) is not int
                or not isinstance(reconciled_native.get("tool_ref"), str)
                or not reconciled_native["tool_ref"]
                or native_list["observed_at_epoch_ms"] <= reconciled_native["observed_at_epoch_ms"]
                or native_list["tool_ref"] == reconciled_native["tool_ref"]):
            raise HandoffError(
                "post-dedup requires a fresh native observation newer than the latest attempt 2 reconciliation"
            )
    prior = (
        latest_reconciliation.get("archived_project_proof")
        if isinstance(latest_reconciliation, dict) else None
    )
    if prior is not None:
        if not _stored_archived_project_proof_valid(prior, receipt):
            raise HandoffError("saved reconciliation archive project proof is invalid")
        saved_thread_id = prior["thread_id"]
        saved_rows = [row for row in native_list["threads"] if row["thread_id"] == saved_thread_id]
        if (len(saved_rows) != 1 or saved_rows[0]["archived"] is not True
                or saved_rows[0]["project_id"] is not None):
            raise HandoffError(
                "post-dedup native list must still confirm the saved archived attempt 1 thread"
            )
    canonical = receipt.get("successor_thread_id")
    cwd_migration = _current_cwd_migration(receipt)
    if cwd_migration is None:
        local = _scan_local_creation_evidence(
            source_id=receipt["source_thread_id"], operation_ids=operation_ids, identity=identity,
            successor_title=receipt["successor_title"], started_at_epoch_ms=first_started,
            superseded_operation_ids=superseded_operation_ids,
            read_guardian_decisions=False,
        )
        proof_scans = [(local, identity["cwd"])]
    else:
        source_local = _scan_local_creation_evidence(
            source_id=receipt["source_thread_id"], operation_ids=operation_ids, identity=identity,
            successor_title=receipt["successor_title"], started_at_epoch_ms=first_started,
            superseded_operation_ids=superseded_operation_ids,
            migration_target_cwd=cwd_migration["successor_cwd"],
            read_guardian_decisions=False,
        )
        target_identity = {**identity, "cwd": cwd_migration["successor_cwd"]}
        target_local = _scan_local_creation_evidence(
            source_id=receipt["source_thread_id"], operation_ids=operation_ids, identity=target_identity,
            successor_title=receipt["successor_title"], started_at_epoch_ms=first_started,
            superseded_operation_ids=superseded_operation_ids,
            read_guardian_decisions=False,
        )
        target_candidates = {
            item["thread_id"]: item["operation_id"] for item in target_local["candidates"]
        }
        source_candidate_ids = {item["thread_id"] for item in source_local["candidates"]}
        _corroborate_cwd_migration_index_id(
            source_local, target_local, native_list, identity, canonical,
            attempts[-1]["operation_id"], (first_started // 1000) * 1000,
        )
        if (not source_local["complete"] or not target_local["complete"]
                or target_candidates.get(canonical) != attempts[-1]["operation_id"]
                or canonical in source_local.get("migration_conflicting_thread_ids", [])
                or canonical in target_local.get("migration_conflicting_thread_ids", [])
                or canonical in source_candidate_ids):
            raise HandoffError("post-dedup requires the canonical attempt 2 candidate at the registered successor root")
        local = _merge_local_creation_evidence(
            [source_local, target_local], guardian_scan=source_local,
        )
        proof_scans = [
            (source_local, identity["cwd"]),
            (target_local, cwd_migration["successor_cwd"]),
        ]
    verified_archived_project_proof = _verified_archived_attempt1_project_proof(
        archived_project_proof, receipt=receipt, native_list=native_list,
        local_scans=proof_scans, migration=cwd_migration,
    )
    if prior is not None and verified_archived_project_proof is None:
        raise HandoffError("post-dedup requires the saved reconciliation archive project proof again")
    if verified_archived_project_proof is not None:
        if (not _stored_archived_project_proof_valid(prior, receipt)
                or prior.get("thread_id") != verified_archived_project_proof["thread_id"]
                or prior.get("superseded_operation_id") != verified_archived_project_proof["superseded_operation_id"]
                or verified_archived_project_proof["read_thread"]["observed_at_epoch_ms"]
                < prior["read_thread"]["observed_at_epoch_ms"]
                or verified_archived_project_proof["list_projects"]["observed_at_epoch_ms"]
                < prior["list_projects"]["observed_at_epoch_ms"]
                or verified_archived_project_proof["read_thread"]["tool_ref"]
                == prior["read_thread"]["tool_ref"]
                or verified_archived_project_proof["list_projects"]["tool_ref"]
                == prior["list_projects"]["tool_ref"]):
            raise HandoffError("post-dedup requires fresh repeated evidence for the archived attempt 1 project binding")
    existing_orphans = receipt.get("orphan_duplicates", [])
    if not isinstance(existing_orphans, list):
        raise HandoffError("orphan duplicate receipt is invalid")
    previous_orphan_ids = {item.get("thread_id") for item in existing_orphans if isinstance(item, dict)}
    recorded_unmarked_ids = []
    if isinstance(latest_reconciliation, dict):
        reconciliation_local = latest_reconciliation.get("local")
        if isinstance(reconciliation_local, dict):
            recorded_unmarked_ids = reconciliation_local.get("ignored_unmarked_db_thread_ids", [])
    if (not isinstance(recorded_unmarked_ids, list)
            or any(not isinstance(value, str) or not _UUID.fullmatch(value) for value in recorded_unmarked_ids)
            or len(recorded_unmarked_ids) != len(set(recorded_unmarked_ids))):
        raise HandoffError("saved unmarked database ignore list is invalid")
    reconciliation_native = (
        latest_reconciliation.get("native") if isinstance(latest_reconciliation, dict) else None
    )
    reconciliation_local = (
        latest_reconciliation.get("local") if isinstance(latest_reconciliation, dict) else None
    )
    if recorded_unmarked_ids and (
            not isinstance(latest_reconciliation, dict)
            or latest_reconciliation.get("creation_attempt") != 2
            or latest_reconciliation.get("operation_id") != attempts[-1]["operation_id"]
            or latest_reconciliation.get("result") != "successor_found"
            or latest_reconciliation.get("canonical_successor_thread_id") != canonical
            or not isinstance(reconciliation_native, dict)
            or reconciliation_native.get("candidate_thread_ids") != [canonical]
            or not isinstance(reconciliation_local, dict)
            or reconciliation_local.get("candidate_thread_ids") != [canonical]):
        raise HandoffError("saved unmarked database ignores do not match the canonical attempt 2 reconciliation")
    if recorded_unmarked_ids and (
            not isinstance(reconciliation_native, dict)
            or native_list["observed_at_epoch_ms"] <= reconciliation_native.get("observed_at_epoch_ms", 0)
            or native_list["tool_ref"] == reconciliation_native.get("tool_ref")):
        raise HandoffError("post-dedup requires a fresh native readback for saved unmarked database ignores")
    superseded_scan_candidates = _superseded_candidates_from_scans(proof_scans)
    confirmed_archived_superseded_ids = set()
    for thread_id, operation_id in superseded_scan_candidates.items():
        rows = [row for row in native_list["threads"] if row["thread_id"] == thread_id]
        if (operation_id in superseded_operation_ids and len(rows) == 1
                and rows[0]["host_id"] == identity["host_id"]
                and (rows[0]["project_id"] == identity["project_id"]
                     or (rows[0]["project_id"] is None
                         and thread_id == (verified_archived_project_proof or {}).get("thread_id")))
                and rows[0]["created_at_epoch_ms"] >= (first_started // 1000) * 1000
                and rows[0]["archived"] is True):
            confirmed_archived_superseded_ids.add(thread_id)
    ignored_archived_index_ids = _index_only_ambiguities_without_conflicts(
        proof_scans, confirmed_archived_superseded_ids,
    )
    local["ambiguous_thread_ids"] = sorted(
        set(local["ambiguous_thread_ids"]) - ignored_archived_index_ids
    )
    confirmed_unmarked_ids = _confirmed_unmarked_database_noise_ids(
        proof_scans, native_list, identity=identity,
        successor_title=receipt["successor_title"],
        created_not_before=(first_started // 1000) * 1000,
        excluded_ids={canonical},
    )
    ignored_unmarked_ids = set(recorded_unmarked_ids) & confirmed_unmarked_ids
    local["ambiguous_thread_ids"] = sorted(
        set(local["ambiguous_thread_ids"]) - ignored_unmarked_ids
    )
    if (not local["complete"]
            or any(thread_id not in previous_orphan_ids for thread_id in local["ambiguous_thread_ids"])):
        raise HandoffError("post-dedup local session evidence is incomplete or ambiguous")
    local_candidates = {item["thread_id"]: item["operation_id"] for item in local["candidates"]}
    for thread_id, operation_id in superseded_scan_candidates.items():
        if operation_id in superseded_operation_ids and thread_id not in local["ambiguous_thread_ids"]:
            local_candidates[thread_id] = operation_id
    if local_candidates.get(canonical) != attempts[-1]["operation_id"]:
        raise HandoffError("post-dedup local evidence does not identify the canonical attempt 2 successor")
    existing_by_id = {}
    for item in existing_orphans:
        if not isinstance(item, dict) or item.get("thread_id") in existing_by_id:
            raise HandoffError("orphan duplicate receipt is invalid")
        existing_by_id[item["thread_id"]] = item
        if item["thread_id"] not in local_candidates:
            local_candidates[item["thread_id"]] = item.get("operation_id")
    lower_bound = (first_started // 1000) * 1000
    native_by_id = {row["thread_id"]: row for row in native_list["threads"]}
    native_candidates = {}
    foreign_source_ids = set(local.get("foreign_source_thread_ids", []))
    for row in native_list["threads"]:
        if row["thread_id"] == receipt["source_thread_id"] or row["created_at_epoch_ms"] < lower_bound:
            continue
        if row["thread_id"] in foreign_source_ids:
            if row["host_id"] != identity["host_id"] or row["project_id"] != identity["project_id"]:
                raise HandoffError("post-dedup foreign-source local identity conflicts with the native thread list")
            continue
        in_scope = (
            row["host_id"] == identity["host_id"]
            and (row["project_id"] == identity["project_id"]
                 or (row["project_id"] is None
                     and row["thread_id"] == (verified_archived_project_proof or {}).get("thread_id")))
        )
        if not in_scope:
            if (row["thread_id"] in local_candidates
                    or (row["archived"] and row["title"] == receipt["successor_title"])):
                raise HandoffError("post-dedup native identity conflicts with local operation evidence")
            continue
        if row["title"] == receipt["successor_title"] or row["thread_id"] in local_candidates:
            native_candidates[row["thread_id"]] = row
    if any(thread_id not in native_candidates for thread_id in local_candidates):
        raise HandoffError("post-dedup local and native thread lists conflict")
    if any(thread_id not in local_candidates for thread_id in native_candidates):
        raise HandoffError("post-dedup found a same-title native thread without source/operation correlation")
    if canonical not in native_candidates:
        raise HandoffError("post-dedup native list does not contain the canonical successor")
    if native_by_id[canonical]["archived"]:
        raise HandoffError("post-dedup canonical successor is archived; ownership release is blocked")
    orphan_ids = sorted(set(local_candidates) - {canonical})
    requested_receipts = {item["thread_id"]: item for item in archived_orphans}
    if set(requested_receipts) - set(orphan_ids):
        raise HandoffError("archive readback does not match a correlated orphan duplicate")
    orphan_receipts = []
    archive_required = []
    for thread_id in orphan_ids:
        operation_id = local_candidates[thread_id]
        row = native_by_id[thread_id]
        existing = existing_by_id.get(thread_id)
        if existing is not None and existing.get("operation_id") != operation_id:
            raise HandoffError("stored orphan operation_id conflicts with current local correlation")
        requested = requested_receipts.get(thread_id)
        if requested is not None and requested["operation_id"] != operation_id:
            raise HandoffError("orphan archive operation_id does not match local start-message correlation")
        if row["archived"]:
            if requested is not None:
                archive_ref = requested["archive_tool_ref"]
                archive_evidence = "archive_thread"
            elif existing is not None and existing.get("status") == "archived":
                archive_ref = existing["archive_tool_ref"]
                archive_evidence = existing["archive_evidence"]
            elif existing is not None and existing.get("status") == "archive_required":
                raise HandoffError("source archive action has no confirmed archive_thread readback")
            else:
                archive_ref = native_list["tool_ref"]
                archive_evidence = "native_archived_readback"
            status = "archived"
        else:
            if existing is not None and existing.get("status") == "archived":
                raise HandoffError("previously archived orphan is active in the native readback")
            if requested is not None:
                raise HandoffError("orphan archive readback is not reflected in the native archived state")
            status = "archive_required"
            archive_ref = None
            archive_evidence = None
            archive_required.append({"thread_id": thread_id, "operation_id": operation_id})
        orphan_receipt = {
            "thread_id": thread_id,
            "operation_id": operation_id,
            "status": status,
            "first_seen_at_epoch_ms": existing.get("first_seen_at_epoch_ms") if existing else time.time_ns() // 1_000_000,
            "first_seen_native_tool_ref": existing.get("first_seen_native_tool_ref") if existing else native_list["tool_ref"],
            "first_seen_local_source_refs": existing.get("first_seen_local_source_refs") if existing else local["source_refs"],
            "archive_tool_ref": archive_ref,
            "archive_evidence": archive_evidence,
            "archived_at_epoch_ms": time.time_ns() // 1_000_000 if status == "archived" else None,
        }
        if (verified_archived_project_proof is not None
                and thread_id == verified_archived_project_proof["thread_id"]):
            orphan_receipt["archived_project_proof"] = verified_archived_project_proof
        orphan_receipts.append(orphan_receipt)
    receipt["orphan_duplicates"] = orphan_receipts
    if archive_required:
        receipt["post_dedup"] = None
        receipt["post_dedup_scan"] = {
            "creation_attempt": 2,
            "operation_id": attempts[-1]["operation_id"],
            "canonical_successor_thread_id": canonical,
            "native_tool_ref": native_list["tool_ref"],
            "native_observed_at_epoch_ms": native_list["observed_at_epoch_ms"],
            "local_observed_at_epoch_ms": local["observed_at_epoch_ms"],
            "local_source_refs": local["source_refs"],
            "ignored_foreign_source_thread_ids": sorted(foreign_source_ids),
            "ignored_unmarked_db_thread_ids": sorted(ignored_unmarked_ids),
        }
        if cwd_migration is not None:
            receipt["post_dedup_scan"]["cwd_migration"] = cwd_migration
        if verified_archived_project_proof is not None:
            receipt["post_dedup_scan"]["archived_project_proof"] = verified_archived_project_proof
        return {"status": "archive_required", "action": "archive_thread",
                "archive_required": archive_required, "archive_ready": False, "receipt": receipt}
    receipt["post_dedup"] = {
        "creation_attempt": 2,
        "operation_id": attempts[-1]["operation_id"],
        "canonical_successor_thread_id": canonical,
        "verified_at_epoch_ms": time.time_ns() // 1_000_000,
        "native_complete": True,
        "native_observed_at_epoch_ms": native_list["observed_at_epoch_ms"],
        "native_tool_ref": native_list["tool_ref"],
        "local_complete": True,
        "local_observed_at_epoch_ms": local["observed_at_epoch_ms"],
        "local_source_refs": local["source_refs"],
        "ignored_foreign_source_thread_ids": sorted(foreign_source_ids),
        "ignored_unmarked_db_thread_ids": sorted(ignored_unmarked_ids),
        "orphan_thread_ids": orphan_ids,
        "archived_project_proofs": (
            [verified_archived_project_proof] if verified_archived_project_proof is not None else []
        ),
    }
    if cwd_migration is not None:
        receipt["post_dedup"]["cwd_migration"] = cwd_migration
    receipt.pop("post_dedup_scan", None)
    if not _post_dedup_valid(receipt):
        raise HandoffError("post-dedup proof failed its receipt consistency check")
    return {"status": "post_dedup_recorded", "idempotent": False,
            "archive_ready": _archive_ready(receipt), "receipt": receipt}


def _artifacts_module():
    old_dont_write_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        import cux_artifacts as artifacts
    finally:
        sys.dont_write_bytecode = old_dont_write_bytecode
    return artifacts

def _private_fs(path):
    if os.name != "nt" and sys.platform == "darwin":
        return __import__("cux_macos_fs")
    if os.name != "nt" and sys.platform == "linux":
        linux = __import__("cux_linux_fs")
        return linux if linux.managed(path) else None
    return None

def _windows_handoff_root(source_id: str) -> Path:
    if os.name != "nt":
        raise HandoffError("the handoff CLI is supported on Windows only")
    if not _UUID.fullmatch(source_id):
        raise HandoffError("source_thread_id must be a UUID")
    local = os.environ.get("LOCALAPPDATA")
    if not local:
        raise HandoffError("LOCALAPPDATA is unavailable; no fallback is permitted")
    artifacts = _artifacts_module()
    try:
        candidate = Path(local) / "CUX" / "Handoffs" / source_id
        resolved = artifacts._validate_allowlisted_artifact_path(
            candidate,
            root_kind="cux_handoffs",
            local_app_data=local,
            require_child=True,
        )
        return resolved
    except artifacts.ArtifactPathError as exc:
        raise HandoffError("handoff path must resolve under the trusted local Handoffs root") from exc
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise HandoffError("handoff path must resolve under the trusted local Handoffs root") from exc


def _test_root(root_override: str | os.PathLike[str] | None, source_id: str, *, create: bool = True) -> Path:
    """Injectable storage root for unit tests; never exposed as a CLI option."""
    if root_override is None:
        if os.name != "nt" and sys.platform == "darwin":
            import cux_macos_fs as mac
            return mac.root("handoffs", create=create) / source_id
        if os.name != "nt" and sys.platform == "linux":
            import cux_linux_fs as linux
            return linux.root("handoffs", create=create) / source_id
        return _windows_handoff_root(source_id)
    if os.name != "nt" and sys.platform == "darwin":
        raise HandoffError("root overrides are unavailable on macOS")
    return Path(root_override).resolve(strict=False) / source_id


def _safe_root(root: Path, *, create: bool = True) -> Path:
    mac = _private_fs(root)
    if mac is not None:
        if not _UUID.fullmatch(root.name):
            raise HandoffError("handoff directory must be a UUID")
        return mac.child("handoffs", root, create_dirs=create)
    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA")
        if not local:
            raise HandoffError("LOCALAPPDATA is unavailable; no fallback is permitted")
        artifacts = _artifacts_module()
        try:
            if not _UUID.fullmatch(root.name):
                raise artifacts.ArtifactPathError("handoff directory must be one UUID below Handoffs")
            parent = artifacts._validate_allowlisted_artifact_path(
                root.parent, root_kind="cux_handoffs", local_app_data=local,
                require_child=False,
            )
            nominal = Path(local) / "CUX" / "Handoffs"
            private = (Path(local) / "Packages" / artifacts._CODEX_PACKAGE_FAMILY_NAME
                       / "LocalCache" / "Local" / "CUX" / "Handoffs")
            if parent not in (nominal, private):
                raise artifacts.ArtifactPathError("handoff directory must be one UUID below Handoffs")
            resolved = artifacts._validate_allowlisted_artifact_path(
                root,
                root_kind="cux_handoffs",
                local_app_data=local,
                require_child=True,
            )
            return resolved
        except artifacts.ArtifactPathError as exc:
            raise HandoffError("resolved handoff directory must stay under the trusted Handoffs root") from exc
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            raise HandoffError("resolved handoff directory must stay under the trusted Handoffs root") from exc
    return Path(root).resolve(strict=False)


def _assert_under_root(path: Path, root: Path, label: str) -> None:
    try:
        path.resolve(strict=False).relative_to(root)
    except (ValueError, OSError, RuntimeError) as exc:
        raise HandoffError(f"{label} resolves outside the source handoff directory") from exc


def _create_lock_directory(root_override: str | os.PathLike[str] | None = None) -> Path:
    if root_override is not None:
        directory = Path(root_override).resolve(strict=False) / "locks"
        directory.mkdir(parents=True, exist_ok=True)
        return directory
    if os.name != "nt" and sys.platform == "linux":
        import cux_linux_fs as linux
        return linux.root("locks", create=True)
    if os.name != "nt" and sys.platform == "darwin":
        import cux_macos_fs as mac
        directory = mac.root("handoffs", create=True).parent / "locks"
        if not mac._check(directory, private=True, directory=True):
            os.mkdir(directory, 0o700)
        mac._check(directory, private=True, directory=True)
        mac._local(directory)
        return directory
    if os.name != "nt":
        raise HandoffError("machine create-thread lock is supported only on Windows and macOS")
    local = os.environ.get("LOCALAPPDATA")
    if not local:
        raise HandoffError("LOCALAPPDATA is unavailable; no create-thread lock fallback is permitted")
    artifacts = _artifacts_module()
    cux_root = Path(artifacts._resolve_allowlisted_artifact_root("cux_tasks")).parent
    directory = cux_root / "locks"
    try:
        directory.mkdir(exist_ok=True)
        if os.path.normcase(str(directory.resolve(strict=True))) != os.path.normcase(str(directory)):
            raise HandoffError("machine create-thread lock directory resolves outside LOCALAPPDATA/CUX")
    except HandoffError:
        raise
    except OSError as exc:
        raise HandoffError("cannot create the machine create-thread lock directory") from exc
    return directory


def _create_lock_path(root_override: str | os.PathLike[str] | None = None) -> Path:
    return _create_lock_directory(root_override) / "create-thread.lock"


def _read_create_lock(path: Path, fd: int | None = None) -> dict | None:
    owned_fd = fd is None
    if owned_fd:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path, flags)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise HandoffError("existing create-thread lock cannot be read; creation remains blocked") from exc
    try:
        mac = _private_fs(path)
        if mac is not None:
            mac.private_fd(fd)
        os.lseek(fd, 0, os.SEEK_SET)
        raw = os.read(fd, 4096).decode("utf-8")
        if not raw.strip():
            return None
        value = json.loads(raw)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise HandoffError("existing create-thread lock is malformed; creation remains blocked") from exc
    finally:
        if owned_fd:
            os.close(fd)
    if not isinstance(value, dict) or set(value) != _CREATE_LOCK_FIELDS:
        raise HandoffError("existing create-thread lock is malformed; creation remains blocked")
    try:
        value = {
            "source_thread_id": _uuid(value["source_thread_id"], "create lock source_thread_id"),
            "operation_id": _uuid(value["operation_id"], "create lock operation_id"),
            "owner_thread_id": _uuid(value["owner_thread_id"], "create lock owner_thread_id"),
            "acquired_at": _epoch_ms(value["acquired_at"], "create lock acquired_at"),
            "ttl_seconds": value["ttl_seconds"],
        }
    except HandoffError as exc:
        raise HandoffError("existing create-thread lock is malformed; creation remains blocked") from exc
    if type(value["ttl_seconds"]) is not int or value["ttl_seconds"] != _CREATE_LOCK_TTL_SECONDS:
        raise HandoffError("existing create-thread lock is malformed; creation remains blocked")
    return value


def _write_create_lock(fd: int, value: dict) -> None:
    try:
        if sys.platform == "darwin":
            import cux_macos_fs as mac
            mac.private_fd(fd)
        raw = json.dumps(value, ensure_ascii=False, sort_keys=True).encode("utf-8") + b"\n"
        os.ftruncate(fd, 0)
        os.lseek(fd, 0, os.SEEK_SET)
        offset = 0
        while offset < len(raw):
            offset += os.write(fd, raw[offset:])
        os.fsync(fd)
    except OSError as exc:
        raise HandoffError("cannot write the machine create-thread lock") from exc


def _open_create_lock_file(path: Path, *, create: bool) -> int | None:
    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    if create:
        flags |= os.O_CREAT
    try:
        fd = os.open(path, flags, 0o600)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise HandoffError("cannot open the machine create-thread lock") from exc
    try:
        mac = _private_fs(path)
        if mac is not None:
            mac.private_fd(fd)
        os.lseek(fd, 0, os.SEEK_SET)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except OSError as exc:
        os.close(fd)
        raise _busy_create_lock(_read_create_lock(path)) from exc


def _close_create_lock_file(fd: int) -> None:
    try:
        if os.name == "nt":
            import msvcrt
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _busy_create_lock(lock: dict | None) -> HandoffError:
    now_ms = time.time_ns() // 1_000_000
    if lock is None:
        owner = "unknown"
        remaining = "unknown"
    else:
        owner = lock["owner_thread_id"]
        remaining_ms = lock["acquired_at"] + lock["ttl_seconds"] * 1000 - now_ms
        remaining = max(0, (remaining_ms + 999) // 1000)
    return HandoffError(
        f"create-thread lock busy; owner_thread_id={owner}; remaining_ttl_seconds={remaining}"
    )


class CreateLockBusy(HandoffError):
    def __init__(self, owner_thread_id: str, remaining_ttl_seconds: int):
        super().__init__("create-thread lock busy")
        self.owner_thread_id = owner_thread_id
        self.remaining_ttl_seconds = remaining_ttl_seconds


def _acquire_create_lock(source_id: str, operation_id: str, owner_thread_id: str,
                         root_override: str | os.PathLike[str] | None) -> dict | None:
    path = _create_lock_path(root_override)
    now_ms = time.time_ns() // 1_000_000
    lock = {
        "source_thread_id": source_id,
        "operation_id": operation_id,
        "owner_thread_id": owner_thread_id,
        "acquired_at": now_ms,
        "ttl_seconds": _CREATE_LOCK_TTL_SECONDS,
    }
    fd = _open_create_lock_file(path, create=True)
    if fd is None:
        raise HandoffError("cannot open the machine create-thread lock")
    try:
        previous = _read_create_lock(path, fd)
        if previous is not None:
            remaining_ms = previous["acquired_at"] + previous["ttl_seconds"] * 1000 - now_ms
            if remaining_ms > 0:
                raise CreateLockBusy(previous["owner_thread_id"], (remaining_ms + 999) // 1000)
            stale = {
                "source_thread_id": previous["source_thread_id"],
                "operation_id": previous["operation_id"],
                "owner_thread_id": previous["owner_thread_id"],
                "acquired_at": previous["acquired_at"],
                "recovered_at": now_ms,
            }
        else:
            stale = None
        _write_create_lock(fd, lock)
        return stale
    finally:
        _close_create_lock_file(fd)


def _release_create_lock(source_id: str, operation_id: str,
                         root_override: str | os.PathLike[str] | None) -> bool:
    path = _create_lock_path(root_override)
    fd = _open_create_lock_file(path, create=False)
    if fd is None:
        return True
    try:
        lock = _read_create_lock(path, fd)
        if lock is None:
            return True
        if lock["source_thread_id"] != source_id or lock["operation_id"] != operation_id:
            return False
        if lock["owner_thread_id"] != source_id:
            return False
        os.ftruncate(fd, 0)
        os.fsync(fd)
        return True
    finally:
        _close_create_lock_file(fd)


def _atomic_json(path: Path, value: dict) -> None:
    tmp = path.with_name(path.name + ".tmp-" + uuid.uuid4().hex)
    try:
        mac = _private_fs(path)
        if mac is not None:
            mac.child("handoffs", path, file=True)
        stream = (os.fdopen(mac.create_file(tmp), "w", encoding="utf-8", newline="\n") if mac is not None
                  else tmp.open("x", encoding="utf-8", newline="\n"))
        with stream:
            if os.name != "nt" and sys.platform != "darwin":
                os.chmod(tmp, 0o600)
            json.dump(value, stream, ensure_ascii=False, sort_keys=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        if mac is not None:
            mac.sync_dir(path.parent)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def _atomic_text(path: Path, value: str) -> None:
    tmp = path.with_name(path.name + ".tmp-" + uuid.uuid4().hex)
    try:
        mac = _private_fs(path)
        if mac is not None:
            mac.child("handoffs", path, file=True)
        stream = (os.fdopen(mac.create_file(tmp), "w", encoding="utf-8", newline="\n") if mac is not None
                  else tmp.open("x", encoding="utf-8", newline="\n"))
        with stream:
            if os.name != "nt" and sys.platform != "darwin":
                os.chmod(tmp, 0o600)
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        if mac is not None:
            mac.sync_dir(path.parent)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def _read_receipt(path: Path) -> dict:
    try:
        mac = _private_fs(path)
        if mac is not None:
            obj = json.loads(mac.read_file("handoffs", path, None).decode("utf-8"))
        else:
            obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise HandoffError("existing creation receipt is unreadable; reconcile manually") from exc
    if not isinstance(obj, dict):
        raise HandoffError("existing creation receipt is malformed; reconcile manually")
    return obj


def _validate_checkpoint(handoff_path: Path, receipt: dict, source_id: str) -> bytes:
    if receipt.get("source_thread_id") != source_id:
        raise HandoffError("receipt source identity mismatch")
    try:
        mac = _private_fs(handoff_path)
        if mac is not None:
            content = mac.read_file("handoffs", handoff_path, MAX_HANDOFF_BYTES)
        else:
            with handoff_path.open("rb") as stream:
                content = stream.read(MAX_HANDOFF_BYTES + 1)
    except OSError as exc:
        raise HandoffError("HANDOFF.md cannot be read; checkpoint integrity is unknown") from exc
    if len(content) > MAX_HANDOFF_BYTES:
        raise HandoffError(f"HANDOFF.md exceeds {MAX_HANDOFF_BYTES} bytes")
    expected = receipt.get("handoff_sha256")
    if not isinstance(expected, str) or not _HASH.fullmatch(expected):
        raise HandoffError("receipt handoff hash is missing or malformed")
    actual = hashlib.sha256(content).hexdigest()
    if actual != expected.lower():
        raise HandoffError("HANDOFF.md hash does not match receipt; checkpoint tampering requires reconciliation")
    return content


def _correct_prepared_project(data: dict, receipt: dict, content: bytes,
                              handoff_path: Path, receipt_path: Path, root_override) -> dict:
    source_id = receipt["source_thread_id"]
    if _current_thread_id() != source_id:
        raise HandoffError("actual runtime thread ID does not match the source checkpoint")
    if (receipt.get("schema_version") != 2 or receipt.get("state") != "prepared"
            or type(receipt.get("creation_attempt")) is not int or receipt["creation_attempt"] != 0
            or receipt.get("creation_attempts") != [] or receipt.get("superseded_operation_ids") != []
            or receipt.get("creation_reconciliations") != [] or receipt.get("orphan_duplicates") != []
            or any(receipt.get(key) is not None for key in (
                "successor_thread_id", "successor_client_thread_id", "tool_ref", "native_identity",
                "pre_creation_assertions", "first_create_started_at_epoch_ms", "ownership_release",
                "successor_acceptance", "post_dedup", "succession_readback_ref"))
            or receipt.get("succession_readback_confirmed") is not False):
        raise HandoffError("project correction requires untouched prepared/0 before any create attempt")
    old_hash = receipt["handoff_sha256"]
    old_operation = receipt["operation_id"]
    if (_uuid(data["operation_id"], "operation_id") != old_operation
            or not isinstance(data["handoff_sha256"], str)
            or data["handoff_sha256"].lower() != old_hash
            or old_operation != str(uuid.uuid5(uuid.UUID(source_id), old_hash))):
        raise HandoffError("project correction operation or checkpoint hash is stale")
    revisions = receipt.get("checkpoint_revisions")
    corrections = receipt.get("project_corrections", [])
    if not isinstance(revisions, list) or len(revisions) >= 40 or not isinstance(corrections, list) or len(corrections) >= 40:
        raise HandoffError("project correction history is invalid or exhausted")
    lock_path = _create_lock_path(root_override)
    fd = _open_create_lock_file(lock_path, create=False)
    if fd is not None:
        try:
            lock = _read_create_lock(lock_path, fd)
            if lock and lock["source_thread_id"] == source_id:
                raise HandoffError("project correction is blocked by a source create lock")
        finally:
            _close_create_lock_file(fd)
    proof = _project_correction(data["project_correction"], receipt)
    old_project = receipt["project_id"]
    current = proof["current_project_id"]
    old_ref = receipt.get("project_readback_ref") or ""
    new_ref = proof["owner_readback"]["project_readback_ref"]
    body = content.decode("utf-8")
    replacements = {
        f"Project: {old_project}": f"Project: {current}",
        f"Project readback reference: {old_ref or '(not connected)'}":
            f"Project readback reference: {new_ref or '(not connected)'}",
    }
    lines = body.splitlines(keepends=True)
    for before, after in replacements.items():
        matching = [i for i, line in enumerate(lines) if line.rstrip("\r\n") == before]
        if len(matching) != 1:
            raise HandoffError("checkpoint project fields are missing or ambiguous")
        i = matching[0]
        lines[i] = after + lines[i][len(before):]
    body = "".join(lines)
    encoded = body.encode("utf-8")
    if len(encoded) > MAX_HANDOFF_BYTES:
        raise HandoffError("corrected checkpoint exceeds the handoff size limit")
    digest = hashlib.sha256(encoded).hexdigest()
    corrections = [*corrections, {
        "old_project_id": old_project, "operation_id": old_operation, "handoff_sha256": old_hash,
        "project_readback_confirmed": receipt.get("project_readback_confirmed"),
        "project_readback_ref": receipt.get("project_readback_ref"),
        "prepared_project_readback_ref": receipt.get("prepared_project_readback_ref"),
        "previous_handoff": content.decode("utf-8"), "evidence": proof,
    }]
    _atomic_text(handoff_path, body)
    receipt.update(
        project_id=current, handoff_sha256=digest, operation_id=str(uuid.uuid5(uuid.UUID(source_id), digest)),
        native_identity=_native_identity(
            {key: proof["source_readback"][key] for key in ("host_id", "project_id", "cwd")}, current),
        project_readback_ref=new_ref or None, prepared_project_readback_ref=new_ref or None,
        checkpoint_revisions=[*revisions, old_hash], project_corrections=corrections,
    )
    _atomic_json(receipt_path, receipt)
    return {"status": "prepared", "corrected": True, "handoff_sha256": digest, "receipt": receipt}


def _handoff_markdown(data: dict) -> str:
    def section(name: str, value: object) -> str:
        if isinstance(value, list):
            body = "\n".join(f"- {item}" for item in value) or "- (none supplied)"
        elif isinstance(value, bool):
            body = str(value).lower()
        else:
            body = str(value) if value else "(none supplied)"
        return f"## {name}\n{body}"

    fields = [
        "# CUX handoff checkpoint",
        f"Source thread: {data['source_thread_id']}",
        f"Project: {data['project_id']}",
        f"Successor title: {data['successor_title']}",
        f"Project connection: {data['project_connection']}",
        f"Canonical project direction: {data['canonical_direction'] or '(not supplied)'}",
        f"Project readback reference: {data['project_readback_ref'] or '(not connected)'}",
        section("Goal", data["goal"]),
        section("Status", data["status"]),
        section("Active DEV assignments", data["active_dev_assignments"]),
        section("Evidence hashes", data["evidence_hashes"]),
        section("Next action", data["next_action"]),
        section("User constraints", data["user_constraints"]),
        section("Non-goals", data["non_goals"]),
        section("Exact checkout", data["exact_checkout"]),
        section("Changed files", data["changed_files"]),
        section("Dirty state", data["dirty_state"]),
        section("Rotation admission closed", data["admission_closed"]),
        section("Current context reviewed by main", data["main_current_context_reviewed"]),
        section("Drain evidence reference", data["drain_evidence_ref"]),
        section("Started-work inventory complete", data["work_inventory_complete"]),
        section("Started-work drain status", data["drain_status"]),
        section("Open started work", data["open_started_work"]),
        section("Completed work and results", data["completed_work"]),
        section("Unstarted backlog", data["unstarted_backlog"]),
    ]
    if data.get("successor_profile"):
        profile = data["successor_profile"]
        fields.append(f"## Successor model\n{profile['successor_model']} / {profile['successor_thinking']}")
    if data.get("transferred_waits"):
        waits = [
            f"item: {wait['item']} | waiting_on: {wait['waiting_on']} | evidence_ref: {wait['evidence_ref']} | next_step: {wait['next_step']}"
            for wait in data["transferred_waits"]
        ]
        fields.append(section("Transferred external waits", waits))
    result = "\n\n".join(fields).strip() + "\n"
    if len(result) > MAX_HANDOFF_CHARS:
        raise HandoffError(f"rendered HANDOFF.md exceeds {MAX_HANDOFF_CHARS} characters")
    return result


def _check_request(request: object) -> tuple[dict, str]:
    if not isinstance(request, dict):
        raise HandoffError("request must be a JSON object")
    action = request.get("action")
    if not isinstance(action, str):
        raise HandoffError("action must be a supported string")
    is_checkpoint = action in {"prepare", "refresh_checkpoint"}
    fields = _PREPARE_FIELDS if is_checkpoint else _TRANSITIONS.get(action)
    if fields is None:
        raise HandoffError("action must be a supported handoff operation")
    unknown = set(request) - fields
    missing = (fields - set(request)) - (_OPTIONAL_FIELDS & fields) - _OPTIONAL_TRANSITION_FIELDS.get(action, set())
    # Optional values in prepare remain explicit to make checkpoint shape stable.
    if unknown:
        raise HandoffError("unsupported request fields: " + ", ".join(sorted(unknown)))
    if missing:
        raise HandoffError("missing request fields: " + ", ".join(sorted(missing)))
    source_id = _uuid(request["source_thread_id"], "source_thread_id")
    if not is_checkpoint:
        for key in ("successor_thread_id", "archived_thread_id", "navigated_thread_id"):
            if key in request:
                _uuid(request[key], key)
        if action == "record_created" and request.get("successor_id_kind") != "thread_id":
            raise HandoffError("successor_id_kind must be thread_id; client thread IDs are not accepted")
        if action in {"record_created", "mark_creation_unknown"} and "operation_id" in request:
            _uuid(request["operation_id"], "operation_id")
        if action == "record_creation_error":
            _uuid(request["operation_id"], "operation_id")
        if action in {"correct_prepared_project", "bind_existing_successor", "confirm_existing_successor"}:
            _uuid(request["operation_id"], "operation_id")
            if not isinstance(request["handoff_sha256"], str) or not _HASH.fullmatch(request["handoff_sha256"]):
                raise HandoffError("handoff_sha256 must be a SHA-256 hex digest")
        if action == "record_created" and "reconciliation_ref" in request:
            _text(request["reconciliation_ref"], "reconciliation_ref", 512)
        if action == "record_creation_error":
            _text(request["error_ref"], "error_ref", 512)
            _text(request["error_reason"], "error_reason", 1000)
            if "completion_kind" in request and request["completion_kind"] not in {"rpc_error", "rpc_timeout", "permission_denied"}:
                raise HandoffError("unsupported completion_kind")
        if action == "record_no_creation" and request.get("no_successor_confirmed") is not True:
            raise HandoffError("record_no_creation requires a confirmed negative successor readback")
        if action == "record_no_creation":
            _text(request["reconciliation_ref"], "reconciliation_ref", 512)
        if action == "record_archived":
            _uuid(request["release_id"], "release_id")
        if action in {"release_ownership", "accept_ownership", "bootstrap_status"}:
            _uuid(request["successor_thread_id"], "successor_thread_id")
            if not isinstance(request["project_id"], str):
                raise HandoffError("project_id must be text")
            _text(request["project_id"], "project_id", 256)
            hash_key = "checkpoint_sha256" if action == "release_ownership" else "handoff_sha256"
            if not isinstance(request[hash_key], str) or not _HASH.fullmatch(request[hash_key]):
                raise HandoffError(f"{hash_key} must be a SHA-256 hex digest")
            if action == "accept_ownership":
                _uuid(request["release_id"], "release_id")
                if "operation_id" in request:
                    _uuid(request["operation_id"], "operation_id")
            if action == "bootstrap_status":
                _uuid(request["operation_id"], "operation_id")
        if action == "mark_project_connected":
            _text(request["canonical_direction"], "canonical_direction", 500)
            if request.get("project_readback_confirmed") is not True:
                raise HandoffError("mark_project_connected requires confirmed actual readback")
        if action in _BEGIN or action == "release_ownership":
            for key in ("admission_closed", "main_current_context_reviewed", "work_inventory_complete", "clean_checkpoint", "cleanup_confirmed"):
                if not isinstance(request[key], bool):
                    raise HandoffError(f"{key} must be boolean")
            _text(request["drain_evidence_ref"], "drain_evidence_ref", 512)
            if not isinstance(request["drain_status"], str) or request["drain_status"] not in {"complete", "rotation_pending"}:
                raise HandoffError("drain_status must be complete or rotation_pending")
            for key in ("active_dev_assignments", "open_started_work", "completed_work", "unstarted_backlog", "pending_operations"):
                _lines(request[key], key)
            if not isinstance(request["active_subagents"], int) or isinstance(request["active_subagents"], bool) or request["active_subagents"] < 0:
                raise HandoffError("active_subagents must be a non-negative integer")
            if action == "release_ownership" and (
                not isinstance(request["checkpoint_sha256"], str)
                or not _HASH.fullmatch(request["checkpoint_sha256"])
            ):
                raise HandoffError("checkpoint_sha256 must be a SHA-256 hex digest")
        if action in _BEGIN:
            normalized_request = dict(request)
            if "native_identity" in request:
                normalized_request["native_identity"] = _native_identity(
                    request["native_identity"],
                    request["native_identity"].get("project_id") if isinstance(request["native_identity"], dict) else "",
                )
            if "native_list" in request:
                normalized_request["native_list"] = _normalized_native_list(request["native_list"])
        else:
            normalized_request = dict(request)
        if action in {"reconcile_creation", "record_post_dedup", "confirm_existing_successor"}:
            normalized_request["native_list"] = _normalized_native_list(request["native_list"])
        if action == "reconcile_creation" and "cwd_migration" in request:
            normalized_request["cwd_migration"] = _cwd_migration(request["cwd_migration"])
        if action in {"reconcile_creation", "record_post_dedup"} and "archived_project_proof" in request:
            normalized_request["archived_project_proof"] = _normalized_archived_project_proof(
                request["archived_project_proof"],
            )
        if action == "record_post_dedup":
            archived = request["archived_orphans"]
            if not isinstance(archived, list) or len(archived) > 100:
                raise HandoffError("archived_orphans must be a bounded list of official archive readbacks")
            normalized_archived = []
            seen_archived = set()
            for item in archived:
                if not isinstance(item, dict) or set(item) != {"thread_id", "operation_id", "archive_tool_ref"}:
                    raise HandoffError("archived_orphans entries require thread_id, operation_id, and archive_tool_ref")
                thread_id = _uuid(item["thread_id"], "archived_orphans.thread_id")
                if thread_id in seen_archived:
                    raise HandoffError("archived_orphans contains a duplicate thread_id")
                seen_archived.add(thread_id)
                normalized_archived.append({
                    "thread_id": thread_id,
                    "operation_id": _uuid(item["operation_id"], "archived_orphans.operation_id"),
                    "archive_tool_ref": _text(item["archive_tool_ref"], "archived_orphans.archive_tool_ref", 512),
                })
            normalized_request["archived_orphans"] = normalized_archived
        for key in ("project_id", "tool_ref"):
            if key in request:
                _text(request[key], key, 512)
        normalized_request = {**normalized_request, "source_thread_id": source_id}
        if action in _BEGIN or action == "release_ownership":
            normalized_request["transferred_waits"] = _transferred_waits(request.get("transferred_waits", []))
        return normalized_request, action

    project_id = _text(request["project_id"], "project_id", 256)
    title = _text(request["source_title"], "source_title", 200)
    connection = request["project_connection"]
    if not isinstance(connection, str) or connection not in {"connected", "not_connected"}:
        raise HandoffError("project_connection must be connected or not_connected")
    direction = _text(request["canonical_direction"], "canonical_direction", 500, optional=True)
    readback = request["project_readback_confirmed"]
    if not isinstance(readback, bool):
        raise HandoffError("project_readback_confirmed must be boolean")
    readback_ref = _text(request["project_readback_ref"], "project_readback_ref", 512, optional=True)
    if connection == "connected" and (not direction or not readback or not readback_ref):
        raise HandoffError("connected project requires canonical_direction and referenced actual readback")
    if connection == "not_connected" and readback:
        raise HandoffError("not_connected project cannot claim a connected-project readback")
    if connection == "not_connected" and readback_ref:
        raise HandoffError("not_connected project cannot include a connected-project readback reference")
    for key in ("clean_checkpoint", "cleanup_confirmed", "admission_closed", "main_current_context_reviewed", "work_inventory_complete"):
        if not isinstance(request[key], bool):
            raise HandoffError(f"{key} must be boolean")
    _text(request["drain_evidence_ref"], "drain_evidence_ref", 512)
    if not isinstance(request["drain_status"], str) or request["drain_status"] not in {"complete", "rotation_pending"}:
        raise HandoffError("drain_status must be complete or rotation_pending")
    for key in ("active_subagents",):
        if not isinstance(request[key], int) or isinstance(request[key], bool) or request[key] < 0:
            raise HandoffError(f"{key} must be a non-negative integer")
    if not isinstance(request["pending_operations"], list) or len(request["pending_operations"]) > 40:
        raise HandoffError("pending_operations must be a list of at most 40 entries")
    normalized = {
        "source_thread_id": source_id,
        "project_id": project_id,
        "source_title": title,
        "successor_title": next_successor_title(title),
        "goal": _text(request["goal"], "goal", 1200),
        "status": _text(request["status"], "status", 1200),
        "active_dev_assignments": _lines(request["active_dev_assignments"], "active_dev_assignments"),
        "evidence_hashes": _lines(request["evidence_hashes"], "evidence_hashes", hashes=True),
        "next_action": _text(request["next_action"], "next_action", 1200),
        "user_constraints": _filter_stale_version_constraints(_lines(request["user_constraints"], "user_constraints"), title),
        "non_goals": _lines(request["non_goals"], "non_goals"),
        "exact_checkout": _text(request["exact_checkout"], "exact_checkout", 1000),
        "changed_files": _lines(request["changed_files"], "changed_files"),
        "dirty_state": _text(request["dirty_state"], "dirty_state", 1000),
        "clean_checkpoint": request["clean_checkpoint"],
        "cleanup_confirmed": request["cleanup_confirmed"],
        "active_subagents": request["active_subagents"],
        "pending_operations": _lines(request["pending_operations"], "pending_operations"),
        "admission_closed": request["admission_closed"],
        "main_current_context_reviewed": request["main_current_context_reviewed"],
        "work_inventory_complete": request["work_inventory_complete"],
        "drain_evidence_ref": _text(request["drain_evidence_ref"], "drain_evidence_ref", 512),
        "drain_status": request["drain_status"],
        "open_started_work": _lines(request["open_started_work"], "open_started_work"),
        "completed_work": _lines(request["completed_work"], "completed_work"),
        "unstarted_backlog": _lines(request["unstarted_backlog"], "unstarted_backlog"),
        "transferred_waits": _transferred_waits(request.get("transferred_waits", [])),
        "project_connection": connection,
        "canonical_direction": direction,
        "project_readback_confirmed": readback,
        "project_readback_ref": readback_ref,
    }
    if "successor_thinking" in request:
        if request["successor_thinking"] not in ("xhigh", "max"):
            raise HandoffError("successor_thinking must be xhigh or max")
        normalized["successor_thinking"] = request["successor_thinking"]
    _validate_wait_classifications(normalized)
    _handoff_markdown(normalized)
    return normalized, action

def _bind_existing(data, receipt, path, root_override):
    import cux_existing_successor as existing
    lock = _create_lock_path(root_override)
    fd = _open_create_lock_file(lock, create=True)
    if fd is None:
        raise HandoffError("create lock is unavailable")
    try:
        if _read_create_lock(lock, fd) is not None:
            raise HandoffError("resolve the outstanding create lock before binding")
        try:
            result = existing.bind(
                data, receipt, runtime=_current_thread_id(), root=path.parent, codex=_codex_data_root(),
                scan=_scan_local_creation_evidence, rollout_path=_confirmed_rollout_path,
                read_receipt=_read_receipt, same_cwd=_same_windows_path, timestamp_ms=_timestamp_ms,
                freshness_ms=_CREATE_LOCK_TTL_SECONDS * 1000)
        except (ValueError, OSError, sqlite3.Error) as exc:
            raise HandoffError(str(exc)) from exc
        _atomic_json(path, receipt)
        return result
    finally:
        _close_create_lock_file(fd)


def handle(request: object, *, root_override: str | os.PathLike[str] | None = None) -> dict:
    """Execute one lifecycle operation. ``root_override`` is test-only."""
    data, action = _check_request(request)
    source_id = data["source_thread_id"]
    if action == "successor_profile":
        return _successor_profile(source_id, data.get("successor_thinking"))
    if action == "bootstrap_status":
        if _current_thread_id() != data["successor_thread_id"]:
            raise HandoffError("actual runtime thread ID does not match the requested successor")
        root = _safe_root(_test_root(root_override, source_id, create=False), create=False)
        receipt_path = root / "CREATION-RECEIPT.json"
        handoff_path = root / "HANDOFF.md"
        mac = _private_fs(receipt_path)
        if mac is not None:
            mac.child("handoffs", receipt_path, file=True)
        _assert_under_root(receipt_path, root, "creation receipt")
        if not root.is_dir() or not receipt_path.is_file():
            raise HandoffError("checkpoint is missing; prepare it before lifecycle transitions")
        receipt = _read_receipt(receipt_path)
        orphan = _orphan_bootstrap_result(data, receipt)
        if orphan is not None:
            return orphan
        if mac is not None:
            mac.child("handoffs", handoff_path, file=True)
        _assert_under_root(handoff_path, root, "HANDOFF.md")
        if not handoff_path.is_file():
            raise HandoffError("checkpoint is missing; prepare it before lifecycle transitions")
        _validate_checkpoint(handoff_path, receipt, source_id)
        return _bootstrap_status_result(data, receipt)

    root = _safe_root(_test_root(root_override, source_id))
    try:
        root.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise HandoffError(f"cannot create handoff directory: {exc}") from exc
    root = _safe_root(root)
    lock = root / ".lock"
    try:
        mac = _private_fs(lock)
        if mac is not None:
            fd = mac.create_file(lock)
        else:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise HandoffError("handoff is locked by another operation; retry only after reconciliation") from exc
    except OSError as exc:
        raise HandoffError(f"cannot acquire handoff lock: {exc}") from exc
    try:
        os.write(fd, str(os.getpid()).encode("ascii"))
        os.close(fd)
        receipt_path = root / "CREATION-RECEIPT.json"
        handoff_path = root / "HANDOFF.md"
        mac = _private_fs(receipt_path)
        if mac is not None:
            mac.child("handoffs", receipt_path, file=True)
            mac.child("handoffs", handoff_path, file=True)
        _assert_under_root(receipt_path, root, "creation receipt")
        _assert_under_root(handoff_path, root, "HANDOFF.md")
        if action in {"prepare", "refresh_checkpoint"}:
            if _current_thread_id() != source_id:
                raise HandoffError("actual runtime thread ID does not match the source checkpoint")
            existing_receipt = _read_receipt(receipt_path) if receipt_path.is_file() else None
            previous_profile = (existing_receipt or {}).get("successor_profile")
            override = data.get("successor_thinking", (existing_receipt or {}).get("successor_thinking_override"))
            if existing_receipt and (existing_receipt.get("state") != "prepared" or
                                     existing_receipt.get("creation_attempt", 0)):
                # A started operation keeps its original pair, including legacy receipts without one.
                if "successor_thinking" in data and data["successor_thinking"] != (previous_profile or {}).get("successor_thinking"):
                    raise HandoffError("cannot change the successor model of a started operation")
                profile = previous_profile
            else:
                profile = _successor_profile(source_id, override, hint="successor_thinking" not in data)
            if profile:
                data["successor_profile"] = profile
            body = _handoff_markdown(data)
            digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
            if action == "refresh_checkpoint":
                if not receipt_path.is_file() or not handoff_path.is_file():
                    raise HandoffError("checkpoint is missing; prepare it before refresh")
                receipt = _read_receipt(receipt_path)
                _validate_checkpoint(handoff_path, receipt, source_id)
                state = receipt.get("state")
                if receipt.get("schema_version") != 2:
                    raise HandoffError("legacy checkpoint is read-only and cannot attest a drained rotation")
                if state not in {"prepared", "created"}:
                    raise HandoffError("checkpoint refresh requires prepared or created state; reconcile first")
                if state == "prepared" and "existing_successor_binding" in receipt:
                    raise HandoffError("existing successor awaits confirmation")
                if receipt.get("ownership_release") is not None:
                    raise HandoffError("ownership was released; source may perform control-tail reconciliation only")
                previous_drain = receipt.get("drain_snapshot")
                if not isinstance(previous_drain, dict):
                    raise HandoffError("checkpoint has no complete drain schema; archive/create is blocked")
                immutable_bindings = {
                    "project_id": receipt.get("project_id"),
                    "project_connection": receipt.get("project_connection"),
                    "canonical_direction": receipt.get("canonical_direction") or "",
                }
                for key, previous_value in immutable_bindings.items():
                    if data[key] != previous_value:
                        raise HandoffError(f"checkpoint refresh cannot change immutable {key} binding")
                _refresh_drain(data, previous_drain)
                body = _handoff_markdown(data)
                digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
                revisions = receipt.get("checkpoint_revisions")
                if not isinstance(revisions, list):
                    raise HandoffError("checkpoint revision history is invalid or exhausted")
                if (state == "prepared" and receipt.get("aborted_timeout_attempts")
                        and str(uuid.uuid5(uuid.UUID(source_id), digest)) in receipt.get("superseded_operation_ids", [])):
                    raise HandoffError("refresh_checkpoint must produce a new operation_id")
                revisions.append(receipt["handoff_sha256"])
                _atomic_text(handoff_path, body)
                receipt.update(
                    handoff_sha256=digest,
                    drain_snapshot=_drain_snapshot(data),
                    checkpoint_revisions=revisions,
                )
                if profile:
                    receipt["successor_profile"] = profile
                    receipt["successor_thinking_override"] = override
                if state == "prepared" and int(receipt.get("creation_attempt", 0)) == 0:
                    receipt["operation_id"] = str(uuid.uuid5(uuid.UUID(source_id), digest))
                    receipt.setdefault("prepared_at_epoch_ms", time.time_ns() // 1_000_000)
                _atomic_json(receipt_path, receipt)
                return {"status": state, "refreshed": True, "handoff_sha256": digest, "receipt": receipt}
            if receipt_path.exists() or handoff_path.exists():
                receipt = _read_receipt(receipt_path)
                existing = _validate_checkpoint(handoff_path, receipt, source_id)
                if receipt.get("handoff_sha256") != digest or existing != body.encode("utf-8"):
                    raise HandoffError("a checkpoint already exists with different bytes; reset is forbidden")
                return {"status": receipt.get("state"), "idempotent": True, "handoff_sha256": digest, "receipt": receipt}
            _atomic_text(handoff_path, body)
            receipt = {
                "schema_version": 2,
                "state": "prepared",
                "prepared_at_epoch_ms": time.time_ns() // 1_000_000,
                "source_thread_id": source_id,
                "project_id": data["project_id"],
                "successor_title": data["successor_title"],
                "successor_profile": profile,
                "successor_thinking_override": override,
                "native_identity": None,
                "project_connection": data["project_connection"],
                "canonical_direction": data["canonical_direction"] or None,
                "project_readback_confirmed": data["project_readback_confirmed"],
                "project_readback_ref": data["project_readback_ref"] or None,
                "prepared_project_readback_ref": data["project_readback_ref"] or None,
                "succession_readback_confirmed": False,
                "succession_readback_ref": None,
                "handoff_sha256": digest,
                "operation_id": str(uuid.uuid5(uuid.UUID(source_id), digest)),
                "successor_thread_id": None,
                "successor_client_thread_id": None,
                "tool_ref": None,
                "pre_creation_assertions": None,
                "creation_attempt": 0,
                "creation_attempts": [],
                "superseded_operation_ids": [],
                "creation_reconciliations": [],
                "orphan_duplicates": [],
                "post_dedup": None,
                "drain_snapshot": _drain_snapshot(data),
                "checkpoint_revisions": [],
                "ownership_release": None,
                "successor_acceptance": None,
            }
            _atomic_json(receipt_path, receipt)
            return {"status": "prepared", "idempotent": False, "handoff_sha256": digest, "receipt": receipt}

        if not receipt_path.is_file() or not handoff_path.is_file():
            raise HandoffError("checkpoint is missing; prepare it before lifecycle transitions")
        receipt = _read_receipt(receipt_path)
        content = _validate_checkpoint(handoff_path, receipt, source_id)
        state = receipt.get("state")
        if action == "status":
            return {
                "status": state,
                "archive_ready": _archive_ready(receipt),
                "ownership_released": _ownership_released(receipt),
                "successor_accepted": _successor_accepted(receipt),
                "receipt": receipt,
            }
        if receipt.get("schema_version") != 2:
            raise HandoffError("legacy receipt is read-only; no create/archive readiness is inferred")
        if action == "correct_prepared_project":
            return _correct_prepared_project(data, receipt, content, handoff_path, receipt_path, root_override)
        if action == "confirm_existing_successor":
            return _bind_existing(data, receipt, receipt_path, root_override)
        if action in _BEGIN:
            if "existing_successor_binding" in receipt:
                raise HandoffError("existing successor already reserved; check its confirmation")
            if state == "pending_creation":
                raise HandoffError("creation is already pending; reconcile before any create call")
            if state in {"creation_unknown", "created", "archived", "navigated"}:
                raise HandoffError("creation is pending/unknown or already created; reconcile, do not create again")
            if state != "prepared":
                raise HandoffError("creation gate requires a prepared checkpoint")
            if _current_thread_id() != source_id:
                raise HandoffError("actual runtime thread ID does not match the source checkpoint")
            if receipt.get("schema_version") != 2 or not isinstance(receipt.get("drain_snapshot"), dict):
                raise HandoffError("legacy or incomplete checkpoint cannot pass the started-work drain gate")
            profile = receipt.get("successor_profile")
            if not isinstance(profile, dict):
                raise HandoffError("checkpoint has no successor profile; refresh before creating")
            if "successor_profile" in data and data["successor_profile"] != profile:
                raise HandoffError("requested successor profile differs from the checkpoint")
            if not receipt.get("creation_attempt") and _successor_profile(source_id, receipt.get("successor_thinking_override"), hint=True) != profile:
                raise HandoffError("source successor profile changed; refresh the checkpoint before creating")
            access_preflight = None
            if receipt.get("project_connection") == "connected":
                if "successor_access_preflight" not in data:
                    raise HandoffError("connected project requires successor_access_preflight before creation")
                # References and bindings are the caller's attestation. This helper
                # validates their shape and scope, but cannot prove a grant exists.
                access_preflight = _successor_access_preflight(
                    data["successor_access_preflight"],
                    project_id=receipt["project_id"],
                    canonical_direction=receipt["canonical_direction"],
                )
            elif "successor_access_preflight" in data:
                raise HandoffError("not_connected project cannot claim successor_access_preflight")
            # Readiness evidence is supplied again by main immediately before the
            # external tool call; the helper verifies structure and freshness,
            # not the truth of main's inventory or native app state.
            _require_drained(data, "begin creation")
            if _drain_snapshot(data) != receipt.get("drain_snapshot"):
                raise HandoffError("cannot begin creation: drain inventory changed; refresh_checkpoint first")
            attempt_number = int(receipt.get("creation_attempt", 0)) + 1
            if attempt_number > 2:
                raise HandoffError("automatic successor creation is limited to one retry; stop for human reconciliation")
            identity = data.get("native_identity")
            if identity is None and attempt_number != 1:
                raise HandoffError("retry requires confirmed source native_identity")
            if identity is not None and identity["project_id"] != receipt.get("project_id"):
                raise HandoffError("native_identity project does not match the checkpoint project")
            previous_identity = receipt.get("native_identity")
            if previous_identity is not None and previous_identity != identity:
                raise HandoffError("native source identity changed between creation attempts")
            required = {key: data[key] for key in sorted(_DRAIN_GATE_FIELDS)
                        if key != "transferred_waits" or data[key]}
            if access_preflight is not None:
                required["successor_access_preflight"] = access_preflight
            if action == "bind_existing_successor":
                receipt.update(native_identity=identity, pre_creation_assertions=required)
                return _bind_existing(data, receipt, receipt_path, root_override)
            attempts = receipt.get("creation_attempts")
            previous_attempt_count = int(receipt.get("creation_attempt", 0))
            if attempts is None and previous_attempt_count == 0:
                attempts = []
            if not isinstance(attempts, list) or len(attempts) != previous_attempt_count:
                raise HandoffError("durable creation attempt history is invalid; reconcile manually")
            if attempt_number == 2 or receipt.get("aborted_timeout_attempts"):
                import cux_creation_recovery as recovery
                checks = dict(scan=_scan_local_creation_evidence, guardian_allow=_fresh_guardian_allow,
                              freshness_ms=_CREATE_LOCK_TTL_SECONDS * 1000)
                try:
                    if attempt_number == 2:
                        recovery.require_legacy_retry(receipt, **checks)
                    else:
                        recovery.require_reset_retry(receipt, data.get("native_list"), **checks)
                except ValueError as exc:
                    raise HandoffError(str(exc)) from exc
            started_at = time.time_ns() // 1_000_000
            operation_id = (
                _uuid(receipt.get("operation_id"), "prepared operation_id")
                if attempt_number == 1 else str(uuid.uuid4())
            )
            owner_thread_id = _current_thread_id()
            try:
                stale_lock = _acquire_create_lock(source_id, operation_id, owner_thread_id, root_override)
            except CreateLockBusy as exc:
                return {"status": "create_lock_busy", "owner_thread_id": exc.owner_thread_id,
                        "remaining_ttl_seconds": exc.remaining_ttl_seconds}
            recoveries = receipt.get("stale_create_lock_recoveries", [])
            if stale_lock is not None:
                if not isinstance(recoveries, list) or len(recoveries) >= 40:
                    _release_create_lock(source_id, operation_id, root_override)
                    raise HandoffError("stale create-thread lock recovery history is invalid or exhausted")
                recoveries.append(stale_lock)
                receipt["stale_create_lock_recoveries"] = recoveries
            receipt["state"] = "pending_creation"
            if identity is not None:
                receipt["native_identity"] = identity
            receipt["pre_creation_assertions"] = required
            receipt["creation_attempt"] = attempt_number
            receipt["operation_id"] = operation_id
            if attempt_number == 1:
                receipt["first_create_started_at_epoch_ms"] = min([started_at] + [item["started_at_epoch_ms"] for item in receipt.get("aborted_timeout_attempts", [])])
            attempts.append({
                "creation_attempt": attempt_number,
                "operation_id": operation_id,
                "successor_profile": profile,
                "started_at_epoch_ms": started_at,
                "unknown_at_epoch_ms": None,
                "result": "pending",
            })
            receipt["creation_attempts"] = attempts
            try:
                _atomic_json(receipt_path, receipt)
            except BaseException:
                _release_create_lock(source_id, operation_id, root_override)
                raise
            return {"status": receipt["state"], "receipt": receipt}
        if action == "release_ownership":
            if state != "created":
                raise HandoffError("ownership release requires a ready created successor")
            if not _successor_binding_valid(receipt):
                raise HandoffError("ownership release successor UUID does not match the durable creation attempt")
            if int(receipt.get("creation_attempt", 0)) >= 2 and not _post_dedup_valid(receipt):
                raise HandoffError("attempt 2 requires recorded post-dedup proof before ownership release")
            if _current_thread_id() != source_id:
                raise HandoffError("only the actual source thread can release its ownership")
            if receipt.get("schema_version") != 2 or not isinstance(receipt.get("drain_snapshot"), dict):
                raise HandoffError("legacy or incomplete checkpoint cannot pass the started-work drain gate")
            if request["successor_thread_id"] != receipt.get("successor_thread_id"):
                raise HandoffError("ownership release successor UUID does not match the ready thread")
            if _text(request["project_id"], "project_id", 256) != receipt.get("project_id"):
                raise HandoffError("ownership release project does not match the checkpoint project")
            if receipt.get("project_connection") == "connected" and receipt.get("succession_readback_confirmed") is not True:
                raise HandoffError("connected project requires successor project readback before ownership release")
            _require_drained(data, "release source ownership")
            if _drain_snapshot(data) != receipt.get("drain_snapshot"):
                raise HandoffError("cannot release ownership: drain inventory changed; refresh_checkpoint first")
            if data["checkpoint_sha256"].lower() != receipt.get("handoff_sha256"):
                raise HandoffError("cannot release ownership: checkpoint hash is stale")
            existing_release = receipt.get("ownership_release")
            if existing_release is not None:
                if (
                    _ownership_released(receipt)
                    and
                    isinstance(existing_release, dict)
                    and existing_release.get("successor_thread_id") == request["successor_thread_id"]
                    and existing_release.get("checkpoint_sha256") == receipt.get("handoff_sha256")
                ):
                    return {"status": state, "idempotent": True, "ownership_released": True, "release_id": existing_release.get("release_id"), "receipt": receipt}
                raise HandoffError("ownership release is irreversible and already recorded")
            release = {
                "release_id": str(uuid.uuid4()),
                "source_thread_id": source_id,
                "checkpoint_sha256": receipt["handoff_sha256"],
                "successor_thread_id": request["successor_thread_id"],
                "project_id": receipt["project_id"],
                "drain_snapshot": _drain_snapshot(data),
                "clean_checkpoint": True,
                "cleanup_confirmed": True,
                "active_subagents": 0,
                "pending_operations": [],
                "source_may_continue_work": False,
            }
            receipt["ownership_release"] = release
            _atomic_json(receipt_path, receipt)
            return {"status": state, "archive_ready": _archive_ready(receipt), "ownership_released": _ownership_released(receipt), "release_id": release["release_id"], "receipt": receipt}
        if action == "accept_ownership":
            release = receipt.get("ownership_release")
            if state not in {"created", "archived", "navigated"} or not _ownership_released(receipt) or not isinstance(release, dict):
                raise HandoffError("successor cannot accept ownership before durable source release")
            actual_thread_id = _current_thread_id()
            if actual_thread_id != receipt.get("successor_thread_id"):
                raise HandoffError("actual runtime thread ID is not the recorded successor")
            if request["successor_thread_id"] != receipt.get("successor_thread_id"):
                raise HandoffError("acceptance thread UUID is not the recorded successor")
            if request["successor_thread_id"] != actual_thread_id:
                raise HandoffError("requested successor ID does not match actual runtime thread ID")
            if _text(request["project_id"], "project_id", 256) != receipt.get("project_id"):
                raise HandoffError("acceptance project does not match the handoff project")
            if request["release_id"] != release.get("release_id"):
                raise HandoffError("acceptance release authority does not match the durable receipt")
            if request["handoff_sha256"].lower() != receipt.get("handoff_sha256"):
                raise HandoffError("acceptance handoff hash does not match the validated checkpoint")
            if "operation_id" in request and request["operation_id"] != _uuid(receipt.get("operation_id"), "receipt operation_id"):
                raise HandoffError("acceptance operation_id does not match the durable receipt")
            previous_acceptance = receipt.get("successor_acceptance")
            acceptance = {
                "successor_thread_id": request["successor_thread_id"],
                "project_id": receipt["project_id"],
                "release_id": release["release_id"],
                "handoff_sha256": receipt["handoff_sha256"],
                "handoff_hash_validated": True,
            }
            if previous_acceptance is not None and previous_acceptance != acceptance:
                raise HandoffError("successor ownership was already accepted by a different identity")
            repeated = previous_acceptance is not None
            if not repeated:
                receipt["successor_acceptance"] = acceptance
                _atomic_json(receipt_path, receipt)
            return {
                "status": state,
                "ownership_accepted": True,
                "release_id": release["release_id"],
                "operation_id": receipt.get("operation_id"),
                "idempotent": repeated,
                "receipt": receipt,
            }
        if action == "record_creation_error":
            if state == "creation_error":
                attempts = receipt.get("creation_attempts")
                last = attempts[-1] if isinstance(attempts, list) and attempts else None
                if (isinstance(last, dict) and last.get("operation_id") == request["operation_id"]
                        and last.get("result") == "creation_error"
                        and last.get("error_ref") == request["error_ref"]
                        and last.get("error_reason") == request["error_reason"]):
                    _release_create_lock(source_id, request["operation_id"], root_override)
                    return {"status": state, "idempotent": True, "receipt": receipt}
            if state not in {"pending_creation", "creation_unknown"}:
                raise HandoffError("record_creation_error requires a pending or unknown create_thread call")
            if request["operation_id"] != receipt.get("operation_id"):
                raise HandoffError("record_creation_error operation_id does not match the active attempt")
            attempts = receipt.get("creation_attempts")
            if not isinstance(attempts, list) or not attempts or attempts[-1].get("operation_id") != request["operation_id"]:
                raise HandoffError("durable creation attempt is missing; reconcile manually")
            attempts[-1]["result"] = attempts[-1]["terminal_result"] = "creation_error"
            attempts[-1]["error_ref"] = _text(request["error_ref"], "error_ref", 512)
            attempts[-1]["error_reason"] = _text(request["error_reason"], "error_reason", 1000)
            attempts[-1]["completion_kind"] = request.get("completion_kind")
            attempts[-1]["failed_at_epoch_ms"] = time.time_ns() // 1_000_000
            receipt["creation_attempts"] = attempts
            receipt["state"] = "creation_error"
            _atomic_json(receipt_path, receipt)
            _release_create_lock(source_id, request["operation_id"], root_override)
            return {"status": "creation_error", "receipt": receipt}
        if action == "mark_creation_unknown":
            if state == "creation_unknown":
                return {"status": state, "idempotent": True,
                        "stop_to_human": bool(receipt.get("manual_reconciliation_required")),
                        "operation_id": receipt.get("operation_id"),
                        "creation_attempt": receipt.get("creation_attempt"), "receipt": receipt}
            if state != "pending_creation":
                raise HandoffError("only pending_creation can become creation_unknown")
            if "operation_id" in request and request["operation_id"] != receipt.get("operation_id"):
                raise HandoffError("creation_unknown operation_id does not match the active attempt")
            if (int(receipt.get("creation_attempt", 0)) >= 2 or receipt.get("aborted_timeout_attempts")) and "operation_id" not in request:
                raise HandoffError("attempt 2 creation_unknown requires its durable operation_id")
            attempts = receipt.get("creation_attempts")
            if not isinstance(attempts, list) or not attempts or attempts[-1].get("operation_id") != receipt.get("operation_id"):
                raise HandoffError("durable creation attempt is missing; reconcile manually")
            unknown_at = time.time_ns() // 1_000_000
            attempts[-1]["unknown_at_epoch_ms"] = unknown_at
            attempts[-1]["result"] = "creation_unknown"
            receipt["state"] = "creation_unknown"
            receipt["creation_attempts"] = attempts
            stop_to_human = int(receipt.get("creation_attempt", 0)) >= 2
            if stop_to_human:
                receipt["manual_reconciliation_required"] = True
            _atomic_json(receipt_path, receipt)
            return {"status": receipt["state"], "stop_to_human": stop_to_human,
                    "operation_id": receipt.get("operation_id"),
                    "creation_attempt": receipt.get("creation_attempt"),
                    "unknown_at_epoch_ms": unknown_at, "receipt": receipt}
        if action == "reconcile_creation":
            if state not in {"creation_unknown", "creation_error"}:
                raise HandoffError("creation reconciliation requires an unknown or terminal outcome")
            if ("cwd_migration" in data and _current_thread_id() != source_id):
                raise HandoffError("cwd migration evidence may be supplied only by the actual source thread")
            result = _reconcile_creation(
                receipt, data["native_list"], data.get("cwd_migration"),
                data.get("archived_project_proof"),
            )
            _atomic_json(receipt_path, receipt)
            if result.get("status") == "created":
                _release_create_lock(source_id, receipt.get("operation_id"), root_override)
            return result
        if action == "record_no_creation":
            import cux_creation_recovery as recovery
            reconciliations = receipt.get("creation_reconciliations")
            latest = reconciliations[-1] if isinstance(reconciliations, list) and reconciliations else None
            if state == "prepared" and isinstance(latest, dict) and latest.get("record_no_creation_ref") == request["reconciliation_ref"]:
                _release_create_lock(source_id, latest["operation_id"], root_override)
                return {"status": "prepared", "idempotent": True, "stop_to_human": False, "receipt": receipt}
            if state != "creation_error" or _current_thread_id() != source_id:
                raise HandoffError("only the source with a recorded terminal RPC failure can reset creation")
            attempts = receipt.get("creation_attempts")
            if not isinstance(attempts, list) or not attempts or not isinstance(latest, dict):
                raise HandoffError("record_no_creation requires a recorded terminal attempt and absence proof")
            now_ms = time.time_ns() // 1_000_000
            attempt = attempts[-1]
            local = _scan_local_creation_evidence(
                source_id=source_id, operation_ids=[receipt["operation_id"]],
                identity=receipt["native_identity"], successor_title=receipt["successor_title"],
                started_at_epoch_ms=receipt["first_create_started_at_epoch_ms"],
                superseded_operation_ids=receipt.get("superseded_operation_ids", []),
            )
            if _fresh_guardian_allow(local, source_id=source_id, project_id=receipt["project_id"],
                    operation_id=receipt["operation_id"], started_at_epoch_ms=attempt["started_at_epoch_ms"],
                    newer_than_epoch_ms=latest.get("observed_at_epoch_ms", 0), now_ms=now_ms):
                raise HandoffError("in-flight Guardian decision requires reconciliation")
            try:
                updated = recovery.reset_empty_attempt(receipt, request["reconciliation_ref"], now_ms, local,
                                                       freshness_ms=_CREATE_LOCK_TTL_SECONDS * 1000)
            except ValueError as exc:
                raise HandoffError(str(exc)) from exc
            _atomic_json(receipt_path, updated)
            _release_create_lock(source_id, receipt["operation_id"], root_override)
            return {"status": "prepared", "next_action": "refresh_checkpoint", "stop_to_human": False,
                    "superseded_operation_id": receipt["operation_id"], "receipt": updated}
        if action == "record_post_dedup":
            if state != "created" or int(receipt.get("creation_attempt", 0)) < 2:
                raise HandoffError("post-dedup proof applies only after a created second attempt")
            if receipt.get("ownership_release") is not None:
                raise HandoffError("post-dedup proof must be recorded before ownership release")
            result = _record_post_dedup(
                receipt, data["native_list"], data["archived_orphans"],
                data.get("archived_project_proof"),
            )
            _atomic_json(receipt_path, receipt)
            return result
        if action == "mark_project_connected":
            successor = _uuid(request["successor_thread_id"], "successor_thread_id")
            project = _text(request["project_id"], "project_id", 256)
            direction = _text(request["canonical_direction"], "canonical_direction", 500)
            reference = _text(request["tool_ref"], "tool_ref", 512)
            if state != "created":
                raise HandoffError("project connection readback requires a created successor")
            if receipt.get("project_connection") != "connected":
                raise HandoffError("mark_project_connected records succession readback only; explicit project opt-in (project_connection='connected') is required")
            if successor != receipt.get("successor_thread_id"):
                raise HandoffError("project connection readback successor does not match the created thread")
            if project != receipt.get("project_id"):
                raise HandoffError("connected project does not match checkpoint project")
            if not receipt.get("canonical_direction") or direction != receipt["canonical_direction"]:
                raise HandoffError("connected readback must preserve the recorded canonical direction")
            if receipt.get("succession_readback_confirmed") is True:
                return {"status": "connected", "idempotent": True, "archive_ready": _archive_ready(receipt), "receipt": receipt}
            receipt["succession_readback_confirmed"] = True
            receipt["succession_readback_ref"] = reference
            _atomic_json(receipt_path, receipt)
            return {"status": "connected", "archive_ready": _archive_ready(receipt), "receipt": receipt}
        if action == "record_created":
            successor = _uuid(request["successor_thread_id"], "successor_thread_id")
            project = _text(request["project_id"], "project_id", 256)
            tool_ref = _text(request["tool_ref"], "tool_ref", 512)
            if successor == source_id:
                raise HandoffError("successor must be a distinct thread UUID")
            if project != receipt.get("project_id"):
                raise HandoffError("successor project does not match checkpoint project")
            if "operation_id" in request and request["operation_id"] != receipt.get("operation_id"):
                raise HandoffError("record_created operation_id does not match the active attempt")
            if (int(receipt.get("creation_attempt", 0)) >= 2 or receipt.get("aborted_timeout_attempts")) and "operation_id" not in request:
                raise HandoffError("attempt 2 or reset record_created requires its durable operation_id")
            if state == "created" and receipt.get("successor_thread_id") == successor:
                _release_create_lock(source_id, receipt.get("operation_id"), root_override)
                return {"status": state, "idempotent": True, "archive_ready": _archive_ready(receipt), "receipt": receipt}
            if state not in {"pending_creation", "creation_unknown"} and not (state == "creation_error" and int(receipt.get("creation_attempt", 0)) >= 2):
                raise HandoffError("record_created requires pending_creation or creation_unknown")
            attempts = receipt.get("creation_attempts")
            if not isinstance(attempts, list) or not attempts or attempts[-1].get("operation_id") != receipt.get("operation_id"):
                raise HandoffError("durable creation attempt is missing; reconcile manually")
            reconciliation_ref = request.get("reconciliation_ref")
            if state in {"creation_unknown", "creation_error"} and int(receipt.get("creation_attempt", 0)) >= 2:
                reconciliations = receipt.get("creation_reconciliations")
                latest = reconciliations[-1] if isinstance(reconciliations, list) and reconciliations else None
                if (not isinstance(reconciliation_ref, str) or not isinstance(latest, dict)
                        or latest.get("reconciliation_id") != reconciliation_ref
                        or latest.get("result") != "successor_found"
                        or latest.get("creation_attempt") != 2
                        or latest.get("operation_id") != receipt.get("operation_id")
                        or successor not in latest.get("native", {}).get("candidate_thread_ids", [])
                        or successor not in latest.get("local", {}).get("candidate_thread_ids", [])
                        or latest.get("native", {}).get("complete") is not True
                        or latest.get("local", {}).get("complete") is not True
                        or tool_ref != latest.get("native", {}).get("tool_ref")):
                    raise HandoffError("attempt 2 record_created requires the latest two-source reconciliation_ref")
            elif reconciliation_ref is not None:
                raise HandoffError("reconciliation_ref is accepted only for an unknown second attempt")
            confirmed_at = time.time_ns() // 1_000_000
            attempts[-1]["result"] = "created"
            attempts[-1]["successor_thread_id"] = successor
            attempts[-1]["confirmed_at_epoch_ms"] = confirmed_at
            if reconciliation_ref is not None:
                attempts[-1]["reconciliation_ref"] = reconciliation_ref
            receipt["creation_attempts"] = attempts
            receipt.update(state="created", successor_thread_id=successor, successor_id_kind="thread_id", successor_client_thread_id=None, tool_ref=tool_ref)
            receipt["creation_confirmed_at_epoch_ms"] = confirmed_at
            _atomic_json(receipt_path, receipt)
            _release_create_lock(source_id, receipt.get("operation_id"), root_override)
            return {"status": "created", "archive_ready": _archive_ready(receipt), "receipt": receipt}
        if action == "record_archived":
            archived = _uuid(request["archived_thread_id"], "archived_thread_id")
            release = receipt.get("ownership_release")
            if receipt.get("project_connection") == "connected" and receipt.get("succession_readback_confirmed") is not True:
                raise HandoffError("connected project requires successor project readback before source archive")
            if int(receipt.get("creation_attempt", 0)) >= 2 and not _post_dedup_valid(receipt):
                raise HandoffError("attempt 2 requires recorded post-dedup proof before ownership release")
            if not _ownership_released(receipt) or not isinstance(release, dict) or request["release_id"] != release.get("release_id"):
                raise HandoffError("source archive requires the current durable ownership-release authority")
            if state == "archived" and archived == source_id:
                return {"status": state, "idempotent": True, "receipt": receipt}
            if state != "created" or archived != source_id:
                raise HandoffError("archive receipt requires a created successor and the source thread UUID")
            receipt.update(state="archived", archive_tool_ref=_text(request["tool_ref"], "tool_ref", 512))
            _atomic_json(receipt_path, receipt)
            return {"status": "archived", "receipt": receipt}
        if action == "record_navigated":
            navigated = _uuid(request["navigated_thread_id"], "navigated_thread_id")
            if state == "navigated" and navigated == receipt.get("successor_thread_id"):
                return {"status": state, "idempotent": True, "receipt": receipt}
            if state != "archived" or navigated != receipt.get("successor_thread_id"):
                raise HandoffError("navigation requires archived source and the recorded successor UUID")
            receipt.update(state="navigated", navigation_tool_ref=_text(request["tool_ref"], "tool_ref", 512))
            _atomic_json(receipt_path, receipt)
            return {"status": "navigated", "receipt": receipt}
        raise HandoffError("unsupported lifecycle action")
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            lock.unlink()
        except FileNotFoundError:
            pass

def _read_request(args: argparse.Namespace) -> object:
    if args.request_file:
        if os.name == "nt":
            local = os.environ.get("LOCALAPPDATA")
            if not local:
                raise HandoffError("LOCALAPPDATA is unavailable; request-file must be under local CUX")
            request_path = _validate_request_file(args.request_file, local_app_data=local)
        elif sys.platform in ("darwin", "linux"):
            mac = _private_fs(Path(args.request_file))
            if mac is None:
                raise HandoffError("request-file must be under private CUX tasks")
            raw = mac.read_file("tasks", Path(args.request_file), MAX_REQUEST_BYTES)
            request_path = None
        else:
            raise HandoffError("request-file is supported only on Windows; send JSON on stdin")
        if request_path is not None:
            with request_path.open("rb") as stream:
                raw = stream.read(MAX_REQUEST_BYTES + 1)
    else:
        raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    if len(raw) > MAX_REQUEST_BYTES:
        raise HandoffError(f"request exceeds {MAX_REQUEST_BYTES} bytes")

    def reject_duplicate_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise HandoffError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=reject_duplicate_keys)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise HandoffError("request must be valid UTF-8 JSON") from exc

def _validate_request_file(path: str | os.PathLike[str], *, local_app_data: str) -> Path:
    """Resolve a request below the exact local CUX/tasks root."""
    artifacts = _artifacts_module()
    try:
        request_path = artifacts._validate_allowlisted_artifact_path(
            path,
            root_kind="cux_tasks",
            local_app_data=local_app_data,
            require_child=True,
        )
    except artifacts.ArtifactPathError as exc:
        raise HandoffError("request-file must resolve under local %LOCALAPPDATA%/CUX/tasks") from exc
    except (OSError, RuntimeError, ValueError) as exc:
        raise HandoffError("request-file must resolve under local %LOCALAPPDATA%/CUX/tasks") from exc
    return request_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--request-file")
    source.add_argument("--stdin", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = handle(_read_request(args))
        sys.stdout.write(json.dumps(result, ensure_ascii=False, sort_keys=True) + "\n")
        return 0
    except (HandoffError, OSError) as exc:
        sys.stderr.write(f"handoff blocked: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
