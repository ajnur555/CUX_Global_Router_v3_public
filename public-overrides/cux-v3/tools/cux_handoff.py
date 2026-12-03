"""Durable, local checkpoint lifecycle for explicit CUX chat succession.

This helper records handoff state only. The calling main chat must create,
archive, and navigate chats with the official app tools and feed their actual
responses back here; this module never calls a provider or app API.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import uuid

MAX_REQUEST_BYTES = 32_000
MAX_HANDOFF_BYTES = 32_000
MAX_HANDOFF_CHARS = 8_000
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HASH = re.compile(r"^[0-9a-fA-F]{64}$")
_TRAILING_VERSION = re.compile(r"^(.*?)(?:\s+v)(\d+)\.(\d+)$", re.IGNORECASE)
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
    "project_id", "source_title", "goal", "status", "active_dev_assignments",
    "evidence_hashes", "next_action", "user_constraints", "non_goals",
    "exact_checkout", "changed_files", "dirty_state", "clean_checkpoint",
    "cleanup_confirmed", "active_subagents", "pending_operations",
    *_DRAIN_FIELDS,
    "project_connection", "canonical_direction", "project_readback_confirmed", "project_readback_ref",
}
_OPTIONAL_FIELDS = {"transferred_waits", "successor_access_preflight"}
_EXTERNAL_WAIT_TARGETS = {"another chat", "server", "provider", "human"}
_TRANSITIONS = {
    "refresh_checkpoint": _PREPARE_FIELDS,
    "mark_pending_creation": _COMMON | _DRAIN_GATE_FIELDS | {"successor_access_preflight"},
    "release_ownership": _COMMON | _DRAIN_GATE_FIELDS | {"checkpoint_sha256", "successor_thread_id", "project_id"},
    "accept_ownership": _COMMON | {"successor_thread_id", "project_id", "release_id", "handoff_sha256"},
    "mark_creation_unknown": _COMMON,
    "record_no_creation": _COMMON | {"no_successor_confirmed", "reconciliation_ref"},
    "mark_project_connected": _COMMON | {"successor_thread_id", "project_id", "canonical_direction", "project_readback_confirmed", "tool_ref"},
    "record_created": _COMMON | {"successor_thread_id", "successor_id_kind", "project_id", "tool_ref"},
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
        receipt.get("state") in {"created", "archived", "navigated"}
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


def _artifacts_module():
    old_dont_write_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        import cux_artifacts as artifacts
    finally:
        sys.dont_write_bytecode = old_dont_write_bytecode
    return artifacts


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
        if sys.platform == "darwin":
            import cux_macos_fs as mac
            return mac.root("handoffs", create=create) / source_id
        return _windows_handoff_root(source_id)
    if sys.platform == "darwin":
        raise HandoffError("root overrides are unavailable on macOS")
    return Path(root_override).resolve(strict=False) / source_id


def _safe_root(root: Path, *, create: bool = True) -> Path:
    if sys.platform == "darwin":
        import cux_macos_fs as mac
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


def _atomic_json(path: Path, value: dict) -> None:
    tmp = path.with_name(path.name + ".tmp-" + uuid.uuid4().hex)
    try:
        if sys.platform == "darwin":
            import cux_macos_fs as mac
            mac.child("handoffs", path, file=True)
        stream = (os.fdopen(mac.create_file(tmp), "w", encoding="utf-8", newline="\n") if sys.platform == "darwin"
                  else tmp.open("x", encoding="utf-8", newline="\n"))
        with stream:
            if os.name != "nt" and sys.platform != "darwin":
                os.chmod(tmp, 0o600)
            json.dump(value, stream, ensure_ascii=False, sort_keys=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        if sys.platform == "darwin":
            mac.sync_dir(path.parent)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def _atomic_text(path: Path, value: str) -> None:
    tmp = path.with_name(path.name + ".tmp-" + uuid.uuid4().hex)
    try:
        if sys.platform == "darwin":
            import cux_macos_fs as mac
            mac.child("handoffs", path, file=True)
        stream = (os.fdopen(mac.create_file(tmp), "w", encoding="utf-8", newline="\n") if sys.platform == "darwin"
                  else tmp.open("x", encoding="utf-8", newline="\n"))
        with stream:
            if os.name != "nt" and sys.platform != "darwin":
                os.chmod(tmp, 0o600)
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        if sys.platform == "darwin":
            mac.sync_dir(path.parent)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def _read_receipt(path: Path) -> dict:
    try:
        if sys.platform == "darwin":
            import cux_macos_fs as mac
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
        if sys.platform == "darwin":
            import cux_macos_fs as mac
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
        raise HandoffError("action must be prepare, refresh_checkpoint, mark_pending_creation, mark_creation_unknown, record_no_creation, mark_project_connected, record_created, release_ownership, accept_ownership, record_archived, record_navigated, bootstrap_status, or status")
    unknown = set(request) - fields
    missing = (fields - set(request)) - (_OPTIONAL_FIELDS & fields)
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
            if action == "bootstrap_status":
                _uuid(request["operation_id"], "operation_id")
        if action == "mark_project_connected":
            _text(request["canonical_direction"], "canonical_direction", 500)
            if request.get("project_readback_confirmed") is not True:
                raise HandoffError("mark_project_connected requires confirmed actual readback")
        if action in {"mark_pending_creation", "release_ownership"}:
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
        for key in ("project_id", "tool_ref"):
            if key in request:
                _text(request[key], key, 512)
        normalized_request = {**request, "source_thread_id": source_id}
        if action in {"mark_pending_creation", "release_ownership"}:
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
    _validate_wait_classifications(normalized)
    _handoff_markdown(normalized)
    return normalized, action


def handle(request: object, *, root_override: str | os.PathLike[str] | None = None) -> dict:
    """Execute one lifecycle operation. ``root_override`` is test-only."""
    data, action = _check_request(request)
    source_id = data["source_thread_id"]
    if action == "bootstrap_status":
        if _current_thread_id() != data["successor_thread_id"]:
            raise HandoffError("actual runtime thread ID does not match the requested successor")
        root = _safe_root(_test_root(root_override, source_id, create=False), create=False)
        receipt_path = root / "CREATION-RECEIPT.json"
        handoff_path = root / "HANDOFF.md"
        if sys.platform == "darwin":
            import cux_macos_fs as mac
            mac.child("handoffs", receipt_path, file=True)
            mac.child("handoffs", handoff_path, file=True)
        _assert_under_root(receipt_path, root, "creation receipt")
        _assert_under_root(handoff_path, root, "HANDOFF.md")
        if not root.is_dir() or not receipt_path.is_file() or not handoff_path.is_file():
            raise HandoffError("checkpoint is missing; prepare it before lifecycle transitions")
        receipt = _read_receipt(receipt_path)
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
        if sys.platform == "darwin":
            import cux_macos_fs as mac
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
        if sys.platform == "darwin":
            import cux_macos_fs as mac
            mac.child("handoffs", receipt_path, file=True)
            mac.child("handoffs", handoff_path, file=True)
        _assert_under_root(receipt_path, root, "creation receipt")
        _assert_under_root(handoff_path, root, "HANDOFF.md")
        if action in {"prepare", "refresh_checkpoint"}:
            if _current_thread_id() != source_id:
                raise HandoffError("actual runtime thread ID does not match the source checkpoint")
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
                if not isinstance(revisions, list) or len(revisions) >= 40:
                    raise HandoffError("checkpoint revision history is invalid or exhausted")
                revisions.append(receipt["handoff_sha256"])
                _atomic_text(handoff_path, body)
                receipt.update(
                    handoff_sha256=digest,
                    drain_snapshot=_drain_snapshot(data),
                    checkpoint_revisions=revisions,
                )
                if state == "prepared" and int(receipt.get("creation_attempt", 0)) == 0:
                    receipt["operation_id"] = str(uuid.uuid5(uuid.UUID(source_id), digest))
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
                "source_thread_id": source_id,
                "project_id": data["project_id"],
                "successor_title": data["successor_title"],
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
                "creation_reconciliations": [],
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
        _validate_checkpoint(handoff_path, receipt, source_id)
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
        if action == "mark_pending_creation":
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
            required = {
                key: data[key] for key in sorted(_DRAIN_GATE_FIELDS)
                if key != "transferred_waits" or data[key]
            }
            if access_preflight is not None:
                required["successor_access_preflight"] = access_preflight
            receipt["state"] = "pending_creation"
            receipt["pre_creation_assertions"] = required
            receipt["creation_attempt"] = int(receipt.get("creation_attempt", 0)) + 1
            receipt["operation_id"] = str(uuid.uuid5(
                uuid.UUID(source_id),
                receipt["handoff_sha256"] + ":" + str(receipt["creation_attempt"]),
            ))
            _atomic_json(receipt_path, receipt)
            return {"status": receipt["state"], "receipt": receipt}
        if action == "release_ownership":
            if state != "created":
                raise HandoffError("ownership release requires a ready created successor")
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
            receipt["successor_acceptance"] = acceptance
            _atomic_json(receipt_path, receipt)
            return {"status": state, "ownership_accepted": True, "receipt": receipt}
        if action == "mark_creation_unknown":
            if state == "creation_unknown":
                return {"status": state, "idempotent": True, "receipt": receipt}
            if state != "pending_creation":
                raise HandoffError("only pending_creation can become creation_unknown")
            receipt["state"] = "creation_unknown"
            _atomic_json(receipt_path, receipt)
            return {"status": receipt["state"], "receipt": receipt}
        if action == "record_no_creation":
            if state != "creation_unknown":
                raise HandoffError("negative creation reconciliation requires creation_unknown")
            reconciliations = receipt.get("creation_reconciliations")
            if not isinstance(reconciliations, list) or len(reconciliations) >= 20:
                raise HandoffError("creation reconciliation history is invalid or exhausted")
            reference = _text(request["reconciliation_ref"], "reconciliation_ref", 512)
            reconciliations.append({"result": "no_successor_found", "tool_ref": reference})
            receipt["creation_reconciliations"] = reconciliations
            receipt["state"] = "prepared"
            _atomic_json(receipt_path, receipt)
            return {"status": "prepared", "reconciled": True, "receipt": receipt}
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
            if state == "created" and receipt.get("successor_thread_id") == successor:
                return {"status": state, "idempotent": True, "archive_ready": _archive_ready(receipt), "receipt": receipt}
            if state not in {"pending_creation", "creation_unknown"}:
                raise HandoffError("record_created requires pending_creation or creation_unknown")
            receipt.update(state="created", successor_thread_id=successor, successor_id_kind="thread_id", successor_client_thread_id=None, tool_ref=tool_ref)
            _atomic_json(receipt_path, receipt)
            return {"status": "created", "archive_ready": _archive_ready(receipt), "receipt": receipt}
        if action == "record_archived":
            archived = _uuid(request["archived_thread_id"], "archived_thread_id")
            release = receipt.get("ownership_release")
            if receipt.get("project_connection") == "connected" and receipt.get("succession_readback_confirmed") is not True:
                raise HandoffError("connected project requires successor project readback before source archive")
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
        elif sys.platform == "darwin":
            import cux_macos_fs as mac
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
