"""Prepared direction reconciliation for the lifecycle handoff pair."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime
import hashlib
import json
import ntpath
from pathlib import Path
import posixpath
import re
import time
import cux_handoff_runtime as handoff_runtime


INTENT_NAME = "DIRECTION-RECONCILIATION.json"
REQUEST_FIELDS = {"operation_id", "handoff_sha256", "assignment", "previous_owner", "native_context",
                  "expected_direction", "expected_revision_count", "evidence_ref"}
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_WIRE = {"project_id", "direction_id", "device_id", "native_project_id", "thread_id", "principal_user_id"}
_PROFILES = {"author", "reader", "coordinator", "security", "designer", "issuer"}
_RESTRICTIONS = {"project_id", "device_id", "native_project_id", "approval_ref", "deny",
                 "not_before", "expires_at", "conditions"}
_PREVIOUS_OWNER = {"api_project_id", "native_project_id", "thread_id", "device_id", "principal_user_id",
                   "direction_id", "host_id", "cwd", "bindings"}
_NATIVE = {"thread_id", "host_id", "cwd", "api_project_id", "native_project_id", "observed_at_epoch_ms"}
_INTENT_FIELDS = {
    "schema_version", "source_thread_id", "owner_thread_id", "operation_id", "old_direction",
    "new_direction", "expected_revision_count", "old_handoff_sha256", "new_handoff_sha256",
    "old_receipt_sha256", "new_receipt_sha256", "evidence_ref", "evidence_sha256", "assignment_sha256",
}


def _fail(error, message):
    raise error(message)


def _fields(value, fields, label, error):
    if type(value) is not dict or set(value) != fields:
        _fail(error, f"{label} has an invalid field set")


def _text(value, label, error, limit=512):
    if (type(value) is not str or not value or value != value.strip() or len(value) > limit
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        _fail(error, f"{label} must be non-empty text of at most {limit} characters")


def _uuid(value, label, error):
    _text(value, label, error, 36)
    if not _UUID.fullmatch(value):
        _fail(error, f"{label} must be a canonical UUID")


def _digest(value, label, error):
    if type(value) is not str or not _HASH.fullmatch(value):
        _fail(error, f"{label} must be a lowercase SHA-256 digest")


def _strings(value, label, error):
    if (type(value) is not list or any(type(item) is not str or not item for item in value)
            or value != sorted(set(value))):
        _fail(error, f"{label} must be a sorted unique string list")


def _restriction(value, binding, error):
    _fields(value, _RESTRICTIONS, "assignment binding restrictions", error)
    if any(value[key] != binding[key] for key in ("project_id", "device_id", "native_project_id")):
        _fail(error, "assignment restriction identity mismatch")
    _text(value["approval_ref"], "assignment approval_ref", error)
    _strings(value["deny"], "assignment deny", error)
    if type(value["conditions"]) is not dict or any(type(key) is not str for key in value["conditions"]):
        _fail(error, "assignment conditions must be an object with string keys")
    try:
        json.dumps(value["conditions"], allow_nan=False)
    except (TypeError, ValueError):
        _fail(error, "assignment conditions must be JSON-safe")
    for key in ("not_before", "expires_at"):
        item = value[key]
        if item is not None:
            if type(item) is not str or not re.fullmatch(
                    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)",
                    item, re.ASCII):
                _fail(error, f"assignment {key} is invalid")
            try:
                datetime.fromisoformat(item.replace("Z", "+00:00"))
            except ValueError:
                _fail(error, f"assignment {key} is invalid")
    if value["not_before"] is not None and value["expires_at"] is not None:
        if datetime.fromisoformat(value["not_before"].replace("Z", "+00:00")) >= datetime.fromisoformat(
                value["expires_at"].replace("Z", "+00:00")):
            _fail(error, "assignment restriction time range is invalid")


def _assignment(value, error):
    _fields(value, {"assignment", "current", "confirmed"}, "A-0028 confirmation", error)
    if value["current"] is not True or value["confirmed"] is not True:
        _fail(error, "A-0028 assignment must be current and confirmed")
    wire = value["assignment"]
    _fields(wire, _WIRE | {"grant_id", "bindings"}, "A-0028 assignment", error)
    for key in _WIRE | {"grant_id"}:
        _text(wire[key], f"assignment {key}", error)
    _uuid(wire["thread_id"], "assignment thread_id", error)
    bindings = wire["bindings"]
    if type(bindings) is not list or not 1 <= len(bindings) <= 100:
        _fail(error, "A-0028 assignment bindings must be a bounded non-empty list")
    token_ids = []
    for binding in bindings:
        _fields(binding, {"token_id", "profile", "scope", "restrictions"}, "A-0028 binding", error)
        _text(binding["token_id"], "binding token_id", error)
        if type(binding["profile"]) is not str or binding["profile"] not in _PROFILES:
            _fail(error, "A-0028 binding profile is invalid")
        _strings(binding["scope"], "A-0028 binding scope", error)
        _restriction(binding["restrictions"], wire, error)
        token_ids.append(binding["token_id"])
    if token_ids != sorted(set(token_ids)):
        _fail(error, "A-0028 bindings must have unique ordered token IDs")
    return wire


def check_request(data, error, safe_text=None):
    """Validate the closed action payload without importing project_access."""
    _assignment(data["assignment"], error)
    _fields(data["previous_owner"], _PREVIOUS_OWNER, "previous owner mapping", error)
    old = data["previous_owner"]
    for key in _PREVIOUS_OWNER - {"thread_id", "bindings"}:
        _text(old[key], f"previous owner {key}", error)
    _uuid(old["thread_id"], "previous owner thread_id", error)
    if not (ntpath.isabs(old["cwd"]) or posixpath.isabs(old["cwd"])):
        _fail(error, "previous owner cwd must be absolute")
    _previous_bindings(old["bindings"], old, error)
    _fields(data["native_context"], _NATIVE, "native context", error)
    native = data["native_context"]
    for key in _NATIVE - {"thread_id", "observed_at_epoch_ms"}:
        _text(native[key], f"native context {key}", error)
    _uuid(native["thread_id"], "native context thread_id", error)
    if not (ntpath.isabs(native["cwd"]) or posixpath.isabs(native["cwd"])):
        _fail(error, "native context cwd must be absolute")
    observed = native["observed_at_epoch_ms"]
    now_ms = time.time_ns() // 1_000_000
    if type(observed) is not int or observed < 0 or observed > now_ms or now_ms - observed > 240_000:
        _fail(error, "native context readback is stale")
    _text(data["expected_direction"], "expected_direction", error)
    (safe_text or _text)(data["evidence_ref"], "evidence_ref", 512) if safe_text else _text(
        data["evidence_ref"], "evidence_ref", error)
    count = data["expected_revision_count"]
    if type(count) is not int or not 1 <= count <= 40:
        _fail(error, "expected_revision_count must be an integer from 1 through 40")
    return data


def _previous_bindings(value, owner, error):
    if type(value) is not list or not 1 <= len(value) <= 100:
        _fail(error, "previous owner bindings must be a bounded non-empty list")
    rights = []
    binding_owner = {"project_id": owner["api_project_id"], "native_project_id": owner["native_project_id"],
                     "device_id": owner["device_id"]}
    for binding in value:
        _fields(binding, {"profile", "scope", "restrictions"}, "previous owner binding", error)
        if type(binding["profile"]) is not str or binding["profile"] not in _PROFILES:
            _fail(error, "previous owner binding profile is invalid")
        _strings(binding["scope"], "previous owner binding scope", error)
        _restriction(binding["restrictions"], binding_owner, error)
        rights.append(_fingerprint(binding))
    if rights != sorted(set(rights)):
        _fail(error, "previous owner bindings must be unique and in canonical order")


def has_intent(root):
    if handoff_runtime.active():
        return handoff_runtime.intent_pending(Path(root))
    path = Path(root) / INTENT_NAME
    return path.exists() or path.is_symlink()


def assert_no_intent(root, error):
    if has_intent(root):
        _fail(error, "prepared direction reconciliation is unresolved; reconcile before reading the pair")


def validate_checkpoint(path, receipt, source_id, env):
    error = env["HandoffError"]
    if receipt.get("source_thread_id") != source_id:
        raise error("receipt source identity mismatch")
    assert_no_intent(path.parent, error)
    try:
        mac = env["_private_fs"](path)
        if handoff_runtime.active():
            content = handoff_runtime.read(path)
        elif mac is not None:
            content = mac.read_file("handoffs", path, env["MAX_HANDOFF_BYTES"])
        else:
            with path.open("rb") as stream:
                content = stream.read(env["MAX_HANDOFF_BYTES"] + 1)
    except OSError as exc:
        raise error("HANDOFF.md cannot be read; checkpoint integrity is unknown") from exc
    if len(content) > env["MAX_HANDOFF_BYTES"]:
        raise error(f"HANDOFF.md exceeds {env['MAX_HANDOFF_BYTES']} bytes")
    expected = receipt.get("handoff_sha256")
    if not isinstance(expected, str) or not env["_HASH"].fullmatch(expected):
        raise error("receipt handoff hash is missing or malformed")
    if hashlib.sha256(content).hexdigest() != expected.lower():
        raise error("HANDOFF.md hash does not match receipt; checkpoint tampering requires reconciliation")
    assert_no_intent(path.parent, error)
    return content


def _json_bytes(value):
    try:
        return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ValueError("direction reconciliation evidence is not JSON-safe") from exc


def _sha(value):
    return hashlib.sha256(value).hexdigest()


def _fingerprint(value):
    return _sha(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                            allow_nan=False).encode("utf-8"))


def _read_bytes(path, mac, max_bytes, error):
    try:
        if handoff_runtime.active():
            raw = handoff_runtime.read(path)
        elif mac is not None:
            raw = mac.read_file("handoffs", path, max_bytes)
        else:
            with path.open("rb") as stream:
                raw = stream.read(max_bytes + 1)
    except OSError as exc:
        raise error("direction reconciliation pair cannot be read") from exc
    if len(raw) > max_bytes:
        _fail(error, "direction reconciliation file exceeds its size limit")
    return raw


def _validate_prepared_state(receipt, source_id, error):
    required = {"schema_version", "state", "prepared_at_epoch_ms", "source_thread_id", "project_id",
                "successor_title", "successor_profile", "successor_thinking_override", "native_identity",
                "project_connection", "canonical_direction", "project_readback_confirmed", "project_readback_ref",
                "prepared_project_readback_ref", "succession_readback_confirmed", "succession_readback_ref",
                "handoff_sha256", "operation_id", "successor_thread_id", "successor_client_thread_id", "tool_ref",
                "pre_creation_assertions", "creation_attempt", "creation_attempts", "superseded_operation_ids",
                "creation_reconciliations", "orphan_duplicates", "post_dedup", "drain_snapshot",
                "checkpoint_revisions", "ownership_release", "successor_acceptance"}
    if not required <= set(receipt):
        _fail(error, "prepared receipt schema is incomplete")
    if (type(receipt.get("schema_version")) is not int or receipt.get("schema_version") != 2
            or receipt.get("source_thread_id") != source_id
            or receipt.get("state") != "prepared" or type(receipt.get("creation_attempt")) is not int
            or receipt["creation_attempt"] != 0 or receipt.get("creation_attempts") != []
            or receipt.get("project_connection") != "connected"
            or receipt.get("project_readback_confirmed") is not True
            or not isinstance(receipt.get("project_readback_ref"), str) or not receipt["project_readback_ref"].strip()
            or not isinstance(receipt.get("prepared_project_readback_ref"), str)
            or not receipt["prepared_project_readback_ref"].strip()
            or receipt.get("succession_readback_confirmed") is not False
            or receipt.get("succession_readback_ref") is not None
            or receipt.get("superseded_operation_ids", []) != []
            or receipt.get("creation_reconciliations", []) != []
            or receipt.get("aborted_timeout_attempts", []) != []
            or receipt.get("orphan_duplicates", []) != []
            or any(receipt.get(key) is not None for key in (
                "successor_thread_id", "successor_client_thread_id", "tool_ref", "pre_creation_assertions",
                "first_create_started_at_epoch_ms", "ownership_release", "successor_acceptance", "post_dedup",
                "device_grant_rotation", "existing_successor_binding", "routine_creation_checkpoint",
                "creation_confirmed_at_epoch_ms", "post_dedup_scan", "stale_create_lock_recoveries",
                "manual_reconciliation_required", "stop_to_human"))):
        _fail(error, "direction reconciliation requires untouched prepared/0")
    for key in ("project_id", "successor_title", "canonical_direction"):
        _text(receipt[key], f"prepared receipt {key}", error)
    if (type(receipt["prepared_at_epoch_ms"]) is not int or receipt["prepared_at_epoch_ms"] < 0
            or type(receipt["successor_profile"]) is not dict or type(receipt["drain_snapshot"]) is not dict):
        _fail(error, "prepared receipt schema is invalid")


def _validate_operation_origin(receipt, operation_id, error, remember_operation):
    trial = deepcopy(receipt)
    try:
        remember_operation(trial, error)
    except (ValueError, KeyError, TypeError) as exc:
        raise error("routine operation origin is invalid") from exc
    if trial.get("operation_id") != operation_id:
        _fail(error, "direction reconciliation cannot change operation_id")


def _validate_prepared(data, receipt, source_id, handoff_hash, error, remember_operation):
    _validate_prepared_state(receipt, source_id, error)
    if (receipt.get("operation_id") != data["operation_id"] or receipt.get("handoff_sha256") != data["handoff_sha256"]
            or handoff_hash != data["handoff_sha256"]):
        _fail(error, "direction reconciliation operation or handoff hash is stale")
    revisions = receipt.get("checkpoint_revisions")
    if not isinstance(revisions, list) or len(revisions) >= 40 or any(
            type(item) is not str or not _HASH.fullmatch(item) for item in revisions):
        _fail(error, "direction checkpoint revision history is invalid or exhausted")
    if data["expected_revision_count"] != len(revisions) + 1:
        _fail(error, "direction reconciliation revision count is stale")
    if not isinstance(receipt.get("canonical_direction"), str) or receipt["canonical_direction"] != data["expected_direction"]:
        _fail(error, "expected old direction does not match the prepared checkpoint")
    _validate_operation_origin(receipt, data["operation_id"], error, remember_operation)
    return revisions


def _map_matches(data, receipt, source_id, error):
    wire = data["assignment"]["assignment"]
    old = data["previous_owner"]
    native = data["native_context"]
    old_rights = sorted(_fingerprint(item) for item in old["bindings"])
    new_rights = sorted(_fingerprint({key: item[key] for key in ("profile", "scope", "restrictions")})
                        for item in wire["bindings"])
    if (old["direction_id"] != data["expected_direction"]
            or old["native_project_id"] != receipt.get("project_id")
            or wire["native_project_id"] != old["native_project_id"]
            or wire["project_id"] != old["api_project_id"]
            or wire["thread_id"] != source_id or old["thread_id"] != source_id
            or wire["device_id"] != old["device_id"]
            or wire["principal_user_id"] != old["principal_user_id"]
            or native["api_project_id"] != old["api_project_id"]
            or native["native_project_id"] != old["native_project_id"]
            or wire["direction_id"] == old["direction_id"]
            or native["thread_id"] != source_id or native["host_id"] != old["host_id"]
            or native["cwd"] != old["cwd"] or old_rights != new_rights):
        _fail(error, "old and current direction ownership do not identify the same source, project and participant")
    recorded = receipt.get("native_identity")
    if recorded is not None and (type(recorded) is not dict or any(
            recorded.get(key) != native[value] for key, value in (("host_id", "host_id"), ("project_id", "native_project_id"),
                                                                  ("cwd", "cwd")))):
        _fail(error, "native context does not match the prepared project receipt")
    return wire["direction_id"]


def _direction_line(content, old_direction, new_direction, error):
    try:
        text = content.decode("utf-8")
    except UnicodeError as exc:
        raise error("HANDOFF.md is not valid UTF-8") from exc
    old_line = f"Canonical project direction: {old_direction}"
    new_line = f"Canonical project direction: {new_direction}"
    lines = text.splitlines(keepends=True)
    matching = [index for index, line in enumerate(lines) if line.rstrip("\r\n") == old_line]
    if len(matching) != 1:
        _fail(error, "canonical direction header is missing or ambiguous")
    index = matching[0]
    lines[index] = new_line + lines[index][len(old_line):]
    return "".join(lines).encode("utf-8")


def _validate_header(content, receipt, error, direction=None):
    value = receipt.get("canonical_direction") if direction is None else direction
    header = "\n\n".join(("# CUX handoff checkpoint", f"Source thread: {receipt.get('source_thread_id')}",
                            f"Project: {receipt.get('project_id')}",
                            f"Successor title: {receipt.get('successor_title')}",
                            f"Project connection: {receipt.get('project_connection')}",
                            f"Canonical project direction: {value}"))
    if not content.startswith((header + "\n\n").encode("utf-8")):
        _fail(error, "checkpoint header does not match the creation receipt")


def _direction_records(receipt, error):
    records = receipt.get("direction_reconciliations", [])
    if not isinstance(records, list) or len(records) > 40 or any(type(item) is not dict for item in records):
        _fail(error, "direction reconciliation history is invalid or exhausted")
    return records


def _new_receipt(receipt, data, source_id, new_direction, new_hash, remember_operation, error):
    updated = deepcopy(receipt)
    marker = deepcopy(updated.get("routine_operation_checkpoint"))
    try:
        remember_operation(updated, error)
    except (ValueError, KeyError, TypeError) as exc:
        raise error("routine operation origin is invalid") from exc
    if marker is not None and updated.get("routine_operation_checkpoint") != marker:
        _fail(error, "direction reconciliation changed the original operation checkpoint")
    if updated.get("operation_id") != data["operation_id"]:
        _fail(error, "direction reconciliation cannot change operation_id")
    revisions = updated.get("checkpoint_revisions")
    records = _direction_records(updated, error)
    if not isinstance(revisions, list) or len(revisions) >= 40 or len(records) >= 40:
        _fail(error, "direction revision history is exhausted")
    record = {
        "operation_id": data["operation_id"], "old_direction": data["expected_direction"],
        "new_direction": new_direction, "expected_revision_count": data["expected_revision_count"],
        "old_handoff_sha256": data["handoff_sha256"], "new_handoff_sha256": new_hash,
        "evidence_ref": data["evidence_ref"], "evidence_sha256": _evidence_sha(data),
        "assignment_sha256": _fingerprint(data["assignment"]),
    }
    updated.update(
        canonical_direction=new_direction, handoff_sha256=new_hash,
        checkpoint_revisions=[*revisions, data["handoff_sha256"]],
        direction_reconciliations=[*records, record],
    )
    return updated, record


def _evidence_sha(data):
    native = {key: value for key, value in data["native_context"].items() if key != "observed_at_epoch_ms"}
    return _fingerprint({"assignment": data["assignment"], "previous_owner": data["previous_owner"],
                         "native_context": native, "expected_direction": data["expected_direction"],
                         "expected_revision_count": data["expected_revision_count"], "evidence_ref": data["evidence_ref"]})


def _read_intent(path, mac, read_receipt, assert_under_root, root, error):
    assert_under_root(path, root, "direction reconciliation intent")
    if mac is not None:
        mac.child("handoffs", path, file=True)
    try:
        intent = read_receipt(path)
    except ValueError as exc:
        raise error("direction reconciliation intent is unreadable; manual reconciliation is required") from exc
    _fields(intent, _INTENT_FIELDS, "direction reconciliation intent", error)
    if intent.get("schema_version") != 1:
        _fail(error, "direction reconciliation intent schema is unsupported")
    for key in ("source_thread_id", "owner_thread_id", "operation_id"):
        _uuid(intent[key], f"intent {key}", error)
    for key in ("old_handoff_sha256", "new_handoff_sha256", "old_receipt_sha256", "new_receipt_sha256", "evidence_sha256", "assignment_sha256"):
        _digest(intent[key], f"intent {key}", error)
    _text(intent["old_direction"], "intent old_direction", error)
    _text(intent["new_direction"], "intent new_direction", error)
    _text(intent["evidence_ref"], "intent evidence_ref", error)
    if type(intent["expected_revision_count"]) is not int or not 1 <= intent["expected_revision_count"] <= 40:
        _fail(error, "direction reconciliation intent revision count is invalid")
    return intent


def _check_intent_request(intent, data, source_id, new_direction, error):
    expected = (intent["source_thread_id"] == source_id and intent["owner_thread_id"] == source_id
                and intent["operation_id"] == data["operation_id"]
                and intent["old_direction"] == data["expected_direction"]
                and intent["new_direction"] == new_direction
                and intent["expected_revision_count"] == data["expected_revision_count"]
                and intent["old_handoff_sha256"] == data["handoff_sha256"]
                and intent["evidence_ref"] == data["evidence_ref"]
                and intent["evidence_sha256"] == _evidence_sha(data)
                and intent["assignment_sha256"] == _fingerprint(data["assignment"]))
    if not expected:
        _fail(error, "direction reconciliation intent does not match this owner, operation or evidence")


def _receipt_side(receipt, intent, error):
    value = _sha(_json_bytes(receipt))
    if value == intent["old_receipt_sha256"]:
        return "old"
    if value == intent["new_receipt_sha256"]:
        return "new"
    _fail(error, "receipt is neither the recorded old nor new direction version")


def _record_matches(receipt, intent):
    records = receipt.get("direction_reconciliations", [])
    if not isinstance(records, list) or not records:
        return False
    record = records[-1]
    return type(record) is dict and record == {
        "operation_id": intent["operation_id"], "old_direction": intent["old_direction"],
        "new_direction": intent["new_direction"], "expected_revision_count": intent["expected_revision_count"],
        "old_handoff_sha256": intent["old_handoff_sha256"], "new_handoff_sha256": intent["new_handoff_sha256"],
        "evidence_ref": intent["evidence_ref"], "evidence_sha256": intent["evidence_sha256"],
        "assignment_sha256": intent["assignment_sha256"],
    }


def _completed_duplicate(receipt, data, new_direction, error):
    records = _direction_records(receipt, error)
    if not records or type(records[-1]) is not dict:
        return False
    last = records[-1]
    return (last.get("operation_id") == data["operation_id"]
            and last.get("old_direction") == data["expected_direction"]
            and last.get("new_direction") == new_direction
            and last.get("expected_revision_count") == data["expected_revision_count"]
            and last.get("old_handoff_sha256") == data["handoff_sha256"]
            and last.get("evidence_ref") == data["evidence_ref"]
            and last.get("evidence_sha256") == _evidence_sha(data)
            and last.get("assignment_sha256") == _fingerprint(data["assignment"])
            and receipt.get("canonical_direction") == new_direction
            and receipt.get("handoff_sha256") == last.get("new_handoff_sha256"))


def _remove_intent(path, mac, error):
    if handoff_runtime.active():
        return handoff_runtime.finish_intent(path)
    try:
        if mac is not None:
            mac.child("handoffs", path, file=True)
        path.unlink()
        if mac is not None:
            mac.sync_dir(path.parent)
    except OSError as exc:
        raise error("direction pair is written but its intent remains; retry this exact transition") from exc


def _read_hand_off(path, mac, max_bytes, error):
    return _read_bytes(path, mac, max_bytes, error)


def _new_side_valid(receipt, intent, error, remember_operation):
    _validate_prepared_state(receipt, intent["source_thread_id"], error)
    if (receipt.get("operation_id") != intent["operation_id"]
            or receipt.get("canonical_direction") != intent["new_direction"]
            or receipt.get("handoff_sha256") != intent["new_handoff_sha256"]
            or not _record_matches(receipt, intent)):
        _fail(error, "new receipt does not match the recorded intent")
    revisions = receipt.get("checkpoint_revisions")
    if (not isinstance(revisions, list) or len(revisions) != intent["expected_revision_count"]
            or not revisions or revisions[-1] != intent["old_handoff_sha256"]):
        _fail(error, "new receipt revision history does not match the recorded intent")
    _validate_operation_origin(receipt, intent["operation_id"], error, remember_operation)


def reconcile(data, receipt, root, handoff_path, receipt_path, env, root_override, mac):
    """Apply or resume one source-owned prepared direction transition under handle's lock."""
    error = env["HandoffError"]
    current_thread_id = env["_current_thread_id"]
    validate_checkpoint = env["_validate_checkpoint"]
    read_receipt = env["_read_receipt"]
    atomic_text = env["_atomic_text"]
    atomic_json = env["_atomic_json"]
    remember_operation = env["routine_creation"].remember_operation
    read_create_lock = env["_read_create_lock"]
    create_lock_path = env["_create_lock_path"]
    open_create_lock_file = env["_open_create_lock_file"]
    close_create_lock_file = env["_close_create_lock_file"]
    assert_under_root = env["_assert_under_root"]
    max_bytes = env["MAX_HANDOFF_BYTES"]
    max_chars = env["MAX_HANDOFF_CHARS"]
    source_id = data["source_thread_id"]
    if current_thread_id() != source_id:
        _fail(error, "actual runtime thread ID does not match the source checkpoint")
    try:
        lock_path = create_lock_path(root_override)
        lock_fd = open_create_lock_file(lock_path, create=False)
    except ValueError as exc:
        if getattr(exc, "owner_thread_id", None) in (None, source_id):
            raise error("source create lock cannot be read; direction reconciliation is blocked") from exc
        lock_fd = None
    if lock_fd is not None:
        try:
            lock_value = read_create_lock(lock_path, lock_fd)
            if lock_value and lock_value["source_thread_id"] == source_id:
                _fail(error, "direction reconciliation is blocked by the source create lock")
        finally:
            close_create_lock_file(lock_fd)
    new_direction = _map_matches(data, receipt, source_id, error)
    path = Path(root) / INTENT_NAME
    assert_under_root(path, Path(root), "direction reconciliation intent")
    if mac is not None:
        mac.child("handoffs", path, file=True)
    if has_intent(root):
        intent = _read_intent(path, mac, read_receipt, assert_under_root, Path(root), error)
        _check_intent_request(intent, data, source_id, new_direction, error)
        handoff = _read_hand_off(handoff_path, mac, max_bytes, error)
        handoff_side = "old" if _sha(handoff) == intent["old_handoff_sha256"] else (
            "new" if _sha(handoff) == intent["new_handoff_sha256"] else None)
        receipt_side = _receipt_side(receipt, intent, error)
        if handoff_side is None:
            _fail(error, "HANDOFF.md is neither the recorded old nor new direction version")
        if receipt_side == "old":
            _validate_prepared(data, receipt, source_id, intent["old_handoff_sha256"], error, remember_operation)
            _validate_header(handoff, receipt, error, direction=intent[handoff_side + "_direction"])
            if handoff_side == "old":
                target_handoff = _direction_line(handoff, intent["old_direction"], intent["new_direction"], error)
                if _sha(target_handoff) != intent["new_handoff_sha256"]:
                    _fail(error, "new HANDOFF.md does not match the recorded intent")
            else:
                target_handoff = handoff
            target_receipt, _ = _new_receipt(receipt, data, source_id, new_direction,
                                             intent["new_handoff_sha256"], remember_operation, error)
            if _sha(_json_bytes(target_receipt)) != intent["new_receipt_sha256"]:
                _fail(error, "new receipt does not match the recorded intent")
        else:
            _new_side_valid(receipt, intent, error, remember_operation)
            target_receipt = receipt
            if handoff_side == "old":
                _validate_header(handoff, receipt, error, direction=intent["old_direction"])
                target_handoff = _direction_line(handoff, intent["old_direction"], intent["new_direction"], error)
                if _sha(target_handoff) != intent["new_handoff_sha256"]:
                    _fail(error, "new HANDOFF.md does not match the recorded intent")
            else:
                target_handoff = handoff
                _validate_header(handoff, receipt, error)
        if handoff_side == "old":
            atomic_text(handoff_path, target_handoff.decode("utf-8"))
        if receipt_side == "old":
            atomic_json(receipt_path, target_receipt)
        readback_handoff = _read_hand_off(handoff_path, mac, max_bytes, error)
        readback_receipt = read_receipt(receipt_path)
        if (_sha(readback_handoff) != intent["new_handoff_sha256"]
                or _sha(_json_bytes(readback_receipt)) != intent["new_receipt_sha256"]
                or not _record_matches(readback_receipt, intent)):
            _fail(error, "direction reconciliation readback is unresolved; retry the same transition")
        _validate_header(readback_handoff, readback_receipt, error)
        _remove_intent(path, mac, error)
        return {"status": "prepared", "direction_reconciled": True,
                "idempotent": handoff_side == "new" and receipt_side == "new",
                "handoff_sha256": intent["new_handoff_sha256"], "receipt": readback_receipt}

    _validate_prepared_state(receipt, source_id, error)
    content = validate_checkpoint(handoff_path, receipt, source_id)
    _validate_header(content, receipt, error)
    if _completed_duplicate(receipt, data, new_direction, error):
        return {"status": "prepared", "direction_reconciled": True, "idempotent": True,
                "handoff_sha256": receipt["handoff_sha256"], "receipt": receipt}
    _validate_prepared(data, receipt, source_id, _sha(content), error, remember_operation)
    if _sha(content) != data["handoff_sha256"]:
        _fail(error, "direction reconciliation handoff hash is stale")
    target_handoff = _direction_line(content, data["expected_direction"], new_direction, error)
    if len(target_handoff) > max_bytes or len(target_handoff.decode("utf-8")) > max_chars:
        _fail(error, "direction-updated checkpoint exceeds its size limit")
    new_hash = _sha(target_handoff)
    target_receipt, _ = _new_receipt(receipt, data, source_id, new_direction, new_hash,
                                     remember_operation, error)
    intent = {
        "schema_version": 1, "source_thread_id": source_id, "owner_thread_id": source_id,
        "operation_id": data["operation_id"], "old_direction": data["expected_direction"],
        "new_direction": new_direction, "expected_revision_count": data["expected_revision_count"],
        "old_handoff_sha256": data["handoff_sha256"], "new_handoff_sha256": new_hash,
        "old_receipt_sha256": _sha(_json_bytes(receipt)),
        "new_receipt_sha256": _sha(_json_bytes(target_receipt)),
        "evidence_ref": data["evidence_ref"], "evidence_sha256": _evidence_sha(data),
        "assignment_sha256": _fingerprint(data["assignment"]),
    }
    atomic_json(path, intent)
    atomic_text(handoff_path, target_handoff.decode("utf-8"))
    atomic_json(receipt_path, target_receipt)
    readback_handoff = _read_hand_off(handoff_path, mac, max_bytes, error)
    readback_receipt = read_receipt(receipt_path)
    if (_sha(readback_handoff) != new_hash
            or _sha(_json_bytes(readback_receipt)) != intent["new_receipt_sha256"]):
        _fail(error, "direction reconciliation readback is unresolved; retry the same transition")
    _validate_header(readback_handoff, readback_receipt, error)
    _remove_intent(path, mac, error)
    return {"status": "prepared", "direction_reconciled": True, "idempotent": False,
            "handoff_sha256": new_hash, "receipt": readback_receipt}
