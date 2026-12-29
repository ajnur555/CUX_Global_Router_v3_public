"""Bind a user-created empty local chat without issuing or retrying create_thread."""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import time
from urllib.parse import quote
from uuid import UUID

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)

from cux_creation_recovery import require_fresh_inventory
from cux_existing_successor_history import verify_receipts


def confirmed(receipt):
    binding = receipt.get("existing_successor_binding")
    attempts = receipt.get("creation_attempts")
    target = receipt.get("successor_thread_id")
    return (isinstance(binding, dict) and binding.get("status") == "confirmed"
            and target and binding.get("successor_thread_id") == binding.get("confirmed_by") == target
            and binding.get("operation_id") == receipt.get("operation_id")
            and binding.get("project_id") == receipt.get("project_id")
            and binding.get("source_thread_id") == receipt.get("source_thread_id")
            and receipt.get("creation_attempt") == 1 and isinstance(attempts, list) and len(attempts) == 1
            and isinstance(attempts[0], dict) and attempts[0].get("origin") == "existing_ui"
            and attempts[0].get("result") == "created" and attempts[0].get("creation_attempt") == 1
            and attempts[0].get("successor_thread_id") == target
            and attempts[0].get("operation_id") == binding["operation_id"])


def _other_bindings(root, target, read_receipt, *, root_override):
    # This enumeration is confined to the explicitly supplied test tree.
    if root_override is None:
        raise ValueError("explicit existing successor test root is required")
    test_root = Path(root_override).resolve(strict=True)
    if root.parent != test_root or root.resolve(strict=True) != root:
        raise ValueError("existing successor test root does not match root_override")
    for directory in root.parent.iterdir():
        if directory == root:
            continue
        try:
            source = str(UUID(directory.name))
        except ValueError:
            continue
        if directory.resolve(strict=True) != directory:
            raise ValueError("unverified handoff directory")
        path = directory / "CREATION-RECEIPT.json"
        if not path.exists():
            continue
        if source == target or path.resolve(strict=True) != path:
            raise ValueError("target has a handoff or the receipt path is ambiguous")
        other = read_receipt(path)
        nested = [other, other.get("existing_successor_binding"), other.get("ownership_release"),
                  other.get("successor_acceptance"), *other.get("creation_attempts", [])]
        if any(isinstance(item, dict) and item.get("successor_thread_id") == target for item in nested):
            raise ValueError("target already belongs to another handoff")


def _bootstrap_prompt(binding):
    return ("Выполни штатный CUX bootstrap через cux_handoff.py --stdin. "
            "Сначала confirm_existing_successor со свежим полным native_list active и archived. "
            "Затем bootstrap_status и штатная приёмка. До release_ownership работу не начинай.\n"
            + "\n".join(f"{key}={binding[key]}" for key in
                        ("source_thread_id", "successor_thread_id", "project_id", "operation_id", "handoff_sha256")))


def _native_target(receipt, data, start, now, freshness_ms, prior):
    target = data["successor_thread_id"]
    native = data["native_list"]
    identity = receipt["native_identity"]
    profile = receipt["successor_profile"]
    expected = {"thread_id": target, "host_id": identity["host_id"], "project_id": receipt["project_id"],
                "title": receipt["successor_title"], "archived": False}
    matches = [row for row in native["threads"] if row["thread_id"] == target]
    if not matches or any(matches[0][key] != value for key, value in expected.items()):
        raise ValueError("native target identity, project, title or archive status differs")
    created = matches[0]["created_at_epoch_ms"]
    if not receipt["prepared_at_epoch_ms"] <= created <= native["observed_at_epoch_ms"]:
        raise ValueError("target predates preparation or is absent at observation time")
    if any(row["thread_id"] not in (target, receipt["source_thread_id"])
           and row["created_at_epoch_ms"] >= start // 1000 * 1000
           and (row["title"] == receipt["successor_title"] or
                row["title"] is None and row["project_id"] in (None, receipt["project_id"]))
           for row in native["threads"]):
        raise ValueError("competing native successor candidate")
    if prior is not None:
        if (created != prior.get("created_at_epoch_ms")
                or native["observed_at_epoch_ms"] < prior["reserved_at_epoch_ms"]):
            raise ValueError("confirmation needs a fresh readback of the reserved chat")
        return created
    details = data["native_thread"]
    expected.update(cwd=identity["cwd"], created_at_epoch_ms=created,
                    model=profile["successor_model"], effort=profile["successor_thinking"], turn_count=0)
    if (not isinstance(details, dict) or set(details) != set(expected) | {"tool_ref", "observed_at_epoch_ms"}
            or any(type(details[k]) is not type(v) or details[k] != v for k, v in expected.items())
            or type(details["observed_at_epoch_ms"]) is not int
            or not created <= details["observed_at_epoch_ms"] <= now
            or now - details["observed_at_epoch_ms"] > freshness_ms
            or not isinstance(details["tool_ref"], str) or "read_thread" not in details["tool_ref"]):
        raise ValueError("fresh read_thread of the exact empty successor and profile is required")
    return created


def _ui_source(value):
    if isinstance(value, str) and value.startswith(('"', "{")):
        value = json.loads(value)
    return value in ("vscode", "desktop", "appServer", {"vscode": {}})


def _check_rollout(path, target, identity, profile, prior, same_cwd, timestamp_ms):
    turns = set()
    saw_bootstrap = False
    with path.open(encoding="utf-8") as stream:
        header = json.loads(stream.readline())
        meta = header.get("payload") if isinstance(header, dict) and header.get("type") == "session_meta" else None
        if (not isinstance(meta, dict) or meta.get("id") != target
                or meta.get("project_id", identity["project_id"]) != identity["project_id"]
                or not isinstance(meta.get("cwd"), str) or not same_cwd(meta["cwd"], identity["cwd"])
                or not _ui_source(meta.get("source")) or meta.get("thread_source") not in (None, "user")
                or any(meta.get(key) for key in ("parent_thread_id", "forked_from_id", "forked_from"))):
            raise ValueError("local rollout is not the selected UI thread")
        for line in stream:
            record = json.loads(line)
            if prior is None or not isinstance(record, dict) or not isinstance(record.get("payload"), dict):
                raise ValueError("the UI rollout is not empty or is malformed")
            kind, payload = record.get("type"), record["payload"]
            if kind == "session_meta" or (kind == "response_item" and payload.get("name") == "create_thread"):
                raise ValueError("unexpected creation or session record in the UI chat")
            if kind == "turn_context":
                turn = payload.get("turn_id")
                if (not isinstance(turn, str) or not turn
                        or payload.get("model") != profile["successor_model"]
                        or payload.get("effort", payload.get("reasoning_effort")) != profile["successor_thinking"]
                        or not isinstance(payload.get("cwd"), str) or not same_cwd(payload["cwd"], identity["cwd"])
                        or (timestamp_ms(record.get("timestamp")) or 0) < prior["reserved_at_epoch_ms"]):
                    raise ValueError("confirming runtime does not match the reserved successor")
                turns.add(turn)
            if kind == "event_msg" and payload.get("type") == "user_message":
                if saw_bootstrap or payload.get("message") != _bootstrap_prompt(prior):
                    raise ValueError("only the first bootstrap message can confirm this binding")
                saw_bootstrap = True
    if prior is not None and (len(turns) != 1 or not saw_bootstrap):
        raise ValueError("the recipient must confirm in its first bootstrap turn")


def _local_target(codex, receipt, target, created, prior, rollout_path, same_cwd, timestamp_ms):
    identity = receipt["native_identity"]
    profile = receipt["successor_profile"]
    uri = "file:" + quote((codex / "state_5.sqlite").resolve(strict=True).as_posix(), safe="/:") + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.row_factory = sqlite3.Row
        rows = db.execute(
            "SELECT id, project_id, cwd, title, created_at_ms, archived, first_user_message, preview, "
            "rollout_path, source, thread_source, model, reasoning_effort FROM threads WHERE id IN (?, ?)",
            (receipt["source_thread_id"], target)).fetchall()
    if (len(rows) != 2 or any(row["project_id"] != identity["project_id"] or row["archived"] != 0
            or not isinstance(row["cwd"], str) or not same_cwd(row["cwd"], identity["cwd"]) for row in rows)):
        raise ValueError("source and target must both be active in the exact local project and cwd")
    row = next(item for item in rows if item["id"] == target)
    if (row["title"] != receipt["successor_title"] or row["created_at_ms"] != created
            or row["model"] != profile["successor_model"] or row["reasoning_effort"] != profile["successor_thinking"]
            or not _ui_source(row["source"]) or row["thread_source"] not in (None, "user")):
        raise ValueError("local UI thread identity, time, profile or origin differs")
    if prior is None:
        if row["first_user_message"] not in (None, "") or row["preview"] not in (None, ""):
            raise ValueError("target already contains messages")
    elif row["first_user_message"] != _bootstrap_prompt(prior):
        raise ValueError("recipient did not start with the reserved bootstrap")
    path = rollout_path(codex, row["rollout_path"], target, archived=False)
    if path is None:
        if prior is None and row["rollout_path"] in (None, "") and not any(
                codex.glob(f"sessions/*/*/*/rollout-*-{target}.jsonl")):
            return None
        raise ValueError("missing or unverified target rollout")
    _check_rollout(path, target, identity, profile, prior, same_cwd, timestamp_ms)
    return path


def bind(data, receipt, *, runtime, root, codex, scan, rollout_path, read_receipt,
         same_cwd, timestamp_ms, freshness_ms, root_override=None):
    """Run under the existing source and machine locks. No RPC is performed."""
    source, target = receipt["source_thread_id"], data["successor_thread_id"]
    confirming = data["action"] == "confirm_existing_successor"
    identity = receipt.get("native_identity")
    prior = receipt.get("existing_successor_binding")
    if (runtime != (target if confirming else source) or source == target
            or any(data[k] != receipt.get(k) for k in ("project_id", "operation_id", "handoff_sha256"))
            or not isinstance(identity, dict) or identity.get("host_id") != "local"
            or identity.get("project_id") != receipt.get("project_id")):
        raise ValueError("actual runtime, host, project or operation does not match")
    if (receipt.get("state") != "prepared" or type(receipt.get("creation_attempt")) is not int
            or receipt["creation_attempt"] != 0 or receipt.get("creation_attempts") != []
            or any(receipt.get(k) is not None for k in ("successor_thread_id", "successor_client_thread_id",
                    "ownership_release", "successor_acceptance", "first_create_started_at_epoch_ms", "post_dedup"))
            or receipt.get("manual_reconciliation_required") or receipt.get("stop_to_human")):
        raise ValueError("existing chat requires an unbound prepared/0 checkpoint")
    keys = ("source_thread_id", "successor_thread_id", "project_id", "operation_id", "handoff_sha256")
    link = {key: data[key] for key in keys}
    if confirming:
        if (not isinstance(prior, dict) or prior.get("status") != "awaiting_confirmation"
                or any(prior.get(k) != v for k, v in link.items())
                or type(prior.get("reserved_at_epoch_ms")) is not int):
            raise ValueError("missing or conflicting source reservation")
    elif prior is not None:
        raise ValueError("a successor is already reserved")
    now = time.time_ns() // 1_000_000
    start = require_fresh_inventory(receipt, data["native_list"], now_ms=now, freshness_ms=freshness_ms)
    created = _native_target(receipt, data, start, now, freshness_ms, prior)
    if root_override is None:
        import cux_artifacts_project as project
        verify_receipts(project.resolve_project_context(), data["native_list"], link, confirming=confirming)
    else:
        _other_bindings(root, target, read_receipt, root_override=root_override)
    path = _local_target(codex, receipt, target, created, prior, rollout_path, same_cwd, timestamp_ms)
    local = scan(source_id=source, operation_ids=[receipt["operation_id"], *receipt["superseded_operation_ids"]],
                 identity=identity, successor_title=receipt["successor_title"], started_at_epoch_ms=start,
                 verified_ui_rollout=path)
    if (local.get("complete") is not True or local.get("guardian_decision_complete") is not True
            or local.get("candidates") != [] or local.get("superseded_candidates")
            or local.get("ambiguous_thread_ids") != [target]
            or target not in local.get("exact_identity_cwd_thread_ids", [])
            or target in local.get("migration_conflicting_thread_ids", [])):
        raise ValueError("local scan does not identify a unique unmarked UI candidate")
    finished = {a["operation_id"]: a.get("failed_at_epoch_ms", 0) for a in receipt.get("aborted_timeout_attempts", [])}
    if any(a["allowed_at_epoch_ms"] > finished.get(a["operation_id"], 0)
           for a in local.get("guardian_allowed_attempts", [])):
        raise ValueError("unresolved create_thread request prevents binding")
    checked = time.time_ns() // 1_000_000
    if checked - data["native_list"]["observed_at_epoch_ms"] > freshness_ms:
        raise ValueError("refresh the stale native observation")
    if not confirming:
        binding = dict(link, status="awaiting_confirmation", created_at_epoch_ms=created, reserved_at_epoch_ms=checked)
        receipt["existing_successor_binding"] = binding
        return {"status": "awaiting_confirmation", "bootstrap_prompt": _bootstrap_prompt(binding), "receipt": receipt}
    prior.update(status="confirmed", confirmed_by=runtime, confirmed_at_epoch_ms=checked)
    attempt = {"origin": "existing_ui", "creation_attempt": 1, "operation_id": receipt["operation_id"],
               "successor_thread_id": target, "successor_profile": receipt["successor_profile"],
               "result": "created", "started_at_epoch_ms": created, "confirmed_at_epoch_ms": checked}
    receipt.update(state="created", creation_attempt=1, creation_attempts=[attempt],
                   successor_thread_id=target, successor_id_kind="thread_id",
                   tool_ref=data["native_list"]["tool_ref"], creation_confirmed_at_epoch_ms=checked)
    return {"status": "created", "creation_attempt": 1, "successor_thread_id": target,
            "next_action": "bootstrap_status"}
