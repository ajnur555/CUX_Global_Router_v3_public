"""Advisory UserPromptSubmit rotation sensor for main Codex sessions.

Reads only the hook event and the verified current-session transcript. It never
stores or returns prompt text and never performs a handoff lifecycle action.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Optional

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import cux_artifacts_telemetry as telemetry

if __name__ == "__main__":
    sys.dont_write_bytecode = True

_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_KNOWN_REASONS = {
    "latest_step_input_tokens>=650000",
    "session_file_bytes>=650MiB",
    "modelsteps>=585",
}
_MAX_EVENT_BYTES = 4 * 1024 * 1024
_SUBAGENT_FIELDS = ("agent_id", "agent_type", "agent_transcript_path", "parent_session_id")


def _trusted_module(module_name: str):
    if module_name not in {"cux_rotation", "cux_handoff", "cux_creation_recovery"}:
        raise ValueError("unsupported CUX module")
    tools_dir = Path(__file__).resolve(strict=True).parent
    tools_dir_text = str(tools_dir)
    if tools_dir_text not in sys.path:
        sys.path.insert(0, tools_dir_text)
    return __import__(module_name)


def _diagnostic_result(code: str) -> dict:
    return {
        "rotation_required": None,
        "rotation_pending": True,
        "rotation": {
            "metrics": {
                "latest_step_input_tokens": None,
                "session_file_bytes": None,
                "modelsteps": None,
            },
            "reasons": [],
            "coverage": {"session_identity": "unknown", "usage_scan": "not_scanned",
                         "overall": "unknown", "diagnostic_code": code},
        },
    }


def _inspect_once(request: dict, environ: dict) -> tuple[dict, Optional[str]]:
    try:
        rotation = _trusted_module("cux_rotation")
        result = rotation.inspect_rotation(request, environ=environ)
    except Exception:
        return _diagnostic_result("sensor_read_failed"), "sensor_read_failed"
    if not isinstance(result, dict) or not isinstance(result.get("rotation"), dict):
        return _diagnostic_result("sensor_result_invalid"), "sensor_result_invalid"
    data = result["rotation"]
    coverage = data.get("coverage") if isinstance(data.get("coverage"), dict) else {}
    if coverage.get("session_identity") != "verified":
        return result, "session_identity_unverified"
    if coverage.get("state_error"):
        return result, "rotation_state_unavailable"
    if coverage.get("usage_scan") == "lower_bound" and result.get("rotation_required") is not True:
        result["rotation_pending"] = True
        result["rotation_required"] = None
        return result, "usage_scan_incomplete"
    if (result.get("rotation_required") is not True
            and (coverage.get("usage_scan") != "complete"
                 or coverage.get("overall") != "complete"
                 or coverage.get("metrics_known") != 3)):
        result["rotation_pending"] = True
        result["rotation_required"] = None
        return result, "rotation_coverage_incomplete"
    return result, None


def _local_handoff_root(source_id: str):
    handoff = _trusted_module("cux_handoff")
    if sys.platform in ("darwin", "linux"):
        fs = __import__("cux_macos_fs" if sys.platform == "darwin" else "cux_linux_fs")
        try:
            base = fs.root("handoffs", create=False)
        except FileNotFoundError:
            return handoff, None, "no_receipt"
        except Exception as exc:
            if str(exc).startswith("private storage is missing:"):
                return handoff, None, "no_receipt"
            raise
        candidate = base / source_id
        if not os.path.lexists(candidate):
            return handoff, None, "no_receipt"
        root = handoff._safe_root(candidate, create=False)
        return handoff, root, None
    if os.name == "nt":
        try:
            root = handoff._windows_handoff_root(source_id)
        except handoff.HandoffError:
            return handoff, None, "storage_unavailable"
        return handoff, root, None
    return handoff, None, "platform_storage_unavailable"


def _attempt_history_valid(receipt: dict, handoff) -> bool:
    attempt = receipt.get("creation_attempt")
    attempts = receipt.get("creation_attempts")
    if (not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 0
            or not isinstance(attempts, list) or len(attempts) != attempt):
        return False
    if attempt == 0:
        return receipt.get("successor_thread_id") is None
    latest = attempts[-1]
    return (isinstance(latest, dict)
            and latest.get("creation_attempt") == attempt
            and isinstance(latest.get("operation_id"), str)
            and bool(handoff._UUID.fullmatch(latest["operation_id"]))
            and latest.get("operation_id") == receipt.get("operation_id"))


def _retry_ready(receipt: dict) -> bool:
    attempts = receipt.get("creation_attempts")
    reconciliations = receipt.get("creation_reconciliations")
    if not isinstance(attempts, list) or not attempts or not isinstance(reconciliations, list) or not reconciliations:
        return False
    attempt = attempts[-1]
    latest = reconciliations[-1]
    operation_id = receipt.get("operation_id")
    return (
        isinstance(attempt, dict)
        and attempt.get("result") == "no_successor_found"
        and attempt.get("operation_id") == operation_id
        and isinstance(latest, dict)
        and latest.get("result") == "no_successor_found"
        and latest.get("operation_id") == operation_id
        and isinstance(latest.get("reconciliation_id"), str)
        and bool(_UUID.fullmatch(latest["reconciliation_id"]))
        and latest.get("record_no_creation_ref") == latest.get("reconciliation_id")
    )


def _terminal_empty_ready(receipt):
    recovery = _trusted_module("cux_creation_recovery")
    return recovery.terminal_empty_ready(receipt, time.time_ns() // 1_000_000, freshness_ms=240_000)


def _known_bool(value):
    return value if isinstance(value, bool) else None


def _analyze_verified_receipt(source_id: str, receipt: dict, handoff) -> dict:
    """Describe a receipt after its on-disk checkpoint pair was validated."""
    if receipt.get("schema_version") != 2 or receipt.get("source_thread_id") != source_id:
        return {"stage": "unknown", "stage_reason": "receipt_identity_or_schema", "stage_attempt": None}
    if not _attempt_history_valid(receipt, handoff):
        return {"stage": "unknown", "stage_reason": "creation_history_incomplete", "stage_attempt": None}
    state = receipt.get("state")
    attempt = receipt.get("creation_attempt")
    attempts = receipt.get("creation_attempts", [])
    binding = receipt.get("existing_successor_binding")
    if state == "prepared" and binding is not None:
        if (attempt == 0 and isinstance(binding, dict) and binding.get("status") == "awaiting_confirmation"
                and binding.get("source_thread_id") == source_id
                and binding.get("operation_id") == receipt.get("operation_id")
                and binding.get("project_id") == receipt.get("project_id")
                and binding.get("handoff_sha256") == receipt.get("handoff_sha256")
                and isinstance(binding.get("successor_thread_id"), str)
                and handoff._UUID.fullmatch(binding["successor_thread_id"])):
            return {"stage": "existing_successor_awaiting_confirmation", "stage_reason": "binding_reserved",
                    "stage_attempt": 0, "next_step": "confirm_existing_successor_from_target"}
        return {"stage": "unknown", "stage_reason": "existing_binding_inconsistent", "stage_attempt": attempt}
    if state == "prepared" and attempt == 0:
        snapshot = receipt.get("drain_snapshot")
        if not isinstance(snapshot, dict):
            return {"stage": "unknown", "stage_reason": "drain_snapshot_missing", "stage_attempt": 0}
        drain_status = snapshot.get("drain_status")
        if drain_status == "rotation_pending":
            drain_reason = _pending_drain_reason(snapshot)
            next_step = "reinventory_then_refresh_checkpoint"
        elif drain_status == "complete":
            drain_reason = "none_recorded"
            next_step = "reconfirm_drain_then_mark_pending_creation"
        else:
            drain_status = "unknown"
            drain_reason = "drain_status_missing_or_invalid"
            next_step = "reinventory_then_refresh_checkpoint"
        if receipt.get("operation_id") in receipt.get("superseded_operation_ids", []):
            next_step = "refresh_checkpoint"
        return {"stage": "prepared_no_create", "stage_reason": "creation_attempt_zero",
                "stage_attempt": 0, "drain_status": drain_status,
                "drain_reason_code": drain_reason, "next_step": next_step,
                "project_connection": receipt.get("project_connection")
                if receipt.get("project_connection") in {"connected", "not_connected"} else "unknown",
                "project_readback_confirmed": _known_bool(receipt.get("project_readback_confirmed")),
                "succession_readback_confirmed": _known_bool(receipt.get("succession_readback_confirmed")),
                "admission_closed": _known_bool(snapshot.get("admission_closed")),
                "work_inventory_complete": _known_bool(snapshot.get("work_inventory_complete")),
                "active_dev_assignments_count": len(snapshot.get("active_dev_assignments"))
                if isinstance(snapshot.get("active_dev_assignments"), list) else None,
                "open_started_work_count": len(snapshot.get("open_started_work"))
                if isinstance(snapshot.get("open_started_work"), list) else None,
                "successor_recorded": False}
    if state == "prepared" and attempt > 0:
        if _retry_ready(receipt):
            return {"stage": "retry_ready", "stage_reason": "absence_confirmed", "stage_attempt": attempt}
        return {"stage": "unknown", "stage_reason": "retry_not_confirmed", "stage_attempt": attempt}
    if state in {"pending_creation", "creation_unknown", "creation_error", "created"} and attempt == 0:
        return {"stage": "unknown", "stage_reason": "creation_history_incomplete", "stage_attempt": attempt}
    if state == "pending_creation":
        if attempts[-1].get("result") != "pending":
            return {"stage": "unknown", "stage_reason": "pending_creation_history_mismatch", "stage_attempt": attempt}
        return {"stage": "creation_pending", "stage_reason": "reconcile_before_retry", "stage_attempt": attempt}
    if state == "creation_unknown":
        attempt_result = attempts[-1].get("result")
        if attempt_result == "reconciled_successor_found":
            return {"stage": "record_created_ready", "stage_reason": "successor_found_by_reconciliation",
                    "stage_attempt": attempt, "next_step": "record_created_after_native_readback"}
        if attempt_result not in {
            "creation_unknown", "manual_reconciliation_required", "in_flight_guardian_allowed",
        }:
            return {"stage": "unknown", "stage_reason": "creation_unknown_history_mismatch", "stage_attempt": attempt}
        if receipt.get("manual_reconciliation_required") is True or attempt_result in {
            "manual_reconciliation_required", "in_flight_guardian_allowed",
        }:
            return {"stage": "creation_unknown", "stage_reason": "manual_reconciliation_required",
                    "stage_attempt": attempt, "next_step": "manual_reconciliation"}
        return {"stage": "creation_unknown", "stage_reason": "reconcile_same_attempt",
                "stage_attempt": attempt, "next_step": "reconcile_same_attempt"}
    if state == "creation_error":
        if _terminal_empty_ready(receipt):
            return {"stage": "record_no_creation_ready", "stage_reason": "terminal_absence_proven",
                    "stage_attempt": attempt, "next_step": "record_no_creation"}
        if attempts[-1].get("terminal_result", attempts[-1].get("result")) != "creation_error":
            return {"stage": "unknown", "stage_reason": "creation_error_history_mismatch", "stage_attempt": attempt}
        return {"stage": "creation_error", "stage_reason": "reconcile_recorded_error", "stage_attempt": attempt}
    if state == "created":
        if not handoff._successor_binding_valid(receipt):
            return {"stage": "unknown", "stage_reason": "existing_binding_inconsistent", "stage_attempt": attempt}
        if attempts[-1].get("result") not in {"created", "reconciled_successor_found"}:
            return {"stage": "unknown", "stage_reason": "created_history_mismatch", "stage_attempt": attempt}
        successor = receipt.get("successor_thread_id")
        if not isinstance(successor, str) or not handoff._UUID.fullmatch(successor):
            return {"stage": "unknown", "stage_reason": "successor_identity_missing", "stage_attempt": attempt}
        if handoff._ownership_released(receipt):
            if handoff._successor_accepted(receipt):
                return {"stage": "successor_accepted", "stage_reason": "source_lifecycle_tail", "stage_attempt": attempt,
                        "next_step": "finish_source_archive_and_navigation"}
            return {"stage": "ownership_released", "stage_reason": "successor_acceptance_pending", "stage_attempt": attempt,
                    "next_step": "bootstrap_successor_and_accept_ownership"}
        return {"stage": "created_wait_release", "stage_reason": "release_not_recorded", "stage_attempt": attempt,
                "next_step": "release_existing_successor_ownership"}
    if state in {"archived", "navigated"} and handoff._ownership_released(receipt):
        stage = "source_archived" if state == "archived" else "source_navigated"
        return {"stage": stage, "stage_reason": "lifecycle_tail_recorded", "stage_attempt": attempt}
    return {"stage": "unknown", "stage_reason": "receipt_state_unrecognized", "stage_attempt": attempt}


def _read_stage(source_id: str) -> dict:
    try:
        handoff, root, error = _local_handoff_root(source_id)
        if error:
            return {"stage": "not_recorded" if error == "no_receipt" else "unknown",
                    "stage_reason": error, "stage_attempt": None}
        receipt_path = root / "CREATION-RECEIPT.json"
        handoff_path = root / "HANDOFF.md"
        receipt_exists = os.path.lexists(receipt_path)
        handoff_exists = os.path.lexists(handoff_path)
        lock_exists = os.path.lexists(root / ".lock")
        if not receipt_exists and not handoff_exists and not lock_exists:
            return {"stage": "not_recorded", "stage_reason": "no_receipt", "stage_attempt": None}
        if not receipt_exists or not handoff_exists:
            return {"stage": "unknown", "stage_reason": "incomplete_receipt_pair", "stage_attempt": None}
        if sys.platform in ("darwin", "linux"):
            fs = __import__("cux_macos_fs" if sys.platform == "darwin" else "cux_linux_fs")
            fs.child("handoffs", receipt_path, file=True)
            fs.child("handoffs", handoff_path, file=True)
        receipt = handoff._read_receipt(receipt_path)
        handoff._validate_checkpoint(handoff_path, receipt, source_id)
        return _analyze_verified_receipt(source_id, receipt, handoff)
    except Exception:
        return {"stage": "unknown", "stage_reason": "receipt_unreadable", "stage_attempt": None}


def _pending_drain_reason(snapshot: dict) -> str:
    reasons = []
    if snapshot.get("admission_closed") is False:
        reasons.append("admission_not_closed")
    elif not isinstance(snapshot.get("admission_closed"), bool):
        reasons.append("admission_status_unknown")
    if snapshot.get("work_inventory_complete") is False:
        reasons.append("work_inventory_incomplete")
    elif not isinstance(snapshot.get("work_inventory_complete"), bool):
        reasons.append("work_inventory_status_unknown")
    assignments = snapshot.get("active_dev_assignments")
    if isinstance(assignments, list) and assignments:
        reasons.append("active_dev_assignments_present_or_unknown")
    elif not isinstance(assignments, list):
        reasons.append("active_dev_assignments_unknown")
    started_work = snapshot.get("open_started_work")
    if isinstance(started_work, list) and started_work:
        reasons.append("started_work_present_or_unknown")
    elif not isinstance(started_work, list):
        reasons.append("started_work_unknown")
    return "+".join(reasons) if reasons else "pending_reason_not_recorded"


def _reason_codes(result: dict) -> tuple[list[str], bool]:
    rotation = result.get("rotation") if isinstance(result.get("rotation"), dict) else {}
    raw = rotation.get("reasons") if isinstance(rotation.get("reasons"), list) else []
    reasons = sorted({value for value in raw if isinstance(value, str) and value in _KNOWN_REASONS})
    unknown = any(not isinstance(value, str) or value not in _KNOWN_REASONS for value in raw)
    if result.get("rotation_required") is True and not reasons:
        reasons = ["sticky_rotation_required"]
    return reasons, unknown


@telemetry.capture("cux_prompt_hook")
def _status_record(result: dict, diagnostic: Optional[str], source_id: str) -> dict:
    rotation = result.get("rotation") if isinstance(result.get("rotation"), dict) else {}
    coverage = rotation.get("coverage") if isinstance(rotation.get("coverage"), dict) else {}
    metrics = rotation.get("metrics") if isinstance(rotation.get("metrics"), dict) else {}
    known_metrics = {
        "latest_step_input_tokens": metrics.get("latest_step_input_tokens") if type(metrics.get("latest_step_input_tokens")) is int else None,
        "session_file_bytes": metrics.get("session_file_bytes") if type(metrics.get("session_file_bytes")) is int else None,
        "modelsteps": metrics.get("modelsteps") if type(metrics.get("modelsteps")) is int else None,
    }
    required = result.get("rotation_required")
    complete = (required is False and result.get("rotation_pending") is not True
                and coverage.get("session_identity") == "verified"
                and coverage.get("usage_scan") == "complete"
                and coverage.get("overall") == "complete"
                and coverage.get("metrics_known") == 3)
    if required is True:
        status = "required"
    elif complete:
        status = "clear"
    else:
        status = "pending"
    reasons, unknown_reason = _reason_codes(result)
    can_read_stage = (isinstance(source_id, str)
                      and bool(_UUID.fullmatch(source_id))
                      and coverage.get("session_identity") == "verified")
    stage = _read_stage(source_id) if can_read_stage else {
        "stage": "not_checked",
        "stage_reason": "session_identity_unverified",
        "stage_attempt": None,
    }
    if status == "clear" and stage["stage"] != "not_recorded":
        status = "pending"
    if status == "required" and stage["stage"] == "not_recorded":
        stage["next_step"] = "complete_drain_then_prepare_and_create"
    diagnostic_code = diagnostic
    if diagnostic_code is None and unknown_reason:
        diagnostic_code = "unknown_rotation_reason"
    if diagnostic_code is None and status == "pending":
        diagnostic_code = "rotation_operation_recorded_or_unverified" if complete else "rotation_coverage_incomplete"
    safe_coverage = {
        "session_identity": coverage.get("session_identity") if isinstance(coverage.get("session_identity"), str) else "unknown",
        "usage_scan": coverage.get("usage_scan") if isinstance(coverage.get("usage_scan"), str) else "unknown",
        "metrics_known": coverage.get("metrics_known") if type(coverage.get("metrics_known")) is int else 0,
        "metrics_total": coverage.get("metrics_total") if type(coverage.get("metrics_total")) is int else 3,
        "overall": coverage.get("overall") if isinstance(coverage.get("overall"), str) else "unknown",
    }
    return {
        "status": status,
        "rotation_required": required if required in (True, False) else None,
        "rotation_pending": status == "pending" or result.get("rotation_pending") is True,
        "reasons": reasons,
        "metrics": known_metrics,
        "coverage": safe_coverage,
        "diagnostic_code": diagnostic_code,
        "main_instruction": (("При действующем постоянном согласии на тот же проект и scope main после "
                              "штатных проверок выполняет ротацию, включая prepared/0, без новой фразы человека.")
                             if stage["stage"] == "not_recorded" else
                             ("Продолжай текущую передачу по next_step после штатных проверок. "
                              "Не создавай новый чат при существующем преемнике.")
                             if stage.get("next_step") else
                             ("При действующем постоянном согласии на тот же проект и scope main после "
                              "штатных проверок выполняет ротацию без новой фразы человека."))
                            if status == "required" or (status == "pending" and stage.get("next_step")) else None,
        **stage,
        "signal_only": True,
        "consent_check_performed": False,
        "native_action": False,
    }


def _run_for_session(session_id: str, transcript_path: Optional[str], *, environ: dict) -> dict:
    if not isinstance(session_id, str) or not _UUID.fullmatch(session_id):
        return _status_record(_diagnostic_result("session_id_invalid"), "session_id_invalid", "")
    actual_id = environ.get("CODEX_THREAD_ID")
    if actual_id is not None and (not isinstance(actual_id, str) or not _UUID.fullmatch(actual_id)
                                  or actual_id.casefold() != session_id.casefold()):
        return _status_record(_diagnostic_result("runtime_identity_mismatch"), "runtime_identity_mismatch", session_id)
    runtime_id = actual_id if actual_id is not None else session_id
    runtime_env = dict(environ)
    runtime_env["CODEX_THREAD_ID"] = runtime_id
    request = {"session": {"id": runtime_id}}
    if transcript_path is not None:
        if not isinstance(transcript_path, str) or not transcript_path:
            return _status_record(_diagnostic_result("transcript_path_invalid"), "transcript_path_invalid", runtime_id)
        request["session"]["file"] = transcript_path
    result, diagnostic = _inspect_once(request, runtime_env)
    return _status_record(result, diagnostic, runtime_id)


def _is_subagent_event(event: dict) -> bool:
    if any(event.get(field) not in (None, "") for field in _SUBAGENT_FIELDS):
        return True
    return isinstance(event.get("subagent"), (dict, list)) or event.get("subagent") is True


def _read_event() -> tuple[Optional[dict], Optional[str]]:
    try:
        stream = getattr(sys.stdin, "buffer", sys.stdin)
        raw = stream.read(_MAX_EVENT_BYTES + 1)
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        if len(raw) > _MAX_EVENT_BYTES:
            return None, "hook_event_too_large"
        event = json.loads(raw.decode("utf-8"))
        return (event, None) if isinstance(event, dict) else (None, "hook_event_invalid")
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None, "hook_event_invalid"


def _hook_output(record: dict) -> dict:
    status = record["status"]
    pieces = ["CUX_ROTATION_STATUS=" + status]
    pieces.append("reasons=" + (",".join(record["reasons"]) if record["reasons"] else "none"))
    pieces.append("stage=" + record["stage"])
    pieces.append("stage_reason=" + record["stage_reason"])
    if record.get("drain_status"):
        pieces.append("drain_status=" + record["drain_status"])
    if record.get("drain_reason_code"):
        pieces.append("drain_reason=" + record["drain_reason_code"])
    for field in ("project_connection", "project_readback_confirmed", "succession_readback_confirmed",
                  "admission_closed", "work_inventory_complete", "active_dev_assignments_count",
                  "open_started_work_count", "successor_recorded"):
        if field in record:
            value = record[field]
            rendered = "unknown" if value is None else str(value).lower() if isinstance(value, bool) else str(value)
            pieces.append(field + "=" + rendered)
    if record.get("next_step"):
        pieces.append("next_step=" + record["next_step"])
    if record.get("stage_attempt") is not None:
        pieces.append("creation_attempt=" + str(record["stage_attempt"]))
    if record.get("diagnostic_code"):
        pieces.append("diagnostic=" + record["diagnostic_code"])
    metrics = record["metrics"]
    pieces.append("metrics=" + ",".join(
        f"{name}:{metrics[name] if metrics[name] is not None else 'unknown'}"
        for name in ("latest_step_input_tokens", "session_file_bytes", "modelsteps")
    ))
    if status == "clear":
        pieces.append("identity=verified; usage_scan=complete; recheck_before_large_stage")
    elif status == "required":
        pieces.append("admission=closed; finish_current_item_checks_cleanup; inventory_started_work; move_external_waits_to_transferred_waits; after_clean_drain_follow_PROCESS_LIFECYCLE_create_reconcile_release_accept_then_archive")
        pieces.append(record["main_instruction"])
        pieces.append("advisory_only; standing_consent_does_not_bypass_gates; no_native_action")
    else:
        pieces.append("do_not_assume_clear_or_admit_new_work_until_main_verifies")
        if record.get("main_instruction"):
            pieces.append(record["main_instruction"])
    return {"hookSpecificOutput": {
        "hookEventName": "UserPromptSubmit",
        "additionalContext": "; ".join(pieces),
    }}


def run_hook() -> int:
    event, error = _read_event()
    if error:
        record = _status_record(_diagnostic_result(error), error, "")
        print(json.dumps(_hook_output(record), separators=(",", ":")))
        return 0
    if event.get("hook_event_name") != "UserPromptSubmit" or _is_subagent_event(event):
        return 0
    session_id = event.get("session_id")
    transcript_path = event.get("transcript_path")
    environ = dict(os.environ)
    record = _run_for_session(session_id, transcript_path, environ=environ)
    print(json.dumps(_hook_output(record), separators=(",", ":")))
    return 0


def run_status() -> int:
    environ = dict(os.environ)
    session_id = environ.get("CODEX_THREAD_ID")
    if not isinstance(session_id, str) or not _UUID.fullmatch(session_id):
        record = _status_record(_diagnostic_result("runtime_identity_unavailable"),
                                "runtime_identity_unavailable", "")
    else:
        record = _run_for_session(session_id, None, environ=environ)
    print(json.dumps(record, sort_keys=True, separators=(",", ":")))
    return 0


@telemetry.capture("cux_prompt_hook")
def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--status", action="store_true", help="print read-only status JSON for actual CODEX_THREAD_ID")
    args = parser.parse_args(argv)
    telemetry.observe(stage="status" if args.status else "hook")
    return run_status() if args.status else run_hook()


if __name__ == "__main__":
    raise SystemExit(main())
