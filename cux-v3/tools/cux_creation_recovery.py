"""Pure receipt update for a completed, demonstrably empty creation call.

This module does not invoke a platform tool or grant permission for another call.
The caller must validate the source identity and perform the fresh local scan.
"""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import re
import sys
import time
from uuid import UUID, uuid5

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)

def terminal_empty_ready(receipt: dict, now_ms: int, *, freshness_ms: int) -> bool:
    """Validate saved terminal absence evidence without consulting live resources."""
    attempts = receipt.get("creation_attempts")
    proofs = receipt.get("creation_reconciliations")
    count = receipt.get("creation_attempt")
    if (receipt.get("state") != "creation_error" or type(count) is not int or count < 1
            or type(now_ms) is not int or type(freshness_ms) is not int or freshness_ms <= 0
            or not isinstance(attempts, list) or len(attempts) != count
            or any(not isinstance(a, dict) for a in attempts)
            or any(a.get("result") != "no_successor_found" for a in attempts[:-1])
            or not isinstance(proofs, list) or not proofs):
        return False
    attempt, proof = attempts[-1], proofs[-1]
    if (attempt.get("result") != "creation_error"
            or attempt.get("terminal_result", attempt.get("result")) != "creation_error"
            or attempt.get("completion_kind") not in {"rpc_error", "rpc_timeout"}
            or attempt.get("creation_attempt") != count
            or attempt.get("operation_id") != receipt.get("operation_id")
            or not isinstance(proof, dict) or proof.get("result") != "no_successor_found"
            or proof.get("creation_attempt") != count or proof.get("operation_id") != receipt.get("operation_id")
            or not isinstance(proof.get("reconciliation_id"), str)):
        return False
    superseded = receipt.get("superseded_operation_ids", [])
    if not isinstance(superseded, list) or not isinstance(receipt.get("aborted_timeout_attempts", []), list):
        return False
    try:
        if str(UUID(proof["reconciliation_id"])) != proof["reconciliation_id"]:
            return False
        normalized = [str(UUID(value)) for value in superseded]
        attempt_ids = [str(UUID(item["operation_id"])) for item in attempts]
    except (ValueError, KeyError, TypeError, AttributeError):
        return False
    if (len(set(normalized)) != len(normalized) or len(set(attempt_ids)) != len(attempt_ids)
            or attempt_ids[-1] in normalized):
        return False
    started, failed = attempt.get("started_at_epoch_ms"), attempt.get("failed_at_epoch_ms")
    if (type(started) is not int or type(failed) is not int
            or not started <= failed <= now_ms or now_ms - started < 60_000):
        return False
    native, local = proof.get("native"), proof.get("local")
    if not isinstance(native, dict) or not isinstance(local, dict):
        return False
    for evidence in (proof, native, local):
        observed = evidence.get("observed_at_epoch_ms")
        if type(observed) is not int or observed < failed or not 0 <= now_ms - observed <= freshness_ms:
            return False
    return (native["observed_at_epoch_ms"] - started >= 60_000
            and native.get("complete") is True and native.get("active_complete") is True
            and native.get("archived_complete") is True and native.get("candidate_thread_ids") == []
            and local.get("complete") is True and local.get("candidate_thread_ids") == []
            and local.get("ambiguous_thread_ids") == [] and local.get("superseded_candidate_thread_ids") == [])


def reset_empty_attempt(receipt: dict, reference: str, now_ms: int, fresh_local: dict,
                        *, freshness_ms: int) -> dict:
    """Return a new prepared receipt, retaining the original handoff and history."""
    def fail(message: str):
        raise ValueError(message)

    if not terminal_empty_ready(receipt, now_ms, freshness_ms=freshness_ms):
        fail("a fresh complete terminal absence proof is required")
    attempts = receipt.get("creation_attempts")
    if receipt["creation_reconciliations"][-1]["reconciliation_id"] != reference:
        fail("latest absence proof does not match the attempt")
    if (not isinstance(fresh_local, dict) or fresh_local.get("complete") is not True
            or fresh_local.get("candidates") != [] or fresh_local.get("ambiguous_thread_ids") != []
            or fresh_local.get("superseded_candidates", []) != []
            or fresh_local.get("guardian_decision_complete") is not True):
        fail("fresh local scan is incomplete or contains candidates")
    history = receipt.get("aborted_timeout_attempts", [])
    normalized = [str(UUID(value)) for value in receipt.get("superseded_operation_ids", [])]
    attempt_ids = [str(UUID(item["operation_id"])) for item in attempts]
    updated = deepcopy(receipt)
    updated["aborted_timeout_attempts"] = deepcopy(history) + deepcopy(attempts)
    updated["superseded_operation_ids"] = list(dict.fromkeys(normalized + attempt_ids))
    updated["creation_attempts"] = []
    updated["creation_attempt"] = 0
    updated["manual_reconciliation_required"] = False
    updated["stop_to_human"] = False
    updated["state"] = "prepared"
    updated.pop("first_create_started_at_epoch_ms", None)
    updated["creation_reconciliations"][-1]["record_no_creation_ref"] = reference
    return updated


def require_legacy_retry(receipt, *, scan, guardian_allow, freshness_ms):
    """Only existing prepared/1 receipts have a previously recorded retry."""
    source_id = receipt["source_thread_id"]
    superseded = receipt.get("superseded_operation_ids", [])
    if not isinstance(superseded, list) or superseded[-1:] != [receipt.get("operation_id")]:
        raise ValueError("retry requires the first operation_id to be durably superseded")
    reconciliations = receipt.get("creation_reconciliations")
    latest = reconciliations[-1] if isinstance(reconciliations, list) and reconciliations else None
    now_ms = time.time_ns() // 1_000_000
    if (not isinstance(latest, dict) or latest.get("result") != "no_successor_found"
            or latest.get("operation_id") != receipt.get("operation_id")
            or type(latest.get("observed_at_epoch_ms")) is not int
            or now_ms - latest["observed_at_epoch_ms"] > freshness_ms):
        raise ValueError("attempt 2 requires a fresh complete negative proof for attempt 1")
    native_proof = latest.get("native")
    local_proof = latest.get("local")
    if (not isinstance(native_proof, dict) or native_proof.get("complete") is not True
            or type(native_proof.get("observed_at_epoch_ms")) is not int
            or now_ms - native_proof["observed_at_epoch_ms"] > freshness_ms
            or not isinstance(local_proof, dict) or local_proof.get("complete") is not True
            or type(local_proof.get("observed_at_epoch_ms")) is not int
            or now_ms - local_proof["observed_at_epoch_ms"] > freshness_ms):
        raise ValueError("attempt 2 requires fresh native and local evidence")
    previous_operation_id = receipt.get("operation_id")
    fresh_local = scan(
        source_id=source_id, operation_ids=[previous_operation_id],
        identity=receipt["native_identity"], successor_title=receipt["successor_title"],
        started_at_epoch_ms=receipt["first_create_started_at_epoch_ms"],
    )
    if not fresh_local["complete"] or fresh_local["candidates"] or fresh_local["ambiguous_thread_ids"]:
        raise ValueError("fresh local creation evidence requires reconciliation before retry")
    if fresh_local.get("guardian_decision_complete") is False:
        raise ValueError("relevant Guardian decision evidence is incomplete; retry is blocked")
    if guardian_allow(
        fresh_local, source_id=source_id, project_id=receipt["project_id"],
        operation_id=previous_operation_id,
        started_at_epoch_ms=receipt["creation_attempts"][0]["started_at_epoch_ms"],
        newer_than_epoch_ms=latest["observed_at_epoch_ms"], now_ms=now_ms,
    ):
        raise ValueError("in_flight_guardian_allowed prevents a second create_thread attempt")


def require_fresh_inventory(receipt, native, *, now_ms, freshness_ms):
    """Return the lower scan bound across all generations of this checkpoint."""
    history = receipt.get("aborted_timeout_attempts", [])
    superseded = receipt.get("superseded_operation_ids", [])
    operation = receipt.get("operation_id")
    prepared = receipt.get("prepared_at_epoch_ms")
    revisions = receipt.get("checkpoint_revisions", [])
    marker = receipt.get("routine_operation_checkpoint")
    try:
        if (not isinstance(revisions, list) or len(revisions) > 40
                or not all(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)
                           for digest in [*revisions, receipt.get("handoff_sha256")])):
            raise ValueError
        checkpoints = [*revisions, receipt["handoff_sha256"]]
        source = UUID(receipt["source_thread_id"])
        if marker is None:
            matches = [digest for digest in checkpoints if str(uuid5(source, digest)) == operation]
            if len(matches) != 1:
                raise ValueError
            origin = matches[0]
        else:
            if (not isinstance(marker, dict) or set(marker) != {"handoff_sha256", "revision_count"}
                    or type(marker["revision_count"]) is not int
                    or not 0 <= marker["revision_count"] < len(checkpoints)
                    or marker["handoff_sha256"] != checkpoints[marker["revision_count"]]):
                raise ValueError
            origin = marker["handoff_sha256"]
        if operation != str(uuid5(source, origin)):
            raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ValueError("refresh_checkpoint must preserve a valid operation origin") from None
    if (receipt.get("state") != "prepared" or type(receipt.get("creation_attempt")) is not int
            or receipt["creation_attempt"] != 0 or receipt.get("creation_attempts") != []
            or type(prepared) is not int or prepared <= 0 or not isinstance(history, list)
            or not isinstance(superseded, list) or operation in superseded):
        raise ValueError("refresh_checkpoint must produce a new operation_id")
    observed = native.get("observed_at_epoch_ms") if isinstance(native, dict) else None
    if (type(observed) is not int or not prepared <= observed <= now_ms
            or now_ms - observed > freshness_ms or native.get("complete") is not True
            or native.get("active_complete") is not True or native.get("archived_complete") is not True):
        raise ValueError("fresh complete active and archived native readback is required")
    if not history:
        if superseded or receipt.get("creation_reconciliations"):
            raise ValueError("unresolved creation history")
        return prepared
    proofs = receipt.get("creation_reconciliations")
    last = proofs[-1] if isinstance(proofs, list) and proofs else None
    if (not isinstance(last, dict) or last.get("result") != "no_successor_found"
            or not last.get("reconciliation_id") or last.get("record_no_creation_ref") != last["reconciliation_id"]
            or type(last.get("observed_at_epoch_ms")) is not int or observed < last["observed_at_epoch_ms"]
            or not isinstance(history[-1], dict) or last.get("operation_id") != history[-1].get("operation_id")):
        raise ValueError("fresh complete readback after the last verified reset is required")
    start = prepared
    for item in history:
        if (not isinstance(item, dict) or item.get("operation_id") not in superseded
                or type(item.get("started_at_epoch_ms")) is not int
                or not 0 < item["started_at_epoch_ms"] <= observed
                or not (item.get("result") == "no_successor_found"
                        or item.get("result") == "creation_error"
                        and item.get("completion_kind") in {"rpc_timeout", "rpc_error"}
                        and type(item.get("failed_at_epoch_ms")) is int)):
            raise ValueError("saved creation attempt history is invalid")
        start = min(start, item["started_at_epoch_ms"])
    return start


def require_reset_retry(receipt, native, *, scan, guardian_allow, freshness_ms):
    now = time.time_ns() // 1_000_000
    start = require_fresh_inventory(receipt, native, now_ms=now, freshness_ms=freshness_ms)
    source = receipt["source_thread_id"]
    identity = receipt.get("native_identity")
    if not isinstance(identity, dict):
        raise ValueError("reset requires a confirmed source native_identity")
    if any(row["thread_id"] != source and row["created_at_epoch_ms"] >= (start // 1000) * 1000
           and row["title"] == receipt["successor_title"] for row in native["threads"]):
        raise ValueError("native successor candidate requires reconciliation")
    local = scan(source_id=source, operation_ids=receipt["superseded_operation_ids"],
                 identity=identity, successor_title=receipt["successor_title"], started_at_epoch_ms=start)
    if (local.get("complete") is not True or local.get("candidates") != [] or local.get("ambiguous_thread_ids") != []
            or local.get("superseded_candidates") or local.get("guardian_decision_complete") is not True
            or any(guardian_allow(local, source_id=source, project_id=receipt["project_id"],
                   operation_id=item["operation_id"], started_at_epoch_ms=item["started_at_epoch_ms"],
                   newer_than_epoch_ms=item.get("failed_at_epoch_ms", 0), now_ms=now)
                   for item in receipt["aborted_timeout_attempts"])):
        raise ValueError("fresh local scan or Guardian result requires reconciliation")
