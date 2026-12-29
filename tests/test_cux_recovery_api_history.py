"""Exercise both v3.5.35 API branches from an unchanged v3.5.19 history."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import time
import unittest
from unittest.mock import patch
from uuid import UUID, uuid5

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_cux_handoff as fixtures


HISTORICAL_DIR: Path | None = None
GUARDIAN_ID = fixtures.OTHER
ARCHIVED_ID = fixtures.THIRD


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def iso_time(timestamp_ms: int) -> str:
    return datetime.fromtimestamp(timestamp_ms / 1000, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def create_codex_home(root: Path, case: fixtures.HandoffTests, first_started_at_ms: int) -> int:
    """Create isolated scanner inputs, including a complete unrelated Guardian rollout."""
    sessions = root / "sessions"
    (root / "archived_sessions").mkdir(parents=True)
    sessions.mkdir(parents=True)
    index_path = root / "session_index.jsonl"
    db_path = root / "state_5.sqlite"
    guardian_created_at_ms = first_started_at_ms + 1_000
    guardian_created = iso_time(guardian_created_at_ms)
    guardian_path = sessions / datetime.fromtimestamp(
        guardian_created_at_ms / 1000
    ).strftime("%Y/%m/%d") / f"rollout-{GUARDIAN_ID}.jsonl"
    case._write_scanner_rollout(guardian_path, meta={
        "id": GUARDIAN_ID,
        "cwd": fixtures.NATIVE_IDENTITY["cwd"],
        "project_id": fixtures.PROJECT,
        "created_at": guardian_created,
        "title": "Guardian review",
        "thread_source": "guardian_review",
        "parent_thread_id": fixtures.SOURCE,
        "source": {"subagent": {"other": "guardian"}},
    }, created_iso=guardian_created)

    connection = sqlite3.connect(db_path)
    try:
        connection.execute(
            "CREATE TABLE threads (id TEXT, rollout_path TEXT, created_at INTEGER, created_at_ms INTEGER, "
            "cwd TEXT, title TEXT, first_user_message TEXT, preview TEXT, archived INTEGER, "
            "project_id TEXT, source TEXT, thread_source TEXT)"
        )
        connection.execute(
            "INSERT INTO threads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (GUARDIAN_ID, str(guardian_path), guardian_created_at_ms // 1000, guardian_created_at_ms,
             fixtures.NATIVE_IDENTITY["cwd"], "Guardian review", "", "", 0, fixtures.PROJECT,
             json.dumps({"subagent": {"other": "guardian"}}), "guardian_review"),
        )
        connection.commit()
    finally:
        connection.close()
    index_path.write_text(json.dumps({
        "id": GUARDIAN_ID, "thread_name": "Guardian review", "updated_at": guardian_created,
    }) + "\n", encoding="utf-8")
    return guardian_created_at_ms


def add_successor_to_codex_home(root: Path, case: fixtures.HandoffTests,
                                operation_id: str, created_at_ms: int) -> None:
    created = iso_time(created_at_ms)
    session_path = root / "sessions" / datetime.fromtimestamp(
        created_at_ms / 1000
    ).strftime("%Y/%m/%d") / f"rollout-{fixtures.SUCCESSOR}.jsonl"
    create_output = (
        "<codex_delegation>\n<input>\n"
        f"CUX_ROTATION_SOURCE_THREAD_ID={fixtures.SOURCE}\n"
        f"CUX_ROTATION_OPERATION_ID={operation_id}\n"
        "</input>\n</codex_delegation>"
    )
    case._write_scanner_rollout(session_path, meta={
        "id": fixtures.SUCCESSOR,
        "cwd": fixtures.NATIVE_IDENTITY["cwd"],
        "project_id": fixtures.PROJECT,
        "created_at": created,
        "title": fixtures.SUCCESSOR_TITLE,
    }, created_iso=created, create_output=create_output)

    connection = sqlite3.connect(root / "state_5.sqlite")
    try:
        connection.execute(
            "INSERT INTO threads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (fixtures.SUCCESSOR, str(session_path), created_at_ms // 1000, created_at_ms,
             fixtures.NATIVE_IDENTITY["cwd"], fixtures.SUCCESSOR_TITLE, "", create_output, 0,
             fixtures.PROJECT, None, None),
        )
        connection.commit()
    finally:
        connection.close()
    with (root / "session_index.jsonl").open("a", encoding="utf-8") as stream:
        stream.write(json.dumps({
            "id": fixtures.SUCCESSOR,
            "thread_name": fixtures.SUCCESSOR_TITLE,
            "updated_at": created,
        }) + "\n")


def full_native_list(first_started_at_ms: int, guardian_created_at_ms: int,
                     successor_created_at_ms: int, *, observed_at_ms: int,
                     tool_ref: str) -> dict:
    """Represent the fresh complete active and archived native readback."""
    rows = [
        fixtures.native_thread(fixtures.SOURCE, max(0, first_started_at_ms - 1_000),
                               title="Source thread"),
        fixtures.native_thread(GUARDIAN_ID, guardian_created_at_ms, title="Guardian review"),
        fixtures.native_thread(ARCHIVED_ID, max(0, first_started_at_ms - 10_000),
                               title="Earlier archived session", archived=True),
        fixtures.native_thread(fixtures.SUCCESSOR, successor_created_at_ms),
    ]
    result = fixtures.native_list(rows, observed_at_epoch_ms=observed_at_ms, tool_ref=tool_ref)
    result.update(active_complete=True, archived_complete=True)
    return result


class RecoveryApiHistoryTests(unittest.TestCase):
    def historical_direct_and_unknown_prepared_one(self):
        receipt_path = HISTORICAL_DIR / "CREATION-RECEIPT.json"
        handoff_path = HISTORICAL_DIR / "HANDOFF.md"
        historical_receipt = receipt_path.read_bytes()
        historical_handoff = handoff_path.read_bytes()
        historical_sha = {"receipt": sha256(historical_receipt), "handoff": sha256(historical_handoff)}
        initial = json.loads(historical_receipt)
        first_id = initial["operation_id"]
        original_reconciliations = initial["creation_reconciliations"]
        first_proof = original_reconciliations[-1]

        self.assertEqual(initial["source_thread_id"], fixtures.SOURCE)
        self.assertEqual(initial["project_id"], fixtures.PROJECT)
        self.assertEqual(initial["native_identity"], fixtures.NATIVE_IDENTITY)
        self.assertEqual(initial["state"], "prepared")
        self.assertEqual(initial["creation_attempt"], 1)
        self.assertEqual(len(initial["creation_attempts"]), 1)
        self.assertEqual(initial["creation_attempts"][0]["result"], "no_successor_found")
        self.assertIsNone(initial["creation_attempts"][0].get("successor_thread_id"))
        self.assertEqual(UUID(first_id).version, 5)
        self.assertEqual(first_id, str(uuid5(UUID(fixtures.SOURCE), initial["handoff_sha256"])))
        self.assertEqual(initial["superseded_operation_ids"], [first_id])
        self.assertEqual(first_proof["result"], "no_successor_found")
        self.assertEqual(first_proof["record_no_creation_ref"], first_proof["reconciliation_id"])
        self.assertEqual(first_proof["operation_id"], first_id)
        self.assertTrue(first_proof["native"]["complete"])
        self.assertTrue(first_proof["local"]["complete"])
        self.assertEqual(first_proof["native"]["candidate_thread_ids"], [])
        self.assertEqual(first_proof["local"]["candidate_thread_ids"], [])
        self.assertEqual(sha256(historical_handoff), initial["handoff_sha256"])

        reports = [
            self.run_branch("direct_confirmed", historical_receipt, historical_handoff,
                            initial, historical_sha),
            self.run_branch("unknown_reconciled", historical_receipt, historical_handoff,
                            initial, historical_sha),
        ]
        self.assertEqual(receipt_path.read_bytes(), historical_receipt)
        self.assertEqual(handoff_path.read_bytes(), historical_handoff)
        print("CUX_RECOVERY_API_HISTORY=" + json.dumps(reports, sort_keys=True, separators=(",", ":")))

    def run_branch(self, branch: str, historical_receipt: bytes, historical_handoff: bytes,
                   initial: dict, historical_sha: dict) -> dict:
        first_id = initial["operation_id"]
        case = fixtures.HandoffTests()
        case.setUp()
        try:
            pair_root = case.base / fixtures.SOURCE
            pair_root.mkdir(parents=True)
            copied_receipt = pair_root / "CREATION-RECEIPT.json"
            copied_handoff = pair_root / "HANDOFF.md"
            copied_receipt.write_bytes(historical_receipt)
            copied_handoff.write_bytes(historical_handoff)
            self.assertEqual(sha256(copied_receipt.read_bytes()), historical_sha["receipt"])
            self.assertEqual(sha256(copied_handoff.read_bytes()), historical_sha["handoff"])
            prepared = case.call(fixtures.transition("status"))
            self.assertEqual(prepared["status"], "prepared")

            codex_home = case.base / "isolated-codex-home"
            guardian_created_at_ms = create_codex_home(
                codex_home, case, initial["first_create_started_at_epoch_ms"]
            )
            with patch.dict(os.environ, {"CODEX_HOME": str(codex_home)}):
                real_scan = fixtures.handoff._scan_local_creation_evidence
                with patch.object(fixtures.handoff, "_scan_local_creation_evidence", wraps=real_scan) as scan:
                    pending = case.call(fixtures.drained_transition(
                        "mark_pending_creation", native_identity=dict(fixtures.NATIVE_IDENTITY),
                    ))
                guardian_scans = [
                    call for call in scan.call_args_list
                    if call.kwargs.get("read_guardian_decisions") is not False
                ]
                self.assertTrue(guardian_scans)
                self.assertEqual(pending["status"], "pending_creation")
                second_id = pending["receipt"]["operation_id"]
                self.assertNotEqual(second_id, initial["operation_id"])
                self.assertEqual(UUID(second_id).version, 4)
                self.assertEqual(len(pending["receipt"]["creation_attempts"]), 2)
                self.assertIsNotNone(fixtures.handoff._read_create_lock(
                    case.base / "locks" / "create-thread.lock"
                ))
                second_started_at_ms = pending["receipt"]["creation_attempts"][1]["started_at_epoch_ms"]

                reconciliation_ref = None
                if branch == "unknown_reconciled":
                    unknown = case.call(fixtures.transition(
                        "mark_creation_unknown", operation_id=second_id,
                    ))
                    self.assertEqual(unknown["status"], "creation_unknown")
                    self.assertTrue(unknown["stop_to_human"])
                    time.sleep(16)
                    observed_at_ms = time.time_ns() // 1_000_000
                    self.assertGreaterEqual(observed_at_ms - unknown["unknown_at_epoch_ms"], 16_000)
                    successor_created_at_ms = observed_at_ms
                    add_successor_to_codex_home(codex_home, case, second_id, successor_created_at_ms)
                    native = full_native_list(
                        initial["first_create_started_at_epoch_ms"], guardian_created_at_ms,
                        successor_created_at_ms, observed_at_ms=observed_at_ms,
                        tool_ref="native:list_threads:attempt-2-reconcile",
                    )
                    proof = case.call(fixtures.transition("reconcile_creation", native_list=native))
                    self.assertEqual(proof["status"], "record_created_ready")
                    self.assertTrue(native["active_complete"] and native["archived_complete"])
                    reconciliation_ref = proof["reconciliation_ref"]
                    self.assertEqual(proof["receipt"]["creation_reconciliations"][-1]["result"], "successor_found")
                    self.assertEqual(proof["receipt"]["creation_reconciliations"][-1]["operation_id"], second_id)
                    self.assertEqual(proof["receipt"]["creation_reconciliations"][-1]["native"]["candidate_thread_ids"],
                                     [fixtures.SUCCESSOR])
                    self.assertEqual(proof["receipt"]["creation_reconciliations"][-1]["local"]["candidate_thread_ids"],
                                     [fixtures.SUCCESSOR])
                    created_tool_ref = native["tool_ref"]
                else:
                    successor_created_at_ms = time.time_ns() // 1_000_000
                    if successor_created_at_ms <= second_started_at_ms:
                        time.sleep(0.01)
                        successor_created_at_ms = time.time_ns() // 1_000_000
                    self.assertGreater(successor_created_at_ms, second_started_at_ms)
                    add_successor_to_codex_home(codex_home, case, second_id, successor_created_at_ms)
                    created_tool_ref = "native:create_thread:direct-result"

                created = case.call(fixtures.transition(
                    "record_created", successor_thread_id=fixtures.SUCCESSOR,
                    successor_id_kind="thread_id", project_id=fixtures.PROJECT,
                    tool_ref=created_tool_ref, operation_id=second_id,
                    **({"reconciliation_ref": reconciliation_ref} if reconciliation_ref else {}),
                ))
                self.assertEqual(created["status"], "created")
                self.assertEqual(created["receipt"]["creation_attempt"], 2)
                self.assertIsNone(fixtures.handoff._read_create_lock(
                    case.base / "locks" / "create-thread.lock"
                ))
                attempts = created["receipt"]["creation_attempts"]
                self.assertEqual(attempts[0], initial["creation_attempts"][0])
                self.assertEqual(attempts[1]["operation_id"], second_id)
                self.assertEqual(attempts[1]["result"], "created")
                self.assertEqual(created["receipt"]["superseded_operation_ids"], [first_id])
                if branch == "direct_confirmed":
                    self.assertTrue(attempts[1].get("direct_confirmed"))
                    self.assertNotIn("reconciliation_ref", attempts[1])
                else:
                    self.assertEqual(attempts[1]["reconciliation_ref"], reconciliation_ref)

                post_native = full_native_list(
                    initial["first_create_started_at_epoch_ms"], guardian_created_at_ms,
                    successor_created_at_ms, observed_at_ms=time.time_ns() // 1_000_000,
                    tool_ref=("native:list_threads:attempt-2-post-dedup" if branch == "unknown_reconciled"
                              else "native:list_threads:direct-post-dedup"),
                )
                self.assertTrue(post_native["active_complete"] and post_native["archived_complete"])
                post = case.call(fixtures.transition(
                    "record_post_dedup", native_list=post_native, archived_orphans=[],
                ))
                self.assertEqual(post["status"], "post_dedup_recorded")
                self.assertTrue(fixtures.handoff._post_dedup_valid(post["receipt"]))
                post_proof = post["receipt"]["post_dedup"]
                self.assertEqual(post_proof["creation_attempt"], 2)
                self.assertEqual(post_proof["operation_id"], second_id)
                self.assertEqual(post_proof["canonical_successor_thread_id"], fixtures.SUCCESSOR)
                self.assertEqual(len(post["receipt"]["creation_attempts"]), 2)
                self.assertEqual(post["receipt"]["creation_attempts"][0]["operation_id"], first_id)
                self.assertTrue(post_proof["native_complete"] and post_proof["local_complete"])
                self.assertEqual(post_proof["orphan_thread_ids"], [])
                self.assertEqual(post_proof["native_tool_ref"], post_native["tool_ref"])
                self.assertIn("state_5.sqlite", post_proof["local_source_refs"])
                self.assertIn("session_index.jsonl", post_proof["local_source_refs"])
                self.assertIn("sessions/YYYY/MM/DD/rollout-*.jsonl", post_proof["local_source_refs"])

                receipt_path = pair_root / "CREATION-RECEIPT.json"
                before_release = json.loads(receipt_path.read_text(encoding="utf-8"))
                self.assertEqual(before_release["creation_attempt"], 2)
                self.assertEqual(before_release["creation_reconciliations"][:len(initial["creation_reconciliations"])],
                                 initial["creation_reconciliations"])
                self.assertEqual(copied_handoff.read_bytes(), historical_handoff)
                release = case.release()
                self.assertTrue(release["ownership_released"])
                final_receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
                self.assertTrue(fixtures.handoff._post_dedup_valid(final_receipt))
                return {
                    "branch": branch,
                    "input_receipt_sha256": historical_sha["receipt"],
                    "input_handoff_sha256": historical_sha["handoff"],
                    "first_operation_id": first_id,
                    "first_operation_uuid_version": UUID(first_id).version,
                    "first_reconciliation_ref": initial["creation_reconciliations"][-1]["reconciliation_id"],
                    "record_no_creation_ref": initial["creation_reconciliations"][-1]["record_no_creation_ref"],
                    "second_operation_id": second_id,
                    "second_operation_uuid_version": UUID(second_id).version,
                    "creation_attempt": final_receipt["creation_attempt"],
                    "state": final_receipt["state"],
                    "reconciliation_ref": reconciliation_ref,
                    "post_dedup_ref": post_proof["native_tool_ref"],
                    "release_id": release["release_id"],
                    "final_receipt_sha256": sha256(receipt_path.read_bytes()),
                    "preserved_history_count": len(final_receipt["creation_attempts"]),
                    "guardian_scan_count": len(guardian_scans),
                    "attempt_history": [
                        {"creation_attempt": item["creation_attempt"], "operation_id": item["operation_id"],
                         "result": item["result"], "direct_confirmed": bool(item.get("direct_confirmed")),
                         "reconciliation_ref": item.get("reconciliation_ref")}
                        for item in final_receipt["creation_attempts"]
                    ],
                    "local_source_refs": post_proof["local_source_refs"],
                }
        finally:
            try:
                case.tearDown()
            finally:
                case.doCleanups()


class RecoveryApiResetTests(unittest.TestCase):
    def test_terminal_failure_reset_and_new_first_attempt(self):
        case = fixtures.HandoffTests()
        case.setUp()
        try:
            codex_home = case.base / "isolated-codex-home"
            with patch.dict(os.environ, {"CODEX_HOME": str(codex_home)}):
                prepared = case.call(fixtures.prepare_request())["receipt"]
                handoff_path = case.base / fixtures.SOURCE / "HANDOFF.md"
                original_handoff = handoff_path.read_bytes()
                first_id = prepared["operation_id"]
                self.assertEqual(first_id, str(uuid5(UUID(fixtures.SOURCE), prepared["handoff_sha256"])))
                pending = case.call(fixtures.drained_transition("mark_pending_creation"))
                start = pending["receipt"]["creation_attempts"][0]["started_at_epoch_ms"]
                guardian_time = create_codex_home(codex_home, case, start)
                error = case.call(fixtures.transition(
                    "record_creation_error", operation_id=first_id,
                    error_ref="native:create_thread:terminal-error",
                    error_reason="The native create request returned a terminal error.",
                    completion_kind="rpc_error",
                ))
                self.assertEqual(error["receipt"]["state"], "creation_error")
                remaining = 60.1 - (time.time_ns() // 1_000_000 - start) / 1000
                if remaining > 0:
                    time.sleep(remaining)
                observed = time.time_ns() // 1_000_000
                self.assertGreaterEqual(observed - start, 60_000)
                native = full_native_list(start, guardian_time, observed, observed_at_ms=observed,
                                          tool_ref="native:list_threads:terminal-absence")
                native["threads"] = [row for row in native["threads"]
                                     if row["thread_id"] != fixtures.SUCCESSOR]
                real_scan = fixtures.handoff._scan_local_creation_evidence
                with patch.object(fixtures.handoff, "_scan_local_creation_evidence", wraps=real_scan) as scan, \
                     patch.object(fixtures.handoff, "_fresh_guardian_allow",
                                  wraps=fixtures.handoff._fresh_guardian_allow) as guardian:
                    proof_result = case.call(fixtures.transition("reconcile_creation", native_list=native))
                    self.assertEqual(proof_result["status"], "record_no_creation_ready")
                    proof = proof_result["receipt"]["creation_reconciliations"][-1]
                    ref = proof_result["reconciliation_ref"]
                    self.assertEqual(proof["operation_id"], first_id)
                    self.assertEqual(proof["result"], "no_successor_found")
                    for field in ("complete", "active_complete", "archived_complete"):
                        self.assertTrue(proof["native"][field])
                    self.assertEqual(proof["native"]["candidate_thread_ids"], [])
                    self.assertTrue(proof["local"]["complete"])
                    for field in ("candidate_thread_ids", "ambiguous_thread_ids", "superseded_candidate_thread_ids"):
                        self.assertEqual(proof["local"][field], [])
                    reset = case.call(fixtures.transition("record_no_creation", no_successor_confirmed=True,
                                                         reconciliation_ref=ref))["receipt"]
                    self.assertEqual(reset["state"], "prepared")
                    self.assertEqual(reset["creation_attempt"], 0)
                    self.assertEqual(reset["creation_attempts"], [])
                    self.assertEqual(reset["superseded_operation_ids"], [first_id])
                    self.assertEqual(reset["aborted_timeout_attempts"][0]["operation_id"], first_id)
                    self.assertEqual(reset["aborted_timeout_attempts"][0]["completion_kind"], "rpc_error")
                    self.assertEqual(reset["creation_reconciliations"][-1]["record_no_creation_ref"], ref)
                    self.assertEqual(handoff_path.read_bytes(), original_handoff)
                    refreshed = case.call(fixtures.prepare_request(
                        action="refresh_checkpoint", status="Terminal absence reconciled; retry prepared."
                    ))["receipt"]
                    self.assertIn(prepared["handoff_sha256"], refreshed["checkpoint_revisions"])
                    self.assertNotEqual(refreshed["handoff_sha256"], prepared["handoff_sha256"])
                    self.assertEqual(sha256(handoff_path.read_bytes()), refreshed["handoff_sha256"])
                    second_id = refreshed["operation_id"]
                    self.assertNotEqual(second_id, first_id)
                    self.assertEqual(second_id, str(uuid5(UUID(fixtures.SOURCE), refreshed["handoff_sha256"])))
                    fresh_native = full_native_list(start, guardian_time, observed,
                                                    observed_at_ms=time.time_ns() // 1_000_000,
                                                    tool_ref="native:list_threads:reset-retry")
                    fresh_native["threads"] = [row for row in fresh_native["threads"]
                                           if row["thread_id"] != fixtures.SUCCESSOR]
                    retry = case.call(fixtures.drained_transition("mark_pending_creation", native_list=fresh_native))
                    self.assertEqual(retry["status"], "pending_creation")
                    self.assertEqual(retry["receipt"]["creation_attempt"], 1)
                    self.assertEqual(retry["receipt"]["operation_id"], second_id)
                    self.assertGreaterEqual(len(scan.call_args_list), 3)
                    self.assertTrue(all(call.kwargs.get("read_guardian_decisions") is not False
                                        for call in scan.call_args_list))
                    self.assertGreaterEqual(guardian.call_count, 3)
                    created = case.call(fixtures.transition(
                        "record_created", successor_thread_id=fixtures.SUCCESSOR,
                        successor_id_kind="thread_id", project_id=fixtures.PROJECT,
                        tool_ref="native:create_thread:direct-result", operation_id=second_id,
                    ))["receipt"]
                self.assertEqual((created["state"], created["creation_attempt"]), ("created", 1))
                self.assertEqual(created["creation_attempts"][0]["operation_id"], second_id)
                self.assertEqual(created["aborted_timeout_attempts"], reset["aborted_timeout_attempts"])
                self.assertEqual(created["superseded_operation_ids"], [first_id])
                self.assertEqual(created["creation_reconciliations"][-1]["record_no_creation_ref"], ref)
                self.assertFalse(created.get("post_dedup"))
                print("CUX_RECOVERY_API_RESET=" + json.dumps({
                    "first_receipt": {"operation_id": first_id, "handoff_sha256": prepared["handoff_sha256"],
                                      "reset_state": reset["state"], "creation_attempt": reset["creation_attempt"],
                                      "aborted_timeout_attempts": reset["aborted_timeout_attempts"],
                                      "superseded_operation_ids": reset["superseded_operation_ids"],
                                      "negative_reconciliation": reset["creation_reconciliations"][-1]},
                    "second_receipt": {"operation_id": second_id, "handoff_sha256": refreshed["handoff_sha256"],
                                       "checkpoint_revisions": created["checkpoint_revisions"],
                                       "state": created["state"], "creation_attempt": created["creation_attempt"],
                                       "successor_thread_id": created["successor_thread_id"],
                                       "creation_attempts": created["creation_attempts"]},
                    "elapsed_ms": observed - start, "guardian_scan_count": len(scan.call_args_list),
                    "guardian_check_count": guardian.call_count,
                }, sort_keys=True, separators=(",", ":")))
        finally:
            try:
                case.tearDown()
            finally:
                case.doCleanups()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python3 -I -B tests/test_cux_recovery_api_history.py <run>/historical")
    HISTORICAL_DIR = Path(sys.argv[1]).resolve()
    if not HISTORICAL_DIR.is_dir() or any(not (HISTORICAL_DIR / name).is_file()
                                          for name in ("CREATION-RECEIPT.json", "HANDOFF.md")):
        raise SystemExit("historical directory must contain CREATION-RECEIPT.json and HANDOFF.md")
    suite = unittest.TestSuite([RecoveryApiHistoryTests("historical_direct_and_unknown_prepared_one")])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
