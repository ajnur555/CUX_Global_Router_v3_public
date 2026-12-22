"""Public state transitions for UI binding and previously persisted second calls."""
from contextlib import closing
from datetime import datetime
import json
import os
import sqlite3
import time
import unittest
from unittest.mock import patch
from uuid import UUID, uuid5

import test_cux_handoff as f


def now_ms():
    return time.time_ns() // 1_000_000


def inventory(rows):
    return dict(f.native_list(rows), active_complete=True, archived_complete=True)


class ExistingSuccessorTests(unittest.TestCase):
    def setUp(self):
        self.case = f.HandoffTests(methodName="runTest")
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        self.addCleanup(self.case.tearDown)
        self.call = self.case.call
        self.base = self.case.base
        self.receipt_path = self.base / f.SOURCE / "CREATION-RECEIPT.json"
        self.codex = self.base / "codex"
        self.enterContext(patch.object(f.handoff, "_codex_data_root", return_value=self.codex))
        self.prepared = self.call(f.prepare_request(exact_checkout="C:\\work\\repo @ abc123"))["receipt"]

    def ui_chat(self):
        created = now_ms()
        date = datetime.fromtimestamp(created / 1000)
        self.path = (self.codex / "sessions" / date.strftime("%Y/%m/%d")
                     / f"rollout-{date:%Y-%m-%dT%H-%M-%S}-{f.SUCCESSOR}.jsonl")
        self.case._write_scanner_rollout(self.path, created_iso=created, meta={
            "id": f.SUCCESSOR, "source": "vscode", "timestamp": created,
            "project_id": f.PROJECT, "cwd": f.NATIVE_IDENTITY["cwd"],
        })
        with closing(sqlite3.connect(self.codex / "state_5.sqlite")) as db:
            db.execute("CREATE TABLE threads(id TEXT PRIMARY KEY, created_at INTEGER, created_at_ms INTEGER, "
                       "project_id TEXT, cwd TEXT, title TEXT, archived INTEGER, first_user_message TEXT, "
                       "preview TEXT, rollout_path TEXT, source TEXT, thread_source TEXT, model TEXT, reasoning_effort TEXT)")
            for thread in (f.SOURCE, f.SUCCESSOR):
                db.execute("INSERT INTO threads VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                           (thread, created // 1000, created, f.PROJECT, f.NATIVE_IDENTITY["cwd"],
                            f.SUCCESSOR_TITLE if thread == f.SUCCESSOR else "CUX session v1.1", 0,
                            "", "", str(self.path), "vscode", "user", "gpt-6.3-astra", "xhigh"))
            db.commit()
        self.row = f.native_thread(f.SUCCESSOR, created)
        self.keys = dict(successor_thread_id=f.SUCCESSOR, project_id=f.PROJECT,
                         handoff_sha256=self.prepared["handoff_sha256"], operation_id=self.prepared["operation_id"])
        return f.drained_transition("bind_existing_successor", **self.keys, native_identity=f.NATIVE_IDENTITY,
            native_list=inventory([self.row]), native_thread=dict(self.row, cwd=f.NATIVE_IDENTITY["cwd"],
            observed_at_epoch_ms=now_ms(), model="gpt-6.3-astra", effort="xhigh", turn_count=0,
            tool_ref="native:read_thread:ui"))

    def start_bootstrap(self, prompt, *, effort="xhigh"):
        with closing(sqlite3.connect(self.codex / "state_5.sqlite")) as db:
            db.execute("UPDATE threads SET first_user_message=? WHERE id=?", (prompt, f.SUCCESSOR))
            db.commit()
        with self.path.open("a", encoding="utf-8") as stream:
            for kind, payload in (
                ("turn_context", dict(turn_id=f.OTHER, model="gpt-6.3-astra", effort=effort,
                                      cwd=f.NATIVE_IDENTITY["cwd"])),
                ("event_msg", dict(type="user_message", message=prompt)),
            ):
                stream.write(json.dumps(dict(timestamp=now_ms(), type=kind, payload=payload)) + "\n")

    def confirm(self, *, runtime=f.SUCCESSOR, rows=None):
        data = f.transition("confirm_existing_successor", **self.keys,
                            native_list=inventory([self.row] if rows is None else rows))
        with patch.dict(os.environ, {"CODEX_THREAD_ID": runtime}):
            return f.handoff.handle(data, root_override=self.base)

    def test_two_party_confirmation_and_ordinary_scan_remain_distinct(self):
        request = self.ui_chat()
        scan = f.handoff._scan_local_creation_evidence(
            source_id=f.SOURCE, identity=f.NATIVE_IDENTITY, operation_ids=[self.keys["operation_id"]],
            successor_title=f.SUCCESSOR_TITLE, started_at_epoch_ms=self.prepared["prepared_at_epoch_ms"])
        self.assertFalse(scan["complete"])
        self.assertEqual(scan["ambiguous_thread_ids"], [f.SUCCESSOR])
        reservation = self.call(request)
        self.assertEqual(reservation["status"], "awaiting_confirmation")
        before = self.receipt_path.read_bytes()
        for action in (lambda: self.call(f.drained_transition("mark_pending_creation")),
                       lambda: self.call(f.prepare_request(action="refresh_checkpoint")),
                       self.case.release, lambda: self.confirm(runtime=f.SOURCE), self.confirm):
            with self.assertRaises(f.handoff.HandoffError):
                action()
        self.assertEqual(before, self.receipt_path.read_bytes())
        self.start_bootstrap(reservation["bootstrap_prompt"])
        with self.assertRaises(f.handoff.HandoffError):
            self.confirm(rows=[self.row, f.native_thread(f.OTHER, now_ms(), archived=True)])
        self.assertEqual(before, self.receipt_path.read_bytes())
        self.assertEqual(self.confirm()["status"], "created")
        receipt = self.call(f.transition("status"))["receipt"]
        self.assertEqual(receipt["creation_attempt"], 1)
        self.assertEqual(receipt["creation_attempts"][0]["origin"], "existing_ui")
        self.assertEqual(receipt["existing_successor_binding"]["confirmed_by"], f.SUCCESSOR)
        self.assertFalse(self.call(self.case.bootstrap_request())["ownership_released"])
        self.case.release()
        self.case.accept()
        self.assertTrue(self.call(f.transition("status"))["successor_accepted"])

    def test_prepared_identity_and_empty_ui_are_mandatory(self):
        request = self.ui_chat()
        before = self.receipt_path.read_bytes()
        for change in ({"turn_count": 1}, {"turn_count": False}, {"host_id": "remote"},
                       {"model": "gpt-6.2-sol"}, {"effort": "max"}, {"thread_id": f.OTHER},
                       {"cwd": "/other"}, {"project_id": "wrong"}, {"title": "wrong"}, {"archived": True}):
            with self.subTest(change=change), self.assertRaises(f.handoff.HandoffError):
                self.call(dict(request, native_thread={**request["native_thread"], **change}))
        for change in ({"active_complete": False}, {"archived_complete": False},
                       {"threads": [dict(self.row, created_at_epoch_ms=self.prepared["prepared_at_epoch_ms"] - 1)]},
                       {"threads": [self.row, f.native_thread(f.OTHER, now_ms())]}):
            with self.subTest(change=change), self.assertRaises(f.handoff.HandoffError):
                self.call(dict(request, native_list={**request["native_list"], **change}))
        with closing(sqlite3.connect(self.codex / "state_5.sqlite")) as db:
            db.execute("UPDATE threads SET first_user_message='occupied' WHERE id=?", (f.SUCCESSOR,))
            db.commit()
        with self.assertRaisesRegex(f.handoff.HandoffError, "already contains messages"):
            self.call(request)
        self.assertEqual(before, self.receipt_path.read_bytes())

    def test_other_binding_and_wrong_confirming_profile_are_rejected(self):
        request = self.ui_chat()
        other = self.base / f.OTHER / "CREATION-RECEIPT.json"
        other.parent.mkdir()
        other.write_text(json.dumps({"successor_thread_id": f.SUCCESSOR}), encoding="utf-8")
        with self.assertRaisesRegex(f.handoff.HandoffError, "another handoff"):
            self.call(request)
        other.unlink()
        reservation = self.call(request)
        self.start_bootstrap(reservation["bootstrap_prompt"], effort="max")
        with self.assertRaisesRegex(f.handoff.HandoffError, "confirming runtime"):
            self.confirm()
        self.assertEqual(self.call(f.transition("status"))["status"], "prepared")

    def test_unknown_then_denied_call_cannot_bind(self):
        request = self.ui_chat()
        operation = self.call(f.drained_transition("mark_pending_creation"))["receipt"]["operation_id"]
        self.call(f.transition("mark_creation_unknown", operation_id=operation))
        with self.assertRaises(f.handoff.HandoffError):
            self.call(request)
        self.call(f.transition("record_creation_error", operation_id=operation, completion_kind="permission_denied",
                               error_ref="rpc:denied", error_reason="permission denied"))
        with self.assertRaises(f.handoff.HandoffError):
            self.call(request)
        with self.assertRaises(f.handoff.HandoffError):
            self.call(f.transition("reconcile_creation", native_list=inventory([])))

    def test_completed_second_timeout_retains_both_ids_before_manual_binding(self):
        first, retry = self.case.start_retry()
        receipt = retry["receipt"]
        second = receipt["operation_id"]
        start = now_ms() - 65_000
        receipt["first_create_started_at_epoch_ms"] = start
        for index, attempt in enumerate(receipt["creation_attempts"]):
            attempt["started_at_epoch_ms"] = start + index * 1000
        self.receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
        self.call(f.transition("record_creation_error", operation_id=second, completion_kind="rpc_timeout",
                               error_ref="rpc:timeout", error_reason="timeout"))
        with patch.object(f.handoff, "_scan_local_creation_evidence", side_effect=lambda **kw: f.local_evidence()):
            proof = self.call(f.transition("reconcile_creation", native_list=inventory([])))
            result = self.call(f.transition("record_no_creation", reconciliation_ref=proof["reconciliation_ref"],
                                            no_successor_confirmed=True))
        self.assertEqual(result["receipt"]["superseded_operation_ids"], [first, second])
        self.assertEqual([x["creation_attempt"] for x in result["receipt"]["aborted_timeout_attempts"]], [1, 2])
        self.prepared = self.call(f.prepare_request(action="refresh_checkpoint", status="Timeout reconciled."))["receipt"]
        self.assertEqual(self.prepared["operation_id"], str(uuid5(UUID(f.SOURCE), self.prepared["handoff_sha256"])))
        self.assertNotIn(self.prepared["operation_id"], [first, second])
        reserved = self.call(self.ui_chat())
        self.start_bootstrap(reserved["bootstrap_prompt"])
        self.assertEqual(self.confirm()["creation_attempt"], 1)
        for old in (first, second):
            result = self.call(self.case.bootstrap_request(operation_id=old, successor_thread_id=f.OTHER))
            self.assertEqual(result["status"], "orphan_duplicate")
            self.assertEqual(result["canonical_successor_thread_id"], f.SUCCESSOR)
