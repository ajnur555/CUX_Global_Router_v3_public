"""Exercise the durable recovery transition through the handoff API."""
import json
import time
import unittest
from unittest.mock import patch

import test_cux_handoff as fixtures
import cux_prompt_hook


class RecoveryApiTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.HandoffTests(methodName="runTest")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.addCleanup(self.fixture.tearDown)

    def native(self):
        return {**fixtures.native_list([]), "active_complete": True, "archived_complete": True}

    def test_second_terminal_attempt_after_guardian_and_ambiguous_results(self):
        f = self.fixture
        f.call(fixtures.prepare_request())
        pending = f.call(fixtures.drained_transition("mark_pending_creation"))
        operation = pending["receipt"]["operation_id"]
        path = f.base / fixtures.SOURCE / "CREATION-RECEIPT.json"
        receipt = pending["receipt"]
        started = time.time_ns() // 1_000_000 - 61_000
        second = receipt["creation_attempts"][0]
        second.update(creation_attempt=2, started_at_epoch_ms=started)
        first = {"creation_attempt": 1, "operation_id": "11111111-1111-1111-1111-111111111111",
                 "result": "no_successor_found", "started_at_epoch_ms": started}
        receipt.update(creation_attempt=2, creation_attempts=[first, second],
                       first_create_started_at_epoch_ms=started)
        path.write_text(json.dumps(receipt), encoding="utf-8")
        unknown = f.call(fixtures.transition("mark_creation_unknown", operation_id=operation))
        self.assertTrue(unknown["receipt"]["manual_reconciliation_required"])
        f.call(fixtures.transition("record_creation_error", operation_id=operation,
                                   error_ref="rpc:timeout", error_reason="timeout",
                                   completion_kind="rpc_timeout"))
        with patch.object(fixtures.handoff, "_scan_local_creation_evidence",
                          side_effect=lambda **kwargs: fixtures.local_evidence()), \
                patch.object(fixtures.handoff, "_fresh_guardian_allow", return_value=True):
            in_flight = f.call(fixtures.transition("reconcile_creation", native_list=self.native()))
        self.assertTrue(in_flight["in_flight_guardian_allowed"])
        self.assertEqual(in_flight["receipt"]["creation_attempts"][-1]["terminal_result"], "creation_error")
        self.assertFalse(cux_prompt_hook._terminal_empty_ready(in_flight["receipt"]))
        with patch.object(fixtures.handoff, "_scan_local_creation_evidence",
                          side_effect=lambda **kwargs: fixtures.local_evidence(ambiguous=["candidate"])):
            ambiguous = f.call(fixtures.transition("reconcile_creation", native_list=self.native()))
        self.assertTrue(ambiguous["receipt"]["manual_reconciliation_required"])
        self.assertFalse(cux_prompt_hook._terminal_empty_ready(ambiguous["receipt"]))
        with patch.object(fixtures.handoff, "_scan_local_creation_evidence",
                          side_effect=lambda **kwargs: fixtures.local_evidence()):
            proof = f.call(fixtures.transition("reconcile_creation", native_list=self.native()))
            self.assertEqual(proof["status"], "record_no_creation_ready")
            self.assertTrue(cux_prompt_hook._terminal_empty_ready(proof["receipt"]))
            reset = f.call(fixtures.transition("record_no_creation", no_successor_confirmed=True,
                                              reconciliation_ref=proof["reconciliation_ref"]))
            self.assertEqual(reset["status"], "prepared")
            self.assertFalse(reset["receipt"]["manual_reconciliation_required"])

    def test_completed_timeout_reset_refresh_and_create(self):
        f = self.fixture
        f.call(fixtures.prepare_request())
        pending = f.call(fixtures.drained_transition("mark_pending_creation"))
        old = pending["receipt"]["operation_id"]
        path = f.base / fixtures.SOURCE / "CREATION-RECEIPT.json"
        receipt = json.loads(path.read_text(encoding="utf-8"))
        started = time.time_ns() // 1_000_000 - 61_000
        receipt["creation_attempts"][-1]["started_at_epoch_ms"] = started
        receipt["first_create_started_at_epoch_ms"] = started
        path.write_text(json.dumps(receipt), encoding="utf-8")
        f.call(fixtures.transition("record_creation_error", operation_id=old,
                                   error_ref="rpc:timeout", error_reason="timeout",
                                   completion_kind="rpc_timeout"))
        with patch.object(fixtures.handoff, "_scan_local_creation_evidence",
                          side_effect=lambda **kwargs: fixtures.local_evidence()):
            proof = f.call(fixtures.transition("reconcile_creation", native_list=self.native()))
            self.assertEqual(proof["status"], "record_no_creation_ready")
            reset = f.call(fixtures.transition("record_no_creation", no_successor_confirmed=True,
                                              reconciliation_ref=proof["reconciliation_ref"]))
            self.assertEqual(reset["receipt"]["creation_attempt"], 0)
            self.assertEqual(reset["receipt"]["aborted_timeout_attempts"][0]["operation_id"], old)
            f.call(fixtures.prepare_request(action="refresh_checkpoint", status="Completed timeout reconciled."))
            new = f.call(fixtures.drained_transition("mark_pending_creation", native_list=self.native()))
            operation = new["receipt"]["operation_id"]
            self.assertNotEqual(old, operation)
            self.assertEqual(new["receipt"]["creation_attempt"], 1)
            with self.assertRaises(fixtures.handoff.HandoffError):
                f.call(fixtures.transition("record_created", successor_thread_id=fixtures.SUCCESSOR,
                    successor_id_kind="thread_id", project_id=fixtures.PROJECT,
                    tool_ref="native:readback", operation_id=old))
            created = f.call(fixtures.transition("record_created", successor_thread_id=fixtures.SUCCESSOR,
                successor_id_kind="thread_id", project_id=fixtures.PROJECT,
                tool_ref="native:readback", operation_id=operation))
            self.assertEqual(created["status"], "created")
            self.assertEqual(created["receipt"]["creation_attempt"], 1)
