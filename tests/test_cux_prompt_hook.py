"""Focused contract tests for the advisory prompt hook; run on DEV."""
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_prompt_hook


SESSION_ID = "01234567-89ab-cdef-0123-456789abcdef"
NO_RECEIPT = {"stage": "not_recorded", "stage_reason": "no_receipt", "stage_attempt": None}


def sensor_result(*, required=False, scan="complete", identity="verified", known=3,
                  overall="complete", reasons=None):
    return {
        "rotation_required": required,
        "rotation": {
            "metrics": {
                "latest_step_input_tokens": 30,
                "session_file_bytes": 4096,
                "modelsteps": 4,
            },
            "reasons": list(reasons or []),
            "coverage": {
                "session_identity": identity,
                "usage_scan": scan,
                "metrics_known": known,
                "metrics_total": 3,
                "overall": overall,
            },
        },
    }


class PromptHookTests(unittest.TestCase):
    def test_subagent_markers_skip_prompt_sensor(self):
        self.assertTrue(cux_prompt_hook._is_subagent_event({"agent_id": "agent-1"}))
        self.assertTrue(cux_prompt_hook._is_subagent_event({"parent_session_id": SESSION_ID}))
        self.assertFalse(cux_prompt_hook._is_subagent_event({
            "session_id": SESSION_ID,
            "hook_event_name": "UserPromptSubmit",
            "prompt": "never copied into output",
        }))

    def test_hook_uses_exact_event_transcript_and_runtime_identity(self):
        transcript = "/trusted/CODEX_HOME/sessions/2026/12/rollout-" + SESSION_ID + ".jsonl"
        request = {"session": {"id": SESSION_ID, "file": transcript}}
        environment = {"CODEX_THREAD_ID": SESSION_ID, "CODEX_HOME": "/trusted/CODEX_HOME"}
        with patch.object(cux_prompt_hook, "_inspect_once",
                          return_value=(sensor_result(), None)) as inspect, \
                patch.object(cux_prompt_hook, "_read_stage", return_value=NO_RECEIPT):
            record = cux_prompt_hook._run_for_session(SESSION_ID, transcript, environ=environment)
        inspect.assert_called_once_with(request, environment)
        self.assertEqual(record["status"], "clear")
        self.assertTrue(record["signal_only"])
        self.assertFalse(record["consent_check_performed"])
        self.assertFalse(record["native_action"])

    def test_runtime_identity_mismatch_does_not_read_stage_or_transcript(self):
        with patch.object(cux_prompt_hook, "_inspect_once") as inspect, \
                patch.object(cux_prompt_hook, "_read_stage") as read_stage:
            record = cux_prompt_hook._run_for_session(
                SESSION_ID, "/untrusted/path.jsonl",
                environ={"CODEX_THREAD_ID": "fedcba98-7654-3210-fedc-ba9876543210"},
            )
        inspect.assert_not_called()
        read_stage.assert_not_called()
        self.assertEqual(record["status"], "pending")
        self.assertEqual(record["diagnostic_code"], "runtime_identity_mismatch")

    def test_lower_bound_below_threshold_is_pending_without_repeating_inspector(self):
        result = sensor_result(required=False, scan="lower_bound", known=2, overall="partial")
        calls = []

        def inspect(request, environ):
            calls.append((request, environ))
            return result

        inspector = type("Inspector", (), {"inspect_rotation": staticmethod(inspect)})
        with patch.object(cux_prompt_hook, "_trusted_module", return_value=inspector):
            inspected, diagnostic = cux_prompt_hook._inspect_once(
                {"session": {"id": SESSION_ID}}, {"CODEX_THREAD_ID": SESSION_ID}
            )
        self.assertEqual(len(calls), 1)
        self.assertIs(inspected, result)
        self.assertEqual(diagnostic, "usage_scan_incomplete")
        self.assertIsNone(inspected["rotation_required"])
        self.assertTrue(inspected["rotation_pending"])

    def test_threshold_reasons_are_preserved_and_status_is_advisory(self):
        result = sensor_result(required=True, scan="lower_bound", known=2, overall="partial",
                               reasons=["modelsteps>=585"])
        stage = {"stage": "prepared_no_create", "stage_reason": "creation_attempt_zero",
                 "stage_attempt": 0, "drain_status": "rotation_pending",
                 "drain_reason_code": "pending_reason_not_recorded",
                 "next_step": "reinventory_then_refresh_checkpoint",
                 "project_connection": "connected", "project_readback_confirmed": True,
                 "succession_readback_confirmed": False, "admission_closed": True,
                 "work_inventory_complete": True, "active_dev_assignments_count": 0,
                 "open_started_work_count": 0, "successor_recorded": False}
        with patch.object(cux_prompt_hook, "_read_stage", return_value=stage):
            record = cux_prompt_hook._status_record(result, None, SESSION_ID)
        self.assertEqual(record["status"], "required")
        self.assertEqual(record["reasons"], ["modelsteps>=585"])
        self.assertTrue(record["signal_only"])
        self.assertFalse(record["native_action"])
        context = cux_prompt_hook._hook_output(record)["hookSpecificOutput"]["additionalContext"]
        self.assertIn("drain_status=rotation_pending", context)
        self.assertIn("drain_reason=pending_reason_not_recorded", context)
        self.assertIn("next_step=reinventory_then_refresh_checkpoint", context)
        self.assertIn("creation_attempt=0", context)
        self.assertIn("project_connection=connected", context)
        self.assertIn("succession_readback_confirmed=false", context)
        self.assertIn("active_dev_assignments_count=0", context)
        self.assertNotIn("drain_status=complete", context)

    def test_required_without_receipt_directs_main_to_execute_after_gates(self):
        result = sensor_result(required=True, reasons=["modelsteps>=585"])
        with patch.object(cux_prompt_hook, "_read_stage", return_value={
            "stage": "not_recorded", "stage_reason": "no_receipt", "stage_attempt": None,
        }):
            record = cux_prompt_hook._status_record(result, None, SESSION_ID)
        self.assertEqual(record["next_step"], "complete_drain_then_prepare_and_create")
        context = cux_prompt_hook._hook_output(record)["hookSpecificOutput"]["additionalContext"]
        self.assertIn("prepared/0", context)
        self.assertIn("без новой фразы человека", context)
        self.assertIn(record["main_instruction"], context)
        self.assertFalse(record["native_action"])
        stdout = io.StringIO()
        with patch.dict(cux_prompt_hook.os.environ, {"CODEX_THREAD_ID": SESSION_ID}, clear=True), \
                patch.object(cux_prompt_hook.sys, "stdout", stdout), \
                patch.object(cux_prompt_hook, "_run_for_session", return_value=record):
            self.assertEqual(cux_prompt_hook.main(["--status"]), 0)
        self.assertEqual(json.loads(stdout.getvalue())["main_instruction"], record["main_instruction"])

    def test_prepared_zero_keeps_drain_gate_and_directs_creation(self):
        handoff = type("Handoff", (), {"_UUID": cux_prompt_hook._UUID})
        receipt = {"schema_version": 2, "source_thread_id": SESSION_ID, "state": "prepared",
                   "creation_attempt": 0, "creation_attempts": [],
                   "drain_snapshot": {"drain_status": "complete"}}
        stage = cux_prompt_hook._analyze_verified_receipt(SESSION_ID, receipt, handoff)
        self.assertEqual(stage["next_step"], "reconfirm_drain_then_mark_pending_creation")
        receipt["drain_snapshot"]["drain_status"] = "rotation_pending"
        stage = cux_prompt_hook._analyze_verified_receipt(SESSION_ID, receipt, handoff)
        self.assertEqual(stage["next_step"], "reinventory_then_refresh_checkpoint")

    def test_prompt_text_is_never_returned(self):
        sentinel = "PRIVATE PROMPT CONTENT"
        event = {
            "hook_event_name": "UserPromptSubmit",
            "session_id": SESSION_ID,
            "transcript_path": None,
            "prompt": sentinel,
            "turn_id": "turn-1",
        }
        stdin = io.StringIO(json.dumps(event))
        stdout = io.StringIO()
        with patch.object(cux_prompt_hook.sys, "stdin", stdin), \
                patch.object(cux_prompt_hook.sys, "stdout", stdout), \
                patch.dict(cux_prompt_hook.os.environ, {"CODEX_THREAD_ID": SESSION_ID}, clear=True), \
                patch.object(cux_prompt_hook, "_read_stage", return_value=NO_RECEIPT), \
                patch.object(cux_prompt_hook, "_run_for_session",
                             return_value=cux_prompt_hook._status_record(sensor_result(), None, SESSION_ID)):
            self.assertEqual(cux_prompt_hook.run_hook(), 0)
        output = stdout.getvalue()
        self.assertNotIn(sentinel, output)
        self.assertIn("CUX_ROTATION_STATUS=clear", output)
        self.assertIn('"hookEventName":"UserPromptSubmit"', output)

    def test_readonly_status_cli_emits_json_without_paths(self):
        stdout = io.StringIO()
        with patch.dict(cux_prompt_hook.os.environ, {"CODEX_THREAD_ID": SESSION_ID}, clear=True), \
                patch.object(cux_prompt_hook.sys, "stdout", stdout), \
                patch.object(cux_prompt_hook, "_read_stage", return_value=NO_RECEIPT), \
                patch.object(cux_prompt_hook, "_run_for_session",
                             return_value=cux_prompt_hook._status_record(sensor_result(), None, SESSION_ID)):
            self.assertEqual(cux_prompt_hook.main(["--status"]), 0)
        record = json.loads(stdout.getvalue())
        self.assertEqual(record["status"], "clear")
        self.assertFalse(record["native_action"])
        self.assertNotIn("path", json.dumps(record).casefold())


class LifecycleStageTests(unittest.TestCase):
    def setUp(self):
        import cux_handoff
        self.handoff = cux_handoff
        self.operation = "11111111-1111-1111-1111-111111111111"
        self.proof_id = "22222222-2222-2222-2222-222222222222"
        self.target = "33333333-3333-3333-3333-333333333333"

    def terminal(self, count=1, kind="rpc_timeout"):
        attempts = []
        proofs = []
        for n in range(1, count):
            operation = f"00000000-0000-0000-0000-{n:012d}"
            started = 1000 + (n - 1) * 100000
            observed = started + 61000
            attempts.append({"creation_attempt": n, "operation_id": operation,
                             "result": "no_successor_found", "terminal_result": "creation_error",
                             "completion_kind": "rpc_timeout", "started_at_epoch_ms": started,
                             "failed_at_epoch_ms": started + 1000})
            proofs.append({"creation_attempt": n, "operation_id": operation,
                           "reconciliation_id": f"00000000-0000-0000-0001-{n:012d}",
                           "result": "no_successor_found", "observed_at_epoch_ms": observed,
                           "native": {"complete": True, "active_complete": True,
                                      "archived_complete": True, "candidate_thread_ids": [],
                                      "observed_at_epoch_ms": observed},
                           "local": {"complete": True, "candidate_thread_ids": [],
                                     "ambiguous_thread_ids": [], "superseded_candidate_thread_ids": [],
                                     "observed_at_epoch_ms": observed}})
        offset = (count - 1) * 100000
        attempts.append({"creation_attempt": count, "operation_id": self.operation,
                         "result": "creation_error", "completion_kind": kind,
                         "started_at_epoch_ms": 1000 + offset, "failed_at_epoch_ms": 2000 + offset})
        proof = {"creation_attempt": count, "operation_id": self.operation,
                 "reconciliation_id": self.proof_id, "result": "no_successor_found",
                 "observed_at_epoch_ms": 62000 + offset,
                 "native": {"complete": True, "active_complete": True, "archived_complete": True,
                            "candidate_thread_ids": [], "observed_at_epoch_ms": 62000 + offset},
                 "local": {"complete": True, "candidate_thread_ids": [], "ambiguous_thread_ids": [],
                           "superseded_candidate_thread_ids": [], "observed_at_epoch_ms": 62000 + offset}}
        return {"schema_version": 2, "source_thread_id": SESSION_ID, "state": "creation_error",
                "creation_attempt": count, "creation_attempts": attempts, "operation_id": self.operation,
                "superseded_operation_ids": [attempt["operation_id"] for attempt in attempts[:-1]],
                "creation_reconciliations": proofs + [proof]}

    def analyze(self, receipt):
        now_ms = 63000 + (receipt.get("creation_attempt", 1) - 1) * 100000
        with patch.object(cux_prompt_hook.time, "time_ns", return_value=now_ms * 1000000):
            return cux_prompt_hook._analyze_verified_receipt(SESSION_ID, receipt, self.handoff)

    def test_terminal_failure_any_attempt_requires_complete_fresh_proof(self):
        for count in (1, 2, 3):
            for kind in ("rpc_error", "rpc_timeout"):
                receipt = self.terminal(count, kind)
                self.assertEqual(self.analyze(receipt)["stage"], "record_no_creation_ready")
                receipt["creation_reconciliations"][-1]["native"]["archived_complete"] = False
                self.assertNotEqual(self.analyze(receipt)["stage"], "record_no_creation_ready")
        for kind in ("permission_denied", None):
            self.assertNotEqual(self.analyze(self.terminal(kind=kind))["stage"], "record_no_creation_ready")
        receipt = self.terminal()
        receipt["state"] = "creation_unknown"
        self.assertNotEqual(self.analyze(receipt)["stage"], "record_no_creation_ready")
        receipt = self.terminal()
        receipt["creation_reconciliations"][0]["local"]["observed_at_epoch_ms"] = 2000
        with patch.object(cux_prompt_hook.time, "time_ns", return_value=300000000000):
            self.assertFalse(cux_prompt_hook._terminal_empty_ready(receipt))

    def test_reset_refresh_and_reserved_binding_never_suggest_create(self):
        receipt = self.terminal()
        receipt.update(state="prepared", creation_attempt=0, creation_attempts=[],
                       superseded_operation_ids=[self.operation], drain_snapshot={"drain_status": "complete"})
        self.assertEqual(self.analyze(receipt)["next_step"], "refresh_checkpoint")
        receipt.update(project_id="project", handoff_sha256="hash")
        receipt["existing_successor_binding"] = {
            "status": "awaiting_confirmation", "source_thread_id": SESSION_ID,
            "operation_id": self.operation, "project_id": "project", "handoff_sha256": "hash",
            "successor_thread_id": self.target}
        self.assertEqual(self.analyze(receipt)["next_step"], "confirm_existing_successor_from_target")
        receipt["existing_successor_binding"]["operation_id"] = "wrong"
        self.assertEqual(self.analyze(receipt)["stage"], "unknown")

    def test_confirmed_ui_binding_and_historical_second_creation(self):
        receipt = self.terminal()
        receipt.update(state="created", project_id="project", successor_thread_id=self.target)
        attempt = {"creation_attempt": 1, "operation_id": self.operation, "origin": "existing_ui",
                   "result": "created", "successor_thread_id": self.target}
        receipt["creation_attempts"] = [attempt]
        receipt["existing_successor_binding"] = {
            "status": "confirmed", "source_thread_id": SESSION_ID, "operation_id": self.operation,
            "project_id": "project", "successor_thread_id": self.target, "confirmed_by": self.target}
        self.assertEqual(self.analyze(receipt)["stage"], "created_wait_release")
        del receipt["existing_successor_binding"]
        receipt["creation_attempt"] = 2
        receipt["creation_attempts"].insert(0, {"creation_attempt": 1, "result": "no_successor_found"})
        attempt["origin"] = "rpc"
        attempt["creation_attempt"] = 2
        self.assertEqual(self.analyze(receipt)["stage"], "created_wait_release")

    def test_old_threshold_operation_is_visible_below_new_bounds(self):
        result = sensor_result()
        result["rotation"]["metrics"].update(modelsteps=450, latest_step_input_tokens=500000,
                                             session_file_bytes=524288000)
        receipt = self.terminal()
        receipt.update(state="created", successor_thread_id=self.target)
        receipt["creation_attempts"][-1].update(result="created", successor_thread_id=self.target)
        cases = ((False, False, "created_wait_release", "release_existing_successor_ownership"),
                 (True, False, "ownership_released", "bootstrap_successor_and_accept_ownership"),
                 (True, True, "successor_accepted", "finish_source_archive_and_navigation"))
        for released, accepted, expected_stage, next_step in cases:
            with self.subTest(stage=expected_stage), \
                    patch.object(self.handoff, "_ownership_released", return_value=released), \
                    patch.object(self.handoff, "_successor_accepted", return_value=accepted):
                stage = self.analyze(receipt)
                with patch.object(cux_prompt_hook, "_read_stage", return_value=stage):
                    record = cux_prompt_hook._status_record(result, None, SESSION_ID)
                self.assertEqual(record["stage"], expected_stage)
                self.assertEqual(record["next_step"], next_step)
                self.assertEqual(record["status"], "pending")
                self.assertFalse(record["rotation_required"])
                self.assertTrue(record["rotation_pending"])
                self.assertEqual(record["reasons"], [])
                context = cux_prompt_hook._hook_output(record)["hookSpecificOutput"]["additionalContext"]
                self.assertEqual(context, "; ".join([
                    "CUX_ROTATION_STATUS=pending", "reasons=none", "stage=" + expected_stage,
                    "stage_reason=" + stage["stage_reason"], "next_step=" + next_step,
                    "creation_attempt=1", "diagnostic=rotation_operation_recorded_or_unverified",
                    "metrics=latest_step_input_tokens:500000,session_file_bytes:524288000,modelsteps:450",
                    "do_not_assume_clear_or_admit_new_work_until_main_verifies", record["main_instruction"]]))
                self.assertNotIn("complete_drain_then_prepare_and_create", context)

    def test_below_threshold_no_receipt_clear_unknown_or_tail_pending(self):
        with patch.object(cux_prompt_hook, "_read_stage", return_value=NO_RECEIPT):
            record = cux_prompt_hook._status_record(sensor_result(), None, SESSION_ID)
        self.assertEqual(record["status"], "clear")
        self.assertFalse(record["rotation_pending"])
        for stage in ({"stage": "unknown", "stage_reason": "incomplete_receipt_pair", "stage_attempt": None},
                      {"stage": "unknown", "stage_reason": "receipt_unreadable", "stage_attempt": None},
                      {"stage": "source_archived", "stage_reason": "lifecycle_tail_recorded", "stage_attempt": 1},
                      {"stage": "source_navigated", "stage_reason": "lifecycle_tail_recorded", "stage_attempt": 1}):
            with self.subTest(stage=stage), patch.object(cux_prompt_hook, "_read_stage", return_value=stage):
                record = cux_prompt_hook._status_record(sensor_result(), None, SESSION_ID)
                self.assertEqual(record["status"], "pending")
                self.assertNotIn("next_step", record)
                self.assertIn("do_not_assume_clear_or_admit_new_work", str(cux_prompt_hook._hook_output(record)))
        with patch.object(cux_prompt_hook, "_read_stage") as read_stage:
            record = cux_prompt_hook._status_record(sensor_result(identity="unknown"), None, SESSION_ID)
        read_stage.assert_not_called()
        self.assertEqual(record["status"], "pending")

    def test_prepared_operation_below_new_bounds_keeps_drain_step(self):
        receipt = {"schema_version": 2, "source_thread_id": SESSION_ID, "state": "prepared",
                   "creation_attempt": 0, "creation_attempts": [],
                   "drain_snapshot": {"drain_status": "complete"}}
        stage = self.analyze(receipt)
        with patch.object(cux_prompt_hook, "_read_stage", return_value=stage):
            record = cux_prompt_hook._status_record(sensor_result(), None, SESSION_ID)
        self.assertEqual(record["status"], "pending")
        self.assertEqual(record["next_step"], "reconfirm_drain_then_mark_pending_creation")
        self.assertIn("do_not_assume_clear_or_admit_new_work", str(cux_prompt_hook._hook_output(record)))


if __name__ == "__main__":
    unittest.main()
