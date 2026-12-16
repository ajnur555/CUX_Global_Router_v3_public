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
                          return_value=(sensor_result(), None)) as inspect:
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
                               reasons=["modelsteps>=450"])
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
        self.assertEqual(record["reasons"], ["modelsteps>=450"])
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
        result = sensor_result(required=True, reasons=["modelsteps>=450"])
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
                patch.object(cux_prompt_hook, "_run_for_session",
                             return_value=cux_prompt_hook._status_record(sensor_result(), None, SESSION_ID)):
            self.assertEqual(cux_prompt_hook.main(["--status"]), 0)
        record = json.loads(stdout.getvalue())
        self.assertEqual(record["status"], "clear")
        self.assertFalse(record["native_action"])
        self.assertNotIn("path", json.dumps(record).casefold())


if __name__ == "__main__":
    unittest.main()
