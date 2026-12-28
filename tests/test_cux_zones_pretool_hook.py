import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_zones_pretool_hook as hook
import cux_zones


class PreToolHookTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name).resolve()
        self.root = base / "project"
        self.root.mkdir()
        (self.root / ".git").mkdir()
        self.card_path = base / "card.json"
        self.checkpoint = base / "CHECKPOINT.md"
        self.checkpoint.write_text("state", encoding="utf-8")
        self.state = base / "profile" / "cux-zone-bindings"
        self.state_patch = mock.patch.object(hook, "_STATE", self.state)
        self.state_patch.start()
        self.addCleanup(self.state_patch.stop)
        self.telemetry_patch = mock.patch.object(hook.telemetry, "emit")
        self.telemetry_patch.start()
        self.addCleanup(self.telemetry_patch.stop)
        self.card = {"id": "task-1", "module": "alpha", "stream": "B", "status": "WIP",
                     "updated_at": "2026-01-01T00:00:00Z", "approval_ref": "",
                     "extra_allowed_paths": []}
        self.card_path.write_text(json.dumps(self.card), encoding="utf-8")
        self.policy = {"mode": "enforce", "zones": {
            "alpha": {"clean_zone": ["alpha/**"], "legacy_freeze": ["old/**"]},
            "other": {"clean_zone": ["other/**"], "legacy_freeze": []},
            "shared": {"clean_zone": ["shared/**"], "legacy_freeze": [],
                       "requires_extra_approval": True},
        }}
        (self.root / "cux-zones.json").write_text(json.dumps(self.policy), encoding="utf-8")
        self.issue = {"session_id": "session-1", "agent_id": "agent-1", "project_id": "project-1",
                      "owner_id": "owner-1", "root": str(self.root), "worktree": str(self.root),
                      "card_path": str(self.card_path), "role": "executor",
                      "checkpoint": str(self.checkpoint), "approval_confirmed": False, "legacy_confirmed": False}
        self.event = {"hook_event_name": "PreToolUse", "session_id": "session-1", "turn_id": "turn-1",
                      "agent_id": "agent-1", "agent_type": "worker", "transcript_path": None,
                      "model": "gpt-6.1-terra", "permission_mode": "default", "tool_use_id": "call-1",
                      "cwd": str(self.root), "tool_name": "apply_patch", "tool_input": {}}

    def bind(self):
        hook.binding_action("issue", self.issue)

    def patch(self, body):
        return dict(self.event, tool_input={"command": "*** Begin Patch\n" + body + "\n*** End Patch"})

    def main_patch(self, body):
        event = self.patch(body)
        event.pop("agent_id")
        event.pop("agent_type")
        return event

    def pretool_event(self, tool_name, tool_input, *, main=False, intercepted=False):
        event = dict(self.event, tool_name=tool_name, tool_input=tool_input)
        if main:
            event.pop("agent_id")
            event.pop("agent_type")
        if intercepted:
            event.update(parent_tool_use_id="outer-1", workspace_cwd=str(self.root),
                         tool_target_is_remote=False)
        return event

    def test_allowed_path_and_cross_zone_denial(self):
        self.bind()
        hook.evaluate(self.patch("*** Add File: alpha/a.py\n+hello"))
        with self.assertRaises(ValueError):
            hook.evaluate(self.patch("*** Add File: other/a.py\n+hello"))

    def test_moves_validate_both_sides_and_existing_destination(self):
        self.bind()
        with self.assertRaises(ValueError):
            hook.evaluate(self.patch("*** Update File: alpha/a.py\n*** Move to: other/a.py\n@@\n-old\n+new"))
        (self.root / "alpha").mkdir()
        (self.root / "alpha" / "existing.py").write_text("x", encoding="utf-8")
        with self.assertRaises(ValueError):
            hook.evaluate(self.patch("*** Update File: alpha/a.py\n*** Move to: alpha/existing.py\n@@\n-old\n+new"))

    def test_legacy_ratchet_and_unconfirmed_shared_approval(self):
        self.issue["legacy_confirmed"] = True
        self.card["approval_ref"] = "approval-1"
        self.card_path.write_text(json.dumps(self.card), encoding="utf-8")
        self.bind()
        hook.evaluate(self.patch("*** Update File: old/a.py\n@@\n-old\n+new"))
        with self.assertRaises(ValueError):
            hook.evaluate(self.patch("*** Update File: old/a.py\n@@\n-old\n+one\n+two"))
        with self.assertRaises(ValueError):
            hook.evaluate(self.patch("*** Add File: shared/a.py\n+new"))

    def test_unconfirmed_legacy_is_denied_even_for_delete(self):
        self.bind()
        with self.assertRaises(ValueError):
            hook.evaluate(self.patch("*** Delete File: old/a.py"))

    def test_confirmed_shared_path_requires_card_reference(self):
        self.issue["approval_confirmed"] = True
        self.card["approval_ref"] = "approval-1"
        self.card["extra_allowed_paths"] = ["shared/a.py"]
        self.card_path.write_text(json.dumps(self.card), encoding="utf-8")
        self.bind()
        hook.evaluate(self.patch("*** Add File: shared/a.py\n+new"))

    def test_legacy_and_extra_require_reference_and_confirmation(self):
        self.card["extra_allowed_paths"] = ["other/a.py"]
        self.card_path.write_text(json.dumps(self.card), encoding="utf-8")
        self.issue["legacy_confirmed"] = True
        self.issue["approval_confirmed"] = True
        self.bind()
        for body in ("*** Delete File: old/a.py", "*** Add File: other/a.py\n+x"):
            with self.subTest(body=body), self.assertRaises(ValueError):
                hook.evaluate(self.patch(body))
        hook.binding_action("revoke", {"session_id": "session-1", "agent_id": "agent-1", "owner_id": "owner-1"})
        self.card["approval_ref"] = "approval-1"
        self.card_path.write_text(json.dumps(self.card), encoding="utf-8")
        self.issue["legacy_confirmed"] = False
        self.issue["approval_confirmed"] = False
        self.bind()
        for body in ("*** Delete File: old/a.py", "*** Add File: other/a.py\n+x"):
            with self.subTest(body=body), self.assertRaises(ValueError):
                hook.evaluate(self.patch(body))
        hook.binding_action("revoke", {"session_id": "session-1", "agent_id": "agent-1", "owner_id": "owner-1"})
        self.issue["legacy_confirmed"] = True
        self.issue["approval_confirmed"] = True
        self.bind()
        hook.evaluate(self.patch("*** Delete File: old/a.py"))
        hook.evaluate(self.patch("*** Add File: other/a.py\n+x"))

    def test_untrusted_product_file_cannot_be_checkpoint(self):
        self.issue["checkpoint"] = str(self.root / "CHECKPOINT.md")
        with self.assertRaises(ValueError):
            self.bind()

    def test_map_mode_must_match_hook_configuration(self):
        self.bind()
        with self.assertRaises(ValueError):
            hook.evaluate(self.patch("*** Add File: alpha/a.py\n+x"), "warn")

    def test_stale_card_denies_product_but_allows_owned_checkpoint(self):
        self.bind()
        self.card_path.unlink()
        with self.assertRaises(OSError):
            hook.evaluate(self.patch("*** Add File: alpha/a.py\n+x"))
        hook.evaluate(self.patch(f"*** Update File: {self.checkpoint}\n@@\n-old\n+new"))

    def test_changed_zone_map_and_other_agent_are_denied(self):
        self.bind()
        (self.root / "cux-zones.json").write_text("{}", encoding="utf-8")
        with self.assertRaises(ValueError):
            hook.evaluate(self.patch("*** Add File: alpha/a.py\n+x"))
        other = self.patch("*** Add File: alpha/a.py\n+x")
        other["agent_id"] = "agent-2"
        with self.assertRaises(ValueError):
            hook.evaluate(other)

    def test_solo_spawn_and_product_blocked_from_trusted_role(self):
        self.issue["role"] = "architect"
        self.issue["agent_id"] = None
        self.event.pop("agent_id")
        self.event.pop("agent_type")
        self.bind()
        spawn = dict(self.event, tool_name="spawn_agent", tool_input={"caller_role": "executor"})
        with self.assertRaises(ValueError):
            hook.evaluate(spawn)
        with self.assertRaises(ValueError):
            hook.evaluate(self.patch("*** Add File: alpha/a.py\n+x"))

    def test_worker_cannot_spawn_nested_agent(self):
        self.bind()
        with self.assertRaises(ValueError):
            hook.evaluate(dict(self.event, tool_name="spawn_agent", tool_input={}))

    def test_revoke_reissue_and_wrong_owner(self):
        self.bind()
        request = {"session_id": "session-1", "agent_id": "agent-1", "owner_id": "wrong"}
        with self.assertRaises(ValueError):
            hook.binding_action("revoke", request)
        with self.assertRaises(ValueError):
            self.bind()
        request["owner_id"] = "owner-1"
        hook.binding_action("revoke", request)
        hook.evaluate(self.patch("*** Add File: alpha/a.py\n+x"))
        self.bind()
        hook.evaluate(self.patch("*** Add File: alpha/a.py\n+x"))

    def test_read_only_and_opaque_shell_or_mcp(self):
        read = dict(self.event, tool_name="Bash", tool_input={"command": "cat alpha/a.py"})
        hook.evaluate(read)  # Reading does not require an assignment.
        self.bind()
        for command in ("cat alpha/a.py > alpha/b.py", "python -c 'print(1)'", "cat $(touch x)"):
            with self.subTest(command=command):
                hook.evaluate(dict(read, tool_input={"command": command}))
        hook.evaluate(dict(self.event, tool_name="mcp__unknown__write", tool_input={}))
        hook.evaluate(dict(read, tool_target_is_remote=True))

    def test_mode_output_for_missing_card(self):
        event = self.patch("*** Add File: alpha/a.py\n+x")
        self.bind()
        self.card_path.unlink()
        for mode, expected in (("enforce", hook._DENY), ("warn", {"systemMessage": "CUX_ZONE_DENIED"})):
            output = io.StringIO()
            with mock.patch.object(sys, "stdin", io.StringIO(json.dumps(event))), contextlib.redirect_stdout(output):
                self.assertEqual(hook.main(["--mode", mode]), 0)
            self.assertEqual(json.loads(output.getvalue()), expected)

    def test_path_escape_and_link_are_denied(self):
        self.bind()
        with self.assertRaises(ValueError):
            hook.evaluate(self.patch("*** Add File: ../escape.py\n+x"))
        outside = self.root.parent / "outside"
        outside.mkdir()
        try:
            (self.root / "link").symlink_to(outside, target_is_directory=True)
        except OSError:
            self.skipTest("directory symlinks unavailable")
        with self.assertRaises(ValueError):
            hook.evaluate(self.patch("*** Add File: link/file.py\n+x"))

    def test_unbound_link_paths_check_lexical_and_real_targets(self):
        legacy = self.root / "old"
        clean = self.root / "alpha"
        outside = self.root.parent / "outside"
        legacy.mkdir()
        clean.mkdir()
        outside.mkdir()
        try:
            (legacy / "outward.py").symlink_to(outside / "target.py")
            (clean / "to_legacy.py").symlink_to(legacy / "target.py")
        except OSError:
            self.skipTest("file symlinks unavailable")
        bodies = (
            "*** Delete File: old/outward.py",
            f"*** Update File: old/outward.py\n*** Move to: {outside / 'moved.py'}\n@@\n-old\n+new",
            "*** Update File: alpha/to_legacy.py\n@@\n-old\n+new",
        )
        for body in bodies:
            with self.subTest(body=body):
                self.assertEqual(self.run_auto(self.main_patch(body)), hook._DENY)

    def test_public_zone_checker_uses_map_and_extra_path(self):
        zones = cux_zones.policy(json.dumps(self.policy).encode())["zones"]
        self.assertTrue(cux_zones.authorize_zone_paths(zones, self.card, ["other/a.py"]))
        self.card["extra_allowed_paths"] = ["other/a.py"]
        self.assertEqual(cux_zones.authorize_zone_paths(zones, self.card, ["other/a.py"]), [])

    def run_auto(self, event):
        output = io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO(json.dumps(event))), contextlib.redirect_stdout(output):
            self.assertEqual(hook.main(["--auto-mode"]), 0)
        return json.loads(output.getvalue()) if output.getvalue() else None

    def test_pretool_event_matches_codex_0180_schema(self):
        # Codex rust-v0.180.0-alpha.5.1 PreToolUseCommandInput, including optional context fields.
        fields = {"session_id", "turn_id", "transcript_path", "cwd", "hook_event_name", "model",
                  "permission_mode", "tool_name", "tool_input", "tool_use_id"}
        main = self.pretool_event("apply_patch", {"command": "*** Begin Patch\n"
                                         "*** Add File: shared/a.py\n+x\n*** End Patch"}, main=True)
        self.assertEqual(set(main), fields)
        self.assertNotIn("agent_id", main)
        self.assertNotIn("agent_type", main)
        self.assertNotIn("workspace_roots", main)
        self.assertNotIn("review_only", main)
        self.assertEqual(main["hook_event_name"], "PreToolUse")
        self.assertIn(main["permission_mode"], {"default", "acceptEdits", "plan", "dontAsk",
                                                 "bypassPermissions"})
        self.assertIsNone(main["transcript_path"])
        self.assertNotIn("parent_tool_use_id", main)
        self.assertNotIn("workspace_cwd", main)
        self.assertNotIn("tool_target_is_remote", main)
        self.assertEqual(self.run_auto(main), hook._DENY)
        worker = dict(self.event)
        self.assertEqual(set(worker), fields | {"agent_id", "agent_type"})
        intercepted = self.pretool_event("apply_patch", {"command": "*** Begin Patch\n"
                                         "*** Add File: shared/a.py\n+x\n*** End Patch"},
                                         main=True, intercepted=True)
        self.assertEqual(set(intercepted), fields | {"parent_tool_use_id", "workspace_cwd",
                                                     "tool_target_is_remote"})
        self.assertEqual(intercepted["workspace_cwd"], str(self.root))
        self.assertFalse(intercepted["tool_target_is_remote"])
        self.assertEqual(self.run_auto(intercepted), hook._DENY)

    def test_auto_mode_passes_shell_cux_and_mcp_with_or_without_binding(self):
        commands = (
            "python -I -B cux-v3/tools/cux_handoff.py --stdin",
            "python -I -B cux-v3/tools/cux_launch.py --request-file request.json",
            "python -I -B cux-v3/tools/cux_packet.py validate --packet packet.json",
            "python -I -B -c \"import sys; sys.path.insert(0, 'cux-v3/tools'); "
            "from cux_own_project import OwnProjectClient\"",
            "git status --short",
            "python -I -B tests/test_cux_zones_pretool_hook.py",
        )
        mcp_calls = (
            ("mcp__codex_app__read_thread", {"threadId": "thread-1"}),
            ("mcp__codex_app__send_message_to_thread", {"threadId": "thread-1", "prompt": "status"}),
        )
        for bound in (False, True):
            if bound:
                self.bind()
            for name in ("Bash", "PowerShell"):
                for command in commands:
                    with self.subTest(bound=bound, name=name, command=command):
                        event = self.pretool_event(name, {"command": command}, main=not bound)
                        self.assertIsNone(self.run_auto(event))
            event = self.pretool_event("Bash", {"command": "apply_patch < patch.diff"},
                                       main=not bound, intercepted=True)
            self.assertIsNone(self.run_auto(event))
            for name, tool_input in mcp_calls:
                with self.subTest(bound=bound, name=name):
                    event = self.pretool_event(name, tool_input, main=not bound)
                    self.assertIsNone(self.run_auto(event))

    def test_auto_mode_blocks_solo_patch_and_spawn_without_agent_fields(self):
        self.issue.update(agent_id=None, role="architect")
        self.bind()
        patch = self.patch("*** Add File: alpha/a.py\n+x")
        patch.pop("agent_id")
        patch.pop("agent_type")
        self.assertEqual(self.run_auto(patch), hook._DENY)
        for name in ("spawn_agent", "collaboration.spawn_agent", "collaboration__spawn_agent",
                     "mcp__collaboration__spawn_agent", "mcp__other__spawn_agent",
                     "mcp.collaboration.spawn_agent"):
            event = self.pretool_event(name, {}, main=True)
            with self.subTest(name=name):
                self.assertEqual(self.run_auto(event), hook._DENY)

    def test_auto_unbound_protected_paths_and_modes(self):
        safe = ["*** Add File: alpha/a.py\n+x", "*** Add File: other/a.py\n+x",
                "*** Delete File: other/a.py",
                f"*** Add File: {self.checkpoint}\n+x", "*** Add File: ../outside.py\n+x"]
        protected = ["*** Add File: cux-zones.json\n+x", "*** Delete File: old/a.py",
                     "*** Update File: shared/a.py\n@@\n-a\n+b",
                     "*** Update File: alpha/a.py\n*** Move to: old/a.py\n@@\n-a\n+b",
                     "*** Update File: old/a.py\n*** Move to: alpha/a.py\n@@\n-a\n+b"]
        for mode, denied in (("enforce", hook._DENY), ("warn", {"systemMessage": "CUX_ZONE_DENIED"})):
            self.policy["mode"] = mode
            (self.root / "cux-zones.json").write_text(json.dumps(self.policy), encoding="utf-8")
            for body in safe:
                with self.subTest(mode=mode, body=body):
                    self.assertIsNone(self.run_auto(self.main_patch(body)))
            for body in protected:
                with self.subTest(mode=mode, body=body):
                    self.assertEqual(self.run_auto(self.main_patch(body)), denied)

    def test_auto_grace_and_git_boundary(self):
        nested = self.root / "nested"
        nested.mkdir()
        (nested / ".git").write_text("gitdir: elsewhere", encoding="utf-8")
        event = dict(self.main_patch("*** Add File: cux-zones.json\n+x"), cwd=str(nested))
        self.assertIsNone(self.run_auto(event))
        self.assertIsNone(self.run_auto(dict(event, tool_name="spawn_agent", tool_input={})))
        outside = self.root.parent / "plain"
        outside.mkdir()
        self.assertIsNone(self.run_auto(dict(event, cwd=str(outside))))

    def test_map_in_workspace_without_git_and_root_map_wins(self):
        (self.root / ".git").rmdir()
        self.assertEqual(self.run_auto(self.main_patch("*** Add File: cux-zones.json\n+x")), hook._DENY)
        (self.root / ".git").mkdir()
        child = self.root / "nested"
        child.mkdir()
        nested_policy = dict(self.policy, mode="warn")
        (child / "cux-zones.json").write_text(json.dumps(nested_policy), encoding="utf-8")
        event = dict(self.main_patch("*** Add File: ../old/a.py\n+x"), cwd=str(child))
        self.assertEqual(self.run_auto(event), hook._DENY)

    def test_unbound_service_checkpoint_allowed_in_protected_zone(self):
        event = self.main_patch("*** Add File: old/CHECKPOINT.md\n+state")
        self.assertIsNone(self.run_auto(event))

    def test_path_case_follows_filesystem_in_unbound_and_bound_hooks(self):
        try:
            case_insensitive = os.path.samefile(
                self.root / "cux-zones.json", self.root / "CUX-ZONES.JSON")
        except OSError:
            case_insensitive = False
        for body in ("*** Update File: CUX-ZONES.JSON\n@@\n-a\n+b",
                     "*** Add File: OLD/a.py\n+x", "*** Add File: SHARED/a.py\n+x"):
            with self.subTest(body=body):
                expected = hook._DENY if case_insensitive else None
                self.assertEqual(self.run_auto(self.main_patch(body)), expected)
        self.bind()
        expected = None if case_insensitive else hook._DENY
        self.assertEqual(self.run_auto(self.patch("*** Add File: ALPHA/a.py\n+x")), expected)

    def test_auto_binding_exception_when_map_missing(self):
        self.bind()
        (self.root / "cux-zones.json").unlink()
        self.assertEqual(self.run_auto(self.patch("*** Add File: alpha/a.py\n+x")), hook._DENY)
        self.assertIsNone(self.run_auto(dict(self.event, tool_name="Bash", tool_input={"command": "git status"})))

    def test_auto_bound_modes_and_patch_names(self):
        for mode, denied in (("enforce", hook._DENY), ("warn", {"systemMessage": "CUX_ZONE_DENIED"})):
            self.policy["mode"] = mode
            (self.root / "cux-zones.json").write_text(json.dumps(self.policy), encoding="utf-8")
            self.bind()
            for name in ("apply_patch", "functions.apply_patch", "functions__apply_patch"):
                with self.subTest(mode=mode, name=name):
                    event = dict(self.patch("*** Add File: other/a.py\n+x"), tool_name=name)
                    self.assertEqual(self.run_auto(event), denied)
                    event["tool_input"]["command"] = "*** Begin Patch\n*** Add File: alpha/a.py\n+x\n*** End Patch"
                    self.assertIsNone(self.run_auto(event))
            hook.binding_action("revoke", {"session_id": "session-1", "agent_id": "agent-1", "owner_id": "owner-1"})

    def test_bound_map_edit_requires_explicit_permission(self):
        self.issue["approval_confirmed"] = True
        self.card["approval_ref"] = "approval-1"
        self.card_path.write_text(json.dumps(self.card), encoding="utf-8")
        self.bind()
        body = "*** Update File: cux-zones.json\n@@\n-old\n+new"
        self.assertEqual(self.run_auto(self.patch(body)), hook._DENY)
        self.card["allow_zones_edit"] = True
        self.card_path.write_text(json.dumps(self.card), encoding="utf-8")
        hook.binding_action("refresh", self.issue)
        self.assertIsNone(self.run_auto(self.patch(body)))

    def test_move_into_legacy_cannot_increase_frozen_content(self):
        self.issue["legacy_confirmed"] = True
        self.card["approval_ref"] = "approval-1"
        self.card_path.write_text(json.dumps(self.card), encoding="utf-8")
        self.bind()
        event = self.patch("*** Update File: alpha/a.py\n*** Move to: old/a.py\n@@\n-old\n+new")
        self.assertEqual(self.run_auto(event), hook._DENY)

    def test_workspace_selects_project_but_patch_uses_actual_cwd(self):
        sub = self.root / "alpha"
        sub.mkdir()
        event = dict(self.patch("*** Add File: ../old/a.py\n+x"), cwd=str(sub),
                     workspace_cwd=str(self.root), parent_tool_use_id="outer-1")
        self.assertEqual(self.run_auto(event), hook._DENY)
        event["tool_input"]["command"] = "*** Begin Patch\n*** Add File: normal.py\n+x\n*** End Patch"
        self.assertIsNone(self.run_auto(event))
        self.bind()
        event["tool_input"]["command"] = "*** Begin Patch\n*** Add File: ../alpha/allowed.py\n+x\n*** End Patch"
        self.assertIsNone(self.run_auto(event))
        event["tool_input"]["command"] = "*** Begin Patch\n*** Add File: ../other/denied.py\n+x\n*** End Patch"
        self.assertEqual(self.run_auto(event), hook._DENY)

    def test_spawn_names_and_unbound_main(self):
        names = ("spawn_agent", "collaboration.spawn_agent", "collaboration__spawn_agent",
                 "mcp__collaboration__spawn_agent", "mcp__other__spawn_agent", "mcp.collaboration.spawn_agent")
        for name in names:
            event = dict(self.event, tool_name=name, tool_input={})
            event.pop("agent_id")
            event.pop("agent_type")
            with self.subTest(name=name):
                self.assertIsNone(self.run_auto(event))
                self.assertEqual(self.run_auto(dict(event, agent_id="other-agent")), hook._DENY)
        self.issue.update(agent_id=None, role="architect")
        self.bind()
        for name in names:
            event = dict(self.event, tool_name=name, tool_input={})
            event.pop("agent_id")
            event.pop("agent_type")
            self.assertEqual(self.run_auto(event), hook._DENY)
        event["tool_name"] = "mcp__other__not_spawn_agent"
        self.assertIsNone(self.run_auto(event))

    def test_refresh_keeps_identity_and_is_atomic_on_failure(self):
        self.bind()
        self.card["updated_at"] = "2026-01-02T00:00:00Z"
        self.card_path.write_text(json.dumps(self.card), encoding="utf-8")
        self.issue["approval_confirmed"] = True
        self.issue["legacy_confirmed"] = True
        self.policy["mode"] = "warn"
        (self.root / "cux-zones.json").write_text(json.dumps(self.policy), encoding="utf-8")
        hook.binding_action("refresh", self.issue)
        hook.evaluate(self.patch("*** Add File: alpha/a.py\n+x"))
        path = hook._state_path("session-1", "agent-1")
        original = path.read_bytes()
        record = json.loads(original)
        self.assertEqual(record["card"], self.card)
        self.assertTrue(record["approval_confirmed"])
        self.assertTrue(record["legacy_confirmed"])
        self.assertEqual(json.loads(record["policy"]), self.policy)
        for key in ("owner_id", "project_id"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                hook.binding_action("refresh", dict(self.issue, **{key: "other"}))
            self.assertEqual(path.read_bytes(), original)
        other_root = self.root.parent / "other-project"
        other_root.mkdir()
        for key, value in (("role", "reviewer"), ("role", "publisher"),
                           ("root", str(other_root)), ("worktree", str(other_root))):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                hook.binding_action("refresh", dict(self.issue, **{key: value}))
            self.assertEqual(path.read_bytes(), original)
        hook.binding_action("refresh", dict(self.issue, agent_id="other"))
        self.assertTrue(hook._state_path("session-1", "other").exists())
        with self.assertRaises(ValueError):
            hook.binding_action("refresh", dict(self.issue, role="invalid"))
        self.assertEqual(path.read_bytes(), original)
        hook.binding_action("revoke", {"session_id": "session-1", "agent_id": "agent-1", "owner_id": "owner-1"})
        hook.binding_action("refresh", dict(self.issue, role="reviewer"))
        self.assertEqual(json.loads(path.read_bytes())["role"], "reviewer")

    def test_cli_refresh_creates_updates_and_rejects_other_owner(self):
        env = os.environ.copy()
        env["CODEX_HOME"] = str(self.state.parent)
        def cli(action, value):
            return subprocess.run([sys.executable, "-I", "-B", str(Path(hook.__file__).resolve()),
                                   "--binding", action], input=json.dumps(value), text=True,
                                  capture_output=True, env=env, timeout=20, check=False)
        self.assertEqual(cli("refresh", self.issue).returncode, 0)
        self.assertEqual(cli("refresh", self.issue).returncode, 0)
        self.assertEqual(cli("issue", self.issue).returncode, 2)
        self.assertEqual(cli("refresh", dict(self.issue, owner_id="other")).returncode, 2)
        self.assertEqual(cli("revoke", {"session_id": "session-1", "agent_id": "agent-1",
                                        "owner_id": "owner-1"}).returncode, 0)

    def test_cli_binding_process_lifecycle_and_telemetry(self):
        # Each call starts a fresh CLI process; this does not simulate a Codex event.
        env = os.environ.copy()
        profile = self.state.parent
        env.update(CODEX_HOME=str(profile), LOCALAPPDATA=str(profile),
                   XDG_DATA_HOME=str(profile), HOME=str(profile), USERPROFILE=str(profile))
        script = Path(hook.__file__).resolve()

        def cli(option, value):
            return subprocess.run([sys.executable, "-I", "-B", str(script), *option],
                                  input=json.dumps(value), text=True, capture_output=True,
                                  env=env, timeout=20, check=False)

        def issue(session):
            return dict(self.issue, session_id=session)

        def event(session, body, **extra):
            return dict(self.patch(body), session_id=session, **extra)

        def revoke(session, owner="owner-1"):
            return {"session_id": session, "agent_id": "agent-1", "owner_id": owner}

        body = "*** Add File: alpha/a.py\n+x"
        for current, following in (("session-a", "session-b"), ("session-b", "session-c")):
            result = cli(["--binding", "issue"], issue(current)) if current == "session-a" else None
            if result is not None:
                self.assertEqual((result.returncode, result.stdout), (0, ""))
            result = cli(["--mode", "enforce"], event(current, body))
            self.assertEqual((result.returncode, result.stdout), (0, ""))
            self.assertEqual(cli(["--binding", "revoke"], revoke(current)).returncode, 0)
            result = cli(["--binding", "issue"], issue(following))
            self.assertEqual((result.returncode, result.stdout), (0, ""))
        result = cli(["--mode", "enforce"], event("session-c", body))
        self.assertEqual((result.returncode, result.stdout), (0, ""))

        target = self.state / ("session-c".encode().hex() + "-" + "agent-1".encode().hex() + ".json")
        record = json.loads(target.read_text(encoding="utf-8"))
        incomplete = dict(record)
        del incomplete["owner_id"]
        target.write_text(json.dumps(incomplete), encoding="utf-8")
        self.assertEqual(json.loads(cli(["--mode", "enforce"], event("session-c", body)).stdout), hook._DENY)
        self.assertEqual(cli(["--binding", "revoke"], revoke("session-c")).returncode, 2)
        target.write_text(json.dumps(record), encoding="utf-8")
        self.assertEqual(cli(["--binding", "revoke"], revoke("session-c", "wrong")).returncode, 2)
        denied = [event("session-c", body, tool_target_is_remote=True),
                  event("session-c", "*** Update File: other/a.py\n*** Move to: alpha/a.py\n@@\n-old\n+new"),
                  event("session-c", "*** Update File: alpha/a.py\n*** Move to: other/a.py\n@@\n-old\n+new")]
        for request in denied:
            result = cli(["--mode", "enforce"], request)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stdout), hook._DENY)
        warning = cli(["--mode", "warn"], event("session-c", body, tool_target_is_remote=True))
        self.assertEqual((warning.returncode, json.loads(warning.stdout)), (0, {"systemMessage": "CUX_ZONE_DENIED"}))
        self.assertEqual(cli(["--binding", "revoke"], revoke("session-c")).returncode, 0)
        self.assertEqual(cli(["--mode", "enforce"], event("session-c", body)).stdout, "")
        if os.name == "nt":
            log = profile / "CUX" / "telemetry" / "events.jsonl"
        elif sys.platform == "darwin":
            log = profile / "Library" / "Application Support" / "CUX" / "telemetry" / "events.jsonl"
        else:
            log = profile / "cux" / "telemetry" / "events.jsonl"
        events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(events)
        for item in events:
            self.assertEqual(set(item), {"category", "mode", "outcome"})
            self.assertEqual(item["category"], "pretool")
            self.assertIn((item["mode"], item["outcome"]),
                          (("enforce", "pass"), ("enforce", "deny"), ("warn", "warn")))


if __name__ == "__main__":
    unittest.main()
