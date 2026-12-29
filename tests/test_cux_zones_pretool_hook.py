import contextlib
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_zones_pretool_hook as hook
import cux_zones
import cux_artifacts_binding as binding
import cux_artifacts_migration as migration


class PreToolHookTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name).resolve()
        self.root = base / "project"
        self.root.mkdir()
        subprocess.run(["git", "init", "-q", str(self.root)], check=True, capture_output=True, timeout=20)
        self.home = base / "profile"
        self.sessions = self.home / "sessions"
        self.sessions.mkdir(parents=True)
        self.project_id = str(uuid.uuid4())
        runtime = mock.patch.dict(os.environ, {"CODEX_HOME": str(self.home)})
        runtime.start()
        self.addCleanup(runtime.stop)
        self.new_main()
        task = self.root / ".cux" / "tasks" / "task-1"
        task.mkdir(parents=True)
        self.card_path = task / "card.json"
        self.checkpoint = task / "CHECKPOINT.md"
        self.checkpoint.write_text("state", encoding="utf-8")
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
        self.issue = {"session_id": self.sid, "agent_id": None, "project_id": self.project_id,
                      "owner_id": "owner-1", "root": str(self.root), "worktree": str(self.root),
                      "card_path": str(self.card_path), "role": "executor",
                      "checkpoint": str(self.checkpoint), "approval_confirmed": False, "legacy_confirmed": False}
        self.event = {"hook_event_name": "PreToolUse", "session_id": self.sid, "turn_id": "turn-1",
                      "transcript_path": None,
                      "model": "gpt-6.1-terra", "permission_mode": "default", "tool_use_id": "call-1",
                      "cwd": str(self.root), "tool_name": "apply_patch", "tool_input": {}}

    def new_main(self):
        self.sid = str(uuid.uuid4())
        os.environ["CODEX_THREAD_ID"] = self.sid
        root = str(self.root)
        self.write_session(self.sid)
        self.ctx = binding.bind({
            "thread": {"id": self.sid, "hostId": "local", "cwd": root},
            "project": {"projectId": self.project_id, "hostId": "local", "path": root,
                        "rootPaths": [root], "catalog_complete": True},
            "membership": {"id": self.sid, "projectId": self.project_id, "hostId": "local",
                           "cwd": root, "history_complete": True},
            "native_ref": "test", "connection": "not_connected", "device_id": None,
            "device_ref": None, "owners": [], "registration_operator": None})
        binding.assign_owner({"object": "tasks/task-1", "host_id": self.ctx.host_id,
                              "exclusive": True, "basis": "test", "evidence_ref": "test"})
        self.path = self.attest(None)

    def write_session(self, thread_id, profile=None):
        payload = {"id": thread_id, "session_id": self.sid, "cwd": str(self.root),
                   "runtime_workspace_roots": [str(self.root)]}
        if profile:
            payload.update(thread_source="subagent", agent_role=profile, source={"subagent": {
                "thread_spawn": {"parent_thread_id": self.sid, "depth": 1, "agent_role": profile}}})
        path = self.sessions / ("rollout-test-" + thread_id + ".jsonl")
        path.write_text(json.dumps({"type": "session_meta", "payload": payload}) + "\n", encoding="utf-8")
        return path

    def attest(self, agent_id, legacy=None):
        unit = hook._unit(self.ctx, self.sid, agent_id)
        source = None if legacy is None else {
            "paths": [str(legacy)], "sha256": hashlib.sha256(legacy.read_bytes()).hexdigest()}
        migration.attest_unit(self.ctx, unit, {"kind": "new" if source is None else "legacy",
                              "evidence_ref": "test", "revision": "test", "members": {".": source}})
        return self.root / ".cux" / unit

    def revoke(self, agent_id=None, owner="owner-1"):
        return {"session_id": self.sid, "agent_id": agent_id, "owner_id": owner}

    def bind(self):
        hook.binding_action("issue", self.issue)

    def patch(self, body):
        return dict(self.event, tool_input={"command": "*** Begin Patch\n" + body + "\n*** End Patch"})

    def pretool_event(self, tool_name, tool_input, *, intercepted=False):
        event = dict(self.event, tool_name=tool_name, tool_input=tool_input)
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

    def test_service_ownership_and_mixed_product_moves(self):
        own = ".cux/tasks/task-1/notes.md"
        other = ".cux/tasks/task-2/notes.md"
        for bound in (False, True):
            if bound:
                self.bind()
            with self.subTest(bound=bound):
                self.assertIsNone(self.run_auto(self.patch(f"*** Add File: {own}\n+x")))
                for path in (other, ".cux/zone-bindings/foreign.json"):
                    self.assertEqual(self.run_auto(self.patch(f"*** Add File: {path}\n+x")), hook._DENY)
        for product, expected in (("alpha/a.py", None), ("other/a.py", hook._DENY),
                                  ("old/a.py", hook._DENY), ("shared/a.py", hook._DENY)):
            for source, target in ((own, product), (product, own)):
                with self.subTest(source=source, target=target):
                    event = self.patch(f"*** Update File: {source}\n*** Move to: {target}\n@@\n-a\n+b")
                    self.assertEqual(self.run_auto(event), expected)
        for path in (other, "foo/.cux/tasks/task-1/notes.md", ".cux-other/notes.md", "other/a.py"):
            body = f"*** Add File: {own}\n+x\n*** Add File: {path}\n+y"
            with self.subTest(path=path):
                self.assertEqual(self.run_auto(self.patch(body)), hook._DENY)

    def test_service_assignment_does_not_grant_product_role(self):
        for role in ("architect", "reviewer", "publisher"):
            with self.subTest(role=role):
                hook.binding_action("issue", dict(self.issue, role=role))
                own = ".cux/tasks/task-1/notes.md"
                hook.evaluate(self.patch(f"*** Add File: {own}\n+x"))
                for source, target in ((own, "alpha/a.py"), ("alpha/a.py", own)):
                    event = self.patch(f"*** Update File: {source}\n*** Move to: {target}\n@@\n-a\n+b")
                    with self.assertRaisesRegex(ValueError, "role cannot write product"):
                        hook.evaluate(event)
                hook.binding_action("revoke", self.revoke())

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
        hook.binding_action("revoke", self.revoke())
        self.card["approval_ref"] = "approval-1"
        self.card_path.write_text(json.dumps(self.card), encoding="utf-8")
        self.issue["legacy_confirmed"] = False
        self.issue["approval_confirmed"] = False
        self.bind()
        for body in ("*** Delete File: old/a.py", "*** Add File: other/a.py\n+x"):
            with self.subTest(body=body), self.assertRaises(ValueError):
                hook.evaluate(self.patch(body))
        hook.binding_action("revoke", self.revoke())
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
        other = self.patch("*** Add File: alpha/a.py\n+x")
        other["agent_id"] = str(uuid.uuid4())
        with self.assertRaises(ValueError):
            hook.evaluate(other)
        (self.root / "cux-zones.json").write_text("{}", encoding="utf-8")
        with self.assertRaises(ValueError):
            hook.evaluate(self.patch("*** Add File: alpha/a.py\n+x"))

    def test_solo_spawn_and_product_blocked_from_trusted_role(self):
        self.issue["role"] = "architect"
        self.bind()
        spawn = dict(self.event, tool_name="spawn_agent", tool_input={"caller_role": "executor"})
        with self.assertRaises(ValueError):
            hook.evaluate(spawn)
        with self.assertRaises(ValueError):
            hook.evaluate(self.patch("*** Add File: alpha/a.py\n+x"))

    def test_worker_cannot_spawn_nested_agent(self):
        worker = str(uuid.uuid4())
        transcript = self.write_session(worker, "cux_v3_luna_max_code_worker")
        self.attest(worker)
        hook.binding_action("issue", dict(self.issue, agent_id=worker, role="worker"))
        os.environ["CODEX_THREAD_ID"] = worker
        self.event.update(agent_id=worker, agent_type="worker", transcript_path=str(transcript))
        hook.evaluate(self.patch("*** Add File: alpha/a.py\n+x"))
        with self.assertRaisesRegex(ValueError, "nested or solo spawn"):
            hook.evaluate(dict(self.event, tool_name="spawn_agent", tool_input={}))

    def test_revoke_reissue_and_wrong_owner(self):
        self.bind()
        request = self.revoke(owner="wrong")
        with self.assertRaises(ValueError):
            hook.binding_action("revoke", request)
        with self.assertRaises(ValueError):
            self.bind()
        request["owner_id"] = "owner-1"
        hook.binding_action("revoke", request)
        with self.assertRaises(ValueError):
            hook.evaluate(self.patch("*** Add File: alpha/a.py\n+x"))
        with self.assertRaises(ValueError):
            hook.binding_action("issue", dict(self.issue, owner_id="wrong"))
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
                self.assertEqual(self.run_auto(self.patch(body)), hook._DENY)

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
                                         "*** Add File: shared/a.py\n+x\n*** End Patch"})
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
        worker = dict(self.event, agent_id=str(uuid.uuid4()), agent_type="worker")
        self.assertEqual(set(worker), fields | {"agent_id", "agent_type"})
        intercepted = self.pretool_event("apply_patch", {"command": "*** Begin Patch\n"
                                         "*** Add File: shared/a.py\n+x\n*** End Patch"},
                                         intercepted=True)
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
                        event = self.pretool_event(name, {"command": command})
                        self.assertIsNone(self.run_auto(event))
            event = self.pretool_event("Bash", {"command": "apply_patch < patch.diff"},
                                       intercepted=True)
            self.assertIsNone(self.run_auto(event))
            for name, tool_input in mcp_calls:
                with self.subTest(bound=bound, name=name):
                    event = self.pretool_event(name, tool_input)
                    self.assertIsNone(self.run_auto(event))

    def test_auto_mode_blocks_solo_patch_and_spawn_without_agent_fields(self):
        self.issue.update(agent_id=None, role="architect")
        self.bind()
        patch = self.patch("*** Add File: alpha/a.py\n+x")
        self.assertEqual(self.run_auto(patch), hook._DENY)
        for name in ("spawn_agent", "collaboration.spawn_agent", "collaboration__spawn_agent",
                     "mcp__collaboration__spawn_agent", "mcp__other__spawn_agent",
                     "mcp.collaboration.spawn_agent"):
            event = self.pretool_event(name, {})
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
                    self.assertIsNone(self.run_auto(self.patch(body)))
            for body in protected:
                with self.subTest(mode=mode, body=body):
                    self.assertEqual(self.run_auto(self.patch(body)), denied)

    def test_auto_grace_and_git_boundary(self):
        nested = self.root / "nested"
        nested.mkdir()
        subprocess.run(["git", "init", "-q", str(nested)], check=True, capture_output=True, timeout=20)
        event = dict(self.patch("*** Add File: cux-zones.json\n+x"), cwd=str(nested))
        self.assertIsNone(self.run_auto(event))
        self.assertIsNone(self.run_auto(dict(event, tool_name="spawn_agent", tool_input={})))
        outside = self.root.parent / "plain"
        outside.mkdir()
        self.assertIsNone(self.run_auto(dict(event, cwd=str(outside))))

    def test_map_in_workspace_without_git_and_root_map_wins(self):
        outside = self.root.parent / "plain"
        outside.mkdir()
        (outside / "cux-zones.json").write_text(json.dumps(self.policy), encoding="utf-8")
        event = dict(self.patch("*** Add File: cux-zones.json\n+x"), cwd=str(outside))
        self.assertEqual(self.run_auto(event), hook._DENY)
        child = self.root / "nested"
        child.mkdir()
        nested_policy = dict(self.policy, mode="warn")
        (child / "cux-zones.json").write_text(json.dumps(nested_policy), encoding="utf-8")
        event = dict(self.patch("*** Add File: ../old/a.py\n+x"), cwd=str(child))
        self.assertEqual(self.run_auto(event), hook._DENY)

    def test_unbound_product_checkpoint_does_not_bypass_protected_zone(self):
        event = self.patch("*** Add File: old/CHECKPOINT.md\n+state")
        self.assertEqual(self.run_auto(event), hook._DENY)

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
                self.assertEqual(self.run_auto(self.patch(body)), expected)
        self.bind()
        expected = None if case_insensitive else hook._DENY
        self.assertEqual(self.run_auto(self.patch("*** Add File: ALPHA/a.py\n+x")), expected)

    def test_auto_binding_exception_when_map_missing(self):
        path = self.root / "cux-zones.json"
        path.unlink()
        self.assertIsNone(self.run_auto(self.patch("*** Add File: alpha/a.py\n+x")))
        path.write_text(json.dumps(self.policy), encoding="utf-8")
        self.bind()
        path.unlink()
        self.assertEqual(self.run_auto(self.patch("*** Add File: alpha/a.py\n+x")), hook._DENY)
        self.assertEqual(self.run_auto(self.patch("*** Add File: .cux/tasks/foreign/a.md\n+x")), hook._DENY)
        hook.binding_action("revoke", self.revoke())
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
            hook.binding_action("revoke", self.revoke())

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
            with self.subTest(name=name):
                self.assertIsNone(self.run_auto(event))
                self.assertEqual(self.run_auto(dict(event, agent_id="other-agent")), hook._DENY)
        self.issue.update(agent_id=None, role="architect")
        self.bind()
        for name in names:
            event = dict(self.event, tool_name=name, tool_input={})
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
        path = self.path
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
        other = str(uuid.uuid4())
        self.write_session(other, "cux_v3_luna_max_code_worker")
        other_path = self.attest(other)
        hook.binding_action("refresh", dict(self.issue, agent_id=other, role="worker"))
        self.assertEqual(json.loads(other_path.read_bytes())["agent_id"], other)
        with self.assertRaises(ValueError):
            hook.binding_action("refresh", dict(self.issue, role="invalid"))
        self.assertEqual(path.read_bytes(), original)
        hook.binding_action("revoke", self.revoke())
        with self.assertRaises(ValueError):
            hook.binding_action("refresh", dict(self.issue, role="reviewer"))
        hook.binding_action("issue", dict(self.issue, role="reviewer"))
        self.assertEqual(json.loads(path.read_bytes())["role"], "reviewer")

    def cli(self, option, value, *, runtime=None):
        env = dict(os.environ, LOCALAPPDATA=str(self.home), XDG_DATA_HOME=str(self.home),
                   HOME=str(self.home), USERPROFILE=str(self.home),
                   CODEX_THREAD_ID=runtime or self.sid)
        return subprocess.run([sys.executable, "-I", "-B", str(Path(hook.__file__).resolve()), *option],
                              input=json.dumps(value), text=True, capture_output=True, cwd=self.root,
                              env=env, timeout=20, check=False)

    def legacy_worker(self):
        worker = str(uuid.uuid4())
        transcript = self.write_session(worker, "cux_v3_luna_max_code_worker")
        request = dict(self.issue, agent_id=worker, role="worker")
        source = self.home / "cux-zone-bindings" / hook._state_path(self.sid, worker).name
        source.parent.mkdir(exist_ok=True)
        record = dict(request, card=self.card, policy=(self.root / "cux-zones.json").read_text(encoding="utf-8"))
        source.write_text(json.dumps(record), encoding="utf-8")
        target = self.attest(worker, source)
        event = dict(self.patch("*** Add File: alpha/a.py\n+x"), agent_id=worker,
                     agent_type="worker", transcript_path=str(transcript))
        return request, event, source, target

    def test_legacy_revoke_race_and_no_revival(self):
        request, event, source, target = self.legacy_worker()
        worker = request["agent_id"]
        original = source.read_bytes()
        unit = hook._unit(self.ctx, self.sid, worker)
        before = migration.read_unit(self.ctx, unit)
        self.assertEqual(before, {".": original})
        result = self.cli(["--auto-mode"], event, runtime=worker)
        self.assertEqual((result.returncode, result.stdout), (0, ""))
        self.assertFalse(target.exists())
        with ThreadPoolExecutor(max_workers=2) as pool:
            attempts = [pool.submit(self.cli, ["--binding", "revoke"], self.revoke(worker))
                        for _ in range(2)]
            self.assertEqual(sorted(job.result().returncode for job in attempts), [0, 2])
        self.assertEqual(json.loads(target.read_bytes()), dict(self.revoke(worker), revoked=True))
        with self.assertRaises(migration.MigrationError):
            migration.write_unit(self.ctx, unit, before, expected=before)
        with self.assertRaises(ValueError):
            hook.binding_action("refresh", request)
        for state in ("revoked", "corrupt", "missing"):
            with self.subTest(state=state):
                if state == "corrupt":
                    target.write_bytes(original)
                elif state == "missing":
                    target.unlink()
                result = self.cli(["--auto-mode"], event, runtime=worker)
                self.assertEqual((result.returncode, json.loads(result.stdout)), (0, hook._DENY))
        self.assertEqual(source.read_bytes(), original)
        self.assertEqual(list(source.parent.iterdir()), [source])

        if os.name == "posix" and os.geteuid() != 0:
            # A real write failure after the migration intent, before the
            # binding file. The durable target must already be the revocation.
            request, event, source, target = self.legacy_worker()
            worker = request["agent_id"]
            original = source.read_bytes()
            previous_mode = target.parent.stat().st_mode
            try:
                target.parent.chmod(0o500)
                result = self.cli(["--binding", "revoke"], self.revoke(worker))
                self.assertEqual(result.returncode, 2)
            finally:
                target.parent.chmod(previous_mode)
            self.assertFalse(target.exists())
            marker, _ = migration._read_marker(self.ctx, hook._unit(self.ctx, self.sid, worker))
            revoked = json.dumps(dict(self.revoke(worker), revoked=True), sort_keys=True).encode("utf-8")
            self.assertEqual(marker["state"], "started")
            self.assertEqual(marker["target"], {".": hashlib.sha256(revoked).hexdigest()})
            result = self.cli(["--auto-mode"], event, runtime=worker)
            self.assertEqual((result.returncode, json.loads(result.stdout)), (0, hook._DENY))
            self.assertEqual(source.read_bytes(), original)

    def test_legacy_refresh_replaces_only_the_confirmed_task(self):
        request, event, source, target = self.legacy_worker()
        original = source.read_bytes()
        other = self.root / ".cux" / "tasks" / "other"
        other.mkdir()
        binding.assign_owner({"object": "tasks/other", "host_id": self.ctx.host_id,
                              "exclusive": True, "basis": "test", "evidence_ref": "test"})
        (other / "card.json").write_text(json.dumps(dict(self.card, id="other")), encoding="utf-8")
        (other / "CHECKPOINT.md").write_text("other", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "legacy task"):
            hook.binding_action("refresh", dict(request, card_path=str(other / "card.json"),
                                                checkpoint=str(other / "CHECKPOINT.md")))
        self.assertFalse(target.exists())
        hook.binding_action("refresh", dict(request, approval_confirmed=True))
        self.assertTrue(json.loads(target.read_bytes())["approval_confirmed"])
        result = self.cli(["--auto-mode"], event, runtime=request["agent_id"])
        self.assertEqual((result.returncode, result.stdout), (0, ""))
        self.assertEqual(source.read_bytes(), original)

    def test_cli_refresh_creates_updates_and_rejects_other_owner(self):
        def cli(action, value):
            return self.cli(["--binding", action], value)
        self.assertEqual(cli("refresh", self.issue).returncode, 0)
        self.assertEqual(cli("refresh", self.issue).returncode, 0)
        self.assertEqual(cli("issue", self.issue).returncode, 2)
        self.assertEqual(cli("refresh", dict(self.issue, owner_id="other")).returncode, 2)
        self.assertEqual(cli("revoke", self.revoke()).returncode, 0)

    def test_cli_binding_process_lifecycle_and_telemetry(self):
        # Each call starts a fresh CLI process; this does not simulate a Codex event.
        cli = self.cli
        body = "*** Add File: alpha/a.py\n+x"
        for generation in range(3):
            if generation:
                self.new_main()
            self.event["session_id"] = self.sid
            result = cli(["--binding", "issue"], dict(self.issue, session_id=self.sid))
            self.assertEqual((result.returncode, result.stdout), (0, ""))
            result = cli(["--mode", "enforce"], self.patch(body))
            self.assertEqual((result.returncode, result.stdout), (0, ""))
            if generation < 2:
                self.assertEqual(cli(["--binding", "revoke"], self.revoke()).returncode, 0)
                self.assertEqual(json.loads(cli(["--auto-mode"], self.patch(body)).stdout), hook._DENY)

        target = self.path
        original = target.read_bytes()
        record = json.loads(original)
        incomplete = dict(record)
        del incomplete["owner_id"]
        target.write_text(json.dumps(incomplete), encoding="utf-8")
        self.assertEqual(json.loads(cli(["--mode", "enforce"], self.patch(body)).stdout), hook._DENY)
        self.assertEqual(cli(["--binding", "revoke"], self.revoke()).returncode, 2)
        target.write_bytes(original)
        self.assertEqual(cli(["--binding", "revoke"], self.revoke(owner="wrong")).returncode, 2)
        denied = [dict(self.patch(body), tool_target_is_remote=True),
                  self.patch("*** Update File: other/a.py\n*** Move to: alpha/a.py\n@@\n-old\n+new"),
                  self.patch("*** Update File: alpha/a.py\n*** Move to: other/a.py\n@@\n-old\n+new")]
        for request in denied:
            result = cli(["--mode", "enforce"], request)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stdout), hook._DENY)
        warning = cli(["--mode", "warn"], denied[0])
        self.assertEqual((warning.returncode, json.loads(warning.stdout)), (0, {"systemMessage": "CUX_ZONE_DENIED"}))
        self.assertEqual(cli(["--binding", "revoke"], self.revoke()).returncode, 0)
        self.assertEqual(json.loads(cli(["--mode", "enforce"], self.patch(body)).stdout), hook._DENY)
        log = hook.telemetry.event_path()
        events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(events)
        for item in events:
            self.assertEqual(set(item), {"category", "mode", "outcome"})
            self.assertEqual(item["category"], "pretool")
            self.assertIn((item["mode"], item["outcome"]),
                          (("enforce", "pass"), ("enforce", "deny"), ("warn", "warn")))


if __name__ == "__main__":
    unittest.main()
