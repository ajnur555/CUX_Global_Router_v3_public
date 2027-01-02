"""Exercise the project-bound guard and durable revocation in real processes."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_artifacts_binding as binding
import cux_artifacts_migration as migration
import cux_zones_pretool_hook as hook


class ProjectZoneBindingTests(unittest.TestCase):
    def test_issue_product_and_service_then_revoke_in_fresh_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = base / "project"
            workspace = base / "workspace"
            root.mkdir()
            workspace.mkdir()
            subprocess.run(["git", "init", "-q", str(root)], check=True, capture_output=True)
            sid, pid = str(uuid.uuid4()), str(uuid.uuid4())
            home = base / "codex"
            sessions = home / "sessions" / "2026" / "01" / "01"
            sessions.mkdir(parents=True)
            transcript = sessions / ("rollout-test-" + sid + ".jsonl")
            transcript.write_text(json.dumps({"type": "session_meta", "payload": {
                "id": sid, "session_id": sid, "cwd": str(workspace),
                "runtime_workspace_roots": [str(root), str(workspace)]}}) + "\n", encoding="utf-8")
            with patch.dict(os.environ, {"CODEX_THREAD_ID": sid, "CODEX_HOME": str(home)}):
                ctx = binding.bind({"thread": {"id": sid, "hostId": "local", "cwd": str(workspace)},
                    "project": {"projectId": pid, "hostId": "local", "path": str(root),
                                "rootPaths": [str(root), str(workspace)], "catalog_complete": True},
                    "membership": {"id": sid, "projectId": pid, "hostId": "local", "cwd": str(workspace),
                                   "history_complete": True},
                    "native_ref": "test-native", "connection": "not_connected", "device_id": None,
                    "device_ref": None, "owners": [], "registration_operator": None})
                self.assertEqual(ctx.project_root, root)
                self.assertEqual(binding.resolve_project_context(
                    session_id=sid, transcript_path=str(transcript)), ctx)
                binding.assign_owner({"object": "tasks/task-1", "host_id": ctx.host_id,
                                      "exclusive": True, "basis": "test", "evidence_ref": "test"})
                task = root / ".cux" / "tasks" / "task-1"
                task.mkdir(parents=True)
                checkpoint = task / "CHECKPOINT.md"
                checkpoint.write_text("state", encoding="utf-8")
                card = {"id": "task-1", "module": "alpha", "stream": "B", "status": "WIP",
                        "updated_at": "2026-01-01T00:00:00Z"}
                card_path = task / "card.json"
                card_path.write_text(json.dumps(card), encoding="utf-8")
                (root / "cux-zones.json").write_text(json.dumps({"mode": "enforce", "zones": {
                    "alpha": {"clean_zone": ["alpha/**"], "legacy_freeze": []},
                    "other": {"clean_zone": ["other/**"], "legacy_freeze": []}}}), encoding="utf-8")
                unit = hook._unit(ctx, sid, None)
                migration.attest_unit(ctx, unit, {"kind": "new", "evidence_ref": "test", "revision": "test",
                                                 "members": {".": None}})
                request = {"session_id": sid, "agent_id": None, "project_id": pid, "owner_id": "owner-1",
                           "root": str(root), "worktree": str(root), "card_path": str(card_path),
                           "role": "executor", "checkpoint": str(checkpoint),
                           "approval_confirmed": False, "legacy_confirmed": False}
                map_path = root / "cux-zones.json"
                map_bytes = map_path.read_bytes()
                map_path.unlink()
                no_assignment = {"hook_event_name": "PreToolUse", "session_id": sid, "cwd": str(root),
                                 "tool_name": "apply_patch", "tool_input": {"command": "*** Begin Patch\n"
                                 "*** Add File: alpha/x.py\n+x\n*** End Patch"}}
                completed = subprocess.run([sys.executable, "-I", "-B", str(Path(hook.__file__)), "--auto-mode"],
                    input=json.dumps(no_assignment), text=True, capture_output=True, cwd=root, check=True, timeout=20)
                self.assertEqual(completed.stdout, "")
                map_path.write_bytes(map_bytes)
                hook.binding_action("issue", request)
                event = {"hook_event_name": "PreToolUse", "session_id": sid, "cwd": str(root),
                         "tool_name": "apply_patch", "tool_input": {"command": "*** Begin Patch\n"
                         "*** Add File: .cux/tasks/task-1/notes.md\n+note\n*** End Patch"}}
                self.assertEqual(binding.resolve_zone_project_context(event)[0], ctx)
                hook.evaluate(event, "enforce")
                for path in (".cux/tasks/other/notes.md", ".cux/zone-bindings/other.json"):
                    event["tool_input"]["command"] = "*** Begin Patch\n*** Add File: " + path + "\n+x\n*** End Patch"
                    with self.assertRaises(ValueError):
                        hook.evaluate(event, "enforce")
                nested = task / "candidate"
                nested.mkdir()
                subprocess.run(["git", "init", "-q", str(nested)], check=True, capture_output=True)
                event["tool_input"]["command"] = ("*** Begin Patch\n*** Add File: "
                    ".cux/tasks/task-1/candidate/code.py\n+x\n*** End Patch")
                with self.assertRaises(ValueError):
                    hook.evaluate(event, "enforce")
                event["tool_input"]["command"] = "*** Begin Patch\n*** Add File: other/x.py\n+x\n*** End Patch"
                with self.assertRaises(ValueError):
                    hook.evaluate(event, "enforce")

                # Main issues the child's assignment; the child only reads it.
                worker = str(uuid.uuid4())
                profile = "cux_v3_luna_max_code_worker"
                worker_transcript = sessions / ("rollout-test-" + worker + ".jsonl")
                worker_transcript.write_text(json.dumps({"type": "session_meta", "payload": {
                    "id": worker, "session_id": sid, "cwd": str(workspace),
                    "runtime_workspace_roots": [str(root), str(workspace)], "thread_source": "subagent",
                    "agent_role": profile, "source": {"subagent": {"thread_spawn": {
                        "parent_thread_id": sid, "depth": 1, "agent_role": profile}}}}}) + "\n", encoding="utf-8")
                worker_unit = hook._unit(ctx, sid, worker)
                migration.attest_unit(ctx, worker_unit, {"kind": "new", "evidence_ref": "test",
                    "revision": "test", "members": {".": None}})
                worker_request = dict(request, agent_id=worker, role="worker")
                hook.binding_action("issue", worker_request)
                worker_event = dict(event, agent_id=worker, transcript_path=str(worker_transcript))
                worker_event["tool_input"] = {"command": "*** Begin Patch\n"
                    "*** Add File: alpha/x.py\n+x\n*** End Patch"}
                with patch.dict(os.environ, {"CODEX_THREAD_ID": worker}):
                    self.assertEqual(binding.resolve_zone_project_context(worker_event)[0], ctx)
                    hook.evaluate(worker_event, "enforce")
                    worker_event["tool_input"]["command"] = ("*** Begin Patch\n"
                        "*** Add File: .cux/tasks/task-1/notes.md\n+x\n*** End Patch")
                    hook.evaluate(worker_event, "enforce")
                    worker_event["tool_input"]["command"] = ("*** Begin Patch\n"
                        "*** Add File: .cux/tasks/other/notes.md\n+x\n*** End Patch")
                    with self.assertRaises(ValueError):
                        hook.evaluate(worker_event, "enforce")
                    with self.assertRaises(ValueError):
                        hook.binding_action("refresh", worker_request)
                hook.binding_action("revoke", {"session_id": sid, "agent_id": worker, "owner_id": "owner-1"})
                with patch.dict(os.environ, {"CODEX_THREAD_ID": worker}):
                    with self.assertRaises(ValueError):
                        hook.evaluate(worker_event, "enforce")
                    completed = subprocess.run([sys.executable, "-I", "-B", str(Path(hook.__file__)), "--auto-mode"],
                        input=json.dumps(worker_event), text=True, capture_output=True, cwd=root, check=True, timeout=20)
                    self.assertEqual(json.loads(completed.stdout), hook._DENY)
                hook.binding_action("revoke", {"session_id": sid, "agent_id": None, "owner_id": "owner-1"})
                completed = subprocess.run([sys.executable, "-I", "-B", str(Path(hook.__file__)), "--auto-mode"],
                    input=json.dumps(event), text=True, capture_output=True, cwd=root, check=True, timeout=20)
                self.assertEqual(json.loads(completed.stdout), hook._DENY)
                self.assertFalse((home / "cux-zone-bindings").exists())


if __name__ == "__main__":
    unittest.main()
