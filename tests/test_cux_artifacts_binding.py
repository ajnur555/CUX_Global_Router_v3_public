import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_artifacts_binding as binding


class BindingTests(unittest.TestCase):
    def test_binding_repeat_owner_and_operator(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root, extra = base / "project", base / "extra"
            root.mkdir()
            extra.mkdir()
            home = base / "codex"
            sessions = home / "sessions" / "2026" / "01" / "01"
            sessions.mkdir(parents=True)
            thread_id = "00000000-0000-4000-8000-000000000001"
            project_id = "00000000-0000-4000-8000-000000000002"
            transcript = sessions / ("rollout-test-" + thread_id + ".jsonl")
            header = {"type": "session_meta", "payload": {"id": thread_id, "session_id": thread_id,
                      "cwd": str(root), "runtime_workspace_roots": [str(root), str(extra)]}}
            transcript.write_text(json.dumps(header) + "\n", encoding="utf-8")
            operator = {"project_id": "a" * 32, "direction_id": "b" * 32,
                        "basis": "main confirmed operator", "evidence_ref": "decision:operator"}
            request = {
                "thread": {"id": thread_id, "hostId": "local", "cwd": str(root)},
                "project": {"projectId": project_id, "hostId": "local", "path": str(root),
                            "rootPaths": [str(root)], "catalog_complete": True},
                "membership": {"id": thread_id, "projectId": project_id, "hostId": "local",
                               "cwd": str(root), "history_complete": True},
                "native_ref": "native:readback", "connection": "not_connected",
                "device_id": None, "device_ref": None, "owners": [],
                "registration_operator": operator,
            }
            with patch.dict(os.environ, {"CODEX_THREAD_ID": thread_id, "CODEX_HOME": str(home)}):
                for bad in (
                    {**request, "thread": {**request["thread"], "projectId": "00000000-0000-4000-8000-000000000003"}},
                    {**request, "membership": {**request["membership"], "cwd": str(extra)}},
                    {**request, "project": {**request["project"], "catalog_complete": False}},
                ):
                    with self.assertRaises(binding.BindingError):
                        binding.bind(bad)
                    self.assertFalse((root / ".cux").exists())
                ctx = binding.bind(request)
                self.assertEqual(binding.resolve_project_context(session_id=thread_id, transcript_path=str(transcript)), ctx)
                self.assertEqual(binding.bind(request), ctx)
                self.assertIsNone(binding.shared_owner_for(ctx, "tasks/example/file"))
                owner = {"object": "tasks/example", "host_id": ctx.host_id, "exclusive": True,
                         "basis": "main confirmed exclusive ownership", "evidence_ref": "native:owner"}
                binding.assign_owner(owner)
                self.assertEqual(binding.shared_owner_for(ctx, "tasks/example/file"), ctx.host_id)
                self.assertEqual(binding.registration_operator_for(ctx), ("a" * 32, "b" * 32))
                with self.assertRaises(binding.BindingError):
                    binding.assign_owner({**owner, "host_id": "host-other"})
                self.assertEqual(binding.bind(request), ctx)
                header["payload"]["runtime_workspace_roots"] = [str(root)]
                transcript.write_text(json.dumps(header) + "\n", encoding="utf-8")
                with self.assertRaises(binding.BindingError):
                    binding.resolve_project_context(session_id=thread_id, transcript_path=str(transcript))
                self.assertIsNone(binding.shared_owner_for(ctx, "tasks/example/file"))

    def test_missing_binding_does_not_create_project_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "project"
            root.mkdir()
            home = Path(tmp).resolve() / "codex"
            sessions = home / "sessions"
            sessions.mkdir(parents=True)
            sid = "00000000-0000-4000-8000-000000000001"
            transcript = sessions / ("rollout-test-" + sid + ".jsonl")
            transcript.write_text(json.dumps({"type": "session_meta", "payload": {
                "id": sid, "session_id": sid, "cwd": str(root), "runtime_workspace_roots": [str(root)]}}) + "\n",
                encoding="utf-8")
            with patch.dict(os.environ, {"CODEX_THREAD_ID": sid, "CODEX_HOME": str(home)}):
                with self.assertRaises(binding.BindingError):
                    binding.resolve_project_context(session_id=sid, transcript_path=str(transcript))
                self.assertFalse((root / ".cux").exists())
                with self.assertRaises(binding.BindingError):
                    binding.bind({})
                self.assertFalse((root / ".cux").exists())

    def test_rejects_noncanonical_operator_and_nonexclusive_owner(self):
        with self.assertRaises(binding.BindingError):
            binding._registration_operator({"project_id": "A" * 32, "direction_id": "b" * 32,
                                            "basis": "decision", "evidence_ref": "decision:1"})
        with self.assertRaises(binding.BindingError):
            binding._owner_entry({"object": "tasks/example", "host_id": "host-a", "exclusive": False,
                                  "basis": "decision", "evidence_ref": "decision:1"}, "host-a")
        with self.assertRaises(binding.BindingError):
            binding._unique_pairs([("id", 1), ("id", 2)])


if __name__ == "__main__":
    unittest.main()
