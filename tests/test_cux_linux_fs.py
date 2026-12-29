"""Linux lifecycle storage contracts. Run on DEV."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_artifacts_binding as binding


@unittest.skipUnless(sys.platform == "linux", "Linux storage")
class LinuxStorageTests(unittest.TestCase):
    def setUp(self):
        import cux_linux_fs
        self.fs = cux_linux_fs
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.project_root = self.base / "project"
        self.project_root.mkdir()
        self.codex_home = self.base / "codex"
        sessions = self.codex_home / "sessions"
        sessions.mkdir(parents=True)
        self.sid = str(uuid.uuid4())
        self.project_id = str(uuid.uuid4())
        self.transcript = sessions / ("rollout-" + self.sid + ".jsonl")
        self.transcript.write_text(json.dumps({"type": "session_meta", "payload": {
            "id": self.sid, "session_id": self.sid, "cwd": str(self.project_root),
            "runtime_workspace_roots": [str(self.project_root)]}}) + "\n", encoding="utf-8")
        self.env = patch.dict(os.environ, {"XDG_DATA_HOME": self.tmp.name,
                                           "CODEX_THREAD_ID": self.sid,
                                           "CODEX_HOME": str(self.codex_home)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.ctx = binding.bind({
            "thread": {"id": self.sid, "hostId": "local", "cwd": str(self.project_root)},
            "project": {"projectId": self.project_id, "hostId": "local",
                        "path": str(self.project_root), "rootPaths": [str(self.project_root)],
                        "catalog_complete": True},
            "membership": {"id": self.sid, "projectId": self.project_id, "hostId": "local",
                           "cwd": str(self.project_root), "history_complete": True},
            "native_ref": "test-project-readback", "connection": "not_connected",
            "device_id": None, "device_ref": None, "owners": [],
            "registration_operator": None,
        })

    def test_read_only_root_and_private_files(self):
        base = Path(self.tmp.name) / "cux"
        with self.assertRaises(FileNotFoundError):
            self.fs.root("handoffs")
        self.assertFalse(base.exists())
        root = self.fs.root("handoffs", create=True)
        child = self.fs.child("handoffs", root / "entry", create_dirs=True)
        path = child / "HANDOFF.md"
        with os.fdopen(self.fs.create_file(path), "bw") as stream:
            stream.write(b"checkpoint")
        self.assertEqual(self.fs.read_file("handoffs", path, 4), b"check")
        for directory in (base, root, child):
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_links_and_open_permissions_rejected(self):
        root = self.fs.root("handoffs", create=True)
        (root / "link").symlink_to(self.tmp.name, target_is_directory=True)
        with self.assertRaises(OSError):
            self.fs.child("handoffs", root / "link" / "file", file=True)
        path = root / "record"
        path.write_text("data", encoding="utf-8")
        path.chmod(0o644)
        with self.assertRaises(OSError):
            self.fs.read_file("handoffs", path, None)

    def test_rotation_uses_confirmed_project_and_linux_storage_uses_xdg(self):
        import cux_handoff
        import cux_rotation
        request = {"session": {"id": self.sid, "file": str(self.transcript)}}
        environ = {"CODEX_THREAD_ID": self.sid, "CODEX_HOME": str(self.codex_home)}
        expected = self.project_root / ".cux" / "rotation" / self.ctx.host_id / self.sid
        self.assertEqual(cux_rotation._state_dir(request, environ), expected)
        self.assertEqual(self.fs.root("locks", create=True), Path(self.tmp.name) / "cux" / "locks")
