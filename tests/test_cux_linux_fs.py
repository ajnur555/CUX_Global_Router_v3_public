"""Linux lifecycle storage contracts. Run on DEV."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))


@unittest.skipUnless(sys.platform == "linux", "Linux storage")
class LinuxStorageTests(unittest.TestCase):
    def setUp(self):
        import cux_linux_fs
        self.fs = cux_linux_fs
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = patch.dict(os.environ, {"XDG_DATA_HOME": self.tmp.name})
        self.env.start()
        self.addCleanup(self.env.stop)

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

    def test_rotation_and_create_lock_use_xdg(self):
        import cux_handoff
        import cux_rotation
        root = Path(self.tmp.name) / "cux"
        self.assertEqual(cux_rotation._state_dir({}), root / "rotation")
        self.assertEqual(cux_handoff._create_lock_directory(), root / "locks")
        override = Path(self.tmp.name) / "dev-state"
        self.assertEqual(cux_rotation._state_dir({"rotation_state_dir": str(override)}), override)
