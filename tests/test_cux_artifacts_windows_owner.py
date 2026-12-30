"""Read the real Windows process token used by the owner policy."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

TOOLS = Path(__file__).resolve().parents[1] / "cux-v3" / "tools"
sys.path.insert(0, str(TOOLS))

import cux_artifacts_project as artifacts


@unittest.skipUnless(
    os.name == "nt" and os.environ.get("CUX_NATIVE_WINDOWS_OWNER") == "1",
    "set CUX_NATIVE_WINDOWS_OWNER=1 on the authorized Windows host for the native token check",
)
class WindowsOwnerTokenTests(unittest.TestCase):
    def test_real_uac_filtered_membership_and_owner_decisions(self):
        elevation_type, current_group, effective_group = (
            artifacts._windows_current_user_administrator_token_state()
        )
        actual_membership = artifacts._windows_current_user_is_local_administrator()
        current_sid = artifacts._windows_current_user_sid()
        self.assertEqual(elevation_type, 3)
        self.assertIsNotNone(current_group)
        self.assertTrue(current_group & 0x00000010)
        self.assertFalse(current_group & 0x00000004)
        self.assertIsNotNone(effective_group)
        self.assertTrue(effective_group & 0x00000004)
        self.assertFalse(effective_group & 0x00000010)
        self.assertTrue(actual_membership)

        root = Path(os.path.abspath("cux-native-owner-scope"))
        administrator_sid = "S-1-5-32-544"
        allowed = (root, root / ".gitignore")
        for owners in ((administrator_sid, current_sid), (current_sid, administrator_sid),
                       (administrator_sid, administrator_sid)):
            with self.subTest(owners=owners):
                for owner, path in zip(owners, allowed):
                    self.assertTrue(artifacts._windows_owner_is_accepted(
                        owner, current_sid, path=path, confirmed_root=root,
                        current_user_is_administrator=actual_membership,
                    ))

        for label, path in (
            (".cux", root / ".cux"),
            (".cux child", root / ".cux" / "state.json"),
            ("locks directory", root / ".cux" / "locks"),
            ("lock", root / ".cux" / "locks" / "host" / "value.lock"),
            ("credentials directory", root / ".cux" / "credentials"),
            ("credentials child", root / ".cux" / "credentials" / "device"),
            ("credential file", root / ".cux" / "credentials" / "device" / "key.json"),
            ("routine-primary directory", root / ".cux" / "routine-primary"),
            ("routine-primary file", root / ".cux" / "routine-primary" / "state.json"),
            ("rotation directory", root / ".cux" / "rotation"),
            ("rotation file", root / ".cux" / "rotation" / "state.json"),
            ("nested ignore", root / "nested" / ".gitignore"),
            ("traversal", root / "nested" / ".." / ".gitignore"),
        ):
            for membership in (actual_membership, False, None):
                with self.subTest(path=label, membership=membership):
                    self.assertFalse(artifacts._windows_owner_is_accepted(
                        administrator_sid, current_sid, path=path, confirmed_root=root,
                        current_user_is_administrator=membership,
                    ))

        for membership in (False, None):
            for path in allowed:
                self.assertFalse(artifacts._windows_owner_is_accepted(
                    administrator_sid, current_sid, path=path, confirmed_root=root,
                    current_user_is_administrator=membership,
                ))
        self.assertFalse(artifacts._windows_owner_is_accepted(
            "S-1-5-21-1002", current_sid, path=root, confirmed_root=root,
            current_user_is_administrator=actual_membership,
        ))
        print(
            "Windows token check: elevation type=3 (limited); "
            f"Administrators attributes current=0x{current_group:08x}, "
            f"linked=0x{effective_group:08x}; membership={actual_membership}; user SID=[redacted]"
        )

    def test_native_junction_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root, junction = base / "p", base / "j"
            root.mkdir()
            result = subprocess.run(["cmd.exe", "/c", "mklink", "/J", str(junction), str(root)],
                                    capture_output=True, timeout=30, check=False)
            if result.returncode:
                self.skipTest(f"native junction unavailable (exit {result.returncode})")
            try:
                self.assertTrue(artifacts._is_reparse_point(junction, junction.lstat()))
                ctx = SimpleNamespace(project_root=junction, project_id="p", thread_id="t",
                                      host_id="h", device_id=None)
                with self.assertRaises(artifacts.ProjectArtifactPathError):
                    artifacts._resolved_project_root(ctx)
            finally:
                junction.rmdir()


if __name__ == "__main__":
    unittest.main()
