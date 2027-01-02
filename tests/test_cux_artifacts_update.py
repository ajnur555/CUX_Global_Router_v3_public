"""Exercise reversible updates using the three supplied published kits."""

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "cux-v3" / "tools"))
import cux_artifacts_install as installer

PREVIOUS_35353_TOOL_REPLACEMENTS = {
    "cux-v3/tools/cux_artifacts_binding.py",
    "cux-v3/tools/cux_artifacts_binding_core.py",
    "cux-v3/tools/cux_artifacts_install.py",
    "cux-v3/tools/cux_handoff.py",
    "cux-v3/tools/cux_routine_client.py",
    "cux-v3/tools/cux_routine_client_device_grants.py",
    "cux-v3/tools/cux_routine_client_device_grants_flow.py",
    "cux-v3/tools/cux_routine_client_device_grants_storage.py",
    "cux-v3/tools/cux_routine_evidence_legacy.py",
}

EXPECTED_TOOL_CHANGES = {
    "CUX_PREVIOUS_KIT": {
        "cux-v3/tools/cux_artifacts_install.py",
        "cux-v3/tools/cux_artifacts_migration.py",
        "cux-v3/tools/cux_artifacts_project.py",
        "cux-v3/tools/cux_handoff_store.py",
        "cux-v3/tools/cux_prompt_hook.py",
        "cux-v3/tools/cux_routine_evidence.py",
        "cux-v3/tools/cux_runner_request.py",
        "cux-v3/tools/cux_runner_storage.py",
    } | PREVIOUS_35353_TOOL_REPLACEMENTS,
    "CUX_PREVIOUS_3535_KIT": {
        "cux-v3/tools/cux_artifacts_binding_core.py",
        "cux-v3/tools/cux_artifacts_binding.py",
        "cux-v3/tools/cux_artifacts_project.py",
        "cux-v3/tools/cux_artifacts_git_core.py",
        "cux-v3/tools/cux_artifacts_install.py",
        "cux-v3/tools/cux_artifacts_migration.py",
        "cux-v3/tools/cux_routine_client_project_storage.py",
        "cux-v3/tools/cux_handoff_store.py",
        "cux-v3/tools/cux_prompt_hook.py",
        "cux-v3/tools/cux_routine_evidence.py",
        "cux-v3/tools/cux_runner_request.py",
        "cux-v3/tools/cux_runner_storage.py",
    } | PREVIOUS_35353_TOOL_REPLACEMENTS,
    "CUX_PREVIOUS_35353_KIT": PREVIOUS_35353_TOOL_REPLACEMENTS,
}
EXPECTED_NEW_TOOL_ADDITIONS = {"cux-v3/tools/cux_handoff_cwd.py"}


def manifest(root):
    data = json.loads((root / "manifest.json").read_bytes(),
                      object_pairs_hook=installer.binding._unique_pairs)
    return {entry["path"]: entry["sha256"] for entry in data["files"]}


def changed_tools(before, after):
    paths = {path for path in before.keys() | after.keys() if path.startswith("cux-v3/tools/")}
    return {path for path in paths if before.get(path) != after.get(path)}


@unittest.skipUnless(all(os.environ.get(variable) for variable in EXPECTED_TOOL_CHANGES),
                     "all three published previous kits are required")
class PreviousKitTests(unittest.TestCase):
    def test_published_updates_and_rollback(self):
        candidate_entries = manifest(KIT)
        for variable in EXPECTED_TOOL_CHANGES:
            with self.subTest(base=variable), tempfile.TemporaryDirectory() as tmp:
                base = Path(os.environ[variable]).resolve(strict=True)
                old_entries = manifest(base)
                tool_changes = changed_tools(old_entries, candidate_entries)
                new_tools = tool_changes - old_entries.keys()
                self.assertEqual(new_tools, EXPECTED_NEW_TOOL_ADDITIONS)
                self.assertEqual(tool_changes - new_tools, EXPECTED_TOOL_CHANGES[variable])
                home = Path(tmp).resolve()
                changes, saved = [], {}
                for relative in sorted(tool_changes):
                    with self.subTest(relative=relative):
                        old_path = installer.target(base, relative)
                        new = installer.target(KIT, relative).read_bytes()
                        self.assertEqual(installer.digest(new), candidate_entries[relative])
                        if relative in old_entries:
                            self.assertTrue(old_path.is_file())
                            old = old_path.read_bytes()
                            self.assertEqual(installer.digest(old), old_entries[relative])
                            self.assertIn(installer.digest(old), installer.PREVIOUS[relative])
                        else:
                            self.assertFalse(old_path.exists())
                            self.assertNotIn(relative, installer.PREVIOUS)
                            old = None
                        path = installer.target(home, relative)
                        path.parent.mkdir(parents=True, exist_ok=True)
                        if old is not None:
                            path.write_bytes(old)
                        before = installer.state(path)
                        if old is not None:
                            change = {"relative": relative, "operation": "install",
                                      "before_sha256": before[0], "after_sha256": installer.digest(new),
                                      "mode": before[1]}
                            # Rejection occurs before any replacement and preserves bytes and mode.
                            path.write_bytes(old + b"\x00")
                            unknown = installer.state(path)
                            with self.assertRaises(ValueError):
                                installer.previous(change, installer.read(path)[0], new)
                            self.assertEqual(installer.state(path), unknown)
                            self.assertEqual(path.read_bytes(), old + b"\x00")
                            path.write_bytes(old)
                            self.assertEqual(installer.state(path), before)
                        else:
                            self.assertEqual(before, (None, None))
                            change = {"relative": relative, "operation": "install",
                                      "before_sha256": None, "after_sha256": installer.digest(new),
                                      "mode": None}
                            path.write_bytes(b"\x00")
                            unknown = installer.state(path)
                            unknown_change = dict(change, before_sha256=unknown[0], mode=unknown[1])
                            with self.assertRaises(ValueError):
                                installer.previous(unknown_change, installer.read(path)[0], new)
                            self.assertEqual(installer.state(path), unknown)
                            path.unlink()
                            self.assertEqual(installer.state(path), before)
                        inverse, saved[relative] = installer.previous(change, old, new)
                        change.update(inverse)
                        self.assertEqual(installer.original(change, new, saved[relative]), old)
                        install_mode = before[1] or installer.FILE_MODE
                        installer.replace(path, before, new, install_mode)
                        self.assertEqual(path.read_bytes(), new)
                        self.assertEqual(installer.state(path), (installer.digest(new), install_mode))
                        changes.append(change)

                journal = {"changes": changes, "attempted": len(changes), "status": "complete"}
                restore = installer.reconcile(home, journal, saved, mode="rollback")
                self.assertEqual(restore, saved)
                for change in changes:
                    relative = change["relative"]
                    path = installer.target(home, relative)
                    restored = restore[relative]
                    installer.replace(path, installer.after_state(change), restored, change["mode"])
                    if restored is None:
                        self.assertFalse(path.exists())
                    else:
                        self.assertEqual(path.read_bytes(), restored)
                    self.assertEqual(installer.state(path), installer.before_state(change))
                self.assertEqual(installer.reconcile(home, journal, saved, mode="rollback"), {})


if __name__ == "__main__":
    unittest.main()
