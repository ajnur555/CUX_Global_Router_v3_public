"""Exercise reversible updates using both supplied published kits."""

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "cux-v3" / "tools"))
import cux_artifacts_install as installer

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
    },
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
    },
}


def manifest(root):
    data = json.loads((root / "manifest.json").read_bytes(),
                      object_pairs_hook=installer.binding._unique_pairs)
    return {entry["path"]: entry["sha256"] for entry in data["files"]}


def changed_tools(before, after):
    paths = {path for path in before.keys() | after.keys() if path.startswith("cux-v3/tools/")}
    return {path for path in paths if before.get(path) != after.get(path)}


@unittest.skipUnless(os.environ.get("CUX_PREVIOUS_KIT") and os.environ.get("CUX_PREVIOUS_3535_KIT"),
                     "both published previous kits are required")
class PreviousKitTests(unittest.TestCase):
    def test_published_updates_and_rollback(self):
        candidate_entries = manifest(KIT)
        for variable in ("CUX_PREVIOUS_KIT", "CUX_PREVIOUS_3535_KIT"):
            with self.subTest(base=variable), tempfile.TemporaryDirectory() as tmp:
                base = Path(os.environ[variable]).resolve(strict=True)
                old_entries = manifest(base)
                tool_changes = changed_tools(old_entries, candidate_entries)
                self.assertEqual(tool_changes, EXPECTED_TOOL_CHANGES[variable])
                home = Path(tmp).resolve()
                changes, saved = [], {}
                for relative in sorted(tool_changes):
                    with self.subTest(relative=relative):
                        old = installer.target(base, relative).read_bytes()
                        new = installer.target(KIT, relative).read_bytes()
                        self.assertEqual(installer.digest(old), old_entries[relative])
                        self.assertEqual(installer.digest(new), candidate_entries[relative])
                        self.assertIn(installer.digest(old), installer.PREVIOUS[relative])
                        path = installer.target(home, relative)
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_bytes(old)
                        before = installer.state(path)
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
                        inverse, saved[relative] = installer.previous(change, old, new)
                        change.update(inverse)
                        self.assertEqual(installer.original(change, new, saved[relative]), old)
                        installer.replace(path, before, new, before[1])
                        self.assertEqual(path.read_bytes(), new)
                        self.assertEqual(installer.state(path), (installer.digest(new), before[1]))
                        changes.append(change)

                journal = {"changes": changes, "attempted": len(changes), "status": "complete"}
                restore = installer.reconcile(home, journal, saved, mode="rollback")
                self.assertEqual(restore, saved)
                for change in changes:
                    relative = change["relative"]
                    path = installer.target(home, relative)
                    installer.replace(path, installer.after_state(change), restore[relative], change["mode"])
                    self.assertEqual(path.read_bytes(), saved[relative])
                    self.assertEqual(installer.state(path), installer.before_state(change))
                self.assertEqual(installer.reconcile(home, journal, saved, mode="rollback"), {})


if __name__ == "__main__":
    unittest.main()
