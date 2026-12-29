"""Read-only native Windows lookup and complete-root comparison on real files."""

import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_artifacts as artifacts
import cux_artifacts_migration as migration


@unittest.skipUnless(os.name == "nt", "requires native Windows folder and package APIs")
class WindowsLookupTests(unittest.TestCase):
    def test_native_msix_redirect_when_observable(self):
        key, = [key for key in artifacts._PRIVATE_ARTIFACT_ROOTS if key.endswith("_handoffs")]
        nominal, _, family, api = artifacts._allowlisted_root_context(key)
        if family != artifacts._CODEX_PACKAGE_FAMILY_NAME:
            self.skipTest("no official Codex MSIX ancestor")
        uid = str(uuid.uuid4())
        path = nominal / uid / "HANDOFF.md"
        resolved = artifacts._validate_allowlisted_artifact_path(path, root_kind=key)
        if resolved == path:
            self.skipTest("no native handoff redirect observed for the absent test name")
        cache = (Path(api.known_local_app_data()) / "Packages" / family / "LocalCache" / "Local")
        cached = cache.joinpath(*artifacts._PRIVATE_ARTIFACT_ROOTS[key], uid, path.name)
        self.assertEqual(resolved, cached)
        for candidate in (path, cached):
            with self.assertRaises(FileNotFoundError):
                candidate.lstat()
        sources = {path.name: {"paths": [str(path), str(cached)], "sha256": "0" * 64}}
        self.assertEqual(migration._validate_legacy_sources("handoffs/" + uid, sources),
                         [path.parent, cached.parent])

    def test_exact_edition_paths_for_absent_units_are_read_only(self):
        _, _, family, api = artifacts._allowlisted_root_context("cux_tasks")
        local = Path(api.known_local_app_data())
        bases = [local]
        if family == artifacts._CODEX_PACKAGE_FAMILY_NAME:
            bases.append(local / "Packages" / family / "LocalCache" / "Local")
        handoffs, = [parts for parts in artifacts._PRIVATE_ARTIFACT_ROOTS.values()
                     if parts[-1] == "Handoffs"]
        uid = str(uuid.uuid4())
        for unit, suffix, name in (
            ("handoffs/" + uid, (*handoffs, uid), "HANDOFF.md"),
            ("tasks/" + uid, ("CUX", "tasks", uid), "packet.json"),
            ("rotation/local/" + uid + ".json", ("CUX", "rotation", uid + ".json"), "."),
        ):
            with self.subTest(unit=unit):
                roots = [base.joinpath(*suffix) for base in bases]
                paths = [str(root if name == "." else root / name) for root in roots]
                for root in roots:
                    with self.assertRaises(FileNotFoundError):
                        root.lstat()
                sources = {name: {"paths": paths, "sha256": "0" * 64}}
                self.assertEqual(migration._validate_legacy_sources(unit, sources), roots)
                with self.assertRaisesRegex(migration.MigrationError, "unit is absent"):
                    migration._legacy(None, {"unit": unit, "sources": sources})
                for wrong in (paths[:-1], paths + paths, [paths[0] + ".other", *paths[1:]]):
                    with self.assertRaisesRegex(migration.MigrationError, "path differs"):
                        migration._validate_legacy_sources(unit, {name: {"paths": wrong}})
                for root in roots:
                    with self.assertRaises(FileNotFoundError):
                        root.lstat()


class LegacyCompositionTests(unittest.TestCase):
    def setUp(self):
        directory = None
        if os.name == "nt":
            directory = Path(os.environ["TEMP"]).resolve(strict=True)
            if directory.drive.casefold() == "c:":
                self.skipTest("set TEMP to the isolated Windows test directory outside C:")
        temp = tempfile.TemporaryDirectory(dir=directory)
        self.addCleanup(temp.cleanup)
        self.first = Path(temp.name).resolve() / "first"
        self.second = self.first.with_name("second")
        self.first.mkdir()
        self.second.mkdir()
        self.files = {"HANDOFF.md": b"handoff", "CREATION-RECEIPT.json": b"{}"}
        self.sources = {name: {"sha256": hashlib.sha256(data).hexdigest()}
                        for name, data in self.files.items()}
        self.sources["DIRECTION-RECONCILIATION.json"] = None

    def read(self):
        return migration._read_legacy_roots([self.first, self.second], self.sources, platform_kind=None)

    def test_complete_roots_must_agree_including_absence(self):
        expected = {**self.files, "DIRECTION-RECONCILIATION.json": None}
        for root in (self.second, self.first):
            for name, data in self.files.items():
                (root / name).write_bytes(data)
            self.assertEqual(self.read(), expected)
        (self.first / "DIRECTION-RECONCILIATION.json").write_bytes(b"{}")
        with self.assertRaisesRegex(migration.MigrationError, "declared absent"):
            self.read()
        (self.first / "DIRECTION-RECONCILIATION.json").unlink()
        (self.second / "HANDOFF.md").write_bytes(b"changed")
        with self.assertRaisesRegex(migration.MigrationError, "revision differs"):
            self.read()

    def test_partial_root_is_never_merged_or_ignored(self):
        (self.first / "HANDOFF.md").write_bytes(b"handoff")
        (self.second / "CREATION-RECEIPT.json").write_bytes(b"{}")
        with self.assertRaisesRegex(migration.MigrationError, "incomplete unit"):
            self.read()
        (self.first / "CREATION-RECEIPT.json").write_bytes(b"{}")
        with self.assertRaisesRegex(migration.MigrationError, "incomplete unit"):
            self.read()

    def test_redirect_requires_the_exact_physical_member(self):
        first, second = self.first / "HANDOFF.md", self.second / "HANDOFF.md"
        first.write_bytes(b"handoff")
        with self.assertRaisesRegex(migration.MigrationError, "physical alias"):
            migration._check_msix_redirect(first, second, [first, second])
        second.write_bytes(b"handoff")
        with self.assertRaisesRegex(migration.MigrationError, "physical alias"):
            migration._check_msix_redirect(first, second, [first, second])
        with self.assertRaisesRegex(migration.MigrationError, "exact nominal"):
            migration._check_msix_redirect(second, first, [first, second])

    def test_aliases_share_only_the_same_member(self):
        for name, data in self.files.items():
            first, second = self.first / name, self.second / name
            first.write_bytes(data)
            os.link(first, second)
            migration._check_msix_redirect(first, second, [first, second])
        self.assertEqual(self.read(), {**self.files, "DIRECTION-RECONCILIATION.json": None})
        receipt = self.second / "CREATION-RECEIPT.json"
        receipt.unlink()
        os.link(self.first / "HANDOFF.md", receipt)
        with self.assertRaisesRegex(migration.MigrationError, "physical alias"):
            self.read()


if __name__ == "__main__":
    unittest.main()
