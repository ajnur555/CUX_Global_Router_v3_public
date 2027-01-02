# SPDX-License-Identifier: MPL-2.0
"""Exercise the distribution builder against a temporary public export."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile


BUILDER = Path(__file__).resolve().parents[1] / "scripts" / "build-distributions.py"
REQUIRED = (
    "LICENSE",
    "cux-zones.json",
    "docs/ARCHITECTURE_MAP.md",
    "cux-v3/policies/TASK_SEPARATION.md",
    "cux-v3/templates/TASK_CARD.md",
    "cux-v3/templates/FEATURE_FLAGS_AND_SHADOW.md",
    "cux-v3/tools/cux_stream_guard.py",
)
PUBLIC_LICENSE_SIZE = 16726
PUBLIC_LICENSE_SHA256 = "3f3d9e0024b1921b067d6f7f88deb4a60cbe7a78e76c64e3f1d7fc3b779b9d04"


def public_license_bytes():
    configured = os.environ.get("CUX_PUBLIC_LICENSE")
    path = (Path(configured).expanduser() if configured else
            Path(__file__).resolve().parents[2] / "public" / "public-overrides" / "LICENSE")
    if path.is_symlink() or not path.is_file():
        raise AssertionError(f"verified public LICENSE source is unavailable: {path}")
    data = path.read_bytes()
    if len(data) != PUBLIC_LICENSE_SIZE or hashlib.sha256(data).hexdigest() != PUBLIC_LICENSE_SHA256:
        raise AssertionError("public LICENSE source does not match the approved Mozilla text")
    return data


class DistributionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "export"
        self.output = self.root / "archives"
        self.source.mkdir()
        self.contents = {name: (name + "\n").encode() for name in REQUIRED if name != "LICENSE"}
        self.contents["LICENSE"] = public_license_bytes()
        self.contents["scripts/example.sh"] = b"#!/bin/sh\n"
        self.contents["tests/fixtures/config.toml"] = (
            BUILDER.parents[1] / "tests" / "fixtures" / "config.toml"
        ).read_bytes()
        for name, data in self.contents.items():
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        self.manifest = {
            "schema_version": 1,
            "files": [
                {"path": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                for name, data in self.contents.items()
            ],
        }
        self.write_manifest()

    def write_manifest(self):
        (self.source / "manifest.json").write_text(json.dumps(self.manifest), encoding="utf-8")

    def run_builder(self, output=None):
        return subprocess.run(
            [sys.executable, "-I", "-B", str(BUILDER), "--source", str(self.source),
             "--output", str(output or self.output)],
            capture_output=True, text=True, check=False,
        )

    def test_archives_match_manifest_and_are_reproducible(self):
        (self.source / "config.toml").write_text("local only", encoding="utf-8")
        service = self.source / "cux-v3" / "tools" / ".cux" / "telemetry" / "local" / "events.jsonl"
        service.parent.mkdir(parents=True)
        service.write_bytes(b"service data")
        result = self.run_builder()
        self.assertEqual(result.returncode, 0, result.stderr)
        expected = dict(self.contents)
        expected["manifest.json"] = (self.source / "manifest.json").read_bytes()
        with zipfile.ZipFile(self.output / "CUX-Windows.zip") as archive:
            self.assertEqual({name: archive.read(name) for name in archive.namelist()}, expected)
        with tarfile.open(self.output / "CUX-macOS.tar.gz", "r:gz") as archive:
            self.assertEqual({item.name: archive.extractfile(item).read() for item in archive}, expected)
            self.assertEqual(archive.getmember("scripts/example.sh").mode, 0o755)
        other = self.root / "other"
        result = self.run_builder(other)
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in ("CUX-Windows.zip", "CUX-macOS.tar.gz"):
            self.assertEqual((self.output / name).read_bytes(), (other / name).read_bytes())

    def test_requires_mandatory_assets_in_manifest(self):
        original = list(self.manifest["files"])
        for missing in ("LICENSE", "cux-zones.json", "docs/ARCHITECTURE_MAP.md"):
            with self.subTest(missing=missing):
                self.manifest["files"] = [entry for entry in original if entry["path"] != missing]
                self.write_manifest()
                result = self.run_builder()
                self.assertNotEqual(result.returncode, 0)
                if missing == "LICENSE":
                    self.assertIn("Required public MPL license is absent from the export manifest", result.stderr)
                else:
                    self.assertIn(missing, result.stderr)
                self.assertFalse(self.output.exists())

    def test_rejects_replaced_license_even_when_manifest_matches_and_keeps_output(self):
        replacement = bytearray(self.contents["LICENSE"])
        replacement[0] ^= 1
        (self.source / "LICENSE").write_bytes(replacement)
        entry = next(item for item in self.manifest["files"] if item["path"] == "LICENSE")
        entry["size"] = len(replacement)
        entry["sha256"] = hashlib.sha256(replacement).hexdigest()
        self.write_manifest()

        self.output.mkdir()
        previous = {
            "CUX-Windows.zip": b"previous Windows distribution",
            "CUX-macOS.tar.gz": b"previous macOS distribution",
        }
        for name, data in previous.items():
            (self.output / name).write_bytes(data)

        result = self.run_builder()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("approved Mozilla text", result.stderr)
        self.assertEqual({path.name: path.read_bytes() for path in self.output.iterdir()}, previous)

    def test_rejects_bad_inventory_before_output(self):
        original = list(self.manifest["files"])
        cases = [
            original[1:],
            original + [original[0]],
            original + [{**original[0], "path": "../outside"}],
            original + [{**original[0], "path": "cux-v3/tools/.cux/telemetry/events.jsonl"}],
            original + [{**original[0], "path": "config.toml"}],
            original + [{**original[0], "path": "other/config.toml"}],
            [{**original[0], "size": 0}] + original[1:],
            [{**original[0], "sha256": "0" * 64}] + original[1:],
        ]
        for entries in cases:
            with self.subTest(entries=entries):
                self.manifest["files"] = entries
                self.write_manifest()
                result = self.run_builder()
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.output.exists())

    def test_rejects_source_symlink_without_modifying_target(self):
        source_file = self.source / REQUIRED[0]
        target = self.root / "target.json"
        target.write_bytes(source_file.read_bytes())
        source_file.unlink()
        source_file.symlink_to(target)
        result = self.run_builder()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.output.exists())
        self.assertTrue(source_file.is_symlink())
        self.assertEqual(target.read_bytes(), self.contents[REQUIRED[0]])

    def test_rejects_output_inside_source(self):
        result = self.run_builder(self.source / "archives")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.source / "archives").exists())


if __name__ == "__main__":
    unittest.main()
