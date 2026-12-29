"""Exercise receipt-only reads against real project and legacy filesystems."""

import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import uuid

TOOLS = Path(__file__).resolve().parents[1] / "cux-v3" / "tools"
sys.path.insert(0, str(TOOLS))

import cux_artifacts_binding as binding
import cux_artifacts_migration as migration
import cux_artifacts_project as project


HANDOFF_MEMBERS = (
    "HANDOFF.md",
    "CREATION-RECEIPT.json",
    "DIRECTION-RECONCILIATION.json",
)


class HandoffReceiptTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        root = self.base / "project"
        root.mkdir()
        self.root = root
        home = self.base / "codex"
        self.home = home
        sessions = home / "sessions" / "2026" / "01" / "01"
        sessions.mkdir(parents=True)
        self.thread_id = str(uuid.uuid4())
        project_id = str(uuid.uuid4())
        transcript = sessions / ("rollout-test-" + self.thread_id + ".jsonl")
        transcript.write_text(json.dumps({"type": "session_meta", "payload": {
            "id": self.thread_id, "session_id": self.thread_id, "cwd": str(root),
            "runtime_workspace_roots": [str(root)]}}) + "\n", encoding="utf-8")

        previous = {key: os.environ.get(key) for key in ("CODEX_THREAD_ID", "CODEX_HOME", "XDG_DATA_HOME")}

        def restore_environment():
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

        self.addCleanup(restore_environment)
        self.xdg = self.base / "xdg"
        os.environ["CODEX_THREAD_ID"] = self.thread_id
        os.environ["CODEX_HOME"] = str(home)
        os.environ["XDG_DATA_HOME"] = str(self.xdg)
        self.ctx = binding.bind({
            "thread": {"id": self.thread_id, "hostId": "local", "cwd": str(root)},
            "project": {"projectId": project_id, "hostId": "local", "path": str(root),
                        "rootPaths": [str(root)], "catalog_complete": True},
            "membership": {"id": self.thread_id, "projectId": project_id, "hostId": "local",
                           "cwd": str(root), "history_complete": True},
            "native_ref": "isolated-test", "connection": "not_connected", "device_id": None,
            "device_ref": None, "owners": [], "registration_operator": None,
        })

    def prepare_legacy_handoff(self):
        object_id = self.thread_id
        self.unit = f"handoffs/{object_id}"
        binding.assign_owner({"object": self.unit, "host_id": self.ctx.host_id,
                              "exclusive": True, "basis": "isolated test",
                              "evidence_ref": "isolated test"})
        self.old = self.xdg / "cux" / "handoffs" / object_id
        self.old.mkdir(parents=True, mode=0o700)
        for path in (self.xdg, self.xdg / "cux", self.xdg / "cux" / "handoffs", self.old):
            path.chmod(0o700)

        self.contents = {
            "HANDOFF.md": b"private handoff body",
            "CREATION-RECEIPT.json": b'{"status":"created"}\n',
        }
        self.legacy_paths = {}
        for name, data in self.contents.items():
            path = self.old / name
            path.write_bytes(data)
            path.chmod(0o600)
            self.legacy_paths[name] = path

        evidence = {"kind": "legacy", "evidence_ref": "isolated-test-generated-id",
                    "revision": "isolated-legacy-handoff", "members": {
                        name: (None if name == "DIRECTION-RECONCILIATION.json" else {
                            "paths": [str(self.legacy_paths[name])],
                            "sha256": hashlib.sha256(self.contents[name]).hexdigest()})
                        for name in HANDOFF_MEMBERS}}
        migration.attest_unit(self.ctx, self.unit, evidence)

    def bind_successor(self):
        successor_id = str(uuid.uuid4())
        sessions = self.home / "sessions" / "2026" / "01" / "01"
        transcript = sessions / ("rollout-test-" + successor_id + ".jsonl")
        transcript.write_text(json.dumps({"type": "session_meta", "payload": {
            "id": successor_id, "session_id": successor_id, "cwd": str(self.root),
            "runtime_workspace_roots": [str(self.root)]}}) + "\n", encoding="utf-8")
        os.environ["CODEX_THREAD_ID"] = successor_id
        return binding.bind({
            "thread": {"id": successor_id, "hostId": self.ctx.host_id, "cwd": str(self.root)},
            "project": {"projectId": self.ctx.project_id, "hostId": self.ctx.host_id,
                        "path": str(self.root), "rootPaths": [str(self.root)],
                        "catalog_complete": True},
            "membership": {"id": successor_id, "projectId": self.ctx.project_id,
                           "hostId": self.ctx.host_id, "cwd": str(self.root),
                           "history_complete": True},
            "native_ref": "isolated-successor-test", "connection": "not_connected",
            "device_id": None, "device_ref": None, "owners": [],
            "registration_operator": None,
        })

    def test_authorized_legacy_reads_only_creation_receipt(self):
        if not (sys.platform == "linux" and hasattr(os, "geteuid") and os.geteuid() != 0):
            self.skipTest("requires unprivileged Linux file permissions")
        self.prepare_legacy_handoff()
        self.legacy_paths["HANDOFF.md"].chmod(0)
        successor = self.bind_successor()
        binding.assign_owner({"object": self.unit, "host_id": successor.host_id,
                              "exclusive": True, "basis": "isolated successor test",
                              "evidence_ref": "isolated successor test"})

        receipt = migration.read_handoff_receipt(successor, self.unit)

        self.assertEqual(receipt, self.contents["CREATION-RECEIPT.json"])

    @unittest.skipUnless(sys.platform == "linux", "native Linux legacy roots")
    def test_complete_b_receipt_and_lost_member_refusal(self):
        self.prepare_legacy_handoff()
        expected = self.contents["CREATION-RECEIPT.json"]
        self.assertEqual(migration.read_handoff_receipt(self.ctx, self.unit), expected)
        migration.migrate_unit(self.ctx, self.unit)
        successor = self.bind_successor()
        binding.assign_owner({"object": self.unit, "host_id": successor.host_id,
                              "exclusive": True, "basis": "isolated successor test",
                              "evidence_ref": "isolated successor test"})
        self.assertEqual(migration.read_handoff_receipt(successor, self.unit), expected)

        missing = project.project_artifact_path(successor, self.unit + "/HANDOFF.md")
        missing.unlink()
        with self.assertRaises(migration.MigrationError):
            migration.read_handoff_receipt(successor, self.unit)

    @unittest.skipUnless(sys.platform == "linux", "native Linux legacy roots")
    def test_started_transition_is_refused(self):
        self.prepare_legacy_handoff()
        marker, _ = migration._read_marker(self.ctx, self.unit)
        marker["state"] = "started"
        marker["target"] = {
            name: (None if name not in self.contents else
                   hashlib.sha256(self.contents[name]).hexdigest()) for name in HANDOFF_MEMBERS
        }
        migration._put_marker(self.ctx, self.unit, marker)

        with self.assertRaisesRegex(migration.MigrationError, "handoff transition is not an authorized legacy or complete unit"):
            migration.read_handoff_receipt(self.ctx, self.unit)

    def test_foreign_marker_source_is_refused(self):
        unit = f"handoffs/{self.thread_id}"
        binding.assign_owner({"object": unit, "host_id": self.ctx.host_id,
                              "exclusive": True, "basis": "isolated test",
                              "evidence_ref": "isolated test"})
        migration.attest_unit(self.ctx, unit, {
            "kind": "new", "evidence_ref": "isolated-test-generated-id",
            "revision": "new-complete-handoff", "members": {
                name: None for name in HANDOFF_MEMBERS},
        })
        files = {
            "HANDOFF.md": b"new handoff body",
            "CREATION-RECEIPT.json": b'{"status":"created-by-successor"}\n',
            "DIRECTION-RECONCILIATION.json": None,
        }
        migration.write_unit(self.ctx, unit, files)
        self.assertEqual(migration.read_handoff_receipt(self.ctx, unit),
                         files["CREATION-RECEIPT.json"])

        marker, _ = migration._read_marker(self.ctx, unit)
        marker["thread_id"] = str(uuid.uuid4())
        migration._put_marker(self.ctx, unit, marker)

        with self.assertRaisesRegex(migration.MigrationError, "handoff marker source identity differs from its unit"):
            migration.read_handoff_receipt(self.ctx, unit)

    def test_unverified_new_unit_and_noncanonical_uuid_are_refused(self):
        object_id = self.thread_id
        unit = f"handoffs/{object_id}"
        binding.assign_owner({"object": unit, "host_id": self.ctx.host_id,
                              "exclusive": True, "basis": "isolated test",
                              "evidence_ref": "isolated test"})
        migration.attest_unit(self.ctx, unit, {
            "kind": "new", "evidence_ref": "isolated-test-generated-id",
            "revision": "unverified-new-handoff", "members": {
                name: None for name in HANDOFF_MEMBERS},
        })

        with self.assertRaisesRegex(migration.MigrationError, "handoff transition is not an authorized legacy or complete unit"):
            migration.read_handoff_receipt(self.ctx, unit)
        with self.assertRaises(migration.MigrationError):
            migration.read_handoff_receipt(self.ctx, f"handoffs/{object_id.upper()}")

    def test_complete_new_handoff_is_read_by_successor_with_absent_intent(self):
        object_id = self.thread_id
        unit = f"handoffs/{object_id}"
        binding.assign_owner({"object": unit, "host_id": self.ctx.host_id,
                              "exclusive": True, "basis": "isolated test",
                              "evidence_ref": "isolated test"})
        migration.attest_unit(self.ctx, unit, {
            "kind": "new", "evidence_ref": "isolated-test-generated-id",
            "revision": "new-complete-handoff", "members": {
                name: None for name in HANDOFF_MEMBERS},
        })
        files = {
            "HANDOFF.md": b"new handoff body",
            "CREATION-RECEIPT.json": b'{"status":"created-by-successor"}\n',
            "DIRECTION-RECONCILIATION.json": None,
        }
        migration.write_unit(self.ctx, unit, files)
        successor = self.bind_successor()
        binding.assign_owner({"object": unit, "host_id": successor.host_id,
                              "exclusive": True, "basis": "isolated successor test",
                              "evidence_ref": "isolated successor test"})

        self.assertNotEqual(successor.thread_id, self.ctx.thread_id)
        self.assertEqual(
            migration.read_handoff_receipt(successor, unit),
            files["CREATION-RECEIPT.json"],
        )


if __name__ == "__main__":
    unittest.main()
