"""Exercise unit storage with a real binding in an isolated test project."""

import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

TOOLS = Path(__file__).resolve().parents[1] / "cux-v3" / "tools"
sys.path.insert(0, str(TOOLS))

import cux_artifacts_migration as migration
import cux_artifacts_project as project
import cux_artifacts_binding as binding


class MigrationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        self.base = base
        root = base / "project"
        root.mkdir()
        home = base / "codex"
        sessions = home / "sessions" / "2026" / "01" / "01"
        sessions.mkdir(parents=True)
        sid = str(uuid.uuid4())
        pid = str(uuid.uuid4())
        transcript = sessions / ("rollout-test-" + sid + ".jsonl")
        transcript.write_text(json.dumps({"type": "session_meta", "payload": {
            "id": sid, "session_id": sid, "cwd": str(root), "runtime_workspace_roots": [str(root)]}}) + "\n", encoding="utf-8")
        env = patch.dict(os.environ, {"CODEX_THREAD_ID": sid, "CODEX_HOME": str(home)})
        env.start()
        self.addCleanup(env.stop)
        self.ctx = binding.bind({
            "thread": {"id": sid, "hostId": "local", "cwd": str(root)},
            "project": {"projectId": pid, "hostId": "local", "path": str(root),
                        "rootPaths": [str(root)], "catalog_complete": True},
            "membership": {"id": sid, "projectId": pid, "hostId": "local", "cwd": str(root),
                           "history_complete": True},
            "native_ref": "isolated-test", "connection": "not_connected", "device_id": None,
            "device_ref": None, "owners": [], "registration_operator": None,
        })
        self.unit = f"rotation/{self.ctx.host_id}/{uuid.uuid4()}/state.json"

    def legacy_evidence(self, paths):
        return {"kind": "legacy", "evidence_ref": "isolated-test-generated-id",
                "revision": "isolated-legacy", "members": {
                    name: None if path is None else {
                        "paths": [str(path)], "sha256": hashlib.sha256(path.read_bytes()).hexdigest()
                    } for name, path in paths.items()}}

    def owner(self, kind, object_id):
        binding.assign_owner({"object": f"{kind}/{object_id}", "host_id": self.ctx.host_id,
                              "exclusive": True, "basis": "isolated test",
                              "evidence_ref": "isolated test"})

    @unittest.skipUnless(sys.platform == "linux", "native Linux legacy roots")
    def test_linux_stage_migration_uses_one_task_owner_and_never_revives_legacy(self):
        task, stage = str(uuid.uuid4()), "stage"
        self.owner("tasks", task)
        self.unit = f"tasks/{task}/{stage}"
        xdg = self.base / "xdg"
        env = patch.dict(os.environ, {"XDG_DATA_HOME": str(xdg)})
        env.start()
        self.addCleanup(env.stop)
        old = xdg / "cux" / "tasks" / task / stage
        old.mkdir(parents=True, mode=0o700)
        for path in (xdg, xdg / "cux", xdg / "cux" / "tasks", old.parent, old):
            path.chmod(0o700)
        packet = old / "packet.json"
        packet.write_bytes(b"packet")
        packet.chmod(0o600)
        migration.attest_unit(self.ctx, self.unit, self.legacy_evidence({"packet.json": packet, "ledger.json": None}))
        original = {"packet.json": b"packet", "ledger.json": None}
        self.assertEqual(migration.read_unit(self.ctx, self.unit), original)
        self.assertEqual(migration.migrate_unit(self.ctx, self.unit), original)
        updated = {"packet.json": b"packet", "ledger.json": b"ledger"}
        migration.write_unit(self.ctx, self.unit, updated, expected=original)
        self.assertEqual(packet.read_bytes(), b"packet")
        self.assertFalse((old / "ledger.json").exists())
        project.project_artifact_path(self.ctx, self.unit + "/ledger.json").unlink()
        with self.assertRaises((FileNotFoundError, migration.MigrationError)):
            migration.read_unit(self.ctx, self.unit, allow_new=True)

    @unittest.skipUnless(sys.platform == "linux", "native Linux legacy roots")
    def test_local_project_binding_identity_survives_legacy_unit_migration(self):
        root = self.base / "local-project"
        root.mkdir()
        home = self.base / "local-codex"
        sessions = home / "sessions" / "2026" / "01" / "01"
        sessions.mkdir(parents=True)
        sid = str(uuid.uuid4())
        project_id = "local-" + "a" * 32
        transcript = sessions / ("rollout-test-" + sid + ".jsonl")
        transcript.write_text(json.dumps({"type": "session_meta", "payload": {
            "id": sid, "session_id": sid, "cwd": str(root), "runtime_workspace_roots": [str(root)]}})
            + "\n", encoding="utf-8")
        xdg = self.base / "local-xdg"
        env = patch.dict(os.environ, {"CODEX_THREAD_ID": sid, "CODEX_HOME": str(home), "XDG_DATA_HOME": str(xdg)})
        env.start()
        self.addCleanup(env.stop)
        ctx = binding.bind({
            "thread": {"id": sid, "hostId": "local", "cwd": str(root)},
            "project": {"projectId": project_id, "hostId": "local", "path": str(root),
                        "rootPaths": [str(root)], "catalog_complete": True},
            "membership": {"id": sid, "projectId": project_id, "hostId": "local",
                           "cwd": str(root), "history_complete": True},
            "native_ref": "isolated-test", "connection": "not_connected", "device_id": None,
            "device_ref": None, "owners": [], "registration_operator": None,
        })
        task = str(uuid.uuid4())
        unit = f"tasks/{task}/stage"
        self.unit = unit
        binding.assign_owner({"object": f"tasks/{task}", "host_id": ctx.host_id,
                              "exclusive": True, "basis": "isolated test",
                              "evidence_ref": "isolated test"})
        old = xdg / "cux" / "tasks" / task / "stage"
        old.mkdir(parents=True, mode=0o700)
        for path in (xdg, xdg / "cux", xdg / "cux" / "tasks", old.parent, old):
            path.chmod(0o700)
        packet = old / "packet.json"
        packet.write_bytes(b"packet")
        packet.chmod(0o600)
        evidence = self.legacy_evidence({"packet.json": packet})

        migration.attest_unit(ctx, unit, evidence)
        marker_path = project.project_artifact_path(ctx, migration._marker(unit))
        marker_before_repeat = marker_path.read_bytes()
        migration.attest_unit(ctx, unit, evidence)
        self.assertEqual(marker_path.read_bytes(), marker_before_repeat)
        self.assertEqual(json.loads(marker_before_repeat)["body"]["project_id"], project_id)
        expected = {"packet.json": b"packet"}
        self.assertEqual(migration.read_unit(ctx, unit), expected)
        self.assertEqual(migration.migrate_unit(ctx, unit), expected)
        self.assertEqual(migration.read_unit(ctx, unit), expected)
        self.assertEqual(binding.resolve_project_context(session_id=sid, transcript_path=str(transcript)), ctx)
        self.assertEqual(ctx.project_id, project_id)

    @unittest.skipUnless(sys.platform == "linux", "native Linux legacy roots")
    def test_linux_handoff_and_rotation_read_exact_files(self):
        xdg = self.base / "xdg"
        env = patch.dict(os.environ, {"XDG_DATA_HOME": str(xdg)})
        env.start()
        self.addCleanup(env.stop)
        object_id = str(uuid.uuid4())
        self.owner("handoffs", object_id)
        for kind in ("handoffs", "rotation"):
            folder = xdg / "cux" / kind
            folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            for path in (xdg, xdg / "cux", folder):
                path.chmod(0o700)
        handoff = xdg / "cux" / "handoffs" / object_id
        handoff.mkdir(mode=0o700)
        old = handoff / "HANDOFF.md"
        old.write_bytes(b"handoff")
        old.chmod(0o600)
        unit = f"handoffs/{object_id}"
        migration.attest_unit(self.ctx, unit, self.legacy_evidence({"HANDOFF.md": old}))
        self.assertEqual(migration.migrate_unit(self.ctx, unit), {"HANDOFF.md": b"handoff"})
        name = str(uuid.uuid4()) + ".json"
        old = xdg / "cux" / "rotation" / name
        old.write_bytes(b"rotation")
        old.chmod(0o600)
        unit = f"rotation/{self.ctx.host_id}/{name}"
        migration.attest_unit(self.ctx, unit, self.legacy_evidence({".": old}))
        self.assertEqual(migration.migrate_unit(self.ctx, unit), {".": b"rotation"})

    def test_zone_binding_exact_file_and_credential_roots_are_not_migrated(self):
        old = Path(os.environ["CODEX_HOME"]) / "cux-zone-bindings" / "6162-main.json"
        old.parent.mkdir()
        old.write_bytes(b"binding")
        unit = f"zone-bindings/{self.ctx.host_id}/{old.name}"
        migration.attest_unit(self.ctx, unit, self.legacy_evidence({".": old}))
        self.assertEqual(migration.read_unit(self.ctx, unit), {".": b"binding"})
        self.assertEqual(migration.migrate_unit(self.ctx, unit), {".": b"binding"})
        self.assertEqual(old.read_bytes(), b"binding")
        with self.assertRaises(migration.MigrationError):
            migration.attest_unit(self.ctx, f"credentials/{self.ctx.host_id}/key", self.legacy_evidence({".": old}))

        foreign = old.parent / "foreign.json"
        foreign.write_bytes(b"not a binding")
        with self.assertRaises(migration.MigrationError):
            migration.attest_unit(self.ctx, f"zone-bindings/{self.ctx.host_id}/foreign.json",
                                  self.legacy_evidence({".": foreign}))

    @unittest.skipUnless(sys.platform == "linux", "native Linux legacy roots")
    def test_missing_legacy_root_is_not_created(self):
        xdg = self.base / "absent-xdg"
        env = patch.dict(os.environ, {"XDG_DATA_HOME": str(xdg)})
        env.start()
        self.addCleanup(env.stop)
        name = str(uuid.uuid4()) + ".json"
        unit = f"rotation/{self.ctx.host_id}/{name}"
        source = xdg / "cux" / "rotation" / name
        evidence = {"kind": "legacy", "evidence_ref": "isolated test", "revision": "absent",
                    "members": {".": {"paths": [str(source)], "sha256": "0" * 64}}}
        with self.assertRaises(FileNotFoundError):
            migration.attest_unit(self.ctx, unit, evidence)
        self.assertFalse(xdg.exists())

    def attest_new(self):
        migration.attest_unit(self.ctx, self.unit, {
            "kind": "new", "evidence_ref": "isolated-test-generated-id",
            "revision": "new-isolated-unit", "members": {".": None},
        })

    def test_new_single_file_and_compare_and_swap(self):
        self.attest_new()
        self.assertIsNone(migration.read_unit(self.ctx, self.unit, allow_new=True))
        migration.write_unit(self.ctx, self.unit, {".": b"one"})
        old = migration.read_unit(self.ctx, self.unit)
        migration.write_unit(self.ctx, self.unit, {".": b"two"}, expected=old)
        with self.assertRaises(migration.MigrationError):
            migration.write_unit(self.ctx, self.unit, {".": b"three"}, expected=old)
        self.assertEqual(migration.read_unit(self.ctx, self.unit), {".": b"two"})

    def test_loss_of_file_does_not_read_old_or_create_a_new_unit(self):
        self.attest_new()
        migration.write_unit(self.ctx, self.unit, {".": b"one"})
        project.project_artifact_path(self.ctx, self.unit).unlink()
        with self.assertRaises((FileNotFoundError, migration.MigrationError)):
            migration.read_unit(self.ctx, self.unit, allow_new=True)
        with self.assertRaises((FileNotFoundError, migration.MigrationError)):
            migration.write_unit(self.ctx, self.unit, {".": b"another"})

    def test_complete_composition_and_declared_optional_member(self):
        self.unit = f"rotation/{self.ctx.host_id}/{self.ctx.thread_id}"
        migration.attest_unit(self.ctx, self.unit, {
            "kind": "new", "evidence_ref": "isolated-test-generated-id",
            "revision": "new-isolated-unit", "members": {"packet.json": None, "ledger.json": None},
        })
        initial = {"packet.json": b"packet", "ledger.json": None}
        migration.write_unit(self.ctx, self.unit, initial)
        self.assertEqual(migration.read_unit(self.ctx, self.unit), initial)
        next_revision = {"packet.json": b"packet", "ledger.json": b"entry"}
        migration.write_unit(self.ctx, self.unit, next_revision, expected=initial)
        self.assertEqual(migration.read_unit(self.ctx, self.unit), next_revision)
        with self.assertRaises(migration.MigrationError):
            migration.write_unit(self.ctx, self.unit, initial, expected=next_revision)

    def test_update_preserves_foreign_edit_to_unchanged_member_and_stays_interrupted(self):
        self.unit = f"rotation/{self.ctx.host_id}/{self.ctx.thread_id}"
        migration.attest_unit(self.ctx, self.unit, {
            "kind": "new", "evidence_ref": "isolated-test-generated-id",
            "revision": "new-isolated-unit",
            "members": {"a-proof.json": None, "z-ledger.json": None},
        })
        prior = {"a-proof.json": b"proof-v1", "z-ledger.json": b"ledger-v1"}
        migration.write_unit(self.ctx, self.unit, prior)
        proof_path = project.project_artifact_path(self.ctx, self.unit + "/a-proof.json")
        ledger_path = project.project_artifact_path(self.ctx, self.unit + "/z-ledger.json")
        marker_path = migration._marker(self.unit)
        original_atomic_write = project.atomic_write_project_artifact
        foreign_edit = {"made": False}

        def edit_proof_before_commit(ctx, relative, content, **kwargs):
            if relative == marker_path and not foreign_edit["made"]:
                proof_path.write_bytes(b"foreign-proof-edit")
                foreign_edit["made"] = True
            return original_atomic_write(ctx, relative, content, **kwargs)

        updated = {"a-proof.json": b"proof-v1", "z-ledger.json": b"ledger-v2"}
        with patch.object(
            project, "atomic_write_project_artifact", side_effect=edit_proof_before_commit
        ):
            with self.assertRaises(migration.MigrationError):
                migration.write_unit(self.ctx, self.unit, updated, expected=prior)

        self.assertTrue(foreign_edit["made"])
        self.assertEqual(proof_path.read_bytes(), b"foreign-proof-edit")
        self.assertEqual(ledger_path.read_bytes(), b"ledger-v2")
        marker, _ = migration._read_marker(self.ctx, self.unit)
        self.assertEqual(marker["state"], "started")
        with self.assertRaises(migration.MigrationError):
            migration.write_unit(self.ctx, self.unit, updated, expected=prior)

    def test_missing_marker_is_not_an_authorized_new_unit(self):
        self.attest_new()
        migration.write_unit(self.ctx, self.unit, {".": b"one"})
        project.project_artifact_path(self.ctx, migration._marker(self.unit)).unlink()
        with self.assertRaises(FileNotFoundError):
            migration.read_unit(self.ctx, self.unit, allow_new=True)


if __name__ == "__main__":
    unittest.main()
