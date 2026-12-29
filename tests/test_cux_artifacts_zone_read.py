"""Exercise exact main and direct-worker zone binding reads in an isolated project."""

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

import cux_artifacts_binding as binding
import cux_artifacts_migration as migration


class ZoneBindingReadTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.root = self.base / "project"
        self.extra = self.base / "extra"
        self.root.mkdir()
        self.extra.mkdir()
        self.home = self.base / "codex"
        self.sessions = self.home / "sessions" / "2026" / "01" / "01"
        self.sessions.mkdir(parents=True)
        self.main_id = str(uuid.uuid4())
        self.agent_id = str(uuid.uuid4())
        self.project_id = str(uuid.uuid4())
        self.task_id = str(uuid.uuid4())
        self.main_transcript = self.sessions / f"rollout-test-{self.main_id}.jsonl"
        self.worker_transcript = self.sessions / f"rollout-test-{self.agent_id}.jsonl"
        self._write_main_meta()
        self._write_worker_meta()
        env = patch.dict(os.environ, {"CODEX_THREAD_ID": self.main_id, "CODEX_HOME": str(self.home)})
        env.start()
        self.addCleanup(env.stop)
        self.ctx = binding.bind({
            "thread": {"id": self.main_id, "hostId": "local", "cwd": str(self.root)},
            "project": {"projectId": self.project_id, "hostId": "local", "path": str(self.root),
                        "rootPaths": [str(self.root)], "catalog_complete": True},
            "membership": {"id": self.main_id, "projectId": self.project_id, "hostId": "local",
                           "cwd": str(self.root), "history_complete": True},
            "native_ref": "isolated-test", "connection": "not_connected", "device_id": None,
            "device_ref": None, "owners": [], "registration_operator": None,
        })
        binding.assign_owner({"object": f"tasks/{self.task_id}", "host_id": self.ctx.host_id,
                              "exclusive": True, "basis": "isolated test",
                              "evidence_ref": "isolated test"})
        self.event = {"session_id": self.main_id, "agent_id": self.agent_id,
                      "transcript_path": str(self.worker_transcript)}

    def _write_main_meta(self):
        header = {"type": "session_meta", "payload": {
            "id": self.main_id, "session_id": self.main_id, "cwd": str(self.root),
            "runtime_workspace_roots": [str(self.root), str(self.extra)]}}
        self.main_transcript.write_text(json.dumps(header) + "\n", encoding="utf-8")

    def _write_worker_meta(self, *, parent_id=None, cwd=None, roots=None):
        header = {"type": "session_meta", "payload": {
            "id": self.agent_id, "session_id": parent_id or self.main_id,
            "thread_source": "subagent", "agent_role": "worker",
            "source": {"subagent": {"thread_spawn": {
                "parent_thread_id": parent_id or self.main_id, "depth": 1, "agent_role": "worker"}}},
            "cwd": cwd or str(self.root),
            "runtime_workspace_roots": roots or [str(self.root), str(self.extra)]}}
        self.worker_transcript.write_text(json.dumps(header) + "\n", encoding="utf-8")

    def _zone_unit(self, agent_id):
        principal = agent_id.encode().hex() if agent_id else "main"
        name = self.main_id.encode().hex() + "-" + principal + ".json"
        return f"zone-bindings/{self.ctx.host_id}/{name}", name

    def _record(self, *, agent_id=None):
        return {"session_id": self.main_id, "agent_id": agent_id,
                "card": {"id": self.task_id}}

    def _attest_legacy(self, record, *, agent_id=None):
        unit, name = self._zone_unit(agent_id)
        old_root = self.home / "cux-zone-bindings"
        old_root.mkdir(parents=True, exist_ok=True)
        old_path = old_root / name
        data = record if isinstance(record, bytes) else json.dumps(record).encode("utf-8")
        old_path.write_bytes(data)
        migration.attest_unit(self.ctx, unit, {
            "kind": "legacy", "evidence_ref": "isolated-test:legacy-zone-binding",
            "revision": hashlib.sha256(data).hexdigest(),
            "members": {".": {"paths": [str(old_path)], "sha256": hashlib.sha256(data).hexdigest()}},
        })
        return old_path

    def test_worker_reads_only_its_attested_legacy_binding(self):
        self._attest_legacy(self._record(agent_id=self.agent_id), agent_id=self.agent_id)
        with patch.dict(os.environ, {"CODEX_THREAD_ID": self.agent_id}):
            ctx, files = migration.read_zone_binding(self.event)
        self.assertEqual(ctx, self.ctx)
        self.assertEqual(files, {".": json.dumps(self._record(agent_id=self.agent_id)).encode("utf-8")})

    def test_main_uses_main_hex_name_and_attested_new_returns_none(self):
        unit, _ = self._zone_unit(None)
        migration.attest_unit(self.ctx, unit, {
            "kind": "new", "evidence_ref": "isolated-test:new-zone-binding",
            "revision": "new-zone-binding", "members": {".": None},
        })
        event = {"session_id": self.main_id, "agent_id": None,
                 "transcript_path": str(self.main_transcript)}
        ctx, files = migration.read_zone_binding(event)
        self.assertEqual(ctx, self.ctx)
        self.assertIsNone(files)

    def test_missing_attestation_is_an_error(self):
        _, name = self._zone_unit(self.agent_id)
        old_root = self.home / "cux-zone-bindings"
        old_root.mkdir(parents=True, exist_ok=True)
        (old_root / name).write_bytes(json.dumps(self._record(agent_id=self.agent_id)).encode("utf-8"))
        with patch.dict(os.environ, {"CODEX_THREAD_ID": self.agent_id}):
            with self.assertRaises(migration.MigrationError):
                migration.read_zone_binding(self.event)

    def test_ambiguous_worker_session_metadata_is_an_error(self):
        self._attest_legacy(self._record(agent_id=self.agent_id), agent_id=self.agent_id)
        duplicate = self.sessions / f"second-copy-{self.agent_id}.jsonl"
        duplicate.write_bytes(self.worker_transcript.read_bytes())
        event = {"session_id": self.main_id, "agent_id": self.agent_id}
        with patch.dict(os.environ, {"CODEX_THREAD_ID": self.agent_id}):
            with self.assertRaises(migration.MigrationError):
                migration.read_zone_binding(event)

    def test_worker_parent_and_roots_must_match_trusted_main(self):
        self._attest_legacy(self._record(agent_id=self.agent_id), agent_id=self.agent_id)
        self._write_worker_meta(roots=[str(self.extra)])
        with patch.dict(os.environ, {"CODEX_THREAD_ID": self.agent_id}):
            with self.assertRaises(migration.MigrationError):
                migration.read_zone_binding(self.event)

    def test_worker_parent_id_must_match_event_main(self):
        self._attest_legacy(self._record(agent_id=self.agent_id), agent_id=self.agent_id)
        self._write_worker_meta(parent_id=str(uuid.uuid4()))
        with patch.dict(os.environ, {"CODEX_THREAD_ID": self.agent_id}):
            with self.assertRaises(migration.MigrationError):
                migration.read_zone_binding(self.event)

    def test_revoke_without_card_fails_closed_and_does_not_become_unbound(self):
        old_path = self._attest_legacy(
            {"session_id": self.main_id, "agent_id": self.agent_id, "action": "revoke"},
            agent_id=self.agent_id,
        )
        original = old_path.read_bytes()
        with patch.dict(os.environ, {"CODEX_THREAD_ID": self.agent_id}):
            with self.assertRaises(migration.MigrationError):
                migration.read_zone_binding(self.event)
        self.assertEqual(old_path.read_bytes(), original)

    def test_duplicate_record_keys_are_rejected(self):
        raw = (f'{{"session_id":"{self.main_id}","session_id":"{self.main_id}",'
               f'"agent_id":"{self.agent_id}","card":{{"id":"{self.task_id}"}}}}').encode("utf-8")
        self._attest_legacy(raw, agent_id=self.agent_id)
        with patch.dict(os.environ, {"CODEX_THREAD_ID": self.agent_id}):
            with self.assertRaises(migration.MigrationError):
                migration.read_zone_binding(self.event)

    def test_event_cannot_select_another_worker(self):
        self._attest_legacy(self._record(agent_id=self.agent_id), agent_id=self.agent_id)
        wrong = {**self.event, "agent_id": str(uuid.uuid4())}
        with patch.dict(os.environ, {"CODEX_THREAD_ID": self.agent_id}):
            with self.assertRaises(migration.MigrationError):
                migration.read_zone_binding(wrong)


if __name__ == "__main__":
    unittest.main()
