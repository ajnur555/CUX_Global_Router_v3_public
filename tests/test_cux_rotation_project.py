"""Project-bound sensor and telemetry integration; execute on DEV."""
import hashlib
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
import cux_artifacts_migration as migration
import cux_artifacts_project as project
import cux_artifacts_telemetry as telemetry
import cux_prompt_hook as hook
import cux_rotation as rotation
import cux_rotation_store as rotation_store


class ProjectSignalsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.root = self.base / "project"
        self.root.mkdir()
        home = self.base / "codex"
        sessions = home / "sessions"
        sessions.mkdir(parents=True)
        self.sid = str(uuid.uuid4())
        self.project_id = str(uuid.uuid4())
        self.transcript = sessions / ("rollout-" + self.sid + ".jsonl")
        self.transcript.write_text(json.dumps({"type": "session_meta", "payload": {
            "id": self.sid, "session_id": self.sid, "cwd": str(self.root),
            "runtime_workspace_roots": [str(self.root)]}}) + "\n", encoding="utf-8")
        env = patch.dict(os.environ, {"CODEX_THREAD_ID": self.sid, "CODEX_HOME": str(home),
                                     "XDG_DATA_HOME": str(self.base / "xdg")})
        env.start()
        self.addCleanup(env.stop)
        self.request = {"thread": {"id": self.sid, "hostId": "local", "cwd": str(self.root)},
                        "project": {"projectId": self.project_id, "hostId": "local", "path": str(self.root),
                                    "rootPaths": [str(self.root)], "catalog_complete": True},
                        "membership": {"id": self.sid, "projectId": self.project_id, "hostId": "local",
                                       "cwd": str(self.root), "history_complete": True},
                        "native_ref": "test-project-readback", "connection": "not_connected",
                        "device_id": None, "device_ref": None, "owners": [], "registration_operator": None}
        self.ctx = binding.bind(self.request)
        self.unit = f"rotation/{self.ctx.host_id}/{self.sid}"
        self.names = (self.sid + ".json", self.sid + ".sticky.json")

    def attest_new(self):
        migration.attest_unit(self.ctx, self.unit, {"kind": "new", "evidence_ref": "test:independent-history",
                              "revision": "new", "members": dict.fromkeys(self.names)})

    def inspect(self, **metrics):
        return rotation.inspect_rotation({"session": {"id": self.sid, "file": str(self.transcript), **metrics}})

    def test_new_rotation_latches_and_survives_fresh_invocation(self):
        self.attest_new()
        first = self.inspect(input_tokens=650000)
        self.assertTrue(first["rotation_required"])
        second = self.inspect(input_tokens=1)
        self.assertTrue(second["rotation_required"])
        self.assertIn("latest_step_input_tokens>=650000", second["rotation"]["reasons"])
        files = migration.read_unit(self.ctx, self.unit)
        self.assertEqual(set(files), set(self.names))
        self.assertTrue(all(isinstance(value, bytes) for value in files.values()))

    def test_missing_evidence_is_pending_and_never_creates_rotation_state(self):
        result = self.inspect(input_tokens=2)
        self.assertIsNone(result["rotation_required"])
        self.assertTrue(result["rotation_pending"])
        self.assertFalse((self.root / ".cux" / "rotation").exists())
        self.assertFalse((self.base / "xdg").exists())
        required = self.inspect(modelsteps=585)
        self.assertTrue(required["rotation_required"])
        self.assertTrue(required["rotation_pending"])

    def test_loss_of_project_state_never_restores_the_old_pair(self):
        self.attest_new()
        self.assertTrue(self.inspect(modelsteps=585)["rotation_required"])
        target = project.project_artifact_path(self.ctx, self.unit + "/" + self.names[0])
        target.unlink()
        marker_path = project.project_artifact_path(self.ctx, migration._marker(self.unit))
        marker = marker_path.read_bytes()
        sticky_path = project.project_artifact_path(self.ctx, self.unit + "/" + self.names[1])
        sticky = sticky_path.read_bytes()
        with patch.object(migration, "_legacy", side_effect=AssertionError("legacy read")), \
                patch.object(migration, "write_unit", side_effect=AssertionError("state write")):
            result = self.inspect()
        self.assertTrue(result["rotation_required"])
        self.assertTrue(result["rotation_pending"])
        self.assertIn("modelsteps>=585", result["rotation"]["reasons"])
        self.assertFalse(target.exists())
        self.assertEqual(marker_path.read_bytes(), marker)
        self.assertEqual(sticky_path.read_bytes(), sticky)

    def test_damaged_regular_uses_only_sticky_reasons_and_independent_metrics(self):
        self.attest_new()
        self.assertTrue(self.inspect(modelsteps=585)["rotation_required"])
        files = migration.read_unit(self.ctx, self.unit)
        sticky = json.loads(files[self.names[1]])
        sticky.update(steps=584, offset=123, latest_step_input_tokens=649999)
        sticky["sticky_reasons"].append("modelsteps>=450")
        changed = dict(files, **{self.names[1]: json.dumps(sticky).encode()})
        migration.write_unit(self.ctx, self.unit, changed, expected=files)
        target = project.project_artifact_path(self.ctx, self.unit + "/" + self.names[0])
        target.write_bytes(b"corrupt")
        marker_path = project.project_artifact_path(self.ctx, migration._marker(self.unit))
        marker = marker_path.read_bytes()
        record = {"type": "event_msg", "payload": {"type": "token_count", "info": {
            "last_token_usage": {"input_tokens": 21}, "total_token_usage": {
                "input_tokens": 21, "cached_input_tokens": 0, "output_tokens": 1,
                "reasoning_output_tokens": 0, "total_tokens": 22}}}}
        with self.transcript.open("a", encoding="utf-8") as out:
            out.write(json.dumps(record) + "\n")
        with patch.object(migration, "_legacy", side_effect=AssertionError("legacy read")), \
                patch.object(migration, "write_unit", side_effect=AssertionError("state write")):
            result = self.inspect()
        self.assertTrue(result["rotation_required"])
        self.assertTrue(result["rotation_pending"])
        self.assertEqual(result["rotation"]["reasons"], ["modelsteps>=585"])
        self.assertEqual(result["rotation"]["metrics"]["modelsteps"], 1)
        self.assertEqual(result["rotation"]["metrics"]["latest_step_input_tokens"], 21)
        self.assertEqual(result["rotation"]["metrics"]["session_file_bytes"], self.transcript.stat().st_size)
        self.assertEqual(target.read_bytes(), b"corrupt")
        self.assertEqual(marker_path.read_bytes(), marker)

    def test_unproven_sticky_never_asserts_rotation(self):
        self.attest_new()
        self.assertTrue(self.inspect(modelsteps=585)["rotation_required"])
        files = migration.read_unit(self.ctx, self.unit)
        regular_path = project.project_artifact_path(self.ctx, self.unit + "/" + self.names[0])
        sticky_path = project.project_artifact_path(self.ctx, self.unit + "/" + self.names[1])
        valid = json.loads(files[self.names[1]])
        variants = [
            b'{"session_id":"duplicate","session_id":"duplicate"}',
            json.dumps(dict(valid, session_id=str(uuid.uuid4()))).encode(),
            json.dumps(dict(valid, sticky_reasons=["unknown"])).encode(),
            json.dumps(dict(valid, sticky_reasons=["modelsteps>=450"])).encode(),
            json.dumps(dict(valid, sticky_reasons="modelsteps>=585")).encode(),
            json.dumps(dict(valid, sticky_rotation_required=False)).encode(),
        ]
        for raw in variants:
            with self.subTest(sticky=raw):
                changed = dict(files, **{self.names[1]: raw})
                migration.write_unit(self.ctx, self.unit, changed, expected=files)
                regular_path.unlink()
                with patch.object(migration, "_legacy", side_effect=AssertionError("legacy read")), \
                        patch.object(migration, "write_unit", side_effect=AssertionError("state write")):
                    result = self.inspect(input_tokens=2)
                self.assertIsNone(result["rotation_required"])
                self.assertTrue(result["rotation_pending"])
                self.assertFalse(regular_path.exists())
                regular_path.write_bytes(changed[self.names[0]])
                files = changed
        sticky_path.write_bytes(b"substituted")
        regular_path.unlink()
        unknown = self.inspect(input_tokens=2)
        self.assertIsNone(unknown["rotation_required"])
        self.assertTrue(unknown["rotation_pending"])
        result = self.inspect(modelsteps=585)
        self.assertTrue(result["rotation_required"])
        self.assertTrue(result["rotation_pending"])
        self.assertEqual(result["rotation"]["reasons"], ["modelsteps>=585"])
        self.assertFalse(regular_path.exists())

    def test_sticky_requires_stable_complete_bound_marker(self):
        self.attest_new()
        self.assertTrue(self.inspect(modelsteps=585)["rotation_required"])
        store = rotation_store.RotationStore(self.sid, str(self.transcript), self.sid)
        marker, raw_marker = migration._read_marker(self.ctx, self.unit)
        for changed in (dict(marker, state="started"), dict(marker, thread_id=str(uuid.uuid4())),
                        dict(marker, sources={self.names[1]: None}), dict(marker, target=marker["hashes"]),
                        dict(marker, hashes={self.names[0]: marker["hashes"][self.names[0]],
                                             self.names[1]: None})):
            with self.subTest(marker=changed):
                with patch.object(migration, "_read_marker", return_value=(changed, raw_marker)):
                    with self.assertRaises(ValueError):
                        store.read_surviving_sticky()
        read_artifact = project.read_project_artifact
        marker_name = migration._marker(self.unit)
        calls = []

        def changed_marker(ctx, name):
            value = read_artifact(ctx, name)
            if name == marker_name:
                calls.append(name)
                if len(calls) == 2:
                    return b"changed"
            return value

        with patch.object(project, "read_project_artifact", side_effect=changed_marker):
            with self.assertRaises(ValueError):
                store.read_surviving_sticky()

    def test_unavailable_runtime_binding_still_counts_usage_without_writes(self):
        record = {"type": "event_msg", "payload": {"type": "token_count", "info": {
            "last_token_usage": {"input_tokens": 650000}, "total_token_usage": {
                "input_tokens": 650000, "cached_input_tokens": 0, "output_tokens": 1,
                "reasoning_output_tokens": 0, "total_tokens": 650001}}}}
        with self.transcript.open("a", encoding="utf-8") as out:
            out.write(json.dumps(record) + "\n")
        env = dict(os.environ)
        with patch.dict(os.environ, {"CODEX_THREAD_ID": ""}):
            result = rotation.inspect_rotation({"session": {"id": self.sid, "file": str(self.transcript)}},
                                               environ=env)
        self.assertTrue(result["rotation_required"])
        self.assertTrue(result["rotation_pending"])
        self.assertFalse((self.root / ".cux" / "rotation").exists())

    @unittest.skipUnless(sys.platform == "linux", "native Linux legacy roots")
    def test_attested_legacy_pair_preserves_sticky_and_never_writes_legacy(self):
        old = self.base / "xdg" / "cux" / "rotation"
        old.mkdir(parents=True, mode=0o700)
        for directory in (old, old.parent, old.parent.parent):
            directory.chmod(0o700)
        regular = {"session_id": self.sid, "sticky_rotation_required": False, "sticky_reasons": []}
        sticky = {"session_id": self.sid, "sticky_rotation_required": True,
                  "sticky_reasons": ["modelsteps>=585"]}
        contents = [json.dumps(regular).encode(), json.dumps(sticky).encode()]
        for name, value in zip(self.names, contents):
            path = old / name
            path.write_bytes(value)
            path.chmod(0o600)
        members = {name: {"paths": [str(old / name)], "sha256": hashlib.sha256(value).hexdigest()}
                   for name, value in zip(self.names, contents)}
        migration.attest_unit(self.ctx, self.unit, {"kind": "legacy", "evidence_ref": "test:legacy-pair",
                                                   "revision": "legacy", "members": members})
        result = self.inspect()
        self.assertTrue(result["rotation_required"])
        self.assertIn("modelsteps>=585", result["rotation"]["reasons"])
        self.assertEqual([ (old / name).read_bytes() for name in self.names ], contents)
        self.assertTrue(self.inspect()["rotation_required"])

    def test_hook_stage_requires_attested_owned_unit(self):
        binding.assign_owner({"object": "handoffs/" + self.sid, "host_id": self.ctx.host_id,
                              "exclusive": True, "basis": "test owner", "evidence_ref": "test:owner"})
        migration.attest_unit(self.ctx, "handoffs/" + self.sid,
                              {"kind": "new", "evidence_ref": "test:no-handoff", "revision": "new",
                               "members": {"HANDOFF.md": None, "CREATION-RECEIPT.json": None,
                                           "DIRECTION-RECONCILIATION.json": None}})
        self.assertEqual(hook._read_stage(self.sid)["stage"], "not_recorded")
        content = b"test handoff\n"
        receipt = json.dumps({"schema_version": 2, "source_thread_id": self.sid,
                              "project_id": self.project_id, "state": "prepared",
                              "creation_attempt": 0, "creation_attempts": [],
                              "handoff_sha256": hashlib.sha256(content).hexdigest(),
                              "drain_snapshot": {"drain_status": "complete"}}).encode()
        intent = json.dumps({"state": "complete", "intent": {},
                             "handoff_sha256": hashlib.sha256(content).hexdigest(),
                             "receipt_sha256": hashlib.sha256(receipt).hexdigest()}).encode()
        files = {"HANDOFF.md": content, "CREATION-RECEIPT.json": receipt,
                 "DIRECTION-RECONCILIATION.json": intent}
        migration.write_unit(self.ctx, "handoffs/" + self.sid, files)
        self.assertEqual(hook._read_stage(self.sid)["stage"], "prepared_no_create")
        bad = dict(files, **{"DIRECTION-RECONCILIATION.json": b'{"state":"started"}'})
        migration.write_unit(self.ctx, "handoffs/" + self.sid, bad, expected=files)
        self.assertEqual(hook._read_stage(self.sid)["stage"], "unknown")

    def test_hook_stage_reports_no_receipt_when_both_objects_are_absent(self):
        self.assertEqual(hook._read_stage(self.sid), {
            "stage": "not_recorded", "stage_reason": "no_receipt", "stage_attempt": None,
        })

    def test_hook_stage_does_not_treat_unowned_unit_directory_as_new(self):
        unit_path = project.project_artifact_path(self.ctx, "handoffs/" + self.sid)
        unit_path.mkdir(parents=True)
        self.assertEqual(hook._read_stage(self.sid)["stage"], "unknown")
        (unit_path / "HANDOFF.md").write_bytes(b"partial unit")
        self.assertEqual(hook._read_stage(self.sid)["stage"], "unknown")

    def test_hook_stage_requires_marker_for_owned_empty_or_nonempty_unit(self):
        binding.assign_owner({"object": "handoffs/" + self.sid, "host_id": self.ctx.host_id,
                              "exclusive": True, "basis": "test owner", "evidence_ref": "test:owner"})
        unit_path = project.project_artifact_path(self.ctx, "handoffs/" + self.sid)
        unit_path.mkdir(parents=True)
        self.assertEqual(hook._read_stage(self.sid)["stage"], "unknown")
        (unit_path / "HANDOFF.md").write_bytes(b"partial unit")
        self.assertEqual(hook._read_stage(self.sid)["stage"], "unknown")

    def test_hook_stage_rejects_foreign_and_damaged_markers(self):
        binding.assign_owner({"object": "handoffs/" + self.sid, "host_id": self.ctx.host_id,
                              "exclusive": True, "basis": "test owner", "evidence_ref": "test:owner"})
        migration.attest_unit(self.ctx, "handoffs/" + self.sid,
                              {"kind": "new", "evidence_ref": "test:no-handoff", "revision": "new",
                               "members": {"HANDOFF.md": None, "CREATION-RECEIPT.json": None,
                                           "DIRECTION-RECONCILIATION.json": None}})
        marker_path = project.project_artifact_path(self.ctx, migration._marker("handoffs/" + self.sid))
        marker, _ = migration._read_marker(self.ctx, "handoffs/" + self.sid)
        marker["host_id"] = "foreign-host"
        foreign = {"body": marker, "sha256": migration._digest(migration._json(marker))}
        marker_path.write_bytes(migration._json(foreign))
        self.assertEqual(hook._read_stage(self.sid)["stage"], "unknown")
        marker_path.write_bytes(b"{")
        self.assertEqual(hook._read_stage(self.sid)["stage"], "unknown")

    def test_telemetry_is_scoped_and_fails_open_when_binding_is_missing(self):
        telemetry.emit({"tool": "cux_prompt_hook", "stage": "status"})
        self.assertTrue(telemetry.event_path().is_relative_to(self.root / ".cux" / "telemetry"))
        before = telemetry.event_path().read_bytes()
        with patch.dict(os.environ, {"CODEX_THREAD_ID": str(uuid.uuid4())}):
            self.assertEqual(telemetry.wrap("cux_prompt_hook", lambda: 23)(), 23)
        self.assertEqual(telemetry.event_path().read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
