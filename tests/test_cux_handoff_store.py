import os
import json
import subprocess
import sys
import threading
import unittest
import uuid
from unittest.mock import patch

import test_cux_artifacts_migration as migration_tests
import cux_artifacts_migration as migration
import cux_artifacts_project as project
import cux_handoff_store as store
import test_cux_handoff as handoff_tests


class HandoffStoreTests(unittest.TestCase):
    setUp = migration_tests.MigrationTests.setUp
    owner = migration_tests.MigrationTests.owner
    legacy_evidence = migration_tests.MigrationTests.legacy_evidence

    def test_direct_handoff_writers_serialize_before_reading_revision(self):
        source = self.ctx.thread_id
        self.owner("handoffs", source)
        unit = "handoffs/" + source
        evidence = {"kind": "new", "evidence_ref": "test", "revision": "new",
                    "members": {name: None for name in store.MEMBERS}}
        files = {store.HANDOFF: b"checkpoint", store.RECEIPT: b"receipt", store.INTENT: None}
        operations = (
            lambda: migration.attest_unit(self.ctx, unit, evidence),
            lambda: migration.migrate_unit(self.ctx, unit),
            lambda: migration.write_unit(self.ctx, unit, files),
            lambda: migration.finish_handoff(self.ctx, unit),
        )
        for operation in operations:
            with self.subTest(operation=operation):
                attempting = threading.Event()
                reading = threading.Event()
                errors = []
                original_lock = project._lock_descriptor

                def lock(descriptor):
                    if threading.current_thread() is not threading.main_thread():
                        attempting.set()
                    return original_lock(descriptor)

                def read_marker(*args):
                    reading.set()
                    raise migration.MigrationError("test revision reached")

                def run():
                    try:
                        operation()
                    except Exception as exc:
                        errors.append(exc)

                with patch.object(project, "_lock_descriptor", side_effect=lock), \
                        patch.object(migration, "_read_marker", side_effect=read_marker):
                    thread = threading.Thread(target=run)
                    try:
                        with migration.handoff_writers(self.ctx, "handoffs/" + str(uuid.uuid4())):
                            thread.start()
                            self.assertTrue(attempting.wait(5))
                            self.assertFalse(reading.wait(0.1))
                    finally:
                        if thread.ident is not None:
                            thread.join(5)
                    self.assertFalse(thread.is_alive())
                    self.assertTrue(reading.is_set())
                    self.assertEqual(len(errors), 1)
                    self.assertIsInstance(errors[0], migration.MigrationError)

    def _start_interrupted_handoff(self, source, files, blocked_name=store.HANDOFF):
        unit = "handoffs/" + source
        self.owner("handoffs", source)
        migration.attest_unit(self.ctx, unit, {
            "kind": "new", "evidence_ref": "test", "revision": "new",
            "members": {name: None for name in store.MEMBERS},
        })
        blocked_member = project.project_artifact_path(
            self.ctx, unit + "/" + blocked_name, create_parent=True)
        blocked_member.mkdir()
        try:
            with project.project_lock(self.ctx, unit + "/.unit"):
                marker, marker_raw = migration._read_marker(self.ctx, unit)
                with self.assertRaises(project.ProjectArtifactPathError):
                    migration._commit(self.ctx, unit, marker, files,
                                      expected_members=dict.fromkeys(files), expected_marker=marker_raw)
        finally:
            blocked_member.rmdir()
        return unit

    def _finish_handoff_in_process(self, unit):
        request = {"action": "finish_handoff", "unit": unit}
        return subprocess.run(
            [sys.executable, "-B", str(migration_tests.TOOLS / "cux_artifacts_migration.py"), "--stdin"],
            input=json.dumps(request), text=True, capture_output=True,
            cwd=self.ctx.project_root, timeout=30,
        )

    def test_prepare_and_status_from_fresh_processes(self):
        source = self.ctx.thread_id
        self.owner("handoffs", source)
        migration.attest_unit(self.ctx, "handoffs/" + source, {
            "kind": "new", "evidence_ref": "test", "revision": "new",
            "members": {name: None for name in store.MEMBERS},
        })
        (self.base / "codex" / "config.toml").write_text(
            'model = "gpt-6.3-astra"\nmodel_reasoning_effort = "xhigh"\n', encoding="utf-8")
        script = ("import json,sys; sys.path.insert(0,sys.argv[1]); "
                  "import cux_handoff; print(json.dumps(cux_handoff.handle(json.load(sys.stdin))))")
        def call(request):
            proc = subprocess.run([sys.executable, "-B", "-c", script, str(migration_tests.TOOLS)],
                                  input=json.dumps(request), text=True, capture_output=True,
                                  cwd=self.ctx.project_root, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return json.loads(proc.stdout)

        prepared = call(handoff_tests.prepare_request(source_thread_id=source, project_id=self.ctx.project_id))
        self.assertEqual(prepared["status"], "prepared")
        first = call({"action": "status", "source_thread_id": source})
        second = call({"action": "status", "source_thread_id": source})
        self.assertEqual(first["receipt"], prepared["receipt"])
        self.assertEqual(second["receipt"], first["receipt"])

    def test_complete_unit_is_compared_and_written_as_one_revision(self):
        source = str(uuid.uuid4())
        self.owner("handoffs", source)
        unit = "handoffs/" + source
        migration.attest_unit(self.ctx, unit, {
            "kind": "new", "evidence_ref": "test", "revision": "new",
            "members": {name: None for name in store.MEMBERS},
        })
        self.assertIsNone(store.read_pair(source, allow_new=True))
        first = {store.HANDOFF: b"checkpoint", store.RECEIPT: b"receipt", store.INTENT: None}
        store.write_pair(source, first, expected=None)
        self.assertEqual(store.read_pair(source), first)
        second = dict(first, **{store.RECEIPT: b"next", store.INTENT: b"completed"})
        store.write_pair(source, second, expected=first)
        self.assertEqual(store.read_pair(source), second)
        with self.assertRaises(migration.MigrationError):
            store.write_pair(source, first, expected=first)
        self.assertEqual(store.read_pair(source), second)

    def test_finish_handoff_cli_completes_only_the_started_pair(self):
        source = self.ctx.thread_id
        files = {
            store.HANDOFF: b"checkpoint",
            store.RECEIPT: b"receipt",
            store.INTENT: None,
        }
        unit = self._start_interrupted_handoff(source, files)
        started, _ = migration._read_marker(self.ctx, unit)
        self.assertEqual(started["state"], "started")
        self.assertEqual(started["target"], migration._hashes(files))
        revision = started["revision"]
        sources = started["sources"]

        project.atomic_write_project_artifact(self.ctx, unit + "/" + store.HANDOFF, files[store.HANDOFF])
        proc = self._finish_handoff_in_process(unit)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout), {
            "status": "finished", "unit": unit, "hashes": migration._hashes(files),
        })
        self.assertEqual(store.read_pair(source), files)
        completed, _ = migration._read_marker(self.ctx, unit)
        self.assertEqual(completed["state"], "complete")
        self.assertEqual(completed["hashes"], migration._hashes(files))
        self.assertNotIn("target", completed)
        self.assertEqual(completed["thread_id"], source)
        self.assertEqual(completed["revision"], revision)
        self.assertEqual(completed["sources"], sources)

    def test_finish_handoff_refusal_preserves_interrupted_revision(self):
        source = self.ctx.thread_id
        files = {
            store.HANDOFF: b"checkpoint",
            store.RECEIPT: b"receipt",
            store.INTENT: None,
        }
        unit = self._start_interrupted_handoff(source, files)
        started, before = migration._read_marker(self.ctx, unit)
        self.assertEqual(started["state"], "started")
        self.assertEqual(project.read_project_artifact(self.ctx, unit + "/" + store.RECEIPT), files[store.RECEIPT])

        proc = self._finish_handoff_in_process(unit)
        self.assertNotEqual(proc.returncode, 0)
        after_marker, after = migration._read_marker(self.ctx, unit)
        self.assertEqual(after, before)
        self.assertEqual(after_marker["state"], "started")
        with self.assertRaises(FileNotFoundError):
            project.read_project_artifact(self.ctx, unit + "/" + store.HANDOFF)
        with self.assertRaises(migration.MigrationError):
            store.read_pair(source)

    def test_finish_handoff_refuses_missing_required_pair_member(self):
        source = self.ctx.thread_id
        files = {
            store.HANDOFF: None,
            store.RECEIPT: b"receipt",
            store.INTENT: None,
        }
        unit = self._start_interrupted_handoff(source, files, blocked_name=store.RECEIPT)
        started, before = migration._read_marker(self.ctx, unit)
        self.assertEqual(started["state"], "started")
        proc = self._finish_handoff_in_process(unit)
        self.assertNotEqual(proc.returncode, 0)
        after_marker, after = migration._read_marker(self.ctx, unit)
        self.assertEqual(after, before)
        self.assertEqual(after_marker["state"], "started")

    def test_finish_handoff_refuses_different_marker_source(self):
        source = str(uuid.uuid4())
        files = {
            store.HANDOFF: b"checkpoint",
            store.RECEIPT: b"receipt",
            store.INTENT: None,
        }
        unit = self._start_interrupted_handoff(source, files)
        project.atomic_write_project_artifact(self.ctx, unit + "/" + store.HANDOFF, files[store.HANDOFF])
        started, before = migration._read_marker(self.ctx, unit)
        self.assertNotEqual(started["thread_id"], source)
        proc = self._finish_handoff_in_process(unit)
        self.assertNotEqual(proc.returncode, 0)
        after_marker, after = migration._read_marker(self.ctx, unit)
        self.assertEqual(after, before)
        self.assertEqual(after_marker["state"], "started")

    def test_incomplete_composition_is_rejected(self):
        with self.assertRaises(ValueError):
            store._composition({store.HANDOFF: b"checkpoint"})
        with self.assertRaises(ValueError):
            store._unit("AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA")

    @unittest.skipUnless(sys.platform == "linux", "native Linux legacy roots")
    def test_legacy_pair_is_read_only_and_loss_does_not_restore_it(self):
        source = str(uuid.uuid4())
        self.owner("handoffs", source)
        xdg = self.base / "xdg"
        with patch.dict(os.environ, {"XDG_DATA_HOME": str(xdg)}):
            old = xdg / "cux" / "handoffs" / source
            old.mkdir(parents=True, mode=0o700)
            for path in (xdg, xdg / "cux", old.parent, old):
                path.chmod(0o700)
            handoff, receipt = old / store.HANDOFF, old / store.RECEIPT
            handoff.write_bytes(b"old checkpoint")
            receipt.write_bytes(b"old receipt")
            handoff.chmod(0o600)
            receipt.chmod(0o600)
            migration.attest_unit(self.ctx, "handoffs/" + source, self.legacy_evidence({
                store.HANDOFF: handoff, store.RECEIPT: receipt, store.INTENT: None,
            }))
            previous = store.read_pair(source)
            target = dict(previous, **{store.RECEIPT: b"new receipt", store.INTENT: b"completed"})
            store.write_pair(source, target, expected=previous)
            self.assertEqual(store.read_pair(source), target)
            self.assertEqual(handoff.read_bytes(), b"old checkpoint")
            self.assertEqual(receipt.read_bytes(), b"old receipt")
            self.assertEqual({p.name for p in old.iterdir()}, {store.HANDOFF, store.RECEIPT})
            (self.ctx.project_root / ".cux" / "handoffs" / source / store.HANDOFF).unlink()
            with self.assertRaises((FileNotFoundError, migration.MigrationError)):
                store.read_pair(source)
