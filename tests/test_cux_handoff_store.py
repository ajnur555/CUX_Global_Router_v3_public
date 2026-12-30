import os
import json
import hashlib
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
        source = self.ctx.thread_id
        self.owner("handoffs", source)
        unit = "handoffs/" + source
        migration.attest_unit(self.ctx, unit, {
            "kind": "new", "evidence_ref": "test", "revision": "new",
            "members": {name: None for name in store.MEMBERS},
        })
        self.assertIsNone(store.read_pair(source, allow_new=True))
        first = {store.HANDOFF: b"checkpoint", store.RECEIPT: b"receipt", store.INTENT: None}
        store.write_pair(source, first, expected=None)
        original_read = project.read_project_artifact
        def no_checkpoint(ctx, name, *args, **kwargs):
            self.assertNotEqual(name, unit + "/" + store.HANDOFF)
            return original_read(ctx, name, *args, **kwargs)
        with patch.object(project, "read_project_artifact", side_effect=no_checkpoint):
            self.assertEqual(migration.read_handoff_receipt(self.ctx, unit), b"receipt")
        self.assertEqual(store.read_pair(source), first)
        with self.assertRaises(migration.MigrationError):
            migration.write_unit(self.ctx, unit, dict(first, **{"history.txt": b"extra"}), expected=first)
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
            store.HANDOFF: b"checkpoint",
            store.RECEIPT: b"receipt",
            store.INTENT: None,
        }
        unit = self._start_interrupted_handoff(source, files, blocked_name=store.RECEIPT)
        marker, raw = migration._read_marker(self.ctx, unit)
        marker["target"][store.HANDOFF] = None
        migration._put_marker(self.ctx, unit, marker, expected_previous=raw)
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
        source = self.ctx.thread_id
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

    @unittest.skipUnless(sys.platform == "linux", "native Linux legacy roots")
    def test_legacy_omitted_intent_and_history_survive_pair_cas(self):
        source = self.ctx.thread_id
        self.owner("handoffs", source)
        xdg = self.base / "xdg"
        with patch.dict(os.environ, {"XDG_DATA_HOME": str(xdg)}):
            old = xdg / "cux" / "handoffs" / source
            old.mkdir(parents=True, mode=0o700)
            for path in (xdg, xdg / "cux", old.parent, old):
                path.chmod(0o700)
            checkpoint = old / store.HANDOFF
            receipt = old / store.RECEIPT
            history = old / "prior-report.txt"
            checkpoint.write_bytes(b"old checkpoint")
            receipt.write_bytes(b"old receipt")
            history.write_bytes(b"prior report")
            for path in (checkpoint, receipt, history):
                path.chmod(0o600)
            unit = "handoffs/" + source
            migration.attest_unit(self.ctx, unit, self.legacy_evidence({
                store.HANDOFF: checkpoint, store.RECEIPT: receipt, "prior-report.txt": history,
            }))
            marker_before, marker_raw = migration._read_marker(self.ctx, unit)
            (old / store.INTENT).write_bytes(b"unexpected")
            with self.assertRaises(migration.MigrationError):
                store.read_pair(source)
            (old / store.INTENT).unlink()
            prior = {store.HANDOFF: b"old checkpoint", store.RECEIPT: b"old receipt", store.INTENT: None}
            self.assertEqual(store.read_pair(source), prior)
            self.assertEqual(project.read_project_artifact(self.ctx, migration._marker(unit)), marker_raw)
            self.assertNotIn(store.INTENT, marker_before["sources"])

            migration.migrate_unit(self.ctx, unit)
            marker, marker_raw = migration._read_marker(self.ctx, unit)
            marker["hashes"].pop(store.INTENT)
            migration._put_marker(self.ctx, unit, marker, expected_previous=marker_raw)
            next_pair = {store.HANDOFF: b"new checkpoint", store.RECEIPT: b"new receipt",
                         store.INTENT: b"direction"}
            store.write_pair(source, next_pair, expected=prior)
            self.assertEqual(store.read_pair(source), next_pair)
            self.assertEqual(project.read_project_artifact(self.ctx, unit + "/prior-report.txt"), b"prior report")
            self.assertEqual(migration.read_unit(self.ctx, unit)["prior-report.txt"], b"prior report")

    @unittest.skipUnless(sys.platform == "linux", "native Linux legacy roots")
    def test_successor_receipt_and_full_legacy_revision(self):
        source, successor, release_id = self.ctx.thread_id, str(uuid.uuid4()), str(uuid.uuid4())
        self.owner("handoffs", source)
        xdg = self.base / "xdg"
        with patch.dict(os.environ, {"XDG_DATA_HOME": str(xdg)}):
            old = xdg / "cux" / "handoffs" / source
            old.mkdir(parents=True, mode=0o700)
            for path in (xdg, xdg / "cux", old.parent, old):
                path.chmod(0o700)
            digest = hashlib.sha256(b"checkpoint").hexdigest()
            release = {"release_id": release_id, "source_thread_id": source,
                       "successor_thread_id": successor, "project_id": self.ctx.project_id,
                       "checkpoint_sha256": digest, "source_may_continue_work": False,
                       "clean_checkpoint": True, "cleanup_confirmed": True,
                       "active_subagents": 0, "pending_operations": []}
            acceptance = {"successor_thread_id": successor, "project_id": self.ctx.project_id,
                          "release_id": release_id, "handoff_sha256": digest,
                          "handoff_hash_validated": True}
            receipt = {"schema_version": 2, "state": "created", "source_thread_id": source,
                       "successor_thread_id": successor, "project_id": self.ctx.project_id,
                       "handoff_sha256": digest, "ownership_release": release,
                       "successor_acceptance": acceptance}
            paths = {}
            for name, data in ((store.HANDOFF, b"checkpoint"),
                               (store.RECEIPT, json.dumps(receipt).encode()),
                               ("history.txt", b"history")):
                path = old / name
                path.write_bytes(data)
                path.chmod(0o600)
                paths[name] = path
            unit = "handoffs/" + source
            migration.attest_unit(self.ctx, unit, self.legacy_evidence(paths))
            marker, raw = migration._read_marker(self.ctx, unit)
            marker["thread_id"] = successor
            migration._put_marker(self.ctx, unit, marker, expected_previous=raw)

            original_read = project.read_project_artifact
            def no_checkpoint(ctx, name, *args, **kwargs):
                self.assertNotEqual(name, unit + "/" + store.HANDOFF)
                return original_read(ctx, name, *args, **kwargs)
            original_exact = migration._read_exact
            def no_legacy_checkpoint(path, *args, **kwargs):
                self.assertNotEqual(path.name, store.HANDOFF)
                return original_exact(path, *args, **kwargs)
            with patch.object(project, "read_project_artifact", side_effect=no_checkpoint), \
                    patch.object(migration, "_read_exact", side_effect=no_legacy_checkpoint):
                self.assertEqual(json.loads(migration.read_handoff_receipt(self.ctx, unit)), receipt)
            changed = dict(receipt, ownership_release=None)
            encoded = json.dumps(changed).encode()
            paths[store.RECEIPT].write_bytes(encoded)
            marker, raw = migration._read_marker(self.ctx, unit)
            marker["sources"][store.RECEIPT]["sha256"] = hashlib.sha256(encoded).hexdigest()
            migration._put_marker(self.ctx, unit, marker, expected_previous=raw)
            with self.assertRaises(migration.MigrationError):
                migration.read_handoff_receipt(self.ctx, unit)
            paths[store.RECEIPT].write_bytes(json.dumps(receipt).encode())
            marker, raw = migration._read_marker(self.ctx, unit)
            marker["sources"][store.RECEIPT]["sha256"] = hashlib.sha256(json.dumps(receipt).encode()).hexdigest()
            migration._put_marker(self.ctx, unit, marker, expected_previous=raw)
            self.assertEqual(migration.read_unit(self.ctx, unit)["history.txt"], b"history")

            # Migrate under the source marker, then check the installed revision independently.
            marker, raw = migration._read_marker(self.ctx, unit)
            marker["thread_id"] = source
            migration._put_marker(self.ctx, unit, marker, expected_previous=raw)
            migration.migrate_unit(self.ctx, unit)
            marker, raw = migration._read_marker(self.ctx, unit)
            marker["thread_id"] = successor
            migration._put_marker(self.ctx, unit, marker, expected_previous=raw)
            with patch.object(project, "read_project_artifact", side_effect=no_checkpoint):
                self.assertEqual(json.loads(migration.read_handoff_receipt(self.ctx, unit)), receipt)
            self.assertEqual(migration.read_unit(self.ctx, unit)["history.txt"], b"history")
            for field, value in (("successor_thread_id", str(uuid.uuid4())),
                                 ("handoff_hash_validated", False), ("release_id", str(uuid.uuid4())),
                                 ("handoff_sha256", "0" * 64)):
                changed = dict(receipt, successor_acceptance=dict(acceptance, **{field: value}))
                encoded = json.dumps(changed).encode()
                project.atomic_write_project_artifact(self.ctx, unit + "/" + store.RECEIPT, encoded)
                marker, raw = migration._read_marker(self.ctx, unit)
                marker["hashes"][store.RECEIPT] = hashlib.sha256(encoded).hexdigest()
                migration._put_marker(self.ctx, unit, marker, expected_previous=raw)
                with self.assertRaises(migration.MigrationError):
                    migration.read_handoff_receipt(self.ctx, unit)
            project.atomic_write_project_artifact(self.ctx, unit + "/" + store.RECEIPT, json.dumps(receipt).encode())
            marker, raw = migration._read_marker(self.ctx, unit)
            marker["hashes"][store.RECEIPT] = hashlib.sha256(json.dumps(receipt).encode()).hexdigest()
            migration._put_marker(self.ctx, unit, marker, expected_previous=raw)
            project.atomic_write_project_artifact(self.ctx, unit + "/history.txt", b"changed")
            with self.assertRaises(migration.MigrationError):
                migration.read_unit(self.ctx, unit)

    @unittest.skipUnless(sys.platform == "linux", "native Linux legacy roots")
    def test_finish_legacy_retains_history_and_rejects_loss_or_replacement(self):
        source = self.ctx.thread_id
        self.owner("handoffs", source)
        xdg = self.base / "xdg"
        with patch.dict(os.environ, {"XDG_DATA_HOME": str(xdg)}):
            old = xdg / "cux" / "handoffs" / source
            old.mkdir(parents=True, mode=0o700)
            for path in (xdg, xdg / "cux", old.parent, old):
                path.chmod(0o700)
            paths = {}
            for name in (store.HANDOFF, store.RECEIPT, "history.txt"):
                path = old / name
                path.write_bytes(name.encode())
                path.chmod(0o600)
                paths[name] = path
            unit = "handoffs/" + source
            migration.attest_unit(self.ctx, unit, self.legacy_evidence(paths))
            migration.migrate_unit(self.ctx, unit)
            marker, raw = migration._read_marker(self.ctx, unit)
            target = dict(marker["hashes"])
            marker.update(state="started", target=target)
            migration._put_marker(self.ctx, unit, marker, expected_previous=raw)
            history = project.project_artifact_path(self.ctx, unit + "/history.txt")
            history.unlink()
            with self.assertRaises((FileNotFoundError, migration.MigrationError)):
                migration.finish_handoff(self.ctx, unit)
            project.atomic_write_project_artifact(self.ctx, unit + "/history.txt", b"replacement")
            with self.assertRaises(migration.MigrationError):
                migration.finish_handoff(self.ctx, unit)
            project.atomic_write_project_artifact(self.ctx, unit + "/history.txt", b"history.txt")
            self.assertEqual(migration.finish_handoff(self.ctx, unit), target)
            self.assertEqual(migration.read_unit(self.ctx, unit)["history.txt"], b"history.txt")
