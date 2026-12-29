import json
import importlib.util
import multiprocessing
import os
import shutil
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_artifacts_binding as project_binding
import cux_artifacts_project as artifacts
import cux_own_project as own
import cux_own_project_lessons as lessons


LESSON_ID = "a" * 32
SECOND_LESSON_ID = "c" * 32
RECORD_ID = "b" * 32


def _hold_lesson_writer(root, ready, release):
    with lessons._writer_lock(Path(root)):
        ready.set()
        release.wait(5)


def _run_delayed_sync(root, assignment, binding, lesson_id, entered, release, output):
    comments = []
    record_id = assignment["tracker_record_id"]

    def request(document):
        if document["action"] == "get":
            return {"record": {"id": record_id}, "comments": list(comments)}
        entered.set()
        if not release.wait(10):
            raise AssertionError("delayed post was not released")
        comments.append({"record_id": record_id, "text": document["body"]["text"]})
        return {"record": {"id": record_id}, "reused": False}

    document = {"action": "sync", "root": root, "assignment": assignment,
                "lesson_id": lesson_id, "revision": 1, "record_id": record_id,
                "contract": "record-comments", "binding": binding}
    with patch.object(lessons.cux_project_cli, "execute", side_effect=request):
        output.put(lessons.execute(document))


class OwnProjectLessonsTests(unittest.TestCase):
    def _cleanup_temporary_project(self):
        base = Path(self.temp.name)
        if self.root != base / "project":
            raise AssertionError("temporary project root changed")
        for path in (base, self.root):
            info = artifacts._existing_info(path)
            if info is None:
                if path == base:
                    return
                continue
            if (artifacts._is_reparse_point(path, info)
                    or not stat.S_ISDIR(info.st_mode)
                    or artifacts._resolve_path(path, strict=True) != path):
                raise AssertionError("temporary directory is redirected or changed")
            artifacts._require_current_owner(path, info)
        shutil.rmtree(artifacts._io_path(base))
        if artifacts._existing_info(base) is not None:
            raise AssertionError("temporary directory still exists after cleanup")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "project"
        if os.name == "nt":
            self.addCleanup(self._cleanup_temporary_project)
        (self.root / "docs" / "lessons").mkdir(parents=True)
        (self.root / "docs" / "zones").mkdir(parents=True)
        (self.root / "docs" / "api").mkdir(parents=True)
        (self.root / "docs" / "zones" / "python-tools.md").write_text(
            "# Assigned zone\nOnly the selected area.\n", encoding="utf-8")
        (self.root / "docs" / "api" / "record-comments.md").write_text(
            '<!-- cux-lesson-sync-v1 {"profile":"author","comment_format":"plain_text",'
            '"comment_field":"text","comments_field":"comments",'
            '"comment_record_id_field":"record_id","record_field":"record","record_id_field":"id",'
            '"confirmed_ref":"[approved](../api/record-comments.md)"} -->\n'
            "Existing assigned comment contract.\n", encoding="utf-8")
        (self.root / "docs" / "lessons" / "security.md").write_text(
            "neighbor sentinel\n", encoding="utf-8")
        (self.root / "docs" / "api" / "unassigned.md").write_text(
            "x\n" * 300, encoding="utf-8")
        self.assignment = {
            "writer_id": "writer-author-1",
            "role": "author",
            "zone": "python-tools",
            "contracts": ["record-comments"],
            "tracker_record_id": RECORD_ID,
        }
        self.binding = {
            "identity": {"project_id": "1" * 32, "native_project_id": "2" * 32,
                         "thread_id": "3" * 32, "device_id": "test-device",
                         "direction_id": "4" * 32, "principal_user_id": "5" * 32,
                         "token_id": "6" * 32, "profile": "author", "created_epoch": 1,
                         "api_only": True, "courier_continuity": False,
                         "previous_known": True, "previous": None},
            "direction": "1" * 32,
            "kind": "v7",
        }
        self.home = self.root.parent / "codex"
        sessions = self.home / "sessions" / "2026" / "01" / "01"
        sessions.mkdir(parents=True)
        self.thread_id = "00000000-0000-4000-8000-000000000001"
        project_id = "00000000-0000-4000-8000-000000000002"
        transcript = sessions / ("rollout-test-" + self.thread_id + ".jsonl")
        transcript.write_text(json.dumps({"type": "session_meta", "payload": {
            "id": self.thread_id, "session_id": self.thread_id, "cwd": str(self.root),
            "runtime_workspace_roots": [str(self.root)],
        }}) + "\n", encoding="utf-8")
        host_id = project_binding._machine_id()
        self.environment = patch.dict(os.environ, {
            "CODEX_THREAD_ID": self.thread_id,
            "CODEX_HOME": str(self.home),
        })
        self.environment.start()
        self.addCleanup(self.environment.stop)
        project_binding.bind({
            "thread": {"id": self.thread_id, "hostId": "native-host", "cwd": str(self.root)},
            "project": {"projectId": project_id, "hostId": "native-host", "path": str(self.root),
                        "rootPaths": [str(self.root)], "catalog_complete": True},
            "membership": {"id": self.thread_id, "projectId": project_id, "hostId": "native-host",
                           "cwd": str(self.root), "history_complete": True},
            "native_ref": "test:native-readback",
            "connection": "not_connected",
            "device_id": None,
            "device_ref": None,
            "owners": [{"object": "tasks/lessons", "host_id": host_id, "exclusive": True,
                        "basis": "confirmed test task owner", "evidence_ref": "test:owner"}],
            "registration_operator": None,
        })

    def request(self, action, **values):
        return lessons.execute({"action": action, "root": str(self.root),
                                "assignment": self.assignment, **values})

    def anti_trap(self, lesson_id=LESSON_ID, revision=1):
        return {
            "id": lesson_id,
            "revision": revision,
            "reason": "anti_trap",
            "evidence": "double_block",
            "situation": "A write returned an uncertain outcome.",
            "avoid": "Do not repeat the post without a readback.",
            "solution": "Read the assigned record and reconcile its stable marker.",
            "decision_ref": "[decision](https://example.test/decision)",
            "approval": {"architect_ref": "[approval](https://example.test/approval)"},
        }

    def write_lesson(self, lesson_id=LESSON_ID):
        return self.request("write", lesson=self.anti_trap(lesson_id))

    def sync_request(self, lesson_id=LESSON_ID, revision=1, **values):
        return self.request("sync", lesson_id=lesson_id, revision=revision,
                            record_id=RECORD_ID, contract="record-comments",
                            binding=self.binding, **values)

    def write_legacy_state(self, raw):
        legacy = self.root / "docs" / "lessons" / ".sync" / f"{LESSON_ID}-r1.json"
        legacy.parent.mkdir(parents=True, exist_ok=True)
        legacy.write_bytes(raw)
        lock = self.root / "docs" / "lessons" / ".cux-lessons-writer.lock"
        lock.write_bytes(b"\0" if os.name == "nt" else b"")
        return legacy, lock

    @staticmethod
    def remote(comments, record_id=RECORD_ID):
        return {"record": {"id": record_id}, "comments": comments}

    def test_load_reads_only_assigned_role_zone_and_contract(self):
        result = self.request("load")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(set(result["documents"]), {"lesson", "zone", "api:record-comments"})
        self.assertIsNone(result["documents"]["lesson"]["text"])
        self.assertNotIn("neighbor sentinel", json.dumps(result, ensure_ascii=False))
        self.assertNotIn("unassigned", json.dumps(result, ensure_ascii=False))

    def test_write_requires_architect_approval_and_revision_is_stable(self):
        card = self.anti_trap()
        card.pop("approval")
        with self.assertRaises(lessons.LessonInputError):
            self.request("write", lesson=card)
        result = self.write_lesson()
        self.assertEqual(result["status"], "written")
        self.assertEqual(result["sync_status"], "local_pending")
        self.assertIn("cux-lesson id=" + LESSON_ID, (self.root / "docs" / "lessons" / "author.md").read_text(encoding="utf-8"))
        self.assertEqual(self.write_lesson()["status"], "duplicate")

    def test_interrupted_local_write_can_resume_the_exact_request(self):
        original_write = lessons._atomic_write

        def interrupt_document(path, text, root):
            if path == self.root / "docs" / "lessons" / "author.md":
                raise lessons.LessonInputError("interrupted")
            original_write(path, text, root)

        with patch.object(lessons, "_atomic_write", side_effect=interrupt_document):
            with self.assertRaises(lessons.LessonInputError):
                self.write_lesson()
        state = lessons._read_state(self.root, LESSON_ID, 1)
        self.assertIn("write_intent", state)
        self.assertFalse((self.root / "docs" / "lessons" / "author.md").exists())

        result = self.write_lesson()
        self.assertEqual(result["status"], "written")
        self.assertIn("A write returned an uncertain outcome.",
                      (self.root / "docs" / "lessons" / "author.md").read_text(encoding="utf-8"))
        self.assertNotIn("write_intent", lessons._read_state(self.root, LESSON_ID, 1))

    def test_interrupted_local_write_rejects_changed_assignment_card_or_source(self):
        original_write = lessons._atomic_write

        def interrupt_document(path, text, root):
            if path == self.root / "docs" / "lessons" / "author.md":
                raise lessons.LessonInputError("interrupted")
            original_write(path, text, root)

        with patch.object(lessons, "_atomic_write", side_effect=interrupt_document):
            with self.assertRaises(lessons.LessonInputError):
                self.write_lesson()

        original_zone = self.assignment["zone"]
        self.assignment["zone"] = "other-zone"
        with self.assertRaises(lessons.LessonInputError):
            self.write_lesson()
        self.assignment["zone"] = original_zone

        changed = self.anti_trap()
        changed["solution"] = "Changed after the interrupted write."
        with self.assertRaises(lessons.LessonInputError):
            self.request("write", lesson=changed)

        target = self.root / "docs" / "lessons" / "author.md"
        target.write_text("# externally changed source\n", encoding="utf-8")
        with self.assertRaises(lessons.LessonInputError):
            self.write_lesson()
        self.assertEqual(target.read_text(encoding="utf-8"), "# externally changed source\n")

    def test_deleted_recorded_lesson_is_not_recreated(self):
        self.write_lesson()
        target = self.root / "docs" / "lessons" / "author.md"
        target.write_text("# Уроки роли: author\n", encoding="utf-8")
        before = target.read_bytes()
        with self.assertRaises(lessons.LessonInputError):
            self.write_lesson()
        self.assertEqual(target.read_bytes(), before)

    def test_human_marked_reference_card_is_the_second_allowed_basis(self):
        card = {
            "id": LESSON_ID,
            "revision": 1,
            "reason": "golden_move",
            "evidence": "human_mark",
            "situation": "The first attempt preserved the assigned scope.",
            "solution": "Keep the assigned role and area inputs explicit.",
            "decision_ref": "[human mark](https://example.test/mark)",
            "approval": {"architect_ref": "[approval](https://example.test/approval)"},
        }
        self.assertEqual(self.request("write", lesson=card)["status"], "written")
        stored = (self.root / "docs" / "lessons" / "author.md").read_text(encoding="utf-8")
        self.assertIn("ситуация: The first attempt preserved the assigned scope.", stored)
        self.assertIn("принятый ход: Keep the assigned role and area inputs explicit.", stored)

    def test_golden_move_requires_situation(self):
        card = {
            "id": LESSON_ID,
            "revision": 1,
            "reason": "golden_move",
            "evidence": "human_mark",
            "solution": "Keep the assigned role and area inputs explicit.",
            "decision_ref": "[human mark](https://example.test/mark)",
            "approval": {"architect_ref": "[approval](https://example.test/approval)"},
        }
        with self.assertRaises(lessons.LessonInputError):
            self.request("write", lesson=card)

    def test_assigned_zone_line_limit_is_enforced(self):
        (self.root / "docs" / "zones" / "python-tools.md").write_text("x\n" * 121, encoding="utf-8")
        with self.assertRaises(lessons.LessonInputError):
            self.request("load")

    def test_concurrent_writer_operation_is_rejected(self):
        entered = threading.Event()
        release = threading.Event()

        def first_writer():
            with lessons._writer_lock(self.root):
                entered.set()
                release.wait(timeout=5)

        thread = threading.Thread(target=first_writer)
        thread.start()
        self.assertTrue(entered.wait(timeout=5))
        try:
            result = self.write_lesson()
        finally:
            release.set()
            thread.join(timeout=5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result["status"], "writer_busy")
        self.assertFalse((self.root / "docs" / "lessons" / "author.md").exists())

        entered.clear()
        release.clear()
        thread = threading.Thread(target=first_writer)
        thread.start()
        self.assertTrue(entered.wait(timeout=5))
        with patch.object(lessons.cux_project_cli, "execute") as project:
            try:
                result = self.sync_request()
            finally:
                release.set()
                thread.join(timeout=5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result["status"], "writer_busy")
        project.assert_not_called()

    def test_second_process_without_legacy_lock_gets_immediate_writer_busy(self):
        legacy_lock = self.root / "docs" / "lessons" / ".cux-lessons-writer.lock"
        self.assertFalse(legacy_lock.exists())
        context = multiprocessing.get_context("spawn")
        ready = context.Event()
        release = context.Event()
        worker = context.Process(
            target=_hold_lesson_writer, args=(str(self.root), ready, release)
        )
        worker.start()
        try:
            self.assertTrue(ready.wait(5))
            started = time.monotonic()
            result = self.write_lesson()
            self.assertLess(time.monotonic() - started, 2)
            self.assertEqual(result["status"], "writer_busy")
        finally:
            release.set()
            worker.join(5)
            if worker.is_alive():
                worker.terminate()
                worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(worker.exitcode, 0)

    def test_compaction_preserves_ids_and_links(self):
        rows = [f"<!-- cux-lesson id={value:032x} revision=1 --> old content to compact [ref](https://example.test/{value})"
                for value in range(1, 100)]
        for value in range(1, 100):
            state = lessons._new_state(f"{value:032x}", 1, self.assignment["writer_id"])
            state["delivery"] = "synced"
            lessons._write_state(self.root, state)
        target = self.root / "docs" / "lessons" / "author.md"
        original = "# Уроки роли: author\n\n" + "\n".join(rows) + "\n"
        target.write_text(original, encoding="utf-8")
        result = self.write_lesson()
        stored = target.read_text(encoding="utf-8")
        self.assertEqual(result["status"], "written")
        self.assertLessEqual(len(stored.splitlines()), lessons.LESSON_MAX_LINES)
        self.assertEqual(stored.count("old content to compact"), 99)
        for value in range(1, 100):
            self.assertIn(f"id={value:032x} revision=1", stored)
            self.assertIn(f"https://example.test/{value}", stored)

    def test_offline_revisions_compact_and_can_be_assigned_later(self):
        self.assignment.pop("tracker_record_id")
        with patch.object(lessons.cux_project_cli, "execute") as project:
            for value in range(1, 100):
                result = self.request("write", lesson=self.anti_trap(f"{value:032x}"))
                self.assertEqual(result["sync_status"], "local_only")
            card = self.anti_trap(f"{1:032x}", revision=2)
            card["solution"] = "Corrected offline solution."
            self.assertEqual(self.request("write", lesson=card)["sync_status"], "local_only")
            project.assert_not_called()
        target = self.root / "docs" / "lessons" / "author.md"
        stored = target.read_text(encoding="utf-8")
        self.assertLessEqual(len(stored.splitlines()), lessons.LESSON_MAX_LINES)
        self.assertEqual(stored.count("A write returned an uncertain outcome."), 99)
        self.assertIn("Corrected offline solution.", stored)
        for value in range(1, 100):
            self.assertIn(f"id={value:032x}", stored)
        self.assertEqual(stored.count("https://example.test/decision"), 99)
        self.assignment["tracker_record_id"] = RECORD_ID
        comments = []

        def client(request):
            if request["action"] == "post":
                comments.append({"record_id": RECORD_ID, "text": request["body"]["text"]})
            return self.remote(comments)

        with patch.object(lessons.cux_project_cli, "execute", side_effect=client):
            result = self.request("sync", lesson_id=f"{1:032x}", revision=2,
                                  contract="record-comments", binding=self.binding)
        self.assertEqual(result["status"], "synced")

    def test_removed_assignment_or_changed_writer_cannot_erase_pending_history(self):
        for index, delivery in enumerate(("local_pending", "attempted", "conflict", "missing"), 1):
            with self.subTest(delivery=delivery):
                assignment = dict(self.assignment)
                lesson_id = f"{index:032x}"
                request = {"action": "write", "root": str(self.root), "assignment": assignment,
                           "lesson": self.anti_trap(lesson_id)}
                lessons.execute(request)
                state_path = lessons._state_path(self.root, lesson_id, 1)
                if delivery == "missing":
                    state_path.unlink()
                else:
                    state = lessons._read_state(self.root, lesson_id, 1)
                    state["delivery"] = delivery
                    state["attempted"] = delivery == "attempted"
                    lessons._write_state(self.root, state)
                target = self.root / "docs" / "lessons" / "author.md"
                before = target.read_bytes()
                assignment.pop("tracker_record_id")
                request["lesson"] = self.anti_trap(lesson_id, revision=2)
                with self.assertRaises(lessons.LessonInputError):
                    lessons.execute(request)
                assignment["writer_id"] = "other-writer"
                with self.assertRaises(lessons.LessonInputError):
                    lessons.execute(request)
                self.assertEqual(target.read_bytes(), before)

    def test_incomplete_sync_state_stops_before_project_reads(self):
        self.write_lesson()
        state_path = lessons._state_path(self.root, LESSON_ID, 1)
        state_path.write_text('{"schema":"cux-own-project-lessons-sync/v1"}\n', encoding="utf-8")
        with patch.object(lessons.cux_project_cli, "execute") as project:
            with self.assertRaises(lessons.LessonInputError):
                self.sync_request()
        project.assert_not_called()

    def test_missing_state_blocks_sync_and_repeat_write(self):
        self.write_lesson()
        state = lessons._state_path(self.root, LESSON_ID, 1)
        state.unlink()
        with patch.object(lessons.cux_project_cli, "execute") as project:
            with self.assertRaises(lessons.LessonInputError):
                self.sync_request()
            with self.assertRaises(lessons.LessonInputError):
                self.write_lesson()
        project.assert_not_called()
        self.assertFalse(state.exists())
        self.assertFalse((self.root / "docs" / "lessons" / ".sync").exists())

    def test_project_root_must_match_the_real_disk_binding(self):
        other = self.root.parent / "other-project"
        (other / "docs" / "lessons").mkdir(parents=True)
        request = {"action": "write", "root": str(other), "assignment": self.assignment,
                   "lesson": self.anti_trap()}
        with self.assertRaises(lessons.LessonInputError):
            lessons.execute(request)
        self.assertFalse((other / ".cux" / "tasks" / "lessons").exists())
        self.assertFalse((other / "docs" / "lessons" / ".sync").exists())

    def test_missing_bound_owner_refuses_lesson_state_write(self):
        root = self.root.parent / "unowned-project"
        root.mkdir()
        home = self.root.parent / "unowned-codex"
        sessions = home / "sessions" / "2026" / "01" / "02"
        sessions.mkdir(parents=True)
        thread_id = "00000000-0000-4000-8000-000000000003"
        project_id = "00000000-0000-4000-8000-000000000004"
        transcript = sessions / ("rollout-test-" + thread_id + ".jsonl")
        transcript.write_text(json.dumps({"type": "session_meta", "payload": {
            "id": thread_id, "session_id": thread_id, "cwd": str(root),
            "runtime_workspace_roots": [str(root)],
        }}) + "\n", encoding="utf-8")
        environment = patch.dict(os.environ, {
            "CODEX_THREAD_ID": thread_id,
            "CODEX_HOME": str(home),
        })
        environment.start()
        try:
            project_binding.bind({
                "thread": {"id": thread_id, "hostId": "native-host", "cwd": str(root)},
                "project": {"projectId": project_id, "hostId": "native-host", "path": str(root),
                            "rootPaths": [str(root)], "catalog_complete": True},
                "membership": {"id": thread_id, "projectId": project_id, "hostId": "native-host",
                               "cwd": str(root), "history_complete": True},
                "native_ref": "test:native-readback",
                "connection": "not_connected",
                "device_id": None,
                "device_ref": None,
                "owners": [],
                "registration_operator": None,
            })
            request = {"action": "write", "root": str(root), "assignment": self.assignment,
                       "lesson": self.anti_trap()}
            with self.assertRaises(lessons.LessonInputError):
                lessons.execute(request)
            self.assertFalse((root / ".cux" / "tasks" / "lessons").exists())
            self.assertFalse((root / "docs" / "lessons" / ".cux-lessons-writer.lock").exists())
        finally:
            environment.stop()

    def test_legacy_state_moves_to_bound_project_and_loss_does_not_reimport(self):
        self.write_lesson()
        current = lessons._state_path(self.root, LESSON_ID, 1)
        legacy_before = current.read_bytes()
        current.unlink()
        legacy, old_lock = self.write_legacy_state(legacy_before)
        lock_before = old_lock.read_bytes()
        comments = []
        calls = []

        def client(request):
            calls.append(request["action"])
            if request["action"] == "post":
                comments.append({"record_id": RECORD_ID, "text": request["body"]["text"]})
            return self.remote(comments)

        with patch.object(lessons.cux_project_cli, "execute", side_effect=client):
            result = self.sync_request()
        self.assertEqual(result["status"], "synced")
        self.assertEqual(calls, ["get", "post", "get"])
        self.assertEqual(legacy.read_bytes(), legacy_before)
        self.assertEqual(old_lock.read_bytes(), lock_before)
        imported = lessons._state_path(self.root, LESSON_ID, 1)
        marker = self.root / ".cux" / "tasks" / "lessons" / "legacy" / f"{LESSON_ID}-r1.json"
        self.assertEqual(json.loads(imported.read_text(encoding="utf-8"))["delivery"], "synced")
        self.assertTrue(marker.is_file())

        imported.unlink()
        with patch.object(lessons.cux_project_cli, "execute") as project:
            with self.assertRaises(lessons.LessonInputError):
                self.sync_request()
        project.assert_not_called()
        self.assertEqual(legacy.read_bytes(), legacy_before)

    def test_legacy_revision_conflict_after_migration_refuses_remote_access(self):
        self.write_lesson()
        current = lessons._state_path(self.root, LESSON_ID, 1)
        state = json.loads(current.read_text(encoding="utf-8"))
        state.update(delivery="synced", attempted=True, record_id=RECORD_ID)
        legacy, _ = self.write_legacy_state(
            (json.dumps(state, separators=(",", ":")) + "\n").encode("utf-8"))
        current.unlink()
        with patch.object(lessons.cux_project_cli, "execute") as project:
            self.assertEqual(self.sync_request()["status"], "duplicate")
        project.assert_not_called()

        changed = dict(state, delivery="conflict")
        legacy.write_text(json.dumps(changed, separators=(",", ":")) + "\n", encoding="utf-8")
        with patch.object(lessons.cux_project_cli, "execute") as project:
            with self.assertRaises(lessons.LessonInputError):
                self.sync_request()
        project.assert_not_called()

    def test_legacy_state_link_is_rejected_without_remote_access(self):
        self.write_lesson()
        current = lessons._state_path(self.root, LESSON_ID, 1)
        current.unlink()
        sentinel = self.root / "docs" / "lessons" / "author.md"
        legacy = self.root / "docs" / "lessons" / ".sync" / f"{LESSON_ID}-r1.json"
        legacy.parent.mkdir(parents=True)
        try:
            legacy.symlink_to(sentinel)
        except (OSError, NotImplementedError):
            self.skipTest("file symlinks unavailable")
        old_lock = self.root / "docs" / "lessons" / ".cux-lessons-writer.lock"
        old_lock.write_bytes(b"\0" if os.name == "nt" else b"")
        before = sentinel.read_bytes()
        with patch.object(lessons.cux_project_cli, "execute") as project:
            with self.assertRaises(lessons.LessonInputError):
                self.sync_request()
        project.assert_not_called()
        self.assertEqual(sentinel.read_bytes(), before)

    def test_active_legacy_writer_blocks_migration_before_post(self):
        self.write_lesson()
        current = lessons._state_path(self.root, LESSON_ID, 1)
        legacy_before = current.read_bytes()
        current.unlink()
        legacy, old_lock = self.write_legacy_state(legacy_before)
        if os.name == "nt":
            import msvcrt
            stream = old_lock.open("r+b")
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            unlock = lambda: msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            stream = old_lock.open("rb")
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            unlock = lambda: fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
        try:
            with patch.object(lessons.cux_project_cli, "execute") as project:
                self.assertEqual(self.sync_request()["status"], "writer_busy")
            project.assert_not_called()
        finally:
            unlock()
            stream.close()
        self.assertEqual(legacy.read_bytes(), legacy_before)
        self.assertFalse((self.root / ".cux" / "tasks" / "lessons" / "legacy" /
                          f"{LESSON_ID}-r1.json").exists())

    def test_synced_state_never_reposts_even_with_retry(self):
        self.write_lesson()
        state = lessons._read_state(self.root, LESSON_ID, 1)
        state.update(delivery="synced", attempted=True, record_id=RECORD_ID)
        lessons._write_state(self.root, state)
        with patch.object(lessons.cux_project_cli, "execute") as project:
            self.assertEqual(self.sync_request(retry_after_get=True)["status"], "duplicate")
        project.assert_not_called()

    def test_compaction_refuses_pending_records_without_writing(self):
        target = self.root / "docs" / "lessons" / "author.md"
        original = "# Уроки роли: author\n\n" + "\n".join(
            f"<!-- cux-lesson id={value:032x} revision=1 --> pending [ref](https://example.test/{value})"
            for value in range(1, 100)) + "\n"
        target.write_text(original, encoding="utf-8")
        with self.assertRaises(lessons.LessonInputError):
            self.write_lesson()
        self.assertEqual(target.read_text(encoding="utf-8"), original)

    def test_linked_lock_to_neighbor_is_rejected(self):
        neighbor = self.root / "docs" / "lessons" / "neighbor.lock"
        neighbor.write_text("sentinel", encoding="utf-8")
        lock = neighbor.parent / ".cux-lessons-writer.lock"
        try:
            lock.symlink_to(neighbor)
        except (OSError, NotImplementedError):
            self.skipTest("file symlinks unavailable")
        with self.assertRaises(lessons.LessonInputError):
            self.write_lesson()
        self.assertEqual(neighbor.read_text(encoding="utf-8"), "sentinel")

    def test_linked_lessons_directory_to_neighbor_is_rejected(self):
        folder = self.root / "docs" / "lessons"
        neighbor = self.root / "docs" / "neighbor"
        folder.rename(neighbor)
        try:
            folder.symlink_to(neighbor, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("directory symlinks unavailable")
        with self.assertRaises(lessons.LessonInputError):
            self.write_lesson()

    def test_duplicate_remote_lesson_is_skipped(self):
        self.write_lesson()
        body = "[[cux-lesson:" + LESSON_ID + ":r1]] " + lessons._entry_for(
            (self.root / "docs" / "lessons" / "author.md").read_text(encoding="utf-8"), LESSON_ID, 1)
        existing = [{"record_id": RECORD_ID, "text": body}]
        with patch.object(lessons.cux_project_cli, "execute", return_value=self.remote(existing)) as project:
            result = self.sync_request()
        self.assertEqual(result["status"], "duplicate")
        self.assertEqual(project.call_count, 1)
        self.assertEqual(project.call_args.args[0]["action"], "get")

    def test_uncertain_post_retries_only_after_explicit_new_get(self):
        self.write_lesson()
        empty = self.remote([])
        with patch.object(lessons.cux_project_cli, "execute", side_effect=[
                empty, own.WriteUncertain("unknown"), empty]) as project:
            first = self.sync_request()
        self.assertEqual(first["status"], "reconcile_required")
        self.assertEqual(project.call_count, 3)
        with patch.object(lessons.cux_project_cli, "execute", return_value=empty) as project:
            second = self.sync_request(retry_after_get=True)
        self.assertEqual(second["status"], "reconcile_required")
        self.assertEqual(project.call_count, 3)
        self.assertEqual([call.args[0]["action"] for call in project.call_args_list],
                         ["get", "post", "get"])

    def test_post_refusal_keeps_attempt_and_reads_before_explicit_retry(self):
        self.write_lesson()
        empty = self.remote([])
        with patch.object(lessons.cux_project_cli, "execute", side_effect=[
                empty, own.OwnProjectError("refused"), empty]) as project:
            first = self.sync_request()
        self.assertEqual(first["status"], "local_waiting")
        self.assertEqual([call.args[0]["action"] for call in project.call_args_list],
                         ["get", "post", "get"])
        with patch.object(lessons.cux_project_cli, "execute", return_value=empty) as project:
            second = self.sync_request()
        self.assertEqual(second["status"], "reconcile_required")
        self.assertEqual(project.call_count, 1)
        self.assertEqual(project.call_args.args[0]["action"], "get")

    def test_same_revision_concurrent_sync_is_busy_without_second_post(self):
        self.write_lesson()
        empty = self.remote([])
        entered = threading.Event()
        release = threading.Event()
        posts = []
        first_result = []
        failures = []

        def delayed(request):
            if request["action"] == "get":
                return empty
            posts.append(request["body"]["text"])
            entered.set()
            if not release.wait(5):
                raise AssertionError("delayed post was not released")
            return {"record": {"id": RECORD_ID}, "reused": False}

        def first_sync():
            try:
                first_result.append(self.sync_request())
            except BaseException as exc:
                failures.append(exc)

        with patch.object(lessons.cux_project_cli, "execute", side_effect=delayed):
            worker = threading.Thread(target=first_sync)
            worker.start()
            try:
                self.assertTrue(entered.wait(5))
                second = self.sync_request(retry_after_get=True)
                self.assertEqual(second["status"], "writer_busy")
                self.assertEqual(len(posts), 1)
            finally:
                release.set()
                worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertFalse(failures)
        self.assertEqual(first_result[0]["status"], "reconcile_required")
        self.assertEqual(len(posts), 1)

    def test_other_lesson_write_succeeds_while_first_process_post_is_delayed(self):
        self.write_lesson()
        context = multiprocessing.get_context("spawn")
        entered = context.Event()
        release = context.Event()
        output = context.Queue()
        worker = context.Process(
            target=_run_delayed_sync,
            args=(str(self.root), self.assignment, self.binding, LESSON_ID,
                  entered, release, output),
        )
        worker.start()
        try:
            self.assertTrue(entered.wait(10))
            written = self.write_lesson(SECOND_LESSON_ID)
            self.assertEqual(written["status"], "written")
            with patch.object(lessons.cux_project_cli, "execute",
                              side_effect=AssertionError("occupied revision reached remote I/O")):
                duplicate = self.sync_request(retry_after_get=True)
            self.assertEqual(duplicate["status"], "writer_busy")
            release.set()
            worker.join(10)
            if worker.is_alive():
                worker.terminate()
                worker.join(5)
            self.assertFalse(worker.is_alive())
            self.assertEqual(worker.exitcode, 0)
            self.assertEqual(output.get(timeout=2)["status"], "synced")
        finally:
            release.set()
            if worker.is_alive():
                worker.terminate()
                worker.join(5)
            output.close()
            output.join_thread()

    def test_stale_post_readback_does_not_sync_changed_lesson(self):
        self.write_lesson()
        comments = []
        entered = threading.Event()
        release = threading.Event()
        first_result = []
        failures = []
        path = self.root / "docs" / "lessons" / "author.md"
        initial = path.read_text(encoding="utf-8")
        line = lessons._entry_for(initial, LESSON_ID, 1)
        changed = initial.replace(line, line + " · changed during POST", 1)

        def delayed(request):
            if request["action"] == "get":
                return self.remote(list(comments))
            body = request["body"]["text"]
            entered.set()
            if not release.wait(5):
                raise AssertionError("delayed post was not released")
            comments.append({"record_id": RECORD_ID, "text": body})
            return {"record": {"id": RECORD_ID}, "reused": False}

        def first_sync():
            try:
                first_result.append(self.sync_request())
            except BaseException as exc:
                failures.append(exc)

        with patch.object(lessons.cux_project_cli, "execute", side_effect=delayed):
            worker = threading.Thread(target=first_sync)
            worker.start()
            try:
                self.assertTrue(entered.wait(5))
                path.write_text(changed, encoding="utf-8")
            finally:
                release.set()
                worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertFalse(failures)
        self.assertEqual(first_result[0]["status"], "local_waiting")
        self.assertEqual(first_result[0]["reason"], "lesson_changed_during_sync")
        state = json.loads(lessons._state_path(self.root, LESSON_ID, 1).read_text(encoding="utf-8"))
        self.assertEqual(state["delivery"], "attempted")

    def test_lesson_changed_during_get_is_not_posted(self):
        local_assignment = dict(self.assignment)
        local_assignment.pop("tracker_record_id")
        lessons.execute({"action": "write", "root": str(self.root),
                         "assignment": local_assignment, "lesson": self.anti_trap()})
        self.assertEqual(lessons._read_state(self.root, LESSON_ID, 1)["delivery"], "local_only")
        path = self.root / "docs" / "lessons" / "author.md"
        initial = path.read_text(encoding="utf-8")
        line = lessons._entry_for(initial, LESSON_ID, 1)
        changed = initial.replace(line, line + " · changed during GET", 1)

        def change_during_get(request):
            self.assertEqual(request["action"], "get")
            path.write_text(changed, encoding="utf-8")
            return self.remote([])

        with patch.object(lessons.cux_project_cli, "execute", side_effect=change_during_get) as project:
            result = self.sync_request()
        self.assertEqual(result["status"], "local_waiting")
        self.assertEqual(result["reason"], "lesson_changed_during_sync")
        self.assertEqual(project.call_count, 1)

    def test_n_plus_two_fresh_call_loads_state_from_disk_and_finishes_b_to_c(self):
        self.write_lesson()
        comments = []
        calls = []

        class AssignedClient:
            def __init__(client_self, identity, **options):
                self.assertIsInstance(identity, lessons.core.AssignmentIdentity)
                self.assertEqual(identity.profile, "author")

            def request(client_self, method, path, body):
                calls.append(method)
                if method == "GET":
                    return self.remote(list(comments))
                comments.append({"record_id": RECORD_ID, "text": body["text"]})
                return {"record": {"id": RECORD_ID}, "reused": False}

        spec = importlib.util.spec_from_file_location("cux_own_project_lessons_fresh", lessons.__file__)
        fresh_lessons = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fresh_lessons)
        request = {"action": "sync", "root": str(self.root), "assignment": self.assignment,
                   "lesson_id": LESSON_ID, "revision": 1, "record_id": RECORD_ID,
                   "contract": "record-comments", "binding": self.binding}
        with patch.object(lessons, "execute", side_effect=AssertionError("A is disabled")), \
             patch.object(fresh_lessons, "_new_state", side_effect=AssertionError("B must be loaded")), \
             patch.object(own, "OwnProjectClient", AssignedClient):
            result = fresh_lessons.execute(request)
        self.assertEqual(result["status"], "synced")
        self.assertEqual(calls, ["GET", "POST", "GET"])
        state_path = lessons._state_path(self.root, LESSON_ID, 1)
        state = json.loads(state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["schema"], fresh_lessons.SYNC_SCHEMA)
        self.assertEqual(state["writer_id"], self.assignment["writer_id"])
        self.assertEqual(state["delivery"], "synced")

    def test_remote_newer_revision_is_not_overwritten(self):
        self.write_lesson()
        newer = [{"record_id": RECORD_ID,
                  "text": f"[[cux-lesson:{LESSON_ID}:r2]] newer lesson"}]
        with patch.object(lessons.cux_project_cli, "execute", return_value=self.remote(newer)) as project:
            result = self.sync_request()
        self.assertEqual(result["status"], "conflict")
        self.assertEqual(project.call_count, 1)

    def test_exact_marker_with_different_copy_or_newer_revision_is_conflict(self):
        self.write_lesson()
        line = lessons._entry_for(
            (self.root / "docs" / "lessons" / "author.md").read_text(encoding="utf-8"), LESSON_ID, 1)
        expected = f"[[cux-lesson:{LESSON_ID}:r1]] {line}"
        cases = (
            [{"record_id": RECORD_ID, "text": expected},
             {"record_id": RECORD_ID, "text": f"[[cux-lesson:{LESSON_ID}:r2]] newer"}],
            [{"record_id": RECORD_ID, "text": expected},
             {"record_id": RECORD_ID, "text": f"[[cux-lesson:{LESSON_ID}:r1]] changed"}],
        )
        for comments in cases:
            with self.subTest(comments=comments), patch.object(
                    lessons.cux_project_cli, "execute", return_value=self.remote(comments)) as project:
                result = self.sync_request()
            self.assertEqual(result["status"], "conflict")
            self.assertEqual(project.call_count, 1)

if __name__ == "__main__":
    unittest.main()
