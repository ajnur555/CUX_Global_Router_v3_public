import json
import importlib.util
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_own_project as own
import cux_own_project_lessons as lessons


LESSON_ID = "a" * 32
RECORD_ID = "b" * 32


class OwnProjectLessonsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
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

    def tearDown(self):
        self.temp.cleanup()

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

    def write_lesson(self):
        return self.request("write", lesson=self.anti_trap())

    def sync_request(self, **values):
        return self.request("sync", lesson_id=LESSON_ID, revision=1,
                            record_id=RECORD_ID, contract="record-comments",
                            binding=self.binding, **values)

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
        for delivery in ("local_pending", "attempted", "conflict", "missing"):
            with self.subTest(delivery=delivery), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                assignment = dict(self.assignment)
                request = {"action": "write", "root": str(root), "assignment": assignment,
                           "lesson": self.anti_trap()}
                lessons.execute(request)
                state_path = root / "docs" / "lessons" / ".sync" / f"{LESSON_ID}-r1.json"
                if delivery == "missing":
                    state_path.unlink()
                else:
                    state = lessons._read_state(root, LESSON_ID, 1)
                    state["delivery"] = delivery
                    state["attempted"] = delivery == "attempted"
                    lessons._write_state(root, state)
                target = root / "docs" / "lessons" / "author.md"
                before = target.read_bytes()
                assignment.pop("tracker_record_id")
                request["lesson"] = self.anti_trap(revision=2)
                with self.assertRaises(lessons.LessonInputError):
                    lessons.execute(request)
                assignment["writer_id"] = "other-writer"
                with self.assertRaises(lessons.LessonInputError):
                    lessons.execute(request)
                self.assertEqual(target.read_bytes(), before)

    def test_incomplete_sync_state_stops_before_project_reads(self):
        self.write_lesson()
        state_dir = self.root / "docs" / "lessons" / ".sync"
        state_dir.mkdir(exist_ok=True)
        state_path = state_dir / f"{LESSON_ID}-r1.json"
        state_path.write_text('{"schema":"cux-own-project-lessons-sync/v1"}\n', encoding="utf-8")
        with patch.object(lessons.cux_project_cli, "execute") as project:
            with self.assertRaises(lessons.LessonInputError):
                self.sync_request()
        project.assert_not_called()

    def test_missing_state_blocks_sync_and_repeat_write(self):
        self.write_lesson()
        state = self.root / "docs" / "lessons" / ".sync" / f"{LESSON_ID}-r1.json"
        state.unlink()
        with patch.object(lessons.cux_project_cli, "execute") as project:
            with self.assertRaises(lessons.LessonInputError):
                self.sync_request()
            with self.assertRaises(lessons.LessonInputError):
                self.write_lesson()
        project.assert_not_called()
        self.assertFalse(state.exists())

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

    def test_uncertain_post_requires_get_before_explicit_retry(self):
        self.write_lesson()
        empty = self.remote([])
        with patch.object(lessons.cux_project_cli, "execute", side_effect=[
                empty, own.WriteUncertain("unknown"), empty]) as project:
            first = self.sync_request()
        self.assertEqual(first["status"], "reconcile_required")
        self.assertEqual(project.call_count, 3)
        with patch.object(lessons.cux_project_cli, "execute", return_value=empty) as project:
            second = self.sync_request()
        self.assertEqual(second["status"], "reconcile_required")
        self.assertEqual(project.call_count, 1)
        self.assertEqual(project.call_args.args[0]["action"], "get")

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
        state_path = self.root / "docs" / "lessons" / ".sync" / f"{LESSON_ID}-r1.json"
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
