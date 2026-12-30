"""Project-scoped CUX artifact path and file-operation tests."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1] / "cux-v3" / "tools"
sys.path.insert(0, str(TOOLS))

import cux_artifacts_binding as binding
import cux_artifacts_project as artifacts


class ProjectArtifactTests(unittest.TestCase):
    @contextmanager
    def bound_context(self, *, device_id=None, shared_owner=False):
        temporary = tempfile.TemporaryDirectory()
        try:
            base = Path(temporary.name).resolve()
            root = base / "project"
            root.mkdir()
            home = base / "codex"
            sessions = home / "sessions" / "2026" / "01" / "01"
            sessions.mkdir(parents=True)
            thread_id = "00000000-0000-4000-8000-000000000001"
            project_id = "00000000-0000-4000-8000-000000000002"
            transcript = sessions / ("rollout-test-" + thread_id + ".jsonl")
            header = {"type": "session_meta", "payload": {
                "id": thread_id, "session_id": thread_id, "cwd": str(root),
                "runtime_workspace_roots": [str(root)],
            }}
            transcript.write_text(json.dumps(header) + "\n", encoding="utf-8")
            host_id = binding._machine_id()
            owners = []
            if shared_owner:
                owners.append({
                    "object": "tasks/task-1",
                    "host_id": host_id,
                    "exclusive": True,
                    "basis": "test input for confirmed owner",
                    "evidence_ref": "test:owner",
                })
            connection = "connected" if device_id is not None else "not_connected"
            request = {
                "thread": {"id": thread_id, "hostId": "native-host", "cwd": str(root)},
                "project": {"projectId": project_id, "hostId": "native-host", "path": str(root),
                            "rootPaths": [str(root)], "catalog_complete": True},
                "membership": {"id": thread_id, "projectId": project_id, "hostId": "native-host",
                               "cwd": str(root), "history_complete": True},
                "native_ref": "test:native-readback",
                "connection": connection,
                "device_id": device_id,
                "device_ref": "test:device" if device_id is not None else None,
                "owners": owners,
                "registration_operator": None,
            }
            with patch.dict(os.environ, {"CODEX_THREAD_ID": thread_id, "CODEX_HOME": str(home)}):
                ctx = binding.bind(request)
                yield ctx, thread_id, transcript
        finally:
            try:
                base = Path(temporary.name)
                if root != base / "project":
                    raise AssertionError("temporary project root changed")
                base_info = artifacts._existing_info(base)
                if base_info is not None:
                    if (artifacts._is_reparse_point(base, base_info)
                            or not stat.S_ISDIR(base_info.st_mode)
                            or artifacts._resolve_path(base, strict=True) != base):
                        raise AssertionError("temporary root is redirected or changed")
                    artifacts._require_current_owner(base, base_info)
                    root_info = artifacts._existing_info(root)
                    if root_info is not None and (
                            artifacts._is_reparse_point(root, root_info)
                            or not stat.S_ISDIR(root_info.st_mode)
                            or artifacts._resolve_path(root, strict=True) != root):
                        raise AssertionError("temporary project root is redirected or changed")
                    if root_info is not None:
                        artifacts._require_current_owner(root, root_info)
                    root.relative_to(base)
                    shutil.rmtree(artifacts._io_path(base))
            finally:
                temporary.cleanup()

    def test_context_resolution_delegates_to_real_binding(self):
        with self.bound_context() as (expected, thread_id, transcript):
            actual = artifacts.resolve_project_context(
                session_id=thread_id, transcript_path=str(transcript)
            )
            self.assertEqual(actual, expected)

    def test_default_path_lookup_does_not_create_project_state(self):
        with self.bound_context() as (ctx, _, _):
            path = artifacts.project_artifact_path(ctx, "tasks/task-1/CHECKPOINT.md")
            self.assertEqual(path, ctx.project_root / ".cux" / "tasks" / "task-1" / "CHECKPOINT.md")
            self.assertFalse((ctx.project_root / ".cux" / "tasks").exists())

    def test_relative_paths_reject_absolute_and_traversal_forms(self):
        with self.bound_context() as (ctx, _, _):
            invalid = (
                "../outside",
                "tasks/../outside",
                "/absolute/path",
                "C:/outside",
                "tasks\\task-1\\file.json",
                "tasks//task-1/file.json",
                "CON/file.json",
            )
            for value in invalid:
                with self.subTest(value=value), self.assertRaises(artifacts.ProjectArtifactPathError):
                    artifacts.project_artifact_path(ctx, value)

    def test_symlink_component_is_rejected(self):
        with self.bound_context() as (ctx, _, _):
            cux = ctx.project_root / ".cux"
            outside = ctx.project_root.parent / "outside"
            outside.mkdir()
            try:
                (cux / "redirect").symlink_to(outside, target_is_directory=True)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"directory symlinks are unavailable: {exc}")
            with self.assertRaises(artifacts.ProjectArtifactPathError):
                artifacts.project_artifact_path(ctx, "redirect/state.json")

    def test_unresolved_context_can_only_read_its_binding_path(self):
        with self.bound_context() as (ctx, _, _):
            provisional = binding.ProjectContext(
                project_root=ctx.project_root,
                project_id="unresolved",
                thread_id=ctx.thread_id,
                host_id=ctx.host_id,
                device_id=None,
            )
            path = artifacts.project_artifact_path(
                provisional, f"project-bindings/{ctx.host_id}/{ctx.thread_id}.json"
            )
            self.assertTrue(path.is_file())
            with self.assertRaises(artifacts.ProjectArtifactOwnerError):
                artifacts.project_artifact_path(provisional, "tasks/task-1/state.json")
            with self.assertRaises(artifacts.ProjectArtifactOwnerError):
                artifacts.project_artifact_path(
                    provisional, f"project-bindings/{ctx.host_id}/{ctx.thread_id}.json", create_parent=True
                )

    def test_foreign_host_device_and_thread_scopes_are_rejected(self):
        with self.bound_context(device_id="device-1") as (ctx, _, _):
            paths = (
                "locks/other-host/key.lock",
                "rotation/other-host/state.json",
                "telemetry/other-host/events.jsonl",
                "zone-bindings/other-host/state.json",
                "project-bindings/other-host/" + ctx.thread_id + ".json",
                "credentials/other-device/" + ctx.thread_id + "/key.json",
                "credentials/device-1/00000000-0000-4000-8000-000000000099/key.json",
            )
            for relative in paths:
                with self.subTest(relative=relative), self.assertRaises(artifacts.ProjectArtifactOwnerError):
                    artifacts.project_artifact_path(ctx, relative, create_parent=True)
            self.assertFalse((ctx.project_root / ".cux" / "locks" / "other-host").exists())
            self.assertFalse((ctx.project_root / ".cux" / "credentials" / "other-device").exists())

        with self.bound_context() as (ctx, _, _):
            with self.assertRaises(artifacts.ProjectArtifactOwnerError):
                artifacts.project_artifact_path(
                    ctx, f"credentials/device-1/{ctx.thread_id}/key.json"
                )

    def test_missing_and_wrong_type_files_are_distinct(self):
        with self.bound_context() as (ctx, _, _):
            with self.assertRaises(FileNotFoundError):
                artifacts.read_project_artifact(ctx, "state/missing.json")
            directory = ctx.project_root / ".cux" / "state" / "directory"
            directory.mkdir(parents=True)
            with self.assertRaises(artifacts.ProjectArtifactPathError):
                artifacts.read_project_artifact(ctx, "state/directory")

    def test_unreadable_file_raises_permission_error_when_supported(self):
        if os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() == 0:
            self.skipTest("the test process cannot reliably observe POSIX mode denial")
        with self.bound_context() as (ctx, _, _):
            path = artifacts.atomic_write_project_artifact(ctx, "state/private.json", b"value")
            path.chmod(0)
            try:
                with self.assertRaises(PermissionError):
                    artifacts.read_project_artifact(ctx, "state/private.json")
            finally:
                path.chmod(0o600)

    def test_windows_owner_sid_comparison(self):
        self.assertTrue(artifacts._same_windows_owner("S-1-5-21-1001", "S-1-5-21-1001"))
        self.assertFalse(artifacts._same_windows_owner("S-1-5-21-1002", "S-1-5-21-1001"))

    def test_windows_administrator_owner_exception_is_path_and_membership_scoped(self):
        root = Path(os.path.abspath("confirmed-project"))
        administrator_sid = "S-1-5-32-544"
        current_sid = "S-1-5-21-1001"
        allowed_paths = (("root", root), ("root .gitignore", root / ".gitignore"))
        denied_paths = (
            (".cux", root / ".cux"),
            (".cux child", root / ".cux" / "state.json"),
            ("nested ignore", root / "nested" / ".gitignore"),
            ("other root", root.parent / "other-project"),
            ("traversal", root / "nested" / ".." / ".gitignore"),
        )

        for label, path in allowed_paths:
            with self.subTest(path=label):
                self.assertFalse(artifacts._windows_owner_is_accepted(
                    administrator_sid, current_sid,
                    path=path,
                    confirmed_root=root,
                    current_user_is_administrator=False,
                ))
                self.assertFalse(artifacts._windows_owner_is_accepted(
                    administrator_sid, current_sid,
                    path=path,
                    confirmed_root=root,
                    current_user_is_administrator=None,
                ))

        for label, path in denied_paths:
            with self.subTest(path=label):
                self.assertFalse(artifacts._windows_owner_is_accepted(
                    administrator_sid, current_sid,
                    path=path,
                    confirmed_root=root,
                    current_user_is_administrator=None,
                ))

        self.assertTrue(artifacts._windows_owner_is_accepted(
            current_sid, current_sid,
            path=root / ".cux" / "state.json",
            confirmed_root=root,
            current_user_is_administrator=None,
        ))
        self.assertFalse(artifacts._windows_owner_is_accepted(
            "S-1-5-21-1002", current_sid,
            path=root,
            confirmed_root=root,
            current_user_is_administrator=None,
        ))
        self.assertFalse(artifacts._windows_owner_is_accepted(
            administrator_sid, current_sid,
            path=root,
            confirmed_root=None,
            current_user_is_administrator=None,
        ))

    def test_hard_linked_regular_file_is_rejected(self):
        with self.bound_context() as (ctx, _, _):
            path = artifacts.atomic_write_project_artifact(ctx, "state/linked.json", b"one")
            alias = path.with_name("linked-copy.json")
            try:
                os.link(path, alias)
            except OSError as exc:
                self.skipTest(f"hard links are unavailable: {exc}")
            with self.assertRaises(artifacts.ProjectArtifactPathError):
                artifacts.read_project_artifact(ctx, "state/linked.json")

    def test_shared_task_write_requires_binding_owner_before_parent_creation(self):
        with self.bound_context() as (ctx, _, _):
            with self.assertRaises(artifacts.ProjectArtifactOwnerError):
                artifacts.project_artifact_path(
                    ctx, "tasks/task-1/state.json", create_parent=True
                )
            self.assertFalse((ctx.project_root / ".cux" / "tasks" / "task-1").exists())

    def test_matching_shared_owner_allows_two_sequential_lock_acquisitions(self):
        with self.bound_context(shared_owner=True) as (ctx, _, _):
            relative = "tasks/task-1/state.json"
            with artifacts.project_lock(ctx, relative):
                pass
            with artifacts.project_lock(ctx, relative):
                pass
            lock_path = (ctx.project_root / ".cux" / "locks" / ctx.host_id / "tasks" / "task-1"
                         / "state.json.lock")
            self.assertTrue(lock_path.is_file())

    def test_atomic_write_replaces_existing_file_and_leaves_no_temporary_file(self):
        with self.bound_context() as (ctx, _, _):
            path = artifacts.atomic_write_project_artifact(ctx, "state/value.json", b"first")
            same_path = artifacts.atomic_write_project_artifact(ctx, "state/value.json", "second")
            self.assertEqual(path, same_path)
            self.assertEqual(artifacts.read_project_artifact(ctx, "state/value.json"), b"second")
            self.assertEqual(list(path.parent.glob(".value.json.*.tmp")), [])

    def test_atomic_write_checks_exact_previous_bytes_and_absence(self):
        with self.bound_context() as (ctx, _, _):
            relative = "state/revision.json"
            path = artifacts.atomic_write_project_artifact(
                ctx, relative, b"accepted", expected_previous=None
            )
            with self.assertRaises(artifacts.ProjectArtifactPathError):
                artifacts.atomic_write_project_artifact(
                    ctx, relative, b"replacement", expected_previous=None
                )

            original_mkstemp = artifacts.tempfile.mkstemp

            def edit_same_file_after_snapshot(*args, **kwargs):
                result = original_mkstemp(*args, **kwargs)
                path.write_bytes(b"foreign-edit")
                return result

            with patch.object(
                artifacts.tempfile, "mkstemp", side_effect=edit_same_file_after_snapshot
            ):
                with self.assertRaises(artifacts.ProjectArtifactPathError):
                    artifacts.atomic_write_project_artifact(
                        ctx, relative, b"replacement", expected_previous=b"accepted"
                    )
            self.assertEqual(artifacts.read_project_artifact(ctx, relative), b"foreign-edit")
            self.assertEqual(list(path.parent.glob(".revision.json.*.tmp")), [])

    def test_long_local_path_binding_write_replacement_and_lock(self):
        with self.bound_context() as (ctx, _, _):
            segments = tuple("segment-" + char * 52 for char in "abcd")
            relative = "state/" + "/".join((*segments, "artifact.json"))
            path = artifacts.project_artifact_path(ctx, relative)
            self.assertGreater(len(os.fspath(path)), 260)
            self.assertFalse(os.fspath(path).startswith("\\\\?\\"))

            first_path = artifacts.atomic_write_project_artifact(ctx, relative, b"first")
            self.assertEqual(first_path, path)
            self.assertEqual(artifacts.read_project_artifact(ctx, relative), b"first")
            replacement_path = artifacts.atomic_write_project_artifact(ctx, relative, b"second")
            self.assertEqual(replacement_path, path)
            self.assertEqual(artifacts.read_project_artifact(ctx, relative), b"second")

            with artifacts.project_lock(ctx, relative):
                self.assertEqual(artifacts.read_project_artifact(ctx, relative), b"second")

            with os.scandir(artifacts._io_path(path.parent)) as entries:
                temporary_names = [entry.name for entry in entries
                                   if entry.name.startswith(".artifact.json.") and entry.name.endswith(".tmp")]
            self.assertEqual(temporary_names, [])


if __name__ == "__main__":
    unittest.main()
