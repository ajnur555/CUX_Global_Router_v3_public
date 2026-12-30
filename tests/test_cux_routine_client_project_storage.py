"""Device-scoped Routine path regressions using the standard CUX binder."""

from contextlib import contextmanager
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1] / "cux-v3" / "tools"
sys.path.insert(0, str(TOOLS))

import cux_artifacts_binding as binding
import cux_artifacts_migration as migration
import cux_artifacts_project as project
import cux_routine_client_project_storage as routine


class RoutineDevicePathTests(unittest.TestCase):
    @contextmanager
    def workspace(self):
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
            def bind(device_id, thread_id=thread_id):
                os.environ["CODEX_THREAD_ID"] = thread_id
                transcript = sessions / ("rollout-test-" + thread_id + ".jsonl")
                if not transcript.exists():
                    transcript.write_text(json.dumps({"type": "session_meta", "payload": {
                        "id": thread_id, "session_id": thread_id, "cwd": str(root),
                        "runtime_workspace_roots": [str(root)],
                    }}) + "\n", encoding="utf-8")
                request = {
                    "thread": {"id": thread_id, "hostId": "native-host", "cwd": str(root)},
                    "project": {"projectId": project_id, "hostId": "native-host", "path": str(root),
                                "rootPaths": [str(root)], "catalog_complete": True},
                    "membership": {"id": thread_id, "projectId": project_id, "hostId": "native-host",
                                   "cwd": str(root), "history_complete": True},
                    "native_ref": "test:native-readback", "connection": "connected",
                    "device_id": device_id, "device_ref": "test:device", "owners": [],
                    "registration_operator": None,
                }
                return binding.bind(request)

            with patch.dict(os.environ, {"CODEX_THREAD_ID": thread_id, "CODEX_HOME": str(home),
                                        "XDG_DATA_HOME": str(base / "xdg-data")}):
                yield root, thread_id, bind
        finally:
            try:
                base = Path(temporary.name)
                if root != base / "project":
                    raise AssertionError("temporary project root changed")
                base_info = project._existing_info(base)
                if base_info is not None:
                    if (project._is_reparse_point(base, base_info)
                            or not stat.S_ISDIR(base_info.st_mode)
                            or project._resolve_path(base, strict=True) != base):
                        raise AssertionError("temporary root is redirected or changed")
                    project._require_current_owner(base, base_info)
                    root_info = project._existing_info(root)
                    if root_info is not None and (
                            project._is_reparse_point(root, root_info)
                            or not stat.S_ISDIR(root_info.st_mode)
                            or project._resolve_path(root, strict=True) != root):
                        raise AssertionError("temporary project root is redirected or changed")
                    if root_info is not None:
                        project._require_current_owner(root, root_info)
                    root.relative_to(base)
                    shutil.rmtree(project._io_path(base))
            finally:
                temporary.cleanup()

    def assert_ntfs_when_native(self, path):
        if os.name != "nt":
            return
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        get_volume = kernel32.GetVolumeInformationW
        get_volume.argtypes = [
            wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR, wintypes.DWORD,
        ]
        get_volume.restype = wintypes.BOOL
        serial, maximum_component, flags = wintypes.DWORD(), wintypes.DWORD(), wintypes.DWORD()
        filesystem = ctypes.create_unicode_buffer(32)
        ok = get_volume(str(path.anchor), None, 0, ctypes.byref(serial),
                        ctypes.byref(maximum_component), ctypes.byref(flags),
                        filesystem, len(filesystem))
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())
        self.assertEqual(filesystem.value.casefold(), "ntfs")

    def test_device_key_is_reversible_and_keeps_legacy_spelling(self):
        source = "remote-control:env_0123456789abcdef"
        key = "~" + source.encode("utf-8").hex()
        self.assertEqual(project.device_key(source), key)
        self.assertEqual(project.device_key("legacy-Device_1"), "legacy-Device_1")
        self.assertEqual(project.device_key("~legacy-code"), "~legacy-code")
        self.assertEqual(project.device_key("remote:control:env_AbC"),
                         "~" + "remote:control:env_AbC".encode("utf-8").hex())
        self.assertNotEqual(project.device_key("remote-control:env_abcdef"),
                            project.device_key("remote-control:env_abcdeF"))
        self.assertNotEqual(project.device_key("remote-control:env_é"),
                            project.device_key("remote-control:env_e\u0301"))
        for invalid in ("remote-control:..:env", "remote-control::env", "remote-control:env/a"):
            with self.subTest(invalid=invalid), self.assertRaises(project.ProjectArtifactPathError):
                project.device_key(invalid)
        with self.assertRaises(project.ProjectArtifactPathError):
            project.device_key("x" * 127 + ":yy")

    def test_both_device_trees_and_unit_locks_use_the_confirmed_key(self):
        source = "remote-control:env_0123456789abcdef"
        with self.workspace() as (root, thread_id, bind):
            ctx = bind(source)
            key = project.device_key(ctx.device_id)
            self.assert_ntfs_when_native(root)
            primary = routine._root(ctx, "routine-primary")
            credentials = routine._root(ctx, "credentials")
            self.assertEqual(primary, f"routine-primary/{key}/{thread_id}")
            self.assertEqual(credentials, f"credentials/{key}/{thread_id}")

            primary_path = project.project_artifact_path(
                ctx, primary + f"/primary-{thread_id}-local.json", create_parent=True
            )
            credential_name = "primary-author-pregrant.dpapi"
            credential_path = project.project_artifact_path(
                ctx, credentials + "/" + credential_name, create_parent=True
            )
            self.assertEqual(primary_path, root / ".cux" / primary / f"primary-{thread_id}-local.json")
            self.assertEqual(credential_path, root / ".cux" / credentials / credential_name)

            with project.project_lock(ctx, primary + "/.unit"):
                pass
            with project.project_lock(ctx, credentials + "/" + credential_name + "/.unit"):
                pass

            members = routine.primary_members(ctx)
            routine._check_names(ctx, primary, members)
            with self.assertRaises(routine.RoutineError):
                routine._check_names(ctx, primary, {**members, "unexpected.json": None})
            if sys.platform == "win32":
                routine._check_names(ctx, credentials + "/" + credential_name, {".": None})
            elif sys.platform == "darwin":
                routine._check_names(ctx, credentials + "/" + "a" * 64 + ".keychain", {".": None})
            else:
                with self.assertRaises(routine.RoutineError):
                    routine._check_names(ctx, credentials + "/" + credential_name, {".": None})

            with self.assertRaises(project.ProjectArtifactPathError):
                project.project_artifact_path(
                    ctx, f"credentials/{source}/{thread_id}/key.json"
                )
            for relative in (
                f"credentials/{key.upper()}/{thread_id}/key.json",
                f"credentials/{key}/{thread_id[:-1]}9/key.json",
                f"routine-primary/{key}/other-thread/primary-{thread_id}-local.json",
                f"routine-primary/{key}/../{thread_id}/primary-{thread_id}-local.json",
            ):
                expected = (project.ProjectArtifactPathError if ".." in relative
                            else project.ProjectArtifactOwnerError)
                with self.subTest(relative=relative), self.assertRaises(expected):
                    project.project_artifact_path(ctx, relative, create_parent=True)

    def test_routine_names_are_enforced_at_all_path_entry_points(self):
        with self.workspace() as (root, thread_id, bind):
            ctx = bind("legacy-device")
            credentials = routine._root(ctx, "credentials")
            primary = routine._root(ctx, "routine-primary")
            other = "00000000-0000-4000-8000-000000000009"
            valid_credential = "primary-author-pregrant.dpapi"
            valid_record = f"primary-{thread_id}-local.json"
            for relative in (
                credentials + "/arbitrary.dpapi",
                credentials + "/" + valid_credential + "/nested",
                credentials + "/.unit",
                primary + "/arbitrary.json",
                primary + f"/primary-{other}-local.json",
                primary + "/nested/" + valid_record,
                primary + "/" + valid_record + "/.unit",
            ):
                with self.subTest(relative=relative):
                    with self.assertRaises(project.ProjectArtifactPathError):
                        project.project_artifact_path(ctx, relative, create_parent=True)
                    with self.assertRaises(project.ProjectArtifactPathError):
                        project.read_project_artifact(ctx, relative)
                    with self.assertRaises(project.ProjectArtifactPathError):
                        project.atomic_write_project_artifact(ctx, relative, b"data")
                    with self.assertRaises(project.ProjectArtifactPathError):
                        with project.project_lock(ctx, relative):
                            self.fail("invalid lock was acquired")
            for relative in (credentials, credentials + "/" + valid_credential,
                             credentials + "/" + valid_credential + "/.unit", primary,
                             primary + "/.unit", primary + "/primary-anchor",
                             primary + "/" + valid_record,
                             primary + "/primary-" + "a" * 32 + "-verified.json",
                             credentials + "/" + "a" * 64 + ".keychain"):
                with self.subTest(valid=relative):
                    project.project_artifact_path(ctx, relative)
            identity = SimpleNamespace(thread_id=thread_id, device_id=ctx.device_id,
                                       native_project_id=ctx.project_id)
            for name in (valid_credential + "/.unit", "arbitrary.dpapi"):
                with self.assertRaises(routine.RoutineError):
                    routine.credential_path(thread_id, name, identity=identity, create_parent=True)
            for name in ("nested/" + valid_record, f"primary-{other}-local.json", ".unit"):
                with self.assertRaises(routine.RoutineError):
                    routine.record_path(identity, name, create_parent=True)
            for relative in (credentials + "/" + valid_credential, primary + "/" + valid_record):
                with self.assertRaises(project.ProjectArtifactPathError):
                    with project.project_lock(ctx, relative):
                        self.fail("non-unit lock was acquired")
            for unit in (credentials + "/arbitrary.dpapi", primary + "/nested"):
                with self.assertRaises((routine.RoutineError, project.ProjectArtifactPathError)):
                    routine._read(ctx, unit)
            self.assertFalse((root / ".cux" / credentials).exists())
            self.assertFalse((root / ".cux" / primary).exists())

    def test_legacy_and_colon_device_collision_is_refused_before_file_access(self):
        source = "remote-control:env_0123456789abcdef"
        key = project.device_key(source)
        member = "primary-00000000-0000-4000-8000-000000000001-local.json"
        with self.workspace() as (root, thread_id, bind):
            colon = bind(source)
            unit = routine._root(colon, "routine-primary")
            relative = unit + "/" + member
            old_path = root / ".cux" / unit / member
            project._io_path(old_path.parent).mkdir(parents=True)
            project._io_path(old_path).write_bytes(b"legacy owner")
            with self.assertRaises(project.ProjectArtifactOwnerError):
                project.project_artifact_path(colon, relative)
            with self.assertRaises(project.ProjectArtifactOwnerError):
                project.read_project_artifact(colon, relative)
            with self.assertRaises(project.ProjectArtifactOwnerError):
                project.atomic_write_project_artifact(colon, relative, b"replacement")
            self.assertEqual(project._io_path(old_path).read_bytes(), b"legacy owner")

        with self.workspace() as (_, _, bind):
            legacy = bind(key)
            relative = routine._root(legacy, "routine-primary") + "/" + member
            project.atomic_write_project_artifact(legacy, relative, b"legacy owner")
            self.assertEqual(project.read_project_artifact(legacy, relative), b"legacy owner")

    def test_foreign_marker_blocks_both_device_spellings_even_without_tree(self):
        source = "remote-control:env_0123456789abcdef"
        key = project.device_key(source)
        for bound, owner in ((source, key), (key, source)):
            with self.subTest(bound=bound), self.workspace() as (root, thread_id, bind):
                ctx = bind(bound)
                unit = routine._root(ctx, "routine-primary")
                marker = {
                    "version": 1, "unit": unit, "project_id": ctx.project_id,
                    "host_id": ctx.host_id, "device_id": owner,
                    "thread_id": thread_id, "kind": "new", "evidence_ref": "test:isolated",
                    "revision": "path-regression", "sources": routine.primary_members(ctx),
                    "state": "authorized", "hashes": {},
                }
                raw = migration._put_marker(ctx, unit, marker)
                for suffix in ("", "/.unit", "/primary-" + thread_id + "-local.json"):
                    with self.assertRaises(project.ProjectArtifactOwnerError):
                        project.project_artifact_path(ctx, unit + suffix)
                project._io_path(root / ".cux" / unit).mkdir(parents=True)
                with self.assertRaises(project.ProjectArtifactOwnerError):
                    project.project_artifact_path(ctx, unit + "/primary-" + thread_id + "-local.json")
                self.assertEqual(project.read_project_artifact(ctx, migration._marker(unit)), raw)

        with self.workspace() as (_, thread_id, bind):
            ctx = bind(source)
            unit = routine._root(ctx, "credentials") + "/primary-author-pregrant.dpapi"
            marker = {"version": 1, "unit": unit, "project_id": ctx.project_id,
                      "host_id": ctx.host_id, "device_id": key, "thread_id": thread_id,
                      "kind": "new", "evidence_ref": "test:isolated", "revision": "initial",
                      "sources": {".": None}, "state": "authorized", "hashes": {}}
            raw = migration._put_marker(ctx, unit, marker)
            for suffix in ("", "/.unit"):
                with self.assertRaises(project.ProjectArtifactOwnerError):
                    project.project_artifact_path(ctx, unit + suffix)
            self.assertEqual(project.read_project_artifact(ctx, migration._marker(unit)), raw)

    @unittest.skipUnless(os.name == "nt", "case-insensitive native Windows path check")
    def test_case_variant_legacy_name_does_not_alias_encoded_device(self):
        source = "remote-control:env_0123456789abcdef"
        key = project.device_key(source)
        legacy_name = key.upper()
        thread_id = "00000000-0000-4000-8000-000000000001"
        relative = f"routine-primary/{legacy_name}/{thread_id}/primary-{thread_id}-local.json"
        with self.workspace() as (root, _, bind):
            colon = bind(source)
            old_path = root / ".cux" / relative
            project._io_path(old_path.parent).mkdir(parents=True)
            project._io_path(old_path).write_bytes(b"legacy case variant")
            encoded_relative = f"routine-primary/{key}/{thread_id}/primary-{thread_id}-local.json"
            with self.assertRaises(project.ProjectArtifactOwnerError):
                project.project_artifact_path(colon, encoded_relative)
            self.assertEqual(project._io_path(old_path).read_bytes(), b"legacy case variant")

    @unittest.skipUnless(os.name == "nt", "case-insensitive native Windows unit locks")
    def test_authorized_legacy_case_variant_reserves_spelling_before_data_exists(self):
        source = "remote-control:env_0123456789abcdef"
        with self.workspace() as (root, thread_id, bind), patch.object(
                routine, "_windows_roots", return_value=[root.parent / "empty-legacy"]):
            old = bind(project.device_key(source).upper())
            unit = routine._root(old, "routine-primary")
            evidence = dict(kind="new", evidence_ref="test:isolated", revision="old",
                            members=routine.primary_members(old))
            routine.attest_unit(old, unit, evidence)
            marker, snapshot = migration._read_marker(old, unit)
            self.assertEqual(marker["state"], "authorized")
            self.assertFalse(project._io_path(root / ".cux" / unit).exists())
            lock = root / ".cux" / "locks" / old.host_id / unit / ".unit.lock"
            self.assertTrue(project._io_path(lock).is_file())

            # Keep both real bindings separate while sharing this isolated unit store.
            current = project.project_artifact_path(old, binding._relative(old.host_id, thread_id))
            saved = current.rename(root.parent / "old-binding.json")
            try:
                new = bind(source)
                other = routine._root(new, "routine-primary")
                self.assertNotEqual(unit, other)
                with self.assertRaises(project.ProjectArtifactOwnerError):
                    routine.attest_unit(new, other, dict(evidence, revision="new"))
                self.assertFalse((root / ".cux" / migration._marker(other)).exists())
                self.assertFalse(project._io_path(root / ".cux" / other).exists())
            finally:
                saved.replace(current)
            self.assertEqual(migration._read_marker(old, unit), (marker, snapshot))
            routine.attest_unit(old, unit, evidence)
            path = root / ".cux" / unit / f"primary-{thread_id}-local.json"
            routine.create_record(path, b"legacy owner")
            self.assertEqual(routine.read_record(path), b"legacy owner")

    @unittest.skipUnless(sys.platform.startswith("linux"), "case-sensitive Linux device paths")
    def test_distinct_case_sensitive_devices_keep_independent_units(self):
        with self.workspace() as (root, thread_id, bind):
            devices = (("Device", thread_id), ("device", thread_id[:-1] + "9"))
            for name, thread in devices:
                ctx = bind(name, thread)
                unit = routine._root(ctx, "routine-primary")
                routine.attest_unit(ctx, unit, dict(kind="new", evidence_ref="test:isolated",
                                                   revision=name, members=routine.primary_members(ctx)))
                path = root / ".cux" / unit / f"primary-{thread}-local.json"
                routine.create_record(path, name.encode())
            tree = root / ".cux" / "routine-primary"
            self.assertFalse((tree / "Device").samefile(tree / "device"))
            for name, thread in devices:
                ctx = bind(name, thread)
                unit = routine._root(ctx, "routine-primary")
                marker, _ = migration._read_marker(ctx, unit)
                self.assertEqual((marker["device_id"], marker["thread_id"]), (name, thread))
                path = root / ".cux" / unit / f"primary-{thread}-local.json"
                self.assertEqual(routine.read_record(path), name.encode())

    @unittest.skipUnless(sys.platform.startswith("linux"), "native isolated Linux XDG storage")
    def test_linux_legacy_primary_migration_and_reopen(self):
        import cux_linux_credentials as linux

        source = "remote-control:env_0123456789abcdef"
        with self.workspace() as (root, thread_id, bind):
            ctx = bind(source)
            unit = routine._root(ctx, "routine-primary")
            members = routine.primary_members(ctx)
            old_name = f"primary-{thread_id}-local.json"
            new_name = f"primary-{thread_id}-binding.json"
            old_path = linux.root() / thread_id / old_name
            old_bytes = b"isolated historical primary record"
            linux.prepare(old_path)
            linux.create(old_path, old_bytes)
            members[old_name] = {"paths": [str(old_path)],
                                 "sha256": hashlib.sha256(old_bytes).hexdigest()}
            routine.attest_unit(ctx, unit, {"kind": "legacy", "evidence_ref": "test:isolated",
                                          "revision": "legacy-1", "members": members})
            identity = SimpleNamespace(thread_id=thread_id, device_id=source,
                                       native_project_id=ctx.project_id)
            old_target = routine.record_path(identity, old_name)
            new_target = routine.record_path(identity, new_name)
            self.assertEqual(old_target, root / ".cux" / unit / old_name)
            self.assertEqual(routine.read_record(old_target), old_bytes)
            routine.create_record(new_target, b"isolated new binding")
            self.assertEqual(routine.read_record(old_target), old_bytes)
            self.assertEqual(routine.read_record(new_target), b"isolated new binding")
            self.assertEqual(linux.read(old_path), old_bytes)
            marker, _ = migration._read_marker(ctx, unit)
            self.assertEqual(marker["device_id"], source)
            self.assertEqual(marker["unit"], unit)
            self.assertEqual(marker["state"], "complete")
            self.assertEqual(project.read_project_artifact(ctx, unit + "/" + old_name), old_bytes)
            with self.assertRaises(routine.RoutineError):
                routine.record_path(SimpleNamespace(thread_id=thread_id, device_id=project.device_key(source),
                                                    native_project_id=ctx.project_id), old_name)
            with self.assertRaises(routine.RoutineError):
                routine.create_record(new_target, b"replacement")


if __name__ == "__main__":
    unittest.main()
