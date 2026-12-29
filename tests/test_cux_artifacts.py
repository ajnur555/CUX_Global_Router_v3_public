"""Windows artifact-path regressions; run on DEV, with Windows decisions mocked."""

import contextlib
import ctypes
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1] / "cux-v3" / "tools"
sys.path.insert(0, str(TOOLS))

import cux_artifacts
import cux_launch
import cux_packet
import cux_runner


class FakeWindowsApi:
    def __init__(self, known_local, *, parents=None, families=None, creation_times=None, reparse_paths=()):
        self.known_local = str(known_local)
        self.parents = dict(parents or {})
        self.families = dict(families or {})
        self.creation_times = dict(creation_times or {})
        self.reparse_paths = {Path(path) for path in reparse_paths}
        self.closed = []
        self.package_error_pid = None

    def known_local_app_data(self):
        return self.known_local

    def process_parent_map(self):
        return dict(self.parents)

    def open_process(self, pid):
        return pid

    def process_creation_time(self, handle):
        return self.creation_times[handle]

    def package_family_name(self, handle):
        if handle == self.package_error_pid:
            raise OSError("mock package identity failure")
        return self.families.get(handle)

    def close_handle(self, handle):
        self.closed.append(handle)

    def is_reparse_point(self, path):
        return Path(path) in self.reparse_paths


class FakeWinFunction:
    def __init__(self, callback=None):
        self.callback = callback or (lambda *args: 1)
        self.argtypes = None
        self.restype = None

    def __call__(self, *args):
        return self.callback(*args)


def make_fake_win32_loader(functions=None):
    functions = functions or {}
    names = {
        "kernel32": (
            "CreateToolhelp32Snapshot", "Process32FirstW", "Process32NextW", "OpenProcess",
            "GetProcessTimes", "GetPackageFamilyName", "CloseHandle", "GetFileAttributesW",
        ),
        "shell32": ("SHGetKnownFolderPath",),
        "ole32": ("CoTaskMemFree",),
    }
    libraries = {}
    for library, exports in names.items():
        libraries[library] = type("FakeLibrary", (), {
            name: functions.get(name, FakeWinFunction()) for name in exports
        })()

    def load_library(name, *, use_last_error):
        if not use_last_error:
            raise AssertionError("Win32 bindings must preserve last-error state")
        return libraries[name]

    return load_library, libraries


class ArtifactPathTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.local = self.base / "local"
        self.cux = self.local / "CUX"
        self.cux.mkdir(parents=True)
        self.outside = self.base / "outside"
        self.outside.mkdir()
        self.env = {"LOCALAPPDATA": str(self.local)}

    def check(self, path, *, require_child=True):
        return cux_artifacts.validate_artifact_path(
            path, local_app_data=self.env.get("LOCALAPPDATA"), require_child=require_child, legacy_read=True
        )

    def virtual_roots(self):
        redirected = self.local / "Packages" / cux_artifacts._CODEX_PACKAGE_FAMILY_NAME / "LocalCache" / "Local" / "CUX"
        candidate = self.cux / "tasks" / "packet.json"

        def resolve(path):
            lexical = Path(path).expanduser()
            relative = cux_artifacts._path_is_lexically_beneath(lexical, self.cux)
            if relative is not None and relative.parts:
                return (redirected / Path(*relative.parts)).resolve(strict=False)
            return lexical.resolve(strict=False)

        return redirected, candidate, resolve

    def fake_package_api(self, **kwargs):
        defaults = {
            "parents": {700: 701, 701: 702, 702: 0},
            "families": {700: None, 701: cux_artifacts._CODEX_PACKAGE_FAMILY_NAME},
            "creation_times": {700: 300, 701: 200, 702: 100},
        }
        defaults.update(kwargs)
        return FakeWindowsApi(self.local, **defaults)

    def test_allows_child_and_rejects_root_or_outside(self):
        self.assertEqual(self.check(self.cux / "stage" / "packet.json"), (self.cux / "stage" / "packet.json").resolve())
        with self.assertRaises(cux_artifacts.ArtifactPathError):
            self.check(self.cux)
        with self.assertRaises(cux_artifacts.ArtifactPathError):
            self.check(self.outside / "packet.json")

    def test_rejects_missing_localappdata_and_syncedfolder_components(self):
        with self.assertRaises(cux_artifacts.ArtifactPathError):
            cux_artifacts.validate_artifact_path(self.cux / "packet.json", local_app_data=None)
        synced_local = self.base / "SyncedFolder2" / "local"
        synced_cux = synced_local / "CUX"
        synced_cux.mkdir(parents=True)
        with self.assertRaises(cux_artifacts.ArtifactPathError):
            cux_artifacts.validate_artifact_path(synced_cux / "packet.json", local_app_data=str(synced_local))
        mixed_case = self.base / "sYnCeDfOlDeR" / "local"
        (mixed_case / "CUX").mkdir(parents=True)
        with self.assertRaises(cux_artifacts.ArtifactPathError):
            cux_artifacts.validate_artifact_path(mixed_case / "CUX" / "ledger.json", local_app_data=str(mixed_case))

    def test_rejects_symlink_escape(self):
        link = self.cux / "escape"
        try:
            link.symlink_to(self.outside, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlink creation unavailable: {exc}")
        with self.assertRaises(cux_artifacts.ArtifactPathError):
            self.check(link / "ledger.json")

    def test_rejects_cux_root_symlink_escape(self):
        linked_local = self.base / "linked-local"
        linked_local.mkdir()
        try:
            (linked_local / "CUX").symlink_to(self.outside, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlink creation unavailable: {exc}")
        with self.assertRaises(cux_artifacts.ArtifactPathError):
            cux_artifacts.validate_artifact_path(
                linked_local / "CUX" / "packet.json", local_app_data=str(linked_local)
            )

    def test_allows_only_verified_virtualized_codex_child(self):
        redirected, candidate, resolve = self.virtual_roots()
        api = self.fake_package_api()
        with patch.object(cux_artifacts, "_is_windows", return_value=True), \
                patch.object(cux_artifacts, "_resolve_path", side_effect=resolve), \
                patch.object(cux_artifacts, "_get_windows_api", return_value=api), \
                patch.object(cux_artifacts.os, "getpid", return_value=700):
            actual = cux_artifacts.validate_artifact_path(candidate, local_app_data=str(self.local), legacy_read=True)
        self.assertEqual(actual, redirected / "tasks" / "packet.json")
        self.assertEqual(api.closed, [700, 701])

    def test_virtualized_path_rejects_untrusted_identity_and_ancestry(self):
        redirected, candidate, resolve = self.virtual_roots()
        cases = []

        foreign = self.fake_package_api(families={700: None, 701: "Other.Package_abc"})
        foreign.families[702] = cux_artifacts._CODEX_PACKAGE_FAMILY_NAME
        cases.append(("foreign nearest package", foreign, str(self.local), None))

        no_package = self.fake_package_api(families={700: None, 701: None})
        cases.append(("no package ancestor", no_package, str(self.local), None))

        reused_pid = self.fake_package_api(creation_times={700: 100, 701: 101, 702: 50})
        cases.append(("reused parent pid", reused_pid, str(self.local), None))

        cycle = self.fake_package_api(parents={700: 701, 701: 700})
        cycle.families = {700: None, 701: None}
        cases.append(("ancestry cycle", cycle, str(self.local), None))

        wrong_local = self.fake_package_api()
        cases.append(("known folder mismatch", wrong_local, str(self.outside), None))

        package_error = self.fake_package_api()
        package_error.package_error_pid = 700
        cases.append(("package api error", package_error, str(self.local), None))

        missing_process = self.fake_package_api(parents={})
        cases.append(("missing process ancestry", missing_process, str(self.local), None))

        for label, api, declared_local, _ in cases:
            with self.subTest(case=label), \
                    patch.object(cux_artifacts, "_is_windows", return_value=True), \
                    patch.object(cux_artifacts, "_resolve_path", side_effect=resolve), \
                    patch.object(cux_artifacts, "_get_windows_api", return_value=api), \
                    patch.object(cux_artifacts.os, "getpid", return_value=700):
                with self.assertRaises(cux_artifacts.ArtifactPathError):
                    cux_artifacts.validate_artifact_path(candidate, local_app_data=declared_local, legacy_read=True)
            self.assertEqual(api.closed, sorted(set(api.closed)))

    def test_virtualized_path_rejects_unapproved_roots_and_reparse_components(self):
        redirected, candidate, resolve = self.virtual_roots()
        api = self.fake_package_api()
        evil = self.cux.parent / "CUXevil" / "tasks" / "packet.json"
        outside = self.outside / "packet.json"
        traversal = self.cux / ".." / "outside" / "packet.json"
        foreign_package_path = (
            self.local / "Packages" / "Other.Package_abc" / "LocalCache" / "Local" / "CUX" / "packet.json"
        )
        for path in (evil, outside, traversal, foreign_package_path, redirected):
            with self.subTest(path=path), \
                    patch.object(cux_artifacts, "_is_windows", return_value=True), \
                    patch.object(cux_artifacts, "_resolve_path", side_effect=resolve), \
                    patch.object(cux_artifacts, "_get_windows_api", return_value=api), \
                    patch.object(cux_artifacts.os, "getpid", return_value=700):
                with self.assertRaises(cux_artifacts.ArtifactPathError):
                    cux_artifacts.validate_artifact_path(path, local_app_data=str(self.local), legacy_read=True)

        symlink = self.cux / "linked" / "packet.json"
        api.reparse_paths.add(self.cux / "linked")
        with patch.object(cux_artifacts, "_is_windows", return_value=True), \
                patch.object(cux_artifacts, "_resolve_path", side_effect=resolve), \
                patch.object(cux_artifacts, "_get_windows_api", return_value=api), \
                patch.object(cux_artifacts.os, "getpid", return_value=700):
            with self.assertRaises(cux_artifacts.ArtifactPathError):
                cux_artifacts.validate_artifact_path(symlink, local_app_data=str(self.local), legacy_read=True)

    def test_win32_bindings_declare_abi_and_free_known_folder_on_success_or_error(self):
        storage = ctypes.create_unicode_buffer(str(self.local))
        allocated = ctypes.cast(storage, ctypes.c_void_p).value
        freed = []
        observed = {}

        def known_folder(guid, flags, token, output):
            observed["guid"] = ctypes.cast(guid, ctypes.POINTER(cux_artifacts._GUID)).contents
            observed["flags"] = flags
            observed["token"] = token
            ctypes.cast(
                output, ctypes.POINTER(ctypes.POINTER(ctypes.c_wchar))
            )[0] = ctypes.cast(storage, ctypes.POINTER(ctypes.c_wchar))
            return observed.get("result", 0)

        functions = {
            "SHGetKnownFolderPath": FakeWinFunction(known_folder),
            "CoTaskMemFree": FakeWinFunction(lambda pointer: freed.append(pointer.value)),
        }
        loader, libraries = make_fake_win32_loader(functions)
        bindings = cux_artifacts._Win32Bindings(loader=loader, last_error_getter=lambda: 0)
        self.assertEqual(
            libraries["shell32"].SHGetKnownFolderPath.argtypes,
            [ctypes.POINTER(cux_artifacts._GUID), ctypes.c_uint32, ctypes.c_void_p,
             ctypes.POINTER(ctypes.POINTER(ctypes.c_wchar))],
        )
        self.assertEqual(
            libraries["kernel32"].GetPackageFamilyName.argtypes,
            [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_wchar)],
        )
        self.assertEqual(
            libraries["kernel32"].GetProcessTimes.argtypes,
            [ctypes.c_void_p] + [ctypes.POINTER(cux_artifacts._FILETIME)] * 4,
        )
        self.assertEqual(
            ctypes.sizeof(cux_artifacts._PROCESSENTRY32W),
            556 + (12 if ctypes.sizeof(ctypes.c_void_p) == 8 else 0),
        )
        self.assertEqual(cux_artifacts._CtypesWindowsApi(bindings).known_local_app_data(), str(self.local))
        self.assertEqual(observed["flags"], cux_artifacts._KF_FLAG_NO_PACKAGE_REDIRECTION)
        self.assertIsNone(observed["token"])
        self.assertEqual(observed["guid"].Data1, 0xF1B32785)
        self.assertEqual(freed, [allocated])

        observed["result"] = -1
        with self.assertRaises(OSError):
            cux_artifacts._CtypesWindowsApi(bindings).known_local_app_data()
        self.assertEqual(freed, [allocated, allocated])

    def test_win32_package_identity_two_call_and_error_contract(self):
        family = cux_artifacts._CODEX_PACKAGE_FAMILY_NAME
        calls = []

        def get_family(handle, length_pointer, output):
            length = ctypes.cast(length_pointer, ctypes.POINTER(ctypes.c_uint32)).contents
            calls.append(output is None)
            if output is None:
                length.value = len(family) + 1
                return cux_artifacts._ERROR_INSUFFICIENT_BUFFER
            wide = ctypes.cast(output, ctypes.POINTER(ctypes.c_wchar))
            for index, character in enumerate(family + "\0"):
                wide[index] = character
            length.value = len(family) + 1
            return 0

        functions = {"GetPackageFamilyName": FakeWinFunction(get_family)}
        loader, _ = make_fake_win32_loader(functions)
        api = cux_artifacts._CtypesWindowsApi(
            cux_artifacts._Win32Bindings(loader=loader, last_error_getter=lambda: 0)
        )
        self.assertEqual(api.package_family_name(123), family)
        self.assertEqual(calls, [True, False])

        def no_package(handle, length_pointer, output):
            return cux_artifacts._APPMODEL_ERROR_NO_PACKAGE

        functions["GetPackageFamilyName"].callback = no_package
        self.assertIsNone(api.package_family_name(123))

        def unexpected_error(handle, length_pointer, output):
            return 5

        functions["GetPackageFamilyName"].callback = unexpected_error
        with self.assertRaises(OSError):
            api.package_family_name(123)

    def test_win32_process_snapshot_reports_errors_and_closes_handles(self):
        state = {"last_error": cux_artifacts._ERROR_NO_MORE_FILES, "closed": [], "dw_size": None}

        def snapshot(flags, process_id):
            self.assertEqual(flags, cux_artifacts._TH32CS_SNAPPROCESS)
            self.assertEqual(process_id, 0)
            return 123

        def first(handle, entry_pointer):
            entry = ctypes.cast(entry_pointer, ctypes.POINTER(cux_artifacts._PROCESSENTRY32W)).contents
            state["dw_size"] = int(entry.dwSize)
            entry.th32ProcessID = 700
            entry.th32ParentProcessID = 701
            return 1

        def next_entry(handle, entry_pointer):
            return 0

        functions = {
            "CreateToolhelp32Snapshot": FakeWinFunction(snapshot),
            "Process32FirstW": FakeWinFunction(first),
            "Process32NextW": FakeWinFunction(next_entry),
            "CloseHandle": FakeWinFunction(lambda handle: state["closed"].append(handle) or 1),
        }
        loader, _ = make_fake_win32_loader(functions)
        bindings = cux_artifacts._Win32Bindings(
            loader=loader, last_error_getter=lambda: state["last_error"]
        )
        api = cux_artifacts._CtypesWindowsApi(bindings)
        self.assertEqual(api.process_parent_map(), {700: 701})
        self.assertEqual(state["dw_size"], ctypes.sizeof(cux_artifacts._PROCESSENTRY32W))
        self.assertEqual(state["closed"], [123])

        state["last_error"] = 5
        state["closed"].clear()
        with self.assertRaises(OSError):
            api.process_parent_map()
        self.assertEqual(state["closed"], [123])

    def test_win32_snapshot_idle_process_does_not_block_verified_ancestry(self):
        state = {"index": 0, "closed": []}
        rows = [(0, 0), (700, 701), (701, 0)]

        def write_row(entry_pointer):
            entry = ctypes.cast(entry_pointer, ctypes.POINTER(cux_artifacts._PROCESSENTRY32W)).contents
            entry.th32ProcessID, entry.th32ParentProcessID = rows[state["index"]]
            return 1

        def first(handle, entry_pointer):
            state["index"] = 0
            return write_row(entry_pointer)

        def next_entry(handle, entry_pointer):
            state["index"] += 1
            return write_row(entry_pointer) if state["index"] < len(rows) else 0

        functions = {
            "CreateToolhelp32Snapshot": FakeWinFunction(lambda flags, pid: 123),
            "Process32FirstW": FakeWinFunction(first),
            "Process32NextW": FakeWinFunction(next_entry),
            "CloseHandle": FakeWinFunction(lambda handle: state["closed"].append(handle) or 1),
        }
        loader, _ = make_fake_win32_loader(functions)
        api = cux_artifacts._CtypesWindowsApi(cux_artifacts._Win32Bindings(
            loader=loader, last_error_getter=lambda: cux_artifacts._ERROR_NO_MORE_FILES
        ))
        self.assertEqual(api.process_parent_map(), {0: 0, 700: 701, 701: 0})
        self.assertEqual(state["closed"], [123])

        redirected, candidate, resolve = self.virtual_roots()
        with patch.object(api, "known_local_app_data", return_value=str(self.local)), \
                patch.object(api, "open_process", side_effect=lambda pid: pid), \
                patch.object(api, "process_creation_time", side_effect=lambda pid: {700: 300, 701: 200}[pid]), \
                patch.object(api, "package_family_name", side_effect=lambda pid: (
                    cux_artifacts._CODEX_PACKAGE_FAMILY_NAME if pid == 701 else None
                )), \
                patch.object(api, "is_reparse_point", return_value=False), \
                patch.object(cux_artifacts, "_is_windows", return_value=True), \
                patch.object(cux_artifacts, "_resolve_path", side_effect=resolve), \
                patch.object(cux_artifacts, "_get_windows_api", return_value=api), \
                patch.object(cux_artifacts.os, "getpid", return_value=700):
            self.assertEqual(
                cux_artifacts.validate_artifact_path(candidate, local_app_data=str(self.local), legacy_read=True),
                redirected / "tasks" / "packet.json",
            )
            with patch.object(api, "package_family_name", return_value=None):
                with self.assertRaises(cux_artifacts.ArtifactPathError):
                    cux_artifacts.validate_artifact_path(candidate, local_app_data=str(self.local), legacy_read=True)
        self.assertEqual(state["closed"], [123, 123, 700, 701, 123, 700, 701])

    def test_win32_process_times_and_reparse_metadata_fail_closed(self):
        state = {"last_error": 5, "times_ok": True, "open_result": 321, "closed": []}

        def open_process(access, inherit, pid):
            self.assertEqual(access, cux_artifacts._PROCESS_QUERY_LIMITED_INFORMATION)
            self.assertFalse(inherit)
            self.assertEqual(pid, 700)
            return state["open_result"]

        def get_times(handle, creation, exit_time, kernel, user):
            if not state["times_ok"]:
                return 0
            value = ctypes.cast(creation, ctypes.POINTER(cux_artifacts._FILETIME)).contents
            value.dwLowDateTime = 123
            value.dwHighDateTime = 456
            return 1

        functions = {
            "OpenProcess": FakeWinFunction(open_process),
            "GetProcessTimes": FakeWinFunction(get_times),
            "CloseHandle": FakeWinFunction(lambda handle: state["closed"].append(handle) or 1),
            "GetFileAttributesW": FakeWinFunction(lambda path: cux_artifacts._FILE_ATTRIBUTE_REPARSE_POINT),
        }
        loader, _ = make_fake_win32_loader(functions)
        api = cux_artifacts._CtypesWindowsApi(
            cux_artifacts._Win32Bindings(loader=loader, last_error_getter=lambda: state["last_error"])
        )
        handle = api.open_process(700)
        try:
            self.assertEqual(api.process_creation_time(handle), (456 << 32) | 123)
        finally:
            api.close_handle(handle)

        handle = api.open_process(700)
        state["times_ok"] = False
        try:
            with self.assertRaises(OSError):
                api.process_creation_time(handle)
        finally:
            api.close_handle(handle)
        self.assertEqual(state["closed"], [321, 321])
        self.assertTrue(api.is_reparse_point(self.cux))

        state["open_result"] = None
        with self.assertRaises(OSError):
            api.open_process(700)
        functions["GetFileAttributesW"].callback = lambda path: cux_artifacts._INVALID_FILE_ATTRIBUTES
        with self.assertRaises(OSError):
            api.is_reparse_point(self.cux)

    def test_packet_path_blocks_before_read(self):
        packet = self.outside / "packet.json"
        packet.write_text("not json")
        api = FakeWindowsApi(
            self.local, parents={700: 0}, families={700: None}, creation_times={700: 100}
        )
        with patch.dict(os.environ, self.env, clear=True), \
                patch.object(cux_packet, "_is_windows", return_value=True), \
                patch.object(cux_artifacts, "_is_windows", return_value=True), \
                patch.object(cux_artifacts, "_get_windows_api", return_value=api), \
                patch.object(cux_artifacts.os, "getpid", return_value=700), \
                patch.object(Path, "read_bytes", side_effect=AssertionError("packet bytes read before guard")):
            with self.assertRaises(cux_packet.PacketError):
                cux_packet.validate_packet(packet)
        self.assertEqual(api.closed, [])

    def test_ledger_path_blocks_before_parent_mkdir_or_lock(self):
        ledger = self.outside / "new" / "review-read-budget.json"
        packet = {"role": "reviewer", "stage_id": "stage", "read_budget": 2}
        api = FakeWindowsApi(
            self.local, parents={700: 0}, families={700: None}, creation_times={700: 100}
        )
        with patch.dict(os.environ, self.env, clear=True), \
                patch.object(cux_packet, "_is_windows", return_value=True), \
                patch.object(cux_artifacts, "_is_windows", return_value=True), \
                patch.object(cux_artifacts, "_get_windows_api", return_value=api), \
                patch.object(cux_artifacts.os, "getpid", return_value=700):
            with self.assertRaises(cux_packet.PacketError):
                cux_packet.reserve_read(packet, ledger)
        self.assertFalse(ledger.parent.exists())
        self.assertEqual(api.closed, [])

    def test_launcher_request_file_blocks_before_read_or_launch(self):
        request_file = self.outside / "request.json"
        request_file.write_text("{}")
        api = FakeWindowsApi(
            self.local, parents={700: 0}, families={700: None}, creation_times={700: 100}
        )
        with patch.dict(os.environ, self.env, clear=True), \
                patch.object(cux_artifacts, "_is_windows", return_value=True), \
                patch.object(cux_artifacts, "_get_windows_api", return_value=api), \
                patch.object(cux_artifacts.os, "getpid", return_value=700), \
                patch.object(Path, "read_text", side_effect=AssertionError("request bytes read before guard")), \
                patch("argparse.ArgumentParser.parse_args", return_value=type("Args", (), {"request_file": str(request_file), "validate_agent_file": None, "model": None, "effort": None, "final_release": False})()), \
                patch.object(cux_launch, "launch") as launch, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cux_launch.main(), 1)
        launch.assert_not_called()
        self.assertEqual(api.closed, [])

    def test_runner_request_file_blocks_before_read_or_run(self):
        request_file = self.outside / "runner-request.json"
        request_file.write_text("{}")
        api = FakeWindowsApi(
            self.local, parents={700: 0}, families={700: None}, creation_times={700: 100}
        )
        with patch.dict(os.environ, self.env, clear=True), \
                patch.object(cux_runner, "_is_windows", return_value=True), \
                patch.object(cux_artifacts, "_is_windows", return_value=True), \
                patch.object(cux_artifacts, "_get_windows_api", return_value=api), \
                patch.object(cux_artifacts.os, "getpid", return_value=700), \
                patch.object(Path, "read_text", side_effect=AssertionError("runner request read before guard")), \
                patch("argparse.ArgumentParser.parse_args", return_value=type("Args", (), {"request_file": str(request_file), "final_release": False})()), \
                patch.object(cux_runner, "run_request") as run, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cux_runner.main(), 1)
        run.assert_not_called()
        self.assertEqual(api.closed, [])

    def test_launcher_preflights_log_and_cache_before_reserving_ledger(self):
        ledger = self.cux / "stage" / "review-read-budget.json"
        ledger.parent.mkdir()
        original = b'{"stage_id":"stage","reads":0}\n'
        ledger.write_bytes(original)
        packet = {"role": "reviewer", "stage_id": "stage", "read_budget": 2}
        valid_log_root = self.cux / "logs"
        valid_cache = self.cux / "cache.json"
        cases = [
            {"log_root": str(self.outside / "logs"), "reuse": False},
            {"log_root": str(valid_log_root), "reuse": True, "cache_file": str(self.outside / "cache.json")},
        ]
        for case in cases:
            request = {
                "role": "reviewer", "packet": str(self.cux / "packet.json"), "ledger": str(ledger),
                "log_root": case["log_root"], "reuse": case["reuse"],
                "cache_file": case.get("cache_file", str(valid_cache)),
            }
            with self.subTest(path=case["log_root"]), \
                    patch.dict(os.environ, self.env, clear=False), \
                    patch.object(cux_packet, "_is_windows", return_value=True), \
                    patch.object(cux_launch, "validate_packet", return_value=packet), \
                    patch.object(cux_launch, "bind_request"), \
                    patch.object(cux_launch, "run_request") as run, \
                    patch.object(cux_runner.subprocess, "Popen") as process:
                with self.assertRaises(cux_runner.RequestError):
                    cux_launch.launch(request)
            run.assert_not_called()
            process.assert_not_called()
            self.assertEqual(ledger.read_bytes(), original)

    def test_runner_log_root_blocks_before_process_or_write(self):
        cwd = self.base / "cwd"
        cwd.mkdir()
        log_root = self.outside / "new-logs"
        request = {"argv": [sys.executable, "-c", "pass"], "cwd": str(cwd), "log_root": str(log_root)}
        with patch.dict(os.environ, self.env, clear=False), patch.object(cux_runner, "_is_windows", return_value=True), \
                patch.object(cux_runner.subprocess, "Popen") as process:
            with self.assertRaises(cux_runner.RequestError):
                cux_runner.run_request(request)
        process.assert_not_called()
        self.assertFalse(log_root.exists())

    def test_runner_cache_path_blocks_before_cache_lookup_or_process(self):
        cwd = self.base / "cwd"
        source = self.base / "source"
        log_root = self.cux / "logs"
        cwd.mkdir()
        source.mkdir()
        log_root.mkdir()
        request = {
            "argv": [sys.executable, "-c", "pass"], "cwd": str(cwd), "log_root": str(log_root),
            "mode": "test", "reuse": True, "cache_file": str(self.outside / "cache.json"),
            "source_root": str(source), "source_files": [], "environment": {"runtime": "test"},
            "conditions": {"deterministic": True, "effects": "none"},
        }
        with patch.dict(os.environ, self.env, clear=False), patch.object(cux_runner, "_is_windows", return_value=True), \
                patch.object(cux_runner, "_load_cache") as load_cache, patch.object(cux_runner.subprocess, "Popen") as process:
            with self.assertRaises(cux_runner.RequestError):
                cux_runner.run_request(request)
        load_cache.assert_not_called()
        process.assert_not_called()


if __name__ == "__main__":
    unittest.main()
