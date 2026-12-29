"""Windows path policy for transient CUX artifacts.

This is an application-level path check, not an operating-system sandbox.
"""

import ctypes
import os
from pathlib import Path


class ArtifactPathError(ValueError):
    """A transient artifact path is outside the permitted local root."""


_CODEX_PACKAGE_FAMILY_NAME = "OpenAI.Codex_2p2nqsd0c76g0"
_MAX_PACKAGE_ANCESTRY = 8
_APPMODEL_ERROR_NO_PACKAGE = 15700
_ERROR_INSUFFICIENT_BUFFER = 122
_ERROR_NO_MORE_FILES = 18
_ERROR_FILE_NOT_FOUND = 2
_ERROR_PATH_NOT_FOUND = 3
_INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_KF_FLAG_NO_PACKAGE_REDIRECTION = 0x00010000
_TH32CS_SNAPPROCESS = 0x00000002
_PROCESS_QUERY_LIMITED_INFORMATION = 0x00001000


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_uint8 * 8),
    ]


_FOLDERID_LOCAL_APP_DATA = _GUID(
    0xF1B32785,
    0x6FBA,
    0x4FCF,
    (ctypes.c_uint8 * 8)(0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91),
)
_HANDLE = ctypes.c_void_p
_DWORD = ctypes.c_uint32
_LONG = ctypes.c_int32
_BOOL = ctypes.c_int


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", _DWORD), ("dwHighDateTime", _DWORD)]


class _PROCESSENTRY32W(ctypes.Structure):
    # WCHAR is explicitly 16-bit so the structure keeps the Windows ABI on DEV/Linux too.
    _fields_ = [
        ("dwSize", _DWORD),
        ("cntUsage", _DWORD),
        ("th32ProcessID", _DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", _DWORD),
        ("cntThreads", _DWORD),
        ("th32ParentProcessID", _DWORD),
        ("pcPriClassBase", _LONG),
        ("dwFlags", _DWORD),
        ("szExeFile", ctypes.c_uint16 * 260),
    ]


class _Win32Bindings:
    """ctypes declarations for the small Win32 surface used by this guard.

    A loader can be injected by deterministic tests; production uses WinDLL.
    """

    def __init__(self, *, loader=None, last_error_getter=None):
        if loader is None:
            loader = getattr(ctypes, "WinDLL", None)
        if not callable(loader):
            raise OSError("Win32 APIs are unavailable on this platform")

        self._last_error_getter = last_error_getter or getattr(ctypes, "get_last_error", lambda: 0)
        self.kernel32 = loader("kernel32", use_last_error=True)
        self.shell32 = loader("shell32", use_last_error=True)
        self.ole32 = loader("ole32", use_last_error=True)

        self.SHGetKnownFolderPath = self.shell32.SHGetKnownFolderPath
        self.SHGetKnownFolderPath.argtypes = [
            ctypes.POINTER(_GUID), _DWORD, _HANDLE, ctypes.POINTER(ctypes.POINTER(ctypes.c_wchar))
        ]
        self.SHGetKnownFolderPath.restype = _LONG

        self.CoTaskMemFree = self.ole32.CoTaskMemFree
        self.CoTaskMemFree.argtypes = [_HANDLE]
        self.CoTaskMemFree.restype = None

        self.CreateToolhelp32Snapshot = self.kernel32.CreateToolhelp32Snapshot
        self.CreateToolhelp32Snapshot.argtypes = [_DWORD, _DWORD]
        self.CreateToolhelp32Snapshot.restype = _HANDLE

        self.Process32FirstW = self.kernel32.Process32FirstW
        self.Process32FirstW.argtypes = [_HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
        self.Process32FirstW.restype = _BOOL

        self.Process32NextW = self.kernel32.Process32NextW
        self.Process32NextW.argtypes = [_HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
        self.Process32NextW.restype = _BOOL

        self.OpenProcess = self.kernel32.OpenProcess
        self.OpenProcess.argtypes = [_DWORD, _BOOL, _DWORD]
        self.OpenProcess.restype = _HANDLE

        self.GetProcessTimes = self.kernel32.GetProcessTimes
        self.GetProcessTimes.argtypes = [
            _HANDLE,
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
        ]
        self.GetProcessTimes.restype = _BOOL

        self.GetPackageFamilyName = self.kernel32.GetPackageFamilyName
        self.GetPackageFamilyName.argtypes = [
            _HANDLE, ctypes.POINTER(_DWORD), ctypes.POINTER(ctypes.c_wchar)
        ]
        self.GetPackageFamilyName.restype = _LONG

        self.CloseHandle = self.kernel32.CloseHandle
        self.CloseHandle.argtypes = [_HANDLE]
        self.CloseHandle.restype = _BOOL

        self.GetFileAttributesW = self.kernel32.GetFileAttributesW
        self.GetFileAttributesW.argtypes = [ctypes.c_wchar_p]
        self.GetFileAttributesW.restype = _DWORD

    def last_error(self):
        return int(self._last_error_getter())


class _CtypesWindowsApi:
    """Private Win32 adapter; containment and package trust stay separately testable."""

    def __init__(self, bindings=None):
        self._bindings = bindings or _Win32Bindings()

    def known_local_app_data(self):
        path_pointer = ctypes.POINTER(ctypes.c_wchar)()
        try:
            result = self._bindings.SHGetKnownFolderPath(
                ctypes.byref(_FOLDERID_LOCAL_APP_DATA),
                _KF_FLAG_NO_PACKAGE_REDIRECTION,
                None,
                ctypes.byref(path_pointer),
            )
            if int(result) != 0 or not path_pointer:
                raise OSError(f"SHGetKnownFolderPath failed: HRESULT {int(result):#x}")
            path = ctypes.wstring_at(path_pointer)
            if not path:
                raise OSError("SHGetKnownFolderPath returned an empty path")
            return path
        finally:
            # The API contract requires freeing any returned allocation on success or failure.
            if path_pointer:
                self._bindings.CoTaskMemFree(ctypes.cast(path_pointer, _HANDLE))

    def process_parent_map(self):
        snapshot = self._bindings.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
        if not snapshot or snapshot in {-1, ctypes.c_void_p(-1).value}:
            raise OSError(f"CreateToolhelp32Snapshot failed: {self._bindings.last_error()}")
        try:
            entry = _PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
            if not self._bindings.Process32FirstW(snapshot, ctypes.byref(entry)):
                raise OSError(f"Process32FirstW failed: {self._bindings.last_error()}")
            parents = {}
            while True:
                pid = int(entry.th32ProcessID)
                # PID 0 can be present as the system idle process in the global snapshot.
                # The ancestry walk still rejects PID 0 before opening a process.
                if pid in parents:
                    raise OSError("Toolhelp snapshot contains an invalid or duplicate process ID")
                parents[pid] = int(entry.th32ParentProcessID)
                entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
                if not self._bindings.Process32NextW(snapshot, ctypes.byref(entry)):
                    error = self._bindings.last_error()
                    if error != _ERROR_NO_MORE_FILES:
                        raise OSError(f"Process32NextW failed: {error}")
                    break
            return parents
        finally:
            self.close_handle(snapshot)

    def open_process(self, pid):
        handle = self._bindings.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            raise OSError(f"OpenProcess failed for PID {pid}: {self._bindings.last_error()}")
        return handle

    def process_creation_time(self, handle):
        creation = _FILETIME()
        exit_time = _FILETIME()
        kernel_time = _FILETIME()
        user_time = _FILETIME()
        if not self._bindings.GetProcessTimes(
            handle,
            ctypes.byref(creation),
            ctypes.byref(exit_time),
            ctypes.byref(kernel_time),
            ctypes.byref(user_time),
        ):
            raise OSError(f"GetProcessTimes failed: {self._bindings.last_error()}")
        return (int(creation.dwHighDateTime) << 32) | int(creation.dwLowDateTime)

    def package_family_name(self, handle):
        length = _DWORD(0)
        result = int(self._bindings.GetPackageFamilyName(handle, ctypes.byref(length), None))
        if result == _APPMODEL_ERROR_NO_PACKAGE:
            return None
        if result != _ERROR_INSUFFICIENT_BUFFER:
            raise OSError(f"GetPackageFamilyName size query failed: {result}")
        if not 1 <= int(length.value) <= 512:
            raise OSError("GetPackageFamilyName returned an invalid buffer size")

        buffer = ctypes.create_unicode_buffer(int(length.value))
        result = int(
            self._bindings.GetPackageFamilyName(
                handle, ctypes.byref(length), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_wchar))
            )
        )
        if result != 0:
            raise OSError(f"GetPackageFamilyName failed: {result}")
        family = buffer.value
        if not family:
            raise OSError("GetPackageFamilyName returned an empty family name")
        return family

    def close_handle(self, handle):
        if handle and not self._bindings.CloseHandle(handle):
            raise OSError(f"CloseHandle failed: {self._bindings.last_error()}")

    def is_reparse_point(self, path):
        attributes = int(self._bindings.GetFileAttributesW(str(path)))
        if attributes == _INVALID_FILE_ATTRIBUTES:
            error = self._bindings.last_error()
            if error in {_ERROR_FILE_NOT_FOUND, _ERROR_PATH_NOT_FOUND}:
                return False
            raise OSError(f"GetFileAttributesW failed for path metadata: {error}")
        return bool(attributes & _FILE_ATTRIBUTE_REPARSE_POINT)


def _is_windows():
    return os.name == "nt"


def _resolve_path(path):
    return Path(path).expanduser().resolve(strict=False)


def _get_windows_api():
    return _CtypesWindowsApi()


def _find_nearest_packaged_ancestor(api, *, current_pid=None, missing_ok=False):
    """Return the closest package family; optionally allow a complete unpackaged ancestry."""
    if current_pid is None:
        current_pid = os.getpid()
    parents = api.process_parent_map()
    current = int(current_pid)
    child_creation_time = None
    seen = set()

    for _ in range(_MAX_PACKAGE_ANCESTRY):
        if not current or current in seen or current not in parents:
            raise ArtifactPathError("Codex package ancestry is incomplete or cyclic")
        seen.add(current)
        handle = api.open_process(current)
        try:
            creation_time = int(api.process_creation_time(handle))
            if child_creation_time is not None and creation_time > child_creation_time:
                raise ArtifactPathError("Codex package ancestry contains a reused or later PID")
            family = api.package_family_name(handle)
        finally:
            api.close_handle(handle)

        # A packaged process is the closest package identity; a foreign package blocks fallback.
        if family is not None:
            return family
        parent = int(parents[current])
        if not parent:
            if missing_ok:
                return None
            raise ArtifactPathError("No packaged Codex ancestor was found")
        if parent == current or parent in seen:
            raise ArtifactPathError("No packaged Codex ancestor was found")
        child_creation_time = creation_time
        current = parent

    raise ArtifactPathError("Codex package ancestry exceeds the eight-process bound")


def _contains_syncedfolder(path):
    try:
        return any(part.casefold() in {"syncedfolder", "syncedfolder2"} for part in Path(path).parts)
    except (TypeError, ValueError):
        return False


def _path_prefixes(path):
    path = Path(path)
    return tuple(reversed(path.parents)) + (path,)


def _require_no_reparse_components(paths, api):
    seen = set()
    for path in paths:
        for component in _path_prefixes(path):
            key = str(component).casefold()
            if key in seen:
                continue
            seen.add(key)
            if api.is_reparse_point(component):
                raise ArtifactPathError("Windows CUX paths cannot contain a reparse point")


def _path_is_lexically_beneath(candidate, root):
    try:
        relative = Path(candidate).relative_to(Path(root))
    except (TypeError, ValueError):
        return None
    if ".." in relative.parts:
        return None
    return relative


def _validate_virtualized_artifact_path(
    path, local_app_data, *, require_child, api
):
    """Accept only the current official Codex package's exact LocalCache CUX root."""
    try:
        raw_candidate = Path(path)
        declared_local = Path(local_app_data)
        if not raw_candidate.is_absolute() or not declared_local.is_absolute():
            raise ArtifactPathError("Windows virtualized CUX paths must be absolute")

        known_local = Path(api.known_local_app_data())
        if not known_local.is_absolute():
            raise ArtifactPathError("Windows known LocalAppData is not absolute")
        if ".." in declared_local.parts or ".." in known_local.parts:
            raise ArtifactPathError("Windows LocalAppData must not use parent-directory aliases")
        if _resolve_path(declared_local) != _resolve_path(known_local):
            raise ArtifactPathError("LOCALAPPDATA does not match trusted Windows LocalAppData")

        family = _find_nearest_packaged_ancestor(api)
        if family != _CODEX_PACKAGE_FAMILY_NAME:
            raise ArtifactPathError("Current process ancestry is not the official Codex package")

        nominal_root = known_local / "CUX"
        redirected_root = (
            known_local / "Packages" / _CODEX_PACKAGE_FAMILY_NAME / "LocalCache" / "Local" / "CUX"
        )
        nominal_root_resolved = _resolve_path(nominal_root)
        redirected_root_resolved = _resolve_path(redirected_root)
        candidate_resolved = _resolve_path(raw_candidate)
        known_local_resolved = _resolve_path(known_local)
        declared_local_resolved = _resolve_path(declared_local)

        if nominal_root_resolved != nominal_root or redirected_root_resolved != redirected_root:
            raise ArtifactPathError("Trusted CUX root resolves through an unexpected path")
        if known_local_resolved != known_local or declared_local_resolved != known_local:
            raise ArtifactPathError("Trusted LocalAppData resolves through an unexpected path")

        nominal_relative = _path_is_lexically_beneath(raw_candidate, nominal_root)
        redirected_relative = _path_is_lexically_beneath(raw_candidate, redirected_root)
        if nominal_relative is None and redirected_relative is None:
            raise ArtifactPathError("Windows artifact path is outside the exact trusted CUX roots")

        if require_child and (
            (nominal_relative is not None and not nominal_relative.parts)
            or (redirected_relative is not None and not redirected_relative.parts)
        ):
            raise ArtifactPathError("artifact path must be below LOCALAPPDATA/CUX")

        candidate_relative = _path_is_lexically_beneath(candidate_resolved, redirected_root)
        if candidate_relative is None:
            raise ArtifactPathError("artifact path must resolve beneath the exact virtualized CUX root")
        if require_child and not candidate_relative.parts:
            raise ArtifactPathError("artifact path must be below LOCALAPPDATA/CUX")

        checked_paths = (
            declared_local,
            known_local,
            nominal_root,
            redirected_root,
            raw_candidate,
            candidate_resolved,
        )
        if any(_contains_syncedfolder(item) for item in checked_paths):
            raise ArtifactPathError("Windows CUX artifacts cannot be stored in a SyncedFolder path")

        # Inspect existing components only; this reads metadata and never creates/probes directories.
        _require_no_reparse_components(checked_paths, api)
        return candidate_resolved
    except ArtifactPathError:
        raise
    except Exception as exc:
        raise ArtifactPathError("Windows virtualized CUX trust resolution failed") from exc


def validate_artifact_path(path, *, local_app_data=None, require_child=True, legacy_read=False):
    """Validate a confirmed project artifact, or explicitly validate a legacy read.

    ``legacy_read`` only checks an old path for reading; it does not authorize
    migration, establish provenance, or permit writing at that location.
    """
    if not legacy_read:
        try:
            import cux_artifacts_project as project
            ctx = project.resolve_project_context()
            root = ctx.project_root / ".cux"
            candidate = Path(path)
            if not candidate.is_absolute():
                raise ValueError("artifact path must be absolute")
            relative = candidate.relative_to(root).as_posix()
            if relative == ".":
                raise ValueError("artifact path must be below project .cux")
            checked = project.project_artifact_path(ctx, relative)
            parts = project._relative_parts(relative)
            project._validate_scope(ctx, parts, writing=True)
            project._require_shared_owner(ctx, relative, parts)
            return checked
        except Exception as exc:
            raise ArtifactPathError("confirmed project artifact path required") from exc

    if local_app_data is None:
        local_app_data = os.environ.get("LOCALAPPDATA")
    if not isinstance(local_app_data, str) or not local_app_data.strip():
        raise ArtifactPathError("LOCALAPPDATA is required for Windows CUX artifacts")

    try:
        local_root = _resolve_path(Path(local_app_data))
        root = _resolve_path(local_root / "CUX")
        root.relative_to(local_root)
        if root == local_root:
            raise ValueError("CUX root must be below LOCALAPPDATA")
        candidate = _resolve_path(Path(path))
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise ArtifactPathError("artifact path must resolve beneath LOCALAPPDATA/CUX") from exc

    try:
        candidate.relative_to(root)
    except ValueError as canonical_error:
        if not _is_windows():
            raise ArtifactPathError("artifact path must resolve beneath LOCALAPPDATA/CUX") from canonical_error
        try:
            return _validate_virtualized_artifact_path(
                path,
                local_app_data,
                require_child=require_child,
                api=_get_windows_api(),
            )
        except ArtifactPathError:
            raise
        except Exception as exc:
            raise ArtifactPathError("Windows virtualized CUX trust resolution failed") from exc

    if require_child and candidate == root:
        raise ArtifactPathError("artifact path must be below LOCALAPPDATA/CUX")

    for item in (local_app_data, local_root, root, path, candidate):
        if _contains_syncedfolder(item):
            raise ArtifactPathError("Windows CUX artifacts cannot be stored in a SyncedFolder path")
    return candidate


_PRIVATE_ARTIFACT_ROOTS = {
    "cux_tasks": ("CUX", "tasks"),
    "cux_handoffs": ("CUX", "Handoffs"),
}


def _allowlisted_root_context(root_kind, *, local_app_data=None):
    """Resolve one fixed private root; callers cannot supply a root path or suffix."""
    try:
        parts = _PRIVATE_ARTIFACT_ROOTS[root_kind]
    except (KeyError, TypeError) as exc:
        raise ArtifactPathError("private artifact root is not allowlisted") from exc

    if local_app_data is None:
        local_app_data = os.environ.get("LOCALAPPDATA")
    if not isinstance(local_app_data, str) or not local_app_data.strip():
        raise ArtifactPathError("LOCALAPPDATA is required for private artifacts")

    try:
        declared_local = Path(local_app_data).expanduser()
        if not declared_local.is_absolute():
            raise ArtifactPathError("LOCALAPPDATA must be absolute")
        local_root = _resolve_path(declared_local)
        if _contains_syncedfolder(declared_local) or _contains_syncedfolder(local_root):
            raise ArtifactPathError("private artifacts cannot be stored in a SyncedFolder path")

        if not _is_windows():
            nominal_root = _resolve_path(local_root.joinpath(*parts))
            try:
                nominal_root.relative_to(local_root)
            except ValueError as exc:
                raise ArtifactPathError("private artifact root resolves outside LOCALAPPDATA") from exc
            return nominal_root, nominal_root, None, None

        api = _get_windows_api()
        known_local = Path(api.known_local_app_data())
        if not known_local.is_absolute():
            raise ArtifactPathError("Windows known LocalAppData is not absolute")
        if ".." in declared_local.parts or ".." in known_local.parts:
            raise ArtifactPathError("Windows LocalAppData must not use parent-directory aliases")
        if _resolve_path(declared_local) != _resolve_path(known_local):
            raise ArtifactPathError("LOCALAPPDATA does not match trusted Windows LocalAppData")
        if _resolve_path(known_local) != known_local or _resolve_path(declared_local) != known_local:
            raise ArtifactPathError("Trusted LocalAppData resolves through an unexpected path")

        family = _find_nearest_packaged_ancestor(api, missing_ok=True)
        if family not in {None, _CODEX_PACKAGE_FAMILY_NAME}:
            raise ArtifactPathError("Current process ancestry is not the official Codex package")

        nominal_root = known_local.joinpath(*parts)
        if family == _CODEX_PACKAGE_FAMILY_NAME:
            private_root = (
                known_local / "Packages" / _CODEX_PACKAGE_FAMILY_NAME / "LocalCache" / "Local"
            ).joinpath(*parts)
        else:
            private_root = None
        effective_root = _resolve_path(nominal_root)
        if effective_root not in (nominal_root, private_root):
            raise ArtifactPathError("Trusted private artifact root resolves through an unexpected path")
        if private_root is not None and _resolve_path(private_root) != private_root:
            raise ArtifactPathError("Trusted private artifact root resolves through an unexpected path")
        for item in (nominal_root, effective_root, private_root):
            if item is None:
                continue
            if _contains_syncedfolder(item):
                raise ArtifactPathError("private artifacts cannot be stored in a SyncedFolder path")
        checked = [declared_local, known_local, nominal_root, effective_root]
        if private_root is not None:
            checked.append(private_root)
        _require_no_reparse_components(checked, api)
        return nominal_root, effective_root, family, api
    except ArtifactPathError:
        raise
    except Exception as exc:
        raise ArtifactPathError("private artifact trust resolution failed") from exc


def _resolve_allowlisted_artifact_root(root_kind, *, local_app_data=None):
    """Return the exact configured root from the private built-in allowlist."""
    return _allowlisted_root_context(root_kind, local_app_data=local_app_data)[1]


def _validate_allowlisted_artifact_path(
    path, *, root_kind, local_app_data=None, require_child=True
):
    """Validate a child of one fixed private root, including Codex MSIX redirection."""
    nominal_root, effective_root, family, api = _allowlisted_root_context(
        root_kind, local_app_data=local_app_data
    )
    try:
        raw_candidate = Path(path).expanduser()
        if not raw_candidate.is_absolute():
            raise ArtifactPathError("private artifact paths must be absolute")

        if api is not None:
            private_root = None
            if family == _CODEX_PACKAGE_FAMILY_NAME:
                private_root = (
                    Path(api.known_local_app_data()) / "Packages" / _CODEX_PACKAGE_FAMILY_NAME
                    / "LocalCache" / "Local"
                ).joinpath(*_PRIVATE_ARTIFACT_ROOTS[root_kind])
            nominal_relative = _path_is_lexically_beneath(raw_candidate, nominal_root)
            private_relative = (
                _path_is_lexically_beneath(raw_candidate, private_root)
                if private_root is not None else None
            )
            relative = nominal_relative if nominal_relative is not None else private_relative
            if relative is None:
                raise ArtifactPathError("path is outside the exact trusted private artifact roots")
            if require_child and not relative.parts:
                raise ArtifactPathError("private artifact path must be below its allowlisted root")
            resolved = _resolve_path(raw_candidate)
            allowed = [nominal_root.joinpath(*relative.parts)]
            if private_root is not None:
                allowed.append(private_root.joinpath(*relative.parts))
            if resolved not in allowed:
                raise ArtifactPathError("private artifact path resolves outside its exact allowlisted location")
            _require_no_reparse_components((raw_candidate, resolved), api)
        else:
            resolved = _resolve_path(raw_candidate)
            relative = _path_is_lexically_beneath(resolved, effective_root)
            if relative is None:
                raise ArtifactPathError("path is outside the exact trusted private artifact root")
            if require_child and not relative.parts:
                raise ArtifactPathError("private artifact path must be below its allowlisted root")

        for item in (local_app_data, nominal_root, effective_root, raw_candidate, resolved):
            if _contains_syncedfolder(item):
                raise ArtifactPathError("private artifacts cannot be stored in a SyncedFolder path")
        return resolved
    except ArtifactPathError:
        raise
    except Exception as exc:
        raise ArtifactPathError("private artifact path validation failed") from exc
