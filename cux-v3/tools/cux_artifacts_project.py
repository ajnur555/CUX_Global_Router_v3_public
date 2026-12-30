"""Project-scoped artifact paths and atomic file operations for CUX."""

from __future__ import annotations

from contextlib import contextmanager
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from typing import TYPE_CHECKING, Iterator
import unicodedata

if TYPE_CHECKING:
    from cux_artifacts_binding_core import ProjectContext


class ProjectArtifactPathError(ValueError):
    """A project artifact path is invalid or escapes the confirmed project root."""


class ProjectArtifactOwnerError(PermissionError):
    """A shared task or handoff does not have one confirmed owner on this host."""


class ProjectArtifactLockBusy(BlockingIOError):
    """A nonblocking project artifact lock is already held."""


_WINDOWS_RESERVED = re.compile(r"^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$", re.IGNORECASE)
_SHARED_ROOTS = {"tasks", "handoffs"}
_HOST_SCOPED_ROOTS = {"locks", "rotation", "telemetry", "zone-bindings", "project-bindings"}
_REPARSE_POINT = 0x400
_WINDOWS_EXTENDED_PREFIX = "\\\\?\\"
_WINDOWS_DRIVE_ABSOLUTE = re.compile(r"^[A-Za-z]:\\")
_WINDOWS_FILE_READ_ATTRIBUTES = 0x00000080
_WINDOWS_READ_CONTROL = 0x00020000
_WINDOWS_FILE_ADD_FILE = 0x00000002
_WINDOWS_FILE_ADD_SUBDIRECTORY = 0x00000004
_WINDOWS_TOKEN_QUERY = 0x00000008
_WINDOWS_ADMINISTRATORS_SID = "S-1-5-32-544"
_UNSPECIFIED_EXPECTED_REVISION = object()


def _io_path(path: Path) -> Path:
    """Use Win32 extended syntax internally for a local absolute drive path."""
    if os.name != "nt":
        return path
    value = os.fspath(path)
    if isinstance(value, str) and value.startswith(_WINDOWS_EXTENDED_PREFIX):
        value = value[len(_WINDOWS_EXTENDED_PREFIX):]
    if (not isinstance(value, str) or value.startswith("\\\\")
            or not _WINDOWS_DRIVE_ABSOLUTE.match(value)):
        raise ProjectArtifactPathError("filesystem operations require a local absolute drive path")
    return Path(_WINDOWS_EXTENDED_PREFIX + value)


def _logical_path(path: Path) -> Path:
    """Remove an internal extended prefix before exposing or comparing paths."""
    if os.name != "nt":
        return path
    value = os.fspath(path)
    if value.startswith(_WINDOWS_EXTENDED_PREFIX):
        value = value[len(_WINDOWS_EXTENDED_PREFIX):]
    if value.startswith("\\\\") or not _WINDOWS_DRIVE_ABSOLUTE.match(value):
        raise ProjectArtifactPathError("filesystem operation resolved outside a local absolute drive path")
    return Path(value)


def _resolve_path(path: Path, *, strict: bool) -> Path:
    return _logical_path(_io_path(path).resolve(strict=strict))


def _binding_module():
    tools_path = str(Path(__file__).resolve().parent)
    if tools_path not in sys.path:
        sys.path.insert(0, tools_path)
    import cux_artifacts_binding_core

    return cux_artifacts_binding_core


def resolve_project_context(
    *, session_id: str | None = None, transcript_path: str | None = None, runtime_id: str | None = None
) -> ProjectContext:
    """Resolve context lazily through the module that owns project binding."""
    return _binding_module().resolve_project_context(
        read_project_artifact, session_id=session_id, transcript_path=transcript_path, runtime_id=runtime_id
    )


def _identifier(value: object, field: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ProjectArtifactPathError(f"{field} must be a non-empty canonical path identifier")
    if value in {".", ".."} or not value.isascii():
        raise ProjectArtifactPathError(f"{field} is not a portable path identifier")
    if any(not (char.isalnum() or char in "._-") for char in value):
        raise ProjectArtifactPathError(f"{field} is not a portable path identifier")
    if value.endswith((".", " ")) or _WINDOWS_RESERVED.fullmatch(value):
        raise ProjectArtifactPathError(f"{field} is not a portable path identifier")
    return value


def _context(ctx: ProjectContext) -> tuple[Path, str, str, str, str | None]:
    if ctx is None:
        raise ProjectArtifactPathError("a confirmed project context is required")
    try:
        root_value = ctx.project_root
        project_id = _identifier(ctx.project_id, "project_id")
        thread_id = _identifier(ctx.thread_id, "thread_id")
        host_id = _identifier(ctx.host_id, "host_id")
        device_id = ctx.device_id
    except AttributeError as exc:
        raise ProjectArtifactPathError("project context is incomplete") from exc
    if not isinstance(root_value, Path) or not root_value.is_absolute():
        raise ProjectArtifactPathError("project_root must be an absolute Path")
    if device_id is not None and (not isinstance(device_id, str) or not device_id or "\x00" in device_id):
        raise ProjectArtifactPathError("device_id must be absent or a non-empty confirmed identifier")
    return root_value, project_id, thread_id, host_id, device_id


def _is_reparse_point(path: Path, info: os.stat_result) -> bool:
    attributes = getattr(info, "st_file_attributes", 0)
    return stat.S_ISLNK(info.st_mode) or bool(attributes & _REPARSE_POINT)


def _path_prefixes(path: Path) -> tuple[Path, ...]:
    return tuple(reversed(path.parents)) + (path,)


def _resolved_project_root(ctx: ProjectContext) -> tuple[Path, Path, str]:
    root_value, _, _, host_id, _ = _context(ctx)
    try:
        lexical_root = Path(os.path.abspath(os.fspath(root_value)))
        root = _resolve_path(lexical_root, strict=True)
    except FileNotFoundError:
        raise
    except OSError:
        raise
    except (RuntimeError, TypeError, ValueError) as exc:
        raise ProjectArtifactPathError("project_root cannot be resolved") from exc
    if os.path.normcase(os.fspath(lexical_root)) != os.path.normcase(os.fspath(root)):
        raise ProjectArtifactPathError("project_root resolves through a symlink or reparse alias")
    if not _io_path(root).is_dir():
        raise ProjectArtifactPathError("project_root must be an existing directory")
    for component in _path_prefixes(root):
        info = _io_path(component).lstat()
        if _is_reparse_point(component, info):
            raise ProjectArtifactPathError("project_root contains a symlink or reparse point")
        if component == root:
            _require_current_owner(component, info, confirmed_root=root)
    return root, root / ".cux", host_id


def _relative_parts(relative: str) -> tuple[str, ...]:
    if not isinstance(relative, str) or not relative or relative != relative.strip():
        raise ProjectArtifactPathError("relative must be a non-empty relative string")
    if relative.startswith("/") or "\\" in relative or "\x00" in relative:
        raise ProjectArtifactPathError("relative must use portable, project-relative separators")
    parts = tuple(relative.split("/"))
    if any(part in {"", ".", ".."} for part in parts):
        raise ProjectArtifactPathError("relative contains an empty or traversal component")
    for part in parts:
        if unicodedata.normalize("NFC", part) != part:
            raise ProjectArtifactPathError("relative components must use canonical Unicode form")
        if part.endswith((".", " ")) or _WINDOWS_RESERVED.fullmatch(part):
            raise ProjectArtifactPathError("relative contains a non-portable component")
        if any(ord(char) < 32 or char in '<>:"|?*' for char in part):
            raise ProjectArtifactPathError("relative contains a non-portable component")
    return parts


def device_key(device_id: object) -> str:
    """Return the one-component storage key for a confirmed device identifier.

    Existing path-safe IDs keep their original spelling. IDs containing a colon
    use a reversible UTF-8 encoding whose prefix is outside ``_identifier``'s
    historical alphabet.
    """
    if not isinstance(device_id, str) or not device_id or "\x00" in device_id:
        raise ProjectArtifactPathError("device_id must be a non-empty confirmed identifier")
    if ":" not in device_id:
        parts = _relative_parts(device_id)
        if len(parts) != 1:
            raise ProjectArtifactPathError("device_id must be one path component")
        return device_id
    segments = device_id.split(":")
    if ("/" in device_id or "\\" in device_id
            or any(part != part.strip() or part in {"", ".", ".."} for part in segments)
            or any(ord(char) < 32 or ord(char) == 127 for char in device_id)):
        raise ProjectArtifactPathError("device_id is not a canonical single-component identifier")
    try:
        key = "~" + device_id.encode("utf-8").hex()
    except UnicodeEncodeError as exc:
        raise ProjectArtifactPathError("device_id is not valid UTF-8") from exc
    if len(key) > 255:
        raise ProjectArtifactPathError("encoded device_id does not fit one path component")
    if _relative_parts(key) != (key,):
        raise ProjectArtifactPathError("encoded device_id is not a canonical path component")
    return key


def _shared_relative(parts: tuple[str, ...]) -> bool:
    if parts and parts[0].casefold() in _SHARED_ROOTS:
        if parts[0] not in _SHARED_ROOTS or len(parts) < 2:
            raise ProjectArtifactPathError("shared task and handoff paths need an exact owner scope")
        return True
    return False


_ROUTINE_PROFILE = r"(?:author|reader|coordinator|designer|security)"
_ROUTINE_WINDOWS_NAME = re.compile(
    rf"(?:legacy-{_ROUTINE_PROFILE}-binding|primary-(?:{_ROUTINE_PROFILE}-pregrant|[a-f0-9]{{32}})|[a-f0-9]{{64}}|"
    r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}(?:\.(?:reader|author|pregrant))?)\.dpapi")
_ROUTINE_KEYCHAIN_NAME = re.compile(r"[a-f0-9]{64}\.keychain")
_ROUTINE_VERIFIED_NAME = re.compile(r"primary-[a-f0-9]{32}-verified\.json")


def _validate_routine_parts(parts: tuple[str, ...], thread_id: str) -> None:
    tail = parts[3:]
    if not tail:
        return
    if parts[0] == "credentials":
        valid = (_ROUTINE_WINDOWS_NAME.fullmatch(tail[0]) or _ROUTINE_KEYCHAIN_NAME.fullmatch(tail[0]))
        if valid and (len(tail) == 1 or len(tail) == 2 and tail[1] == ".unit"):
            return
    else:
        names = {f"primary-{thread_id}-{event}.json" for event in ("local", "binding", "intent", "denied")}
        if len(tail) == 1 and (tail[0] in names or tail[0] in {".unit", "primary-anchor"}
                               or _ROUTINE_VERIFIED_NAME.fullmatch(tail[0])):
            return
    raise ProjectArtifactPathError("unexpected Routine artifact name or path")


def _validate_scope(ctx: ProjectContext, parts: tuple[str, ...], *, writing: bool) -> None:
    _, project_id, thread_id, host_id, device_id = _context(ctx)
    root = parts[0].casefold()
    if root in _HOST_SCOPED_ROOTS:
        if parts[0] not in _HOST_SCOPED_ROOTS or len(parts) < 2 or parts[1] != host_id:
            raise ProjectArtifactOwnerError("host-scoped artifact path belongs to another host")
        if root == "project-bindings":
            if len(parts) != 3 or parts[2] != thread_id + ".json":
                raise ProjectArtifactOwnerError("project binding path belongs to another thread")
    elif root in {"credentials", "routine-primary"}:
        if device_id is None:
            raise ProjectArtifactOwnerError("device path is unavailable without a confirmed device")
        key = device_key(device_id)
        if root == "credentials" and ":" not in device_id:
            _identifier(device_id, "device_id")
        if (parts[0] != root or len(parts) < 3
                or parts[1] != key or parts[2] != thread_id):
            raise ProjectArtifactOwnerError("device path is outside this confirmed device and thread")
        _validate_routine_parts(parts, thread_id)
        _check_device_path_scope(ctx, root, key, parts)

    if project_id == "unresolved":
        allowed_read = (not writing and root == "project-bindings" and len(parts) == 3
                        and parts[1] == host_id and parts[2] == thread_id + ".json")
        if not allowed_read:
            raise ProjectArtifactOwnerError("unresolved context is limited to its existing binding read")


def _require_shared_owner(ctx: ProjectContext, relative: str, parts: tuple[str, ...]) -> None:
    if not _shared_relative(parts):
        return
    owner = _binding_module().shared_owner_for(ctx, relative, read_project_artifact)
    _, _, _, host_id, _ = _context(ctx)
    if not isinstance(owner, str) or owner != host_id:
        raise ProjectArtifactOwnerError("shared task or handoff owner is absent or belongs to another host")


def ensure_project_cux_git_policy(ctx: ProjectContext, *, repair: bool = False) -> bool:
    """Check root ``.cux`` tracking and its project-local ignore rule."""
    root, _, _ = _resolved_project_root(ctx)
    try:
        from cux_artifacts_git_core import ProjectGitPolicyError, ensure_project_cux_excluded

        return ensure_project_cux_excluded(root, project=sys.modules[__name__], repair=repair)
    except ProjectGitPolicyError as exc:
        raise ProjectArtifactPathError("project Git state does not allow a CUX write") from exc


def _existing_info(path: Path) -> os.stat_result | None:
    try:
        return _io_path(path).lstat()
    except FileNotFoundError:
        return None


@contextmanager
def _windows_handle(path: Path, access: int) -> Iterator[tuple[object, int, int]]:
    import ctypes
    from ctypes import wintypes
    import msvcrt

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                    wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD,
                                    wintypes.HANDLE]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    handle = kernel32.CreateFileW(
        os.fspath(_io_path(path)), access, 0x00000007, None, 3,
        0x02000000 | 0x00200000, None,
    )
    invalid_handle = wintypes.HANDLE(-1).value
    if handle == invalid_handle:
        raise OSError(ctypes.get_last_error(), "Windows artifact access cannot be verified")
    descriptor = None
    try:
        descriptor = msvcrt.open_osfhandle(handle, os.O_BINARY | os.O_RDONLY)
        handle = None
        yield kernel32, msvcrt.get_osfhandle(descriptor), descriptor
    finally:
        if descriptor is not None:
            os.close(descriptor)
        elif handle is not None:
            kernel32.CloseHandle(handle)


def _windows_handle_identity(descriptor: int) -> tuple[int, int]:
    info = os.fstat(descriptor)
    return info.st_dev, info.st_ino


def _windows_sid_to_text(sid: object, advapi32: object, kernel32: object) -> str:
    import ctypes
    from ctypes import wintypes

    advapi32.ConvertSidToStringSidW.argtypes = [wintypes.LPVOID, ctypes.POINTER(wintypes.LPWSTR)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HANDLE]
    kernel32.LocalFree.restype = wintypes.HANDLE
    value = wintypes.LPWSTR()
    if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(value)):
        raise OSError(ctypes.get_last_error(), "Windows user SID cannot be verified")
    try:
        if not value.value:
            raise OSError("Windows user SID is empty")
        return value.value
    finally:
        kernel32.LocalFree(ctypes.cast(value, wintypes.HANDLE))


def _windows_current_user_sid() -> str:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                          ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), _WINDOWS_TOKEN_QUERY,
                                     ctypes.byref(token)):
        raise OSError(ctypes.get_last_error(), "current Windows user cannot be verified")
    try:
        return _windows_token_user_sid(token, advapi32, kernel32)
    finally:
        kernel32.CloseHandle(token)


def _windows_token_information(token: object, advapi32: object, information_class: int) -> object:
    import ctypes
    from ctypes import wintypes

    advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID,
                                             wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    needed = wintypes.DWORD()
    advapi32.GetTokenInformation(token, information_class, None, 0, ctypes.byref(needed))
    if needed.value == 0:
        raise OSError(ctypes.get_last_error(), "Windows token information cannot be verified")
    buffer = ctypes.create_string_buffer(needed.value)
    if not advapi32.GetTokenInformation(token, information_class, buffer, needed.value,
                                        ctypes.byref(needed)):
        raise OSError(ctypes.get_last_error(), "Windows token information cannot be verified")
    return buffer


def _windows_token_user_sid(token: object, advapi32: object, kernel32: object) -> str:
    import ctypes
    from ctypes import wintypes

    class _SidAndAttributes(ctypes.Structure):
        _fields_ = [("sid", wintypes.LPVOID), ("attributes", wintypes.DWORD)]

    user = _SidAndAttributes.from_buffer(_windows_token_information(token, advapi32, 1))
    if not user.sid:
        raise OSError("current Windows user SID is unavailable")
    return _windows_sid_to_text(user.sid, advapi32, kernel32)


def _windows_token_elevation_type(token: object, advapi32: object) -> int:
    import ctypes
    from ctypes import wintypes

    value = wintypes.DWORD.from_buffer(_windows_token_information(token, advapi32, 18)).value
    if value not in (1, 2, 3):
        raise OSError("Windows token elevation type is unavailable")
    return value


def _windows_token_group_attributes(token: object, advapi32: object, kernel32: object,
                                    group_sid: str) -> int | None:
    import ctypes
    from ctypes import wintypes

    class _SidAndAttributes(ctypes.Structure):
        _fields_ = [("sid", wintypes.LPVOID), ("attributes", wintypes.DWORD)]

    class _TokenGroups(ctypes.Structure):
        _fields_ = [("count", wintypes.DWORD), ("groups", _SidAndAttributes * 1)]

    buffer = _windows_token_information(token, advapi32, 2)
    header = _TokenGroups.from_buffer(buffer)
    groups_offset = _TokenGroups.groups.offset
    group_count = header.count
    if group_count == 0:
        return None
    group_size = ctypes.sizeof(_SidAndAttributes)
    if groups_offset + group_count * group_size > len(buffer):
        raise OSError("Windows token groups are incomplete")
    groups = (_SidAndAttributes * group_count).from_buffer(buffer, groups_offset)
    for group in groups:
        if not group.sid or not _same_windows_owner(
                _windows_sid_to_text(group.sid, advapi32, kernel32), group_sid):
            continue
        return group.attributes
    return None


def _windows_group_is_enabled(attributes: int | None) -> bool:
    return (attributes is not None and bool(attributes & 0x00000004)
            and not bool(attributes & 0x00000010))


def _windows_current_user_administrator_token_state() -> tuple[int, int | None, int | None]:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                          ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), _WINDOWS_TOKEN_QUERY,
                                     ctypes.byref(token)):
        raise OSError(ctypes.get_last_error(), "current Windows user cannot be verified")
    try:
        current_sid = _windows_token_user_sid(token, advapi32, kernel32)
        elevation_type = _windows_token_elevation_type(token, advapi32)
        current_group_attributes = _windows_token_group_attributes(
            token, advapi32, kernel32, _WINDOWS_ADMINISTRATORS_SID
        )
        if elevation_type == 3:
            class _LinkedToken(ctypes.Structure):
                _fields_ = [("token", wintypes.HANDLE)]

            linked_value = _LinkedToken.from_buffer(
                _windows_token_information(token, advapi32, 19)
            ).token
            if not linked_value:
                raise OSError("linked Windows token is unavailable")
            linked_handle = wintypes.HANDLE(linked_value)
            try:
                if (_windows_token_user_sid(linked_handle, advapi32, kernel32) != current_sid
                        or _windows_token_elevation_type(linked_handle, advapi32) != 2):
                    return elevation_type, current_group_attributes, None
                linked_group_attributes = _windows_token_group_attributes(
                    linked_handle, advapi32, kernel32, _WINDOWS_ADMINISTRATORS_SID
                )
                return elevation_type, current_group_attributes, linked_group_attributes
            finally:
                kernel32.CloseHandle(linked_handle)
        if elevation_type in (1, 2):
            return elevation_type, current_group_attributes, current_group_attributes
        return elevation_type, current_group_attributes, None
    finally:
        kernel32.CloseHandle(token)


def _windows_current_user_is_local_administrator() -> bool:
    _, _, membership_attributes = _windows_current_user_administrator_token_state()
    return _windows_group_is_enabled(membership_attributes)


def _windows_owner_sid(path: Path, info: os.stat_result) -> str:
    import ctypes
    from ctypes import wintypes

    with _windows_handle(
        path, _WINDOWS_READ_CONTROL | _WINDOWS_FILE_READ_ATTRIBUTES
    ) as (kernel32, handle, file_descriptor):
        if _windows_handle_identity(file_descriptor) != (info.st_dev, info.st_ino):
            raise ProjectArtifactPathError("project artifact path changed while checking its owner")
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        advapi32.GetSecurityInfo.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
        ]
        advapi32.GetSecurityInfo.restype = wintypes.DWORD
        kernel32.LocalFree.argtypes = [wintypes.HANDLE]
        kernel32.LocalFree.restype = wintypes.HANDLE
        owner = ctypes.c_void_p()
        security_descriptor = ctypes.c_void_p()
        result = advapi32.GetSecurityInfo(
            handle, 1, 0x00000001, ctypes.byref(owner), None, None, None,
            ctypes.byref(security_descriptor)
        )
        if result != 0 or not owner.value:
            if security_descriptor.value:
                kernel32.LocalFree(ctypes.cast(security_descriptor, wintypes.HANDLE))
            raise OSError(result or ctypes.get_last_error(), "Windows artifact owner cannot be verified")
        try:
            return _windows_sid_to_text(owner, advapi32, kernel32)
        finally:
            if security_descriptor.value:
                kernel32.LocalFree(ctypes.cast(security_descriptor, wintypes.HANDLE))


def _same_windows_owner(owner_sid: str, current_sid: str) -> bool:
    return owner_sid.casefold() == current_sid.casefold()


def _windows_administrator_owner_path(path: Path, confirmed_root: Path | None) -> bool:
    if not isinstance(path, Path) or not path.is_absolute():
        return False
    if not isinstance(confirmed_root, Path) or not confirmed_root.is_absolute():
        return False
    if any(part == os.pardir for part in path.parts + confirmed_root.parts):
        return False
    try:
        candidate = os.path.normcase(os.path.abspath(os.fspath(path)))
        root = os.path.normcase(os.path.abspath(os.fspath(confirmed_root)))
    except (OSError, TypeError, ValueError):
        return False
    return candidate in (root, os.path.normcase(os.path.join(root, ".gitignore")))


def _windows_owner_is_accepted(owner_sid: str, current_sid: str, *, path: Path,
                               confirmed_root: Path | None,
                               current_user_is_administrator: bool | None = False) -> bool:
    if _same_windows_owner(owner_sid, current_sid):
        return True
    return (_windows_administrator_owner_path(path, confirmed_root)
            and current_user_is_administrator is True
            and _same_windows_owner(owner_sid, _WINDOWS_ADMINISTRATORS_SID))


def _require_windows_directory_access(path: Path, info: os.stat_result, access: int) -> None:
    if os.name != "nt":
        return
    try:
        with _windows_handle(path, access | _WINDOWS_FILE_READ_ATTRIBUTES) as (_, _, descriptor):
            if _windows_handle_identity(descriptor) != (info.st_dev, info.st_ino):
                raise ProjectArtifactPathError("project artifact directory changed during access check")
    except OSError as exc:
        raise ProjectArtifactOwnerError("current Windows user cannot safely write this artifact directory") from exc


def _require_current_owner(path: Path, info: os.stat_result, *,
                           confirmed_root: Path | None = None) -> None:
    if os.name == "nt":
        try:
            owner_sid = _windows_owner_sid(path, info)
            current_sid = _windows_current_user_sid()
        except OSError as exc:
            raise ProjectArtifactOwnerError("current Windows artifact owner cannot be verified") from exc
        is_administrator_owner_path = _windows_administrator_owner_path(path, confirmed_root)
        try:
            is_local_administrator = (
                is_administrator_owner_path
                and _same_windows_owner(owner_sid, _WINDOWS_ADMINISTRATORS_SID)
                and _windows_current_user_is_local_administrator()
            )
        except OSError as exc:
            raise ProjectArtifactOwnerError("current Windows artifact owner cannot be verified") from exc
        if not _windows_owner_is_accepted(
                owner_sid, current_sid, path=path, confirmed_root=confirmed_root,
                current_user_is_administrator=is_local_administrator):
            raise ProjectArtifactOwnerError("project artifact path is owned by another user")
    elif hasattr(os, "geteuid") and info.st_uid != os.geteuid():
        raise ProjectArtifactOwnerError("project artifact path is owned by another user")


def _same_file(first: os.stat_result, second: os.stat_result) -> bool:
    return first.st_dev == second.st_dev and first.st_ino == second.st_ino


def _require_regular_file(path: Path, info: os.stat_result, *,
                          confirmed_root: Path | None = None) -> os.stat_result:
    if _is_reparse_point(path, info):
        raise ProjectArtifactPathError("artifact file is a symlink or reparse point")
    if not stat.S_ISREG(info.st_mode):
        raise ProjectArtifactPathError("artifact path is not a regular file")
    if info.st_nlink != 1:
        raise ProjectArtifactPathError("artifact file has hard links")
    _require_current_owner(path, info, confirmed_root=confirmed_root)
    return info


def _check_path_components(root: Path, cux_root: Path, target: Path, *, create_parent: bool) -> None:
    if cux_root.parent != root or cux_root.name != ".cux":
        raise ProjectArtifactPathError("project .cux root does not match the confirmed project root")
    if target == cux_root:
        raise ProjectArtifactPathError("artifact path must be below the project .cux directory")

    try:
        cux_relative = target.relative_to(cux_root)
    except ValueError as exc:
        raise ProjectArtifactPathError("artifact path is outside project .cux") from exc

    cux_info = _existing_info(cux_root)
    if cux_info is None and create_parent:
        root_info = _io_path(root).lstat()
        if _is_reparse_point(root, root_info) or not stat.S_ISDIR(root_info.st_mode):
            raise ProjectArtifactPathError("project root changed before artifact directory creation")
        _require_current_owner(root, root_info, confirmed_root=root)
        _require_windows_directory_access(root, root_info, _WINDOWS_FILE_ADD_SUBDIRECTORY)
        try:
            _io_path(cux_root).mkdir(mode=0o700)
        except FileExistsError:
            pass
        cux_info = _io_path(cux_root).lstat()
    if cux_info is None:
        return
    if _is_reparse_point(cux_root, cux_info):
        raise ProjectArtifactPathError("project .cux contains a symlink or reparse point")
    if not stat.S_ISDIR(cux_info.st_mode):
        raise ProjectArtifactPathError("project .cux must be a directory")
    _require_current_owner(cux_root, cux_info)

    path = cux_root
    for index, part in enumerate(cux_relative.parts):
        path = path / part
        info = _existing_info(path)
        is_final = index == len(cux_relative.parts) - 1
        if info is None and create_parent and not is_final:
            parent = path.parent
            parent_info = _io_path(parent).lstat()
            if _is_reparse_point(parent, parent_info) or not stat.S_ISDIR(parent_info.st_mode):
                raise ProjectArtifactPathError("artifact parent changed before directory creation")
            _require_current_owner(parent, parent_info)
            _require_windows_directory_access(parent, parent_info, _WINDOWS_FILE_ADD_SUBDIRECTORY)
            try:
                _io_path(path).mkdir(mode=0o700)
            except FileExistsError:
                pass
            info = _io_path(path).lstat()
        if info is None:
            return
        if _is_reparse_point(path, info):
            raise ProjectArtifactPathError("project artifact path contains a symlink or reparse point")
        _require_current_owner(path, info)
        if not is_final and not stat.S_ISDIR(info.st_mode):
            raise ProjectArtifactPathError("an artifact parent component is not a directory")

    try:
        resolved = _resolve_path(target, strict=False)
        resolved.relative_to(_resolve_path(cux_root, strict=True))
    except FileNotFoundError:
        return
    except ValueError as exc:
        raise ProjectArtifactPathError("artifact path resolves outside project .cux") from exc
    except OSError:
        raise


def project_artifact_path(
    ctx: ProjectContext, relative: str, *, create_parent: bool = False, repair_git_ignore: bool = False
) -> Path:
    """Return a path under the confirmed project's ``.cux`` tree.

    The default path lookup is read-only. Creating parents is an explicit write
    operation and requires the binding module to confirm ownership for shared
    task and handoff paths.
    """
    root, cux_root, _ = _resolved_project_root(ctx)
    parts = _relative_parts(relative)
    _validate_scope(ctx, parts, writing=create_parent)
    target = cux_root.joinpath(*parts)
    if create_parent:
        _require_shared_owner(ctx, relative, parts)
        _check_path_components(root, cux_root, target, create_parent=False)
        ensure_project_cux_git_policy(ctx, repair=repair_git_ignore)
    elif repair_git_ignore:
        raise ProjectArtifactPathError("Git exclusion repair requires a project write path")
    _check_path_components(root, cux_root, target, create_parent=create_parent)
    return target


def _regular_file(path: Path) -> os.stat_result:
    info = _io_path(path).lstat()
    return _require_regular_file(path, info)


def read_project_artifact(ctx: ProjectContext, relative: str) -> bytes:
    """Read an artifact without creating or changing any path component.

    A missing file raises ``FileNotFoundError``; access failures retain their
    original ``OSError`` type so callers can distinguish absence from unreadable
    state.
    """
    path = project_artifact_path(ctx, relative)
    before = _regular_file(path)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(_io_path(path), flags)
    try:
        after = os.fstat(descriptor)
        if not stat.S_ISREG(after.st_mode) or after.st_nlink != 1 or not _same_file(before, after):
            raise ProjectArtifactPathError("artifact path changed while opening")
        path_after = _io_path(path).lstat()
        if _is_reparse_point(path, path_after) or not _same_file(before, path_after):
            raise ProjectArtifactPathError("artifact path changed while opening")
        _require_current_owner(path, after)
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            return stream.read()
    finally:
        os.close(descriptor)


def _unique_json_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate marker field")
        result[key] = value
    return result


def _device_unit_marker_owner(ctx: ProjectContext, unit: str) -> str | None:
    marker_relative = "migrations/" + hashlib.sha256(unit.encode("utf-8")).hexdigest() + ".json"
    try:
        raw = read_project_artifact(ctx, marker_relative)
    except FileNotFoundError:
        return None
    try:
        envelope = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_json_pairs)
        if (not isinstance(envelope, dict) or set(envelope) != {"body", "sha256"}
                or not isinstance(envelope["body"], dict)):
            raise ValueError("invalid unit marker envelope")
        body = envelope["body"]
        canonical = (json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        if (not isinstance(envelope["sha256"], str)
                or hashlib.sha256(canonical).hexdigest() != envelope["sha256"]
                or body.get("version") != 1 or body.get("unit") != unit
                or body.get("project_id") != ctx.project_id or body.get("host_id") != ctx.host_id
                or body.get("thread_id") != unit.split("/")[2]
                or body.get("state") not in {"authorized", "started", "complete"}
                or not isinstance(body.get("device_id"), str)):
            raise ValueError("unit marker identity or integrity mismatch")
        return body["device_id"]
    except (UnicodeError, ValueError, TypeError, KeyError) as exc:
        raise ProjectArtifactOwnerError("device path has an invalid Routine unit marker") from exc


def _check_exact_component_case(parent: Path, expected: str) -> bool:
    info = _existing_info(parent)
    if info is None:
        return False
    if _is_reparse_point(parent, info) or not stat.S_ISDIR(info.st_mode):
        raise ProjectArtifactPathError("device path ancestor is not a regular directory")
    # Let the volume resolve the name. A case-sensitive sibling is independent.
    if _existing_info(parent / expected) is None:
        return False
    if not any(entry.name == expected for entry in _io_path(parent).iterdir()):
        raise ProjectArtifactOwnerError("device path has a case-insensitive legacy alias")
    return True


def _check_device_path_scope(ctx: ProjectContext, tree: str, key: str,
                             parts: tuple[str, ...]) -> None:
    """Check only this exact device unit before its path can be used."""
    unit_size = 3 if tree == "routine-primary" else 4
    root, cux_root, _ = _resolved_project_root(ctx)
    marker_owner = None
    if len(parts) >= unit_size:
        unit = "/".join(parts[:unit_size])
        marker_owner = _device_unit_marker_owner(ctx, unit)
        if marker_owner is not None and marker_owner != ctx.device_id:
            raise ProjectArtifactOwnerError("device path is claimed by a different confirmed device")
    unit_path = cux_root.joinpath(*parts[:3])
    _check_path_components(root, cux_root, unit_path, create_parent=False)
    # An authorized unit may have no data directory yet. Its persistent lock
    # records the spelling used at attestation, even when marker hashes differ.
    lock_tree = cux_root / "locks" / ctx.host_id / tree
    _check_path_components(root, cux_root, lock_tree / key, create_parent=False)
    _check_exact_component_case(lock_tree, key)
    if not _check_exact_component_case(root, cux_root.name):
        return
    if not _check_exact_component_case(cux_root, tree):
        return
    tree_path = cux_root / tree
    if not _check_exact_component_case(tree_path, key):
        return
    device_path = tree_path / key
    if not _check_exact_component_case(device_path, ctx.thread_id):
        return
    if len(parts) >= 4 and parts[3] != ".unit":
        thread_path = device_path / ctx.thread_id
        if not _check_exact_component_case(thread_path, parts[3]):
            return

    has_device_member = len(parts) >= unit_size and (tree == "credentials" or len(parts) > unit_size)
    if ":" in ctx.device_id and marker_owner is None and has_device_member:
        target = cux_root.joinpath(*parts)
        info = _existing_info(target)
        if info is not None:
            raise ProjectArtifactOwnerError("unmarked device artifact conflicts with a legacy path")


def _open_lock_file(path: Path) -> int:
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(_io_path(path), flags, 0o600)
    except FileExistsError:
        descriptor = os.open(_io_path(path), os.O_RDWR | getattr(os, "O_BINARY", 0) |
                             getattr(os, "O_NOFOLLOW", 0))
    try:
        info = _io_path(path).lstat()
        opened = os.fstat(descriptor)
        if (_is_reparse_point(path, info) or not stat.S_ISREG(opened.st_mode)
                or opened.st_nlink != 1 or not _same_file(info, opened)):
            raise ProjectArtifactPathError("lock path is not a regular file")
        _require_current_owner(path, info)
        _require_current_owner(path, opened)
        return descriptor
    except Exception:
        os.close(descriptor)
        raise


def _lock_descriptor(descriptor: int, *, blocking: bool = True) -> None:
    if os.name == "nt":
        import msvcrt

        if os.fstat(descriptor).st_size == 0:
            os.write(descriptor, b"\0")
            os.fsync(descriptor)
        os.lseek(descriptor, 0, os.SEEK_SET)
        try:
            msvcrt.locking(
                descriptor, msvcrt.LK_LOCK if blocking else msvcrt.LK_NBLCK, 1
            )
        except OSError as exc:
            contention = (exc.errno in {
                errno.EACCES, errno.EAGAIN, getattr(errno, "EDEADLK", -1)
            } or getattr(exc, "winerror", None) in {33, 36})
            if not blocking and contention:
                raise ProjectArtifactLockBusy("project artifact lock is already held") from None
            raise
        return
    import fcntl

    try:
        fcntl.flock(
            descriptor, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB)
        )
    except OSError as exc:
        contention = (isinstance(exc, BlockingIOError) or exc.errno in {
            errno.EACCES, errno.EAGAIN, getattr(errno, "EDEADLK", -1)
        })
        if not blocking and contention:
            raise ProjectArtifactLockBusy("project artifact lock is already held") from None
        raise


def _unlock_descriptor(descriptor: int) -> None:
    if os.name == "nt":
        import msvcrt

        os.lseek(descriptor, 0, os.SEEK_SET)
        msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
        return
    import fcntl

    fcntl.flock(descriptor, fcntl.LOCK_UN)


@contextmanager
def project_lock(
    ctx: ProjectContext, relative: str, *, repair_git_ignore: bool = False,
    blocking: bool = True,
) -> Iterator[None]:
    """Lock one artifact key under this host's local ``.cux/locks`` tree.

    The lock does not coordinate copies on different devices. Lock files remain
    in place so waiters cannot lock separate inodes after an unlink.
    """
    _, _, _, host_id, _ = _context(ctx)
    parts = _relative_parts(relative)
    _validate_scope(ctx, parts, writing=True)
    if parts[0] in {"credentials", "routine-primary"} and parts[-1] != ".unit":
        raise ProjectArtifactPathError("Routine lock requires its unit lock path")
    _require_shared_owner(ctx, relative, parts)
    lock_relative = "/".join(("locks", host_id, *parts[:-1], parts[-1] + ".lock"))
    lock_path = project_artifact_path(
        ctx, lock_relative, create_parent=True, repair_git_ignore=repair_git_ignore
    )
    info = _existing_info(lock_path)
    if info is not None:
        _require_regular_file(lock_path, info)
    descriptor = _open_lock_file(lock_path)
    try:
        if blocking:
            _lock_descriptor(descriptor)
        else:
            _lock_descriptor(descriptor, blocking=False)
        try:
            if parts[0] in {"credentials", "routine-primary"}:
                # Another first use may have created the lock hierarchy first.
                _check_device_path_scope(ctx, parts[0], parts[1], parts)
            yield None
        finally:
            _unlock_descriptor(descriptor)
    finally:
        os.close(descriptor)


def atomic_write_project_artifact(
    ctx: ProjectContext, relative: str, content: bytes | str, *,
    expected_previous: bytes | None | object = _UNSPECIFIED_EXPECTED_REVISION,
) -> Path:
    """Atomically replace one regular project artifact through same-dir rename.

    Callers that coordinate revisions should hold ``project_lock`` around their
    read/check/write sequence. When supplied, ``expected_previous`` is checked
    against the exact bytes (or absence) immediately before replacement. The
    filesystem must provide atomic same-directory ``os.replace`` semantics; no
    cross-device synchronization is implied.
    """
    if isinstance(content, str):
        payload = content.encode("utf-8")
    elif isinstance(content, bytes):
        payload = content
    else:
        raise TypeError("content must be bytes or str")
    if (expected_previous is not _UNSPECIFIED_EXPECTED_REVISION
            and expected_previous is not None and not isinstance(expected_previous, bytes)):
        raise TypeError("expected_previous must be bytes or None")

    parts = _relative_parts(relative)
    _validate_scope(ctx, parts, writing=True)
    if parts[0].casefold() in {"credentials", "routine-primary"}:
        _, _, _, _, device_id = _context(ctx)
        if device_id is not None and ":" in device_id:
            unit_size = 3 if parts[0] == "routine-primary" else 4
            owner = (_device_unit_marker_owner(ctx, "/".join(parts[:unit_size]))
                     if len(parts) >= unit_size else None)
            if owner != device_id:
                raise ProjectArtifactOwnerError("device unit must be attested before its first write")

    path = project_artifact_path(ctx, relative, create_parent=True)
    parent = path.parent
    existing = _existing_info(path)
    if existing is not None:
        _require_regular_file(path, existing)
    parent_info = _io_path(parent).lstat()
    if _is_reparse_point(parent, parent_info) or not stat.S_ISDIR(parent_info.st_mode):
        raise ProjectArtifactPathError("artifact parent changed before atomic update")
    _require_current_owner(parent, parent_info)
    _require_windows_directory_access(parent, parent_info, _WINDOWS_FILE_ADD_FILE)

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=_io_path(parent)
    )
    temporary = parent / Path(temporary_name).name
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        _require_regular_file(temporary, _io_path(temporary).lstat())
        root, cux_root, _ = _resolved_project_root(ctx)
        _check_path_components(root, cux_root, path, create_parent=False)
        current = _existing_info(path)
        if existing is None and current is not None:
            raise ProjectArtifactPathError("artifact appeared during atomic update")
        if existing is not None:
            if current is None or not _same_file(existing, current):
                raise ProjectArtifactPathError("artifact changed during atomic update")
            _require_regular_file(path, current)
        if expected_previous is not _UNSPECIFIED_EXPECTED_REVISION:
            if current is None:
                if expected_previous is not None:
                    raise ProjectArtifactPathError("artifact revision changed during atomic update")
            else:
                if expected_previous is None:
                    raise ProjectArtifactPathError("artifact revision changed during atomic update")
                try:
                    actual_previous = read_project_artifact(ctx, relative)
                except FileNotFoundError as exc:
                    raise ProjectArtifactPathError(
                        "artifact revision changed during atomic update"
                    ) from exc
                if actual_previous != expected_previous:
                    raise ProjectArtifactPathError("artifact revision changed during atomic update")
                verified = _existing_info(path)
                if verified is None or not _same_file(current, verified):
                    raise ProjectArtifactPathError("artifact changed during atomic update")
                _require_regular_file(path, verified)
        os.replace(_io_path(temporary), _io_path(path))
        if os.name != "nt":
            directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            directory_descriptor = os.open(_io_path(parent), directory_flags)
            try:
                os.fsync(directory_descriptor)
            finally:
                os.close(directory_descriptor)
        return path
    finally:
        try:
            _io_path(temporary).unlink()
        except FileNotFoundError:
            pass


__all__ = [
    "ProjectArtifactLockBusy",
    "ProjectArtifactOwnerError",
    "ProjectArtifactPathError",
    "atomic_write_project_artifact",
    "ensure_project_cux_git_policy",
    "project_artifact_path",
    "project_lock",
    "read_project_artifact",
    "resolve_project_context",
]
