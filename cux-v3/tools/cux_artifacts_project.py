"""Project-scoped artifact paths and atomic file operations for CUX."""

from __future__ import annotations

from contextlib import contextmanager
import errno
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
_UNSPECIFIED_EXPECTED_REVISION = object()


def _io_path(path: Path) -> Path:
    """Use Win32 extended syntax internally for a local absolute drive path."""
    if os.name != "nt":
        return path
    value = os.fspath(path)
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
            _require_current_owner(component, info)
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


def _shared_relative(parts: tuple[str, ...]) -> bool:
    if parts and parts[0].casefold() in _SHARED_ROOTS:
        if parts[0] not in _SHARED_ROOTS or len(parts) < 2:
            raise ProjectArtifactPathError("shared task and handoff paths need an exact owner scope")
        return True
    return False


def _validate_scope(ctx: ProjectContext, parts: tuple[str, ...], *, writing: bool) -> None:
    _, project_id, thread_id, host_id, device_id = _context(ctx)
    root = parts[0].casefold()
    if root in _HOST_SCOPED_ROOTS:
        if parts[0] not in _HOST_SCOPED_ROOTS or len(parts) < 2 or parts[1] != host_id:
            raise ProjectArtifactOwnerError("host-scoped artifact path belongs to another host")
        if root == "project-bindings":
            if len(parts) != 3 or parts[2] != thread_id + ".json":
                raise ProjectArtifactOwnerError("project binding path belongs to another thread")
    elif root == "credentials":
        if device_id is None:
            raise ProjectArtifactOwnerError("credential path is unavailable without a confirmed device")
        device_key = _identifier(device_id, "device_id")
        if (parts[0] != "credentials" or len(parts) < 3
                or parts[1] != device_key or parts[2] != thread_id):
            raise ProjectArtifactOwnerError("credential path is outside this confirmed device and thread")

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

    class _SidAndAttributes(ctypes.Structure):
        _fields_ = [("sid", wintypes.LPVOID), ("attributes", wintypes.DWORD)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                          ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID,
                                             wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
        raise OSError(ctypes.get_last_error(), "current Windows user cannot be verified")
    try:
        needed = wintypes.DWORD()
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
        if needed.value == 0:
            raise OSError(ctypes.get_last_error(), "current Windows user cannot be verified")
        buffer = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(token, 1, buffer, needed.value, ctypes.byref(needed)):
            raise OSError(ctypes.get_last_error(), "current Windows user cannot be verified")
        user = _SidAndAttributes.from_buffer(buffer)
        if not user.sid:
            raise OSError("current Windows user SID is unavailable")
        return _windows_sid_to_text(user.sid, advapi32, kernel32)
    finally:
        kernel32.CloseHandle(token)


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


def _require_windows_directory_access(path: Path, info: os.stat_result, access: int) -> None:
    if os.name != "nt":
        return
    try:
        with _windows_handle(path, access | _WINDOWS_FILE_READ_ATTRIBUTES) as (_, _, descriptor):
            if _windows_handle_identity(descriptor) != (info.st_dev, info.st_ino):
                raise ProjectArtifactPathError("project artifact directory changed during access check")
    except OSError as exc:
        raise ProjectArtifactOwnerError("current Windows user cannot safely write this artifact directory") from exc


def _require_current_owner(path: Path, info: os.stat_result) -> None:
    if os.name == "nt":
        try:
            owner_sid = _windows_owner_sid(path, info)
            current_sid = _windows_current_user_sid()
        except OSError as exc:
            raise ProjectArtifactOwnerError("current Windows artifact owner cannot be verified") from exc
        if not _same_windows_owner(owner_sid, current_sid):
            raise ProjectArtifactOwnerError("project artifact path is owned by another user")
    elif hasattr(os, "geteuid") and info.st_uid != os.geteuid():
        raise ProjectArtifactOwnerError("project artifact path is owned by another user")


def _same_file(first: os.stat_result, second: os.stat_result) -> bool:
    return first.st_dev == second.st_dev and first.st_ino == second.st_ino


def _require_regular_file(path: Path, info: os.stat_result) -> os.stat_result:
    if _is_reparse_point(path, info):
        raise ProjectArtifactPathError("artifact file is a symlink or reparse point")
    if not stat.S_ISREG(info.st_mode):
        raise ProjectArtifactPathError("artifact path is not a regular file")
    if info.st_nlink != 1:
        raise ProjectArtifactPathError("artifact file has hard links")
    _require_current_owner(path, info)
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
        _require_current_owner(root, root_info)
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
