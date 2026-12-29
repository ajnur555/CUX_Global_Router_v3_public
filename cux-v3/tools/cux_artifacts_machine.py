"""Machine root and explicit, read-only legacy create-lock transition."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tomllib
import uuid

if sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import cux_artifacts_binding as binding
import cux_artifacts_project as project_artifacts


class MachineError(ValueError):
    pass


def _account_home():
    if os.name != "nt":
        import pwd
        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    import ctypes
    from ctypes import wintypes
    # FOLDERID_Profile, independent of HOME, USERPROFILE and CODEX_HOME.
    folder_id = (ctypes.c_ubyte * 16).from_buffer_copy(
        uuid.UUID("5e6c858f-0e22-4760-9afe-ea3317b67173").bytes_le)
    shell = ctypes.windll.shell32
    shell.SHGetKnownFolderPath.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.HANDLE,
                                           ctypes.POINTER(ctypes.c_void_p)]
    shell.SHGetKnownFolderPath.restype = ctypes.c_long
    pointer = ctypes.c_void_p()
    if shell.SHGetKnownFolderPath(ctypes.byref(folder_id), 0, None, ctypes.byref(pointer)) != 0:
        raise MachineError("user profile folder is unavailable")
    try:
        return Path(ctypes.wstring_at(pointer))
    finally:
        ctypes.windll.ole32.CoTaskMemFree(pointer)


def _account():
    if os.name != "nt":
        return str(os.getuid())
    import ctypes
    from ctypes import wintypes
    size = wintypes.DWORD(256)
    value = ctypes.create_unicode_buffer(size.value)
    if not ctypes.windll.advapi32.GetUserNameW(value, ctypes.byref(size)) or not value.value:
        raise MachineError("local user is unavailable")
    return value.value


def _setting():
    path = _account_home() / ".codex" / "config.toml"
    try:
        with path.open("rb") as stream:
            settings = tomllib.load(stream)
        root = settings["cux_machine"]["root"]
    except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError) as exc:
        raise MachineError("static cux_machine.root is unavailable") from exc
    if not isinstance(root, str) or not root or root != root.strip():
        raise MachineError("static cux_machine.root is invalid")
    return root


def _check_local_volume(base):
    if sys.platform == "darwin":
        import cux_macos_fs
        cux_macos_fs._local(base)
        return
    if not sys.platform.startswith("linux"):
        raise MachineError("local volume cannot be verified on this platform")
    candidates = []
    with open("/proc/self/mountinfo", encoding="utf-8") as mounts:
        for line in mounts:
            fields = line.split()
            if "-" not in fields:
                continue
            split = fields.index("-")
            if len(fields) <= split + 1 or len(fields) < 6:
                continue
            mount = fields[4].replace("\\040", " ").replace("\\011", "\t").replace("\\134", "\\")
            try:
                base.relative_to(mount)
            except ValueError:
                continue
            candidates.append((len(mount), fields[split + 1]))
    if not candidates or max(candidates)[1] not in {"ext4", "xfs", "btrfs", "tmpfs"}:
        raise MachineError("machine root volume is not a verified local filesystem")


def root(ctx=None, *, setting=None, check_local_volume=None):
    """Return the configured host directory without writing or creating it."""
    ctx = ctx or binding.resolve_project_context()
    host = ctx.host_id
    if not isinstance(host, str) or len(host) != 69 or not host.startswith("host-"):
        raise MachineError("verified host is unavailable")
    if any(c not in "0123456789abcdef" for c in host[5:]):
        raise MachineError("verified host is invalid")
    value = (setting or _setting)()
    override = os.environ.get("CUX_MACHINE_ROOT")
    if override is not None and os.path.normcase(override) != os.path.normcase(value):
        raise MachineError("CUX_MACHINE_ROOT differs from static configuration")
    base = Path(value)
    if not base.is_absolute() or ".." in base.parts or base == Path(base.anchor):
        raise MachineError("machine root must be an absolute non-root directory")
    try:
        if os.path.normcase(str(project_artifacts._resolve_path(base, strict=True))) != os.path.normcase(str(base)):
            raise MachineError("machine root has a path alias")
        for component in (*reversed(base.parents), base):
            info = project_artifacts._io_path(component).lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                raise MachineError("machine root contains a link or reparse point")
        info = project_artifacts._io_path(base).lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise MachineError("machine root is not a directory")
        project_artifacts._require_current_owner(base, info)
        if os.name == "nt":
            import ctypes
            windows = ctypes.create_unicode_buffer(32768)
            if not ctypes.windll.kernel32.GetWindowsDirectoryW(windows, len(windows)):
                raise MachineError("system volume is unavailable")
            if (os.path.normcase(base.anchor) == os.path.normcase(Path(windows.value).anchor)
                    or ctypes.windll.kernel32.GetDriveTypeW(str(base.anchor)) != 3):
                raise MachineError("machine root must be on a non-system local volume")
        else:
            if info.st_uid != os.getuid():
                raise MachineError("machine root must be owned by the current user")
            (check_local_volume or _check_local_volume)(base)
        host_root = base / host
        try:
            host_info = project_artifacts._io_path(host_root).lstat()
        except FileNotFoundError:
            host_info = None
        if host_info is not None:
            if (not stat.S_ISDIR(host_info.st_mode) or stat.S_ISLNK(host_info.st_mode)
                    or getattr(host_info, "st_file_attributes", 0) & 0x400):
                raise MachineError("machine host root is unsafe")
            project_artifacts._require_current_owner(host_root, host_info)
    except (OSError, project_artifacts.ProjectArtifactPathError) as exc:
        raise MachineError("machine root cannot be verified") from exc
    return host_root


def _owner_id():
    return hashlib.sha256(_account().encode("utf-8")).hexdigest()
