"""Machine root, create-thread locking and explicit legacy lock transition."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time
import uuid

if sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import cux_artifacts_binding as binding
import cux_artifacts_machine as common_machine
import cux_artifacts_project as project_artifacts
from cux_handoff_context import HandoffError, _epoch_ms, _private_fs, _uuid, active

_CREATE_LOCK_TTL_SECONDS = 240
_CREATE_LOCK_FIELDS = {"source_thread_id", "operation_id", "owner_thread_id", "acquired_at", "ttl_seconds"}

MachineError = common_machine.MachineError
_account_home = common_machine._account_home
_account = common_machine._account
_setting = common_machine._setting
_check_local_volume = common_machine._check_local_volume
_owner_id = common_machine._owner_id


def root(ctx=None):
    return common_machine.root(ctx, setting=_setting, check_local_volume=_check_local_volume)


def _legacy_paths():
    if os.name == "nt":
        import cux_artifacts as artifacts
        nominal, _, _, api = artifacts._allowlisted_root_context("cux_tasks")
        private = (Path(api.known_local_app_data()) / "Packages" / artifacts._CODEX_PACKAGE_FAMILY_NAME
                   / "LocalCache" / "Local").joinpath(*artifacts._PRIVATE_ARTIFACT_ROOTS["cux_tasks"])
        paths = tuple(root.parent / "locks" / "create-thread.lock" for root in (nominal, private))
        artifacts._require_no_reparse_components(paths, api)
        return paths
    if sys.platform == "darwin":
        return (_account_home() / "Library" / "Application Support" / "CUX" / "locks" / "create-thread.lock",)
    if sys.platform.startswith("linux"):
        import cux_linux_fs
        return (cux_linux_fs._base() / "locks" / "create-thread.lock",)
    raise MachineError("legacy lock location is unavailable")


def _legacy_file_revision(path):
    try:
        fd = os.open(project_artifacts._io_path(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return "absent"
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or getattr(info, "st_file_attributes", 0) & 0x400:
            raise MachineError("legacy lock is unsafe")
        project_artifacts._require_current_owner(path, info)
        raw = os.read(fd, 4097)
        if raw:
            raise MachineError("legacy owner or outcome is unresolved")
        revision = f"{info.st_dev}:{info.st_ino}:{info.st_mtime_ns}:{info.st_size}".encode("ascii")
        return hashlib.sha256(revision).hexdigest()
    finally:
        os.close(fd)


def _legacy_revision():
    revisions = [_legacy_file_revision(path) for path in _legacy_paths()]
    return hashlib.sha256(json.dumps(revisions, separators=(",", ":")).encode("ascii")).hexdigest()


def _lock_directory():
    host_root = root()
    for path in (host_root, host_root / "locks"):
        try:
            try:
                existing_info = project_artifacts._io_path(path).lstat()
            except FileNotFoundError:
                existing_info = None
            if existing_info is None:
                parent = path.parent
                parent_info = project_artifacts._io_path(parent).lstat()
                if (not stat.S_ISDIR(parent_info.st_mode) or stat.S_ISLNK(parent_info.st_mode)
                        or getattr(parent_info, "st_file_attributes", 0) & 0x400):
                    raise MachineError("unsafe machine lock parent")
                project_artifacts._require_current_owner(parent, parent_info)
                project_artifacts._require_windows_directory_access(
                    parent, parent_info, project_artifacts._WINDOWS_FILE_ADD_SUBDIRECTORY
                )
                try:
                    project_artifacts._io_path(path).mkdir(mode=0o700)
                except FileExistsError:
                    pass
            info = project_artifacts._io_path(path).lstat()
            if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                    or getattr(info, "st_file_attributes", 0) & 0x400
                    or (os.name != "nt" and info.st_mode & 0o077)):
                raise MachineError("unsafe machine lock directory")
            project_artifacts._require_current_owner(path, info)
        except (OSError, project_artifacts.ProjectArtifactPathError) as exc:
            raise MachineError("machine lock directory is unavailable") from exc
    locks = host_root / "locks"
    locks_info = project_artifacts._io_path(locks).lstat()
    project_artifacts._require_windows_directory_access(
        locks, locks_info, project_artifacts._WINDOWS_FILE_ADD_FILE
    )
    return locks


def directory():
    host_root = root()
    for path in (host_root, host_root / "locks"):
        info = project_artifacts._io_path(path).lstat()
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & 0x400
                or (os.name != "nt" and info.st_mode & 0o077)):
            raise MachineError("unsafe machine lock directory")
        try:
            project_artifacts._require_current_owner(path, info)
        except (OSError, project_artifacts.ProjectArtifactPathError) as exc:
            raise MachineError("unsafe machine lock directory") from exc
    return host_root / "locks"


def verify_transition(directory):
    """Check transition while the caller holds the machine guard."""
    marker = Path(directory) / "create-thread-transition.json"
    try:
        fd = os.open(project_artifacts._io_path(marker), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or getattr(info, "st_file_attributes", 0) & 0x400
                or (os.name != "nt" and (info.st_uid != os.getuid() or info.st_mode & 0o077))):
            os.close(fd)
            raise MachineError("machine transition file is unsafe")
        project_artifacts._require_current_owner(marker, info)
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            value = json.load(stream)
        if (not isinstance(value, dict) or set(value) != {"host_id", "user", "legacy_revision"}
                or value["host_id"] != root().name or value["user"] != _owner_id()
                or value["legacy_revision"] != _legacy_revision()):
            raise MachineError("machine transition or legacy revision is invalid")
    except (OSError, UnicodeError, json.JSONDecodeError,
            project_artifacts.ProjectArtifactPathError) as exc:
        raise MachineError("machine transition is not confirmed") from exc


def _read_create_lock(path: Path, fd: int | None = None) -> dict | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        state_fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise HandoffError("existing create-thread lock cannot be read; creation remains blocked") from exc
    try:
        mac = _private_fs(path)
        if mac is not None:
            mac.private_fd(state_fd)
        info = os.fstat(state_fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or getattr(info, "st_file_attributes", 0) & 0x400
                or (os.name != "nt" and (info.st_uid != os.geteuid() or info.st_mode & 0o077))):
            raise HandoffError("existing create-thread lock is unsafe; creation remains blocked")
        raw = os.read(state_fd, 4097).decode("utf-8")
        if len(raw.encode("utf-8")) > 4096:
            raise HandoffError("existing create-thread lock is malformed; creation remains blocked")
        if not raw.strip():
            raise HandoffError("existing create-thread lock is empty; creation remains blocked")
        value = json.loads(raw)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise HandoffError("existing create-thread lock is malformed; creation remains blocked") from exc
    finally:
        os.close(state_fd)
    if not isinstance(value, dict) or set(value) != _CREATE_LOCK_FIELDS:
        raise HandoffError("existing create-thread lock is malformed; creation remains blocked")
    try:
        value = {
            "source_thread_id": _uuid(value["source_thread_id"], "create lock source_thread_id"),
            "operation_id": _uuid(value["operation_id"], "create lock operation_id"),
            "owner_thread_id": _uuid(value["owner_thread_id"], "create lock owner_thread_id"),
            "acquired_at": _epoch_ms(value["acquired_at"], "create lock acquired_at"),
            "ttl_seconds": value["ttl_seconds"],
        }
    except HandoffError as exc:
        raise HandoffError("existing create-thread lock is malformed; creation remains blocked") from exc
    if type(value["ttl_seconds"]) is not int or value["ttl_seconds"] != _CREATE_LOCK_TTL_SECONDS:
        raise HandoffError("existing create-thread lock is malformed; creation remains blocked")
    return value


_CREATE_GUARDS: dict[int, Path] = {}


def _sync_create_directory(directory: Path) -> None:
    if os.name != "nt":
        fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _write_create_lock(fd: int, value: dict) -> None:
    path = _CREATE_GUARDS.get(fd)
    if path is None:
        raise HandoffError("create-thread guard is not held")
    temp = path.with_name(path.name + ".tmp-" + uuid.uuid4().hex)
    out = None
    try:
        raw = json.dumps(value, ensure_ascii=False, sort_keys=True).encode("utf-8") + b"\n"
        out = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        offset = 0
        while offset < len(raw):
            count = os.write(out, raw[offset:])
            if count <= 0:
                raise OSError("short write")
            offset += count
        os.fsync(out)
        os.close(out)
        out = None
        os.replace(temp, path)
        _sync_create_directory(path.parent)
    except OSError as exc:
        raise HandoffError("cannot write the machine create-thread lock") from exc
    finally:
        if out is not None:
            os.close(out)
        try:
            temp.unlink()
        except FileNotFoundError:
            pass


def _open_create_lock_file(path: Path, *, create: bool) -> int | None:
    guard = path.with_name(path.name + ".guard")
    if not create and not guard.exists() and not path.exists():
        return None
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(guard, flags, 0o600)
    except OSError as exc:
        raise HandoffError("cannot open the machine create-thread lock") from exc
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or getattr(info, "st_file_attributes", 0) & 0x400
                or (os.name != "nt" and (info.st_uid != os.geteuid() or info.st_mode & 0o077))):
            raise HandoffError("unsafe create-thread guard")
        mac = _private_fs(guard)
        if mac is not None:
            mac.private_fd(fd)
        os.lseek(fd, 0, os.SEEK_SET)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if active():
            try:
                verify_transition(path.parent)
            except (ValueError, OSError) as exc:
                raise HandoffError("machine create-thread transition is unavailable") from exc
        _CREATE_GUARDS[fd] = path
        return fd
    except HandoffError:
        os.close(fd)
        raise
    except OSError as exc:
        os.close(fd)
        raise _busy_create_lock(_read_create_lock(path)) from exc


def _close_create_lock_file(fd: int) -> None:
    try:
        if os.name == "nt":
            import msvcrt
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        _CREATE_GUARDS.pop(fd, None)
        os.close(fd)


def _busy_create_lock(lock: dict | None) -> HandoffError:
    now_ms = time.time_ns() // 1_000_000
    if lock is None:
        owner = "unknown"
        remaining = "unknown"
    else:
        owner = lock["owner_thread_id"]
        remaining_ms = lock["acquired_at"] + lock["ttl_seconds"] * 1000 - now_ms
        remaining = max(0, (remaining_ms + 999) // 1000)
    return HandoffError(
        f"create-thread lock busy; owner_thread_id={owner}; remaining_ttl_seconds={remaining}"
    )


def confirm_transition():
    """Called only after explicit operator confirmation of the CLI assertions."""
    directory = _lock_directory()
    path = directory / "create-thread.lock"
    guard = _open_create_lock_file(path, create=True)
    try:
        project_artifacts._require_current_owner(path.with_name(path.name + ".guard"), os.fstat(guard))
        if _read_create_lock(path, guard) is not None:
            raise MachineError("machine create lock is occupied")
        marker = directory / "create-thread-transition.json"
        try:
            project_artifacts._io_path(marker).lstat()
            marker_exists = True
        except FileNotFoundError:
            marker_exists = False
        if marker_exists:
            verify_transition(directory)
            return
        before = _legacy_revision()
        after = _legacy_revision()
        if before != after:
            raise MachineError("legacy lock changed during transition")
        data = {"host_id": root().name, "user": _owner_id(), "legacy_revision": after}
        temporary = marker.with_name(marker.name + ".tmp-" + uuid.uuid4().hex)
        try:
            fd = os.open(project_artifacts._io_path(temporary),
                         os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(data, stream, sort_keys=True)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(project_artifacts._io_path(temporary), project_artifacts._io_path(marker))
            _sync_create_directory(directory)
        finally:
            try:
                project_artifacts._io_path(temporary).unlink()
            except FileNotFoundError:
                pass
        verify_transition(directory)
    finally:
        _close_create_lock_file(guard)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("root", "confirm-transition"))
    parser.add_argument("--old-writers-stopped", action="store_true")
    parser.add_argument("--old-version-disabled", action="store_true")
    parser.add_argument("--local-unsynchronized", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.action == "root":
            print(str(root()))
        else:
            if not (args.old_writers_stopped and args.old_version_disabled and args.local_unsynchronized):
                raise MachineError("operator must confirm stopped writers, disabled old version and local unsynchronized root")
            confirm_transition()
            print("transition confirmed")
        return 0
    except (MachineError, binding.BindingError, OSError, ValueError) as exc:
        print("machine root blocked: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
