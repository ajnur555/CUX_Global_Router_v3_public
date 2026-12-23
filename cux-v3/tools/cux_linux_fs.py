"""Private Linux lifecycle storage under the XDG data directory."""
import os
from pathlib import Path
import pwd
import stat
import sys

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)


class LinuxPathError(OSError):
    pass


def _base():
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path(pwd.getpwuid(os.getuid()).pw_dir) / ".local/share"
    if not base.is_absolute() or ".." in base.parts or base == Path("/"):
        raise LinuxPathError("invalid XDG data directory")
    return base / "cux"


def _check(path, *, private=False, directory=True):
    try:
        st = path.lstat()
    except FileNotFoundError:
        return False
    owners = (os.getuid(),) if private else (0, os.getuid())
    if st.st_uid not in owners or stat.S_ISLNK(st.st_mode):
        raise LinuxPathError("unsafe owner or symlink: " + str(path))
    if directory:
        sticky_root = not private and st.st_uid == 0 and bool(st.st_mode & stat.S_ISVTX)
        if not stat.S_ISDIR(st.st_mode) or (st.st_mode & (0o077 if private else 0o022) and not sticky_root):
            raise LinuxPathError("unsafe directory: " + str(path))
    elif not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_mode & 0o077:
        raise LinuxPathError("unsafe file: " + str(path))
    return True


def root(kind, *, create=False):
    if kind not in ("handoffs", "rotation", "tasks", "locks"):
        raise LinuxPathError("unrecognised private root")
    base = _base()
    current = Path("/")
    _check(current)
    for part in (base / kind).parts[1:]:
        current /= part
        private = current in (base, base / kind)
        if not _check(current, private=private):
            if not create:
                raise FileNotFoundError("private storage is missing: " + str(current))
            os.mkdir(current, 0o700)
            _check(current, private=private)
    return current


def child(kind, path, *, create_dirs=False, file=False):
    base = root(kind, create=create_dirs)
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise LinuxPathError("invalid child path")
    try:
        parts = path.relative_to(base).parts
    except ValueError as exc:
        raise LinuxPathError("path outside private root") from exc
    if not parts:
        raise LinuxPathError("child path required")
    current = base
    for index, part in enumerate(parts):
        current /= part
        is_file = file and index == len(parts) - 1
        if not _check(current, private=True, directory=not is_file):
            if is_file:
                continue
            if not create_dirs:
                raise FileNotFoundError("private storage is missing: " + str(current))
            os.mkdir(current, 0o700)
            _check(current, private=True)
    return current


def private_fd(fd):
    st = os.fstat(fd)
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
            or st.st_nlink != 1 or st.st_mode & 0o077):
        raise LinuxPathError("unsafe opened file")


def create_file(path):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        private_fd(fd)
        return fd
    except BaseException:
        os.close(fd)
        os.unlink(path)
        raise


def read_file(kind, path, limit):
    child(kind, path, file=True)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        private_fd(fd)
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            return stream.read() if limit is None else stream.read(limit + 1)
    finally:
        if fd != -1:
            os.close(fd)


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def managed(path):
    try:
        Path(path).relative_to(_base())
        return True
    except ValueError:
        return False
