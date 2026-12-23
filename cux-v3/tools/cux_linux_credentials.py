"""Private Linux XDG credential files, addressed relative to opened directories."""
import os
import stat
from pathlib import Path
import sys

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)


def root():
    import pwd
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    configured = os.environ.get("XDG_DATA_HOME")
    base = Path(configured) if configured else home / ".local" / "share"
    if not base.is_absolute() or ".." in base.parts or base == Path("/"):
        raise ValueError("invalid XDG data directory")
    return base / "cux" / "routine-credentials"


def path_for(actor, operation):
    return root() / actor / (operation + ".json")


def _directory(path, *, create=False):
    base = root()
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts or not path.is_relative_to(base):
        raise ValueError("invalid credential directory")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        current = Path("/")
        for component in path.parts[1:]:
            current /= component
            try:
                child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(component, 0o700, dir_fd=fd)
                child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            private = current == base.parent or current.is_relative_to(base.parent)
            unsafe_write = info.st_mode & 0o022 and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX)
            if (info.st_uid not in (0, os.getuid()) or unsafe_write
                    or (private and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700))):
                raise ValueError("unsafe credential directory")
        return fd
    except BaseException:
        os.close(fd)
        raise


def prepare(path):
    fd = _directory(Path(path).parent, create=True)
    os.close(fd)


def _open(path, flags):
    path = Path(path)
    parent = _directory(path.parent)
    try:
        fd = os.open(path.name, flags | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise ValueError("unsafe credential file")
        return fd
    except BaseException:
        os.close(fd)
        raise


def read(path):
    fd = _open(path, os.O_RDONLY)
    try:
        with os.fdopen(fd, "rb") as stream:
            return stream.read(4097)
    except BaseException:
        raise


def create(path, data):
    fd = _open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    # Equivalent binary mode compatible with public export.
    with os.fdopen(fd, "bw") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def exists(path):
    try:
        fd = _open(path, os.O_RDONLY)
    except FileNotFoundError:
        return False
    os.close(fd)
    return True


def remove(path):
    path = Path(path)
    parent = _directory(path.parent)
    try:
        os.unlink(path.name, dir_fd=parent)
    finally:
        os.close(parent)
