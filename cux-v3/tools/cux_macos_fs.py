"""Private, local macOS storage for lifecycle data; fail closed on unsafe paths."""
import os
import ctypes
import errno
from pathlib import Path
import pwd
import platform
import stat


class MacPathError(OSError):
    pass


def _no_acl(path=None, fd=None):
    libc = ctypes.CDLL(None, use_errno=True)
    get = libc.acl_get_fd_np if fd is not None else libc.acl_get_file
    get.argtypes = [ctypes.c_int if fd is not None else ctypes.c_char_p, ctypes.c_int]
    get.restype = ctypes.c_void_p
    acl = get(fd if fd is not None else os.fsencode(path), 0x100)
    if not acl:
        if ctypes.get_errno() == errno.ENOENT:
            return
        raise MacPathError('cannot inspect extended ACL')
    try:
        raise MacPathError('extended ACL present')
    finally:
        libc.acl_free.argtypes = [ctypes.c_void_p]
        libc.acl_free(acl)


def _deny_only_acl(fd):
    """Allow absence of an ACL or explicit deny entries only."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.acl_get_fd_np.argtypes = [ctypes.c_int, ctypes.c_int]
    libc.acl_get_fd_np.restype = ctypes.c_void_p
    acl = libc.acl_get_fd_np(fd, 0x100)
    if not acl:
        if ctypes.get_errno() == errno.ENOENT:
            return
        raise MacPathError('cannot inspect ancestor ACL')
    try:
        libc.acl_get_entry.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)]
        libc.acl_get_entry.restype = ctypes.c_int
        libc.acl_get_tag_type.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
        libc.acl_get_tag_type.restype = ctypes.c_int
        entry = ctypes.c_void_p()
        selector = 0
        while True:
            ctypes.set_errno(0)
            result = libc.acl_get_entry(acl, selector, ctypes.byref(entry))
            if result != 0:
                if result == -1 and ctypes.get_errno() == errno.EINVAL:
                    break
                raise MacPathError('cannot enumerate ancestor ACL')
            tag = ctypes.c_int()
            if libc.acl_get_tag_type(entry, ctypes.byref(tag)) != 0 or tag.value != 2:
                raise MacPathError('unsafe ancestor ACL')
            selector = -1
    finally:
        libc.acl_free.argtypes = [ctypes.c_void_p]
        libc.acl_free(acl)


def _trusted_ancestor(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, os.getuid()) or st.st_mode & 0o022:
            raise MacPathError('unsafe ancestor owner, mode or type: ' + str(path))
        _deny_only_acl(fd)
    finally:
        os.close(fd)


def _home():
    # The account database, not HOME, TMPDIR or a caller-provided root.
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    if not home.is_absolute() or '..' in home.parts or home == Path('/'):
        raise MacPathError('invalid account home')
    if any(part.casefold() in {'dropbox', 'onedrive', 'syncedfolder', 'mobile documents', 'cloudstorage', 'google drive'} for part in home.parts):
        raise MacPathError('cloud-backed account home is unsupported')
    return home


def _check(path, *, private=False, directory=True):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode) or st.st_uid != os.getuid():
        raise MacPathError('unsafe owner or symlink: ' + str(path))
    if directory:
        if not stat.S_ISDIR(st.st_mode) or st.st_mode & (0o077 if private else 0o022):
            raise MacPathError('unsafe directory permissions or type: ' + str(path))
    elif not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_mode & 0o077:
        raise MacPathError('unsafe file permissions, type or links: ' + str(path))
    if private:
        _no_acl(path=path)
    else:
        _trusted_ancestor(path)
    return True


def _local(path):
    # Darwin's statfs ABI (mount.h); use its mount flags, not POSIX statvfs.
    class StatFS(ctypes.Structure):
        _fields_ = [('bsize', ctypes.c_uint32), ('iosize', ctypes.c_int32),
                    ('blocks', ctypes.c_uint64), ('bfree', ctypes.c_uint64),
                    ('bavail', ctypes.c_uint64), ('files', ctypes.c_uint64),
                    ('ffree', ctypes.c_uint64), ('fsid', ctypes.c_int32 * 2),
                    ('owner', ctypes.c_uint32), ('type', ctypes.c_uint32),
                    ('flags', ctypes.c_uint32), ('subtype', ctypes.c_uint32),
                    ('fstype', ctypes.c_char * 16), ('mount', ctypes.c_char * 1024),
                    ('source', ctypes.c_char * 1024), ('reserved', ctypes.c_uint32 * 8)]
    info = StatFS()
    libc = ctypes.CDLL(None, use_errno=True)
    name = 'statfs$INODE64' if platform.machine() == 'x86_64' else 'statfs'
    try:
        statfs = getattr(libc, name)
    except AttributeError as exc:
        raise MacPathError('modern statfs ABI unavailable') from exc
    statfs.argtypes = [ctypes.c_char_p, ctypes.POINTER(StatFS)]
    statfs.restype = ctypes.c_int
    if statfs(os.fsencode(path), ctypes.byref(info)) != 0:
        raise MacPathError('cannot inspect volume')
    if not info.flags & 0x1000 or info.flags & 0x200000:
        raise MacPathError('volume is nonlocal or ignores ownership')


def root(kind, *, create=False):
    if kind not in ('handoffs', 'rotation', 'tasks'):
        raise MacPathError('unrecognised private root')
    home = _home()
    # Reject redirection in every component, including home ancestors.
    current = Path('/')
    _trusted_ancestor(current)
    for part in home.parts[1:]:
        current /= part
        _trusted_ancestor(current)
    _check(home)
    _local(home)
    current = home
    for part in ('Library', 'Application Support', 'CUX', kind):
        current /= part
        private = part in ('CUX', kind)
        if not _check(current, private=private):
            if not create:
                raise MacPathError('private storage is missing: ' + str(current))
            os.mkdir(current, 0o700)
            _check(current, private=private)
        _local(current)
    return current


def child(kind, path, *, create_dirs=False, file=False):
    base = root(kind, create=create_dirs)
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts:
        raise MacPathError('path must be absolute and contain no parent traversal')
    try:
        parts = path.relative_to(base).parts
    except ValueError as exc:
        raise MacPathError('path outside private root') from exc
    if not parts:
        raise MacPathError('child path required')
    current = base
    for index, part in enumerate(parts):
        current /= part
        is_file = file and index == len(parts) - 1
        if not _check(current, private=True, directory=not is_file):
            if is_file:
                continue
            if not create_dirs:
                raise MacPathError('directory is missing')
            os.mkdir(current, 0o700)
            _check(current, private=True)
        if not is_file:
            _local(current)
    return current


def read_file(kind, path, limit):
    child(kind, path, file=True)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1 or st.st_mode & 0o077:
            raise MacPathError('unsafe opened file')
        _no_acl(fd=fd)
        with os.fdopen(fd, 'rb') as stream:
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


def private_fd(fd):
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1 or st.st_mode & 0o077:
        raise MacPathError('unsafe new file')
    _no_acl(fd=fd)


def create_file(path):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        private_fd(fd)
        return fd
    except BaseException:
        os.close(fd)
        os.unlink(path)
        raise
