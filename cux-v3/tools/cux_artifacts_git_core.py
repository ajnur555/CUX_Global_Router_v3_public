"""Git checks for project-local CUX artifact storage."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import subprocess


class ProjectGitPolicyError(ValueError):
    """The confirmed project's Git state does not allow a CUX write."""


_GIT_TIMEOUT_SECONDS = 10
_PROJECT_GIT_ENV = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    "GIT_PREFIX",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
)


def _git_marker_exists(root: Path) -> bool:
    for directory in (root, *root.parents):
        marker = directory / ".git"
        try:
            marker.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ProjectGitPolicyError("Git context cannot be inspected") from exc
        return True
    return False


def _run_git(root: Path, *arguments: str, input_data: bytes | None = None) -> subprocess.CompletedProcess:
    environment = os.environ.copy()
    for name in _PROJECT_GIT_ENV:
        environment.pop(name, None)
    for name in tuple(environment):
        if name.startswith("GIT_CONFIG_KEY_") or name.startswith("GIT_CONFIG_VALUE_"):
            environment.pop(name, None)
    environment["GIT_OPTIONAL_LOCKS"] = "0"
    try:
        return subprocess.run(
            ["git", "-C", os.fspath(root), *arguments],
            capture_output=True,
            input=input_data,
            check=False,
            env=environment,
            timeout=_GIT_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ProjectGitPolicyError("Git state cannot be verified") from exc


def _verified_root(project, value: Path) -> Path:
    if not isinstance(value, Path) or not value.is_absolute():
        raise ProjectGitPolicyError("confirmed project root is required")
    try:
        lexical = Path(os.path.abspath(os.fspath(value)))
        root = project._resolve_path(lexical, strict=True)
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise ProjectGitPolicyError("confirmed project root is unavailable") from exc
    if os.path.normcase(os.fspath(lexical)) != os.path.normcase(os.fspath(root)):
        raise ProjectGitPolicyError("confirmed project root changed")
    if not project._io_path(root).is_dir():
        raise ProjectGitPolicyError("confirmed project root is not a directory")
    try:
        for component in project._path_prefixes(root):
            info = project._io_path(component).lstat()
            if project._is_reparse_point(component, info):
                raise ProjectGitPolicyError("confirmed project root contains a link")
        project._require_current_owner(
            root, project._io_path(root).lstat(), confirmed_root=root
        )
    except ProjectGitPolicyError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise ProjectGitPolicyError("confirmed project root cannot be verified") from exc
    return root


def _repository_root(project, root: Path) -> Path:
    result = _run_git(root, "rev-parse", "--show-toplevel")
    if result.returncode != 0:
        raise ProjectGitPolicyError("Git repository context is invalid")
    raw = result.stdout
    if not raw.endswith(b"\n"):
        raise ProjectGitPolicyError("Git repository root is invalid")
    raw = raw[:-1]
    if raw.endswith(b"\r"):
        raw = raw[:-1]
    if not raw or b"\n" in raw or b"\r" in raw or b"\x00" in raw:
        raise ProjectGitPolicyError("Git repository root is invalid")
    try:
        reported = Path(os.path.abspath(os.fsdecode(raw)))
        repository_root = project._resolve_path(reported, strict=True)
        relative = os.path.relpath(root, repository_root)
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise ProjectGitPolicyError("Git repository root cannot be verified") from exc
    if os.path.normcase(os.fspath(reported)) != os.path.normcase(os.fspath(repository_root)):
        raise ProjectGitPolicyError("Git repository root resolves through a link")
    if relative == os.pardir or relative.startswith(os.pardir + os.sep) or os.path.isabs(relative):
        raise ProjectGitPolicyError("Git repository does not contain the confirmed project")
    try:
        marker = project._io_path(repository_root / ".git").lstat()
    except OSError as exc:
        raise ProjectGitPolicyError("Git repository metadata is unavailable") from exc
    if project._is_reparse_point(repository_root / ".git", marker):
        raise ProjectGitPolicyError("Git repository metadata contains a link")
    if not (stat.S_ISDIR(marker.st_mode) or stat.S_ISREG(marker.st_mode)):
        raise ProjectGitPolicyError("Git repository metadata has an invalid type")
    return repository_root


def _read_file(project, path: Path, root: Path) -> tuple[os.stat_result | None, bytes | None]:
    io_path = project._io_path(path)
    try:
        before = io_path.lstat()
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        raise ProjectGitPolicyError("project .gitignore cannot be inspected") from exc
    try:
        if project._is_reparse_point(path, before):
            raise ProjectGitPolicyError("project .gitignore contains a link")
        project._require_regular_file(path, before, confirmed_root=root)
        descriptor = os.open(
            io_path,
            os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            opened = os.fstat(descriptor)
            if not project._same_file(before, opened):
                raise ProjectGitPolicyError("project .gitignore changed while opening")
            chunks = []
            while True:
                chunk = os.read(descriptor, 1024 * 1024)
                if not chunk:
                    break
                chunks.append(chunk)
            after = io_path.lstat()
            if project._is_reparse_point(path, after) or not project._same_file(before, after):
                raise ProjectGitPolicyError("project .gitignore changed while reading")
            return before, b"".join(chunks)
        finally:
            os.close(descriptor)
    except ProjectGitPolicyError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise ProjectGitPolicyError("project .gitignore cannot be safely read") from exc


def _root_ignore_is_active(root: Path, repository_root: Path) -> bool:
    result = _run_git(root, "check-ignore", "--no-index", "--verbose", "-z", "--stdin", input_data=b".cux/\0")
    if result.returncode == 1:
        return False
    if result.returncode != 0:
        raise ProjectGitPolicyError("project .cux exclusion cannot be checked")
    fields = result.stdout.split(b"\x00")
    if len(fields) != 5 or not fields[0] or fields[3] != b".cux/" or fields[4]:
        raise ProjectGitPolicyError("Git returned an invalid exclusion result")
    if fields[2].startswith(b"!"):
        return False
    source = Path(os.fsdecode(fields[0]))
    expected = Path(os.path.abspath(os.fspath(root / ".gitignore")))
    candidates = (source,) if source.is_absolute() else (root / source, repository_root / source)
    for candidate in candidates:
        normalized = Path(os.path.abspath(os.fspath(candidate)))
        if os.path.normcase(os.fspath(normalized)) == os.path.normcase(os.fspath(expected)):
            return True
    return False


def _write_all(descriptor: int, content: bytes) -> None:
    offset = 0
    while offset < len(content):
        written = os.write(descriptor, content[offset:])
        if written <= 0:
            raise ProjectGitPolicyError("project .gitignore could not be updated")
        offset += written


def _append_root_rule(project, root: Path, before: os.stat_result | None, original: bytes | None) -> None:
    path = root / ".gitignore"
    io_path = project._io_path(path)
    rule = b"/.cux/"
    if before is None:
        try:
            descriptor = os.open(
                io_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) |
                getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
        except FileExistsError as exc:
            raise ProjectGitPolicyError("project .gitignore changed during binding") from exc
        except OSError as exc:
            raise ProjectGitPolicyError("project .gitignore could not be created") from exc
        try:
            created = os.fstat(descriptor)
            current = io_path.lstat()
            if project._is_reparse_point(path, current) or not project._same_file(created, current):
                raise ProjectGitPolicyError("project .gitignore changed during creation")
            project._require_regular_file(path, current, confirmed_root=root)
            _write_all(descriptor, rule + b"\n")
            os.fsync(descriptor)
        except ProjectGitPolicyError:
            raise
        except (OSError, ValueError, RuntimeError) as exc:
            raise ProjectGitPolicyError("project .gitignore could not be created safely") from exc
        finally:
            os.close(descriptor)
        return

    try:
        descriptor = os.open(
            io_path,
            os.O_RDWR | os.O_APPEND | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            opened = os.fstat(descriptor)
            current = io_path.lstat()
            if (project._is_reparse_point(path, current) or not project._same_file(before, current)
                    or not project._same_file(before, opened)):
                raise ProjectGitPolicyError("project .gitignore changed during binding")
            project._require_regular_file(path, current, confirmed_root=root)
            os.lseek(descriptor, 0, os.SEEK_SET)
            chunks = []
            while True:
                chunk = os.read(descriptor, 1024 * 1024)
                if not chunk:
                    break
                chunks.append(chunk)
            latest = b"".join(chunks)
            if latest != original:
                raise ProjectGitPolicyError("project .gitignore changed during binding")
            newline = b"\r\n" if b"\r\n" in latest and b"\n" not in latest.replace(b"\r\n", b"") else b"\n"
            if not latest or latest.endswith(b"\n"):
                prefix = b""
            elif latest.endswith(b"\r"):
                prefix = b"\n"
            else:
                prefix = newline
            _write_all(descriptor, prefix + rule + newline)
            os.fsync(descriptor)
            after = io_path.lstat()
            if project._is_reparse_point(path, after) or not project._same_file(opened, after):
                raise ProjectGitPolicyError("project .gitignore changed during update")
        finally:
            os.close(descriptor)
    except ProjectGitPolicyError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise ProjectGitPolicyError("project .gitignore could not be updated safely") from exc


def ensure_project_cux_excluded(project_root: Path, *, project, repair: bool = False) -> bool:
    """Require root ``.cux`` to be untracked and excluded in the confirmed project.

    ``repair`` is reserved for binding. Ordinary artifact writes verify the
    existing rule and fail if it has been removed; they do not edit ``.gitignore``.
    A directory without Git metadata is left unchanged.
    """
    root = _verified_root(project, project_root)
    if not _git_marker_exists(root):
        return False

    repository_root = _repository_root(project, root)
    tracked = _run_git(root, "ls-files", "-z", "--", ".cux")
    if tracked.returncode != 0:
        raise ProjectGitPolicyError("project .cux tracking state cannot be checked")
    if tracked.stdout:
        raise ProjectGitPolicyError("project .cux contains tracked Git paths")

    ignore_path = root / ".gitignore"
    before, original = _read_file(project, ignore_path, root)
    active = _root_ignore_is_active(root, repository_root)
    current, current_data = _read_file(project, ignore_path, root)
    if before is None:
        if current is not None:
            raise ProjectGitPolicyError("project .gitignore changed during Git check")
    elif current is None or not project._same_file(before, current) or current_data != original:
        raise ProjectGitPolicyError("project .gitignore changed during Git check")

    if active:
        return True
    if not repair:
        raise ProjectGitPolicyError("project root .gitignore no longer excludes .cux")
    _append_root_rule(project, root, before, original)
    if not _root_ignore_is_active(root, repository_root):
        raise ProjectGitPolicyError("project .cux exclusion is not effective")
    return True


__all__ = ["ProjectGitPolicyError", "ensure_project_cux_excluded"]
