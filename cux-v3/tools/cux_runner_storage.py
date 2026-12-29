"""Project-bound path checks for runner logs, receipts, and cache files."""

from dataclasses import dataclass
from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import stat
from typing import Any

import cux_artifacts_binding as binding
import cux_artifacts_project as project
import cux_packet_stage


class RunnerStorageError(OSError):
    pass


@dataclass(frozen=True)
class RunnerStorage:
    ctx: Any
    task_id: str
    log_root: Path
    log_root_relative: str
    cache_file: Path | None
    cache_relative: str | None


def _checked_task_path(ctx, value, field):
    if not isinstance(value, str) or not value or value != value.strip():
        raise RunnerStorageError(f"{field} must be an explicit absolute project path")
    candidate = Path(value)
    if not candidate.is_absolute():
        raise RunnerStorageError(f"{field} must be an absolute project path")
    try:
        relative = candidate.relative_to(ctx.project_root / ".cux")
    except ValueError as exc:
        raise RunnerStorageError(f"{field} must be inside the confirmed project .cux/tasks tree") from exc
    parts = relative.parts
    if len(parts) < 2 or parts[0] != "tasks" or not parts[1] or parts[1] in {".", ".."}:
        raise RunnerStorageError(f"{field} must identify a .cux/tasks/<task-id> path")
    relative_text = relative.as_posix()
    checked = project.project_artifact_path(ctx, relative_text)
    if checked != candidate:
        raise RunnerStorageError(f"{field} is not the canonical project artifact path")
    if field == "cache_file" and len(parts) < 3:
        raise RunnerStorageError("cache_file must name a file below the confirmed task root")
    info = project._existing_info(project._io_path(checked))
    if info is not None:
        if field == "log_root" and not stat.S_ISDIR(info.st_mode):
            raise RunnerStorageError("log_root is not a directory")
        if field == "cache_file":
            project._require_regular_file(checked, info)
    return relative_text, parts[1], checked


def validate_runner_storage_paths(
    request: dict[str, Any], *, cache_requested: bool = False
) -> RunnerStorage:
    """Resolve the current task owner and validate every runner output path without writing."""
    if not isinstance(request, dict):
        raise RunnerStorageError("runner request must be an object")
    role = request.get("role")
    packet_task = None
    try:
        if role is None:
            ctx = project.resolve_project_context()
        else:
            packet = request.get("packet")
            if not isinstance(packet, str) or not packet:
                raise RunnerStorageError("role execution requires a packet to confirm task ownership")
            ctx, unit, _, _ = cux_packet_stage.stage_path(packet)
            unit_parts = unit.split("/")
            if len(unit_parts) not in (2, 3) or unit_parts[0] != "tasks" or not unit_parts[1]:
                raise RunnerStorageError("packet is not in a confirmed task stage")
            packet_task = unit_parts[1]

        log_relative, task_id, log_root = _checked_task_path(ctx, request.get("log_root"), "log_root")
        if packet_task is not None and task_id != packet_task:
            raise RunnerStorageError("log_root task does not match the confirmed packet task")
        task_relative = f"tasks/{task_id}"
        task_root = project.project_artifact_path(ctx, task_relative)
        task_info = project._existing_info(project._io_path(task_root))
        if task_info is None or not stat.S_ISDIR(task_info.st_mode):
            raise RunnerStorageError("confirmed task root is unavailable; refusing to create task context")
        if binding.shared_owner_for(ctx, task_relative) != ctx.host_id:
            raise RunnerStorageError("confirmed task owner is unavailable on this host")

        cache_value = request.get("cache_file")
        cache_file = None
        cache_relative = None
        if cache_requested and (not isinstance(cache_value, str) or not cache_value):
            raise RunnerStorageError("reuse requires cache_file inside the confirmed task root")
        if cache_requested:
            cache_relative, cache_task, cache_file = _checked_task_path(ctx, cache_value, "cache_file")
            if cache_task != task_id:
                raise RunnerStorageError("cache_file task does not match log_root task")
        return RunnerStorage(ctx, task_id, log_root, log_relative, cache_file, cache_relative)
    except RunnerStorageError:
        raise
    except (OSError, RuntimeError, TypeError, ValueError, PermissionError) as exc:
        raise RunnerStorageError(f"runner project/task context is not confirmed: {exc}") from exc


def runner_run_dir(storage: RunnerStorage, run_name: str) -> Path:
    relative = f"{storage.log_root_relative}/{run_name}"
    try:
        _revalidate_owner(storage)
        return project.project_artifact_path(storage.ctx, relative, create_parent=True)
    except RunnerStorageError:
        raise
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise RunnerStorageError("runner log path is no longer confirmed for this task") from exc


def write_runner_artifact(storage: RunnerStorage, relative: str, content: bytes) -> Path:
    task_prefix = f"tasks/{storage.task_id}/"
    if not relative.startswith(task_prefix):
        raise RunnerStorageError("runner artifact escaped the confirmed task root")
    try:
        _revalidate_owner(storage)
        return project.atomic_write_project_artifact(storage.ctx, relative, content)
    except RunnerStorageError:
        raise
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise RunnerStorageError("runner artifact path is no longer confirmed for this task") from exc


@contextmanager
def open_runner_logs(storage: RunnerStorage, run_dir: Path, expected):
    """Open exclusive logs and confirm both handles still belong to the run directory."""
    try:
        with ExitStack() as stack:
            if os.name == "nt":
                _, _, directory = stack.enter_context(project._windows_handle(run_dir, 0x80))
            else:
                directory = os.open(project._io_path(run_dir), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                stack.callback(os.close, directory)
            opened_dir = os.fstat(directory)
            if not stat.S_ISDIR(opened_dir.st_mode) or not project._same_file(expected, opened_dir):
                raise RunnerStorageError("runner log directory changed while opening")
            streams = []
            for name in ("stdout.log", "stderr.log"):
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
                if os.name == "nt":
                    fd = os.open(project._io_path(run_dir / name), flags, 0o600)
                else:
                    fd = os.open(name, flags, 0o600, dir_fd=directory)
                stack.callback(os.close, fd)
                streams.append(stack.enter_context(os.fdopen(fd, "wb", closefd=False)))
            runner_run_dir(storage, run_dir.name)
            current_dir = project._io_path(run_dir).lstat()
            if (project._is_reparse_point(run_dir, current_dir) or
                    not project._same_file(opened_dir, current_dir)):
                raise RunnerStorageError("runner log directory changed while opening")
            for name, stream in zip(("stdout.log", "stderr.log"), streams):
                path = run_dir / name
                current = project._require_regular_file(path, project._io_path(path).lstat())
                opened = os.fstat(stream.fileno())
                if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1 or not project._same_file(current, opened):
                    raise RunnerStorageError("runner log file changed while opening")
            yield tuple(streams)
    except RunnerStorageError:
        raise
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise RunnerStorageError(f"runner log opening failed: {exc}") from exc


def read_runner_cache(storage: RunnerStorage) -> bytes:
    if storage.cache_relative is None:
        raise RunnerStorageError("reuse requires cache_file inside the confirmed task root")
    _revalidate_owner(storage)
    return project.read_project_artifact(storage.ctx, storage.cache_relative)


def _revalidate_owner(storage: RunnerStorage) -> None:
    task_relative = f"tasks/{storage.task_id}"
    if binding.shared_owner_for(storage.ctx, task_relative) != storage.ctx.host_id:
        raise RunnerStorageError("confirmed task owner is unavailable on this host")
    task_root = project.project_artifact_path(storage.ctx, task_relative)
    info = project._existing_info(project._io_path(task_root))
    if info is None or not stat.S_ISDIR(info.st_mode):
        raise RunnerStorageError("confirmed task root is unavailable; refusing to create task context")


__all__ = [
    "RunnerStorage",
    "RunnerStorageError",
    "runner_run_dir",
    "read_runner_cache",
    "validate_runner_storage_paths",
    "write_runner_artifact",
]
