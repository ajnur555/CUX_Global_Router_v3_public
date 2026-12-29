"""Read runner requests from the confirmed task that owns their storage."""

from __future__ import annotations

import json
from pathlib import Path
import sys

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)

import cux_artifacts_binding as binding
import cux_artifacts_project as project
from cux_artifacts_request import RequestFileError, read_request_file as _read_confirmed_request


def _confirmed_request_limit(path):
    candidate = Path(path)
    if not candidate.is_absolute():
        raise RequestFileError("request-file must be an absolute project task path")
    try:
        ctx = project.resolve_project_context()
        relative = candidate.relative_to(ctx.project_root / ".cux")
        parts = project._relative_parts(relative.as_posix())
        if len(parts) < 3 or parts[0] != "tasks":
            raise RequestFileError("request-file must be under the confirmed project .cux/tasks/<task-id>")
        unit = f"tasks/{parts[1]}"
        member = "/".join(parts[2:])
        if binding.shared_owner_for(ctx, unit) != ctx.host_id:
            raise RequestFileError("request-file task ownership is not confirmed for this host")
        request_path = project.project_artifact_path(ctx, relative.as_posix())
        if request_path != candidate:
            raise RequestFileError("request-file is not the canonical project task path")
        info = project._existing_info(project._io_path(request_path))
        if info is not None:
            return project._require_regular_file(request_path, info).st_size, False, ctx

        import cux_artifacts_migration as migration

        marker, _ = migration._read_marker(ctx, unit)
        if marker.get("kind") != "legacy" or marker.get("state") != "authorized":
            raise RequestFileError("request-file is missing from the confirmed project task")
        sources = marker.get("sources")
        if not isinstance(sources, dict) or member not in sources:
            raise RequestFileError("request-file is not part of the confirmed legacy revision")
        roots = migration._validate_legacy_sources(unit, sources)
        platform_fs = None
        if sys.platform in {"linux", "darwin"}:
            platform_fs = __import__("cux_linux_fs" if sys.platform == "linux" else "cux_macos_fs")
        sizes = []
        for root in roots:
            source_path = root.joinpath(*project._relative_parts(member))
            try:
                if platform_fs is not None:
                    platform_fs.child(project._relative_parts(unit)[0], source_path, file=True)
                source_info = source_path.lstat()
            except FileNotFoundError:
                continue
            if platform_fs is None:
                project._require_regular_file(source_path, source_info)
            sizes.append(source_info.st_size)
        if not sizes:
            raise RequestFileError("no confirmed legacy request revision is available")
        return max(sizes), True, ctx
    except RequestFileError:
        raise
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise RequestFileError("request-file requires a confirmed current project task") from exc


def _request_task_id(path, project_root):
    candidate = Path(path)
    if not candidate.is_absolute():
        raise RequestFileError("request-file must be an absolute project task path")
    try:
        relative = candidate.relative_to(Path(project_root) / ".cux")
        parts = project._relative_parts(relative.as_posix())
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise RequestFileError("request-file must be under the confirmed project .cux/tasks tree") from exc
    if len(parts) < 3 or parts[0] != "tasks":
        raise RequestFileError("request-file must be under the confirmed project .cux/tasks/<task-id>")
    return parts[1]


def load_request_file(path, validate_storage, *, encoding, final_release=False):
    """Read one confirmed task request and require its runner paths to use that task."""
    maximum, legacy_revision, request_context = _confirmed_request_limit(path)
    raw = _read_confirmed_request(path, maximum)

    def unique_fields(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise RequestFileError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    try:
        request = json.loads(raw.decode(encoding), object_pairs_hook=unique_fields)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RequestFileError(f"request-file JSON decode failed: {type(exc).__name__}: {exc}") from exc
    if not isinstance(request, dict):
        raise RequestFileError("request-file must contain a JSON object")
    if final_release:
        request["final_release"] = True
    try:
        storage = validate_storage(request)
    except ValueError as exc:
        raise RequestFileError(str(exc)) from exc
    storage_context = storage.ctx
    if (storage_context.project_root != request_context.project_root
            or storage_context.project_id != request_context.project_id
            or storage_context.host_id != request_context.host_id):
        raise RequestFileError("request-file and runner storage do not share the confirmed project owner")
    task_id = _request_task_id(path, storage.ctx.project_root)
    if task_id != storage.task_id:
        raise RequestFileError("request-file task does not match runner log_root, cache_file, and packet task")
    if legacy_revision:
        raise RequestFileError("confirmed legacy request was read without writes; complete task migration before runner execution")
    return request
