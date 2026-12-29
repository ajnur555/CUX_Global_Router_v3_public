"""Read one bounded request from the confirmed project task tree."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import sys

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)


class RequestFileError(ValueError):
    pass


def _read_bounded(path, maximum, project, *, details=False):
    path = Path(path)
    descriptor = None
    try:
        before = project._require_regular_file(path, path.lstat())
        descriptor = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        opened = os.fstat(descriptor)
        named = project._require_regular_file(path, path.lstat())
        if not project._same_file(before, opened) or not project._same_file(opened, named):
            raise RequestFileError("request file changed while opening")
        project._require_current_owner(path, opened)
        if opened.st_size > maximum:
            raise RequestFileError(f"request exceeds {maximum} bytes")
        chunks = []
        remaining = maximum + 1
        while remaining:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        after = os.fstat(descriptor)
        final = project._require_regular_file(path, path.lstat())
        if ((after.st_size, after.st_mtime_ns) != (opened.st_size, opened.st_mtime_ns)
                or not project._same_file(opened, final)):
            raise RequestFileError("request file changed during read")
        if len(data) > maximum:
            raise RequestFileError(f"request exceeds {maximum} bytes")
        if details:
            return data, (opened.st_dev, opened.st_ino), (opened.st_size, opened.st_mtime_ns)
        return data
    except RequestFileError:
        raise
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise RequestFileError("request file is unavailable or unsafe") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _request_markers(ctx, candidates, migration):
    markers = []
    for unit, member in candidates:
        try:
            marker, raw = migration._read_marker(ctx, unit)
        except FileNotFoundError:
            marker, raw = None, None
        markers.append((unit, member, marker, raw))
    return markers


def _check_request_markers(ctx, markers, migration):
    for unit, _, _, expected in markers:
        try:
            _, current = migration._read_marker(ctx, unit)
        except FileNotFoundError:
            current = None
        if current != expected:
            raise RequestFileError("project task or stage marker changed during request read")


def _legacy_request(ctx, unit, member, maximum, project, migration):
    try:
        marker, marker_bytes = migration._read_marker(ctx, unit)
    except FileNotFoundError as exc:
        raise RequestFileError("request file is missing from the confirmed project task") from exc
    if marker.get("kind") != "legacy" or marker.get("state") != "authorized":
        raise RequestFileError("legacy request read is not authorized by an unstarted migration")
    sources = marker.get("sources")
    if not isinstance(sources, dict) or member not in sources:
        raise RequestFileError("request file is not part of the confirmed migration")
    source = sources[member]
    if (not isinstance(source, dict) or set(source) != {"sha256", "paths"}
            or not isinstance(source["sha256"], str) or len(source["sha256"]) != 64
            or any(char not in "0123456789abcdef" for char in source["sha256"])):
        raise RequestFileError("request file has no exact legacy revision")
    try:
        roots = migration._validate_legacy_sources(unit, sources)
        for name in sources:
            destination = project.project_artifact_path(ctx, migration._member(unit, name))
            try:
                destination.lstat()
            except FileNotFoundError:
                continue
            raise RequestFileError("project task migration has already started")
        if project.read_project_artifact(ctx, migration._marker(unit)) != marker_bytes:
            raise RequestFileError("project task migration changed before legacy read")
        relative = project._relative_parts(member)
        kind = project._relative_parts(unit)[0]
        platform_fs = None
        if sys.platform in {"linux", "darwin"}:
            platform_fs = __import__("cux_linux_fs" if sys.platform == "linux" else "cux_macos_fs")
        complete_roots = []
        for root in roots:
            infos = {}
            present = 0
            missing = 0
            for name, expected in sources.items():
                path = root.joinpath(*project._relative_parts(name))
                try:
                    if platform_fs is not None:
                        platform_fs.child(kind, path, file=True)
                    info = path.lstat()
                except FileNotFoundError:
                    info = None
                if expected is None:
                    if info is not None:
                        raise RequestFileError("legacy request unit contains an undeclared file")
                elif info is None:
                    missing += 1
                else:
                    if platform_fs is None:
                        project._require_regular_file(path, info)
                    infos[name] = info
                    present += 1
            if present and missing:
                raise RequestFileError("legacy request unit is incomplete")
            if present:
                complete_roots.append((root, infos))
        if not complete_roots:
            raise RequestFileError("no complete authorized legacy request copy is available")
        aliases = {}
        data = None
        for root, infos in complete_roots:
            path = root.joinpath(*relative)
            info = infos.get(member)
            if info is None:
                raise RequestFileError("authorized legacy request member is absent")
            identity = (info.st_dev, info.st_ino)
            revision = (info.st_size, info.st_mtime_ns)
            if info.st_size > maximum:
                raise RequestFileError(f"request exceeds {maximum} bytes")
            previous = aliases.get(identity)
            if previous is not None:
                if previous[0] != revision:
                    raise RequestFileError("legacy physical aliases disagree")
                current_info = path.lstat()
                if ((current_info.st_dev, current_info.st_ino, current_info.st_size, current_info.st_mtime_ns)
                        != (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)):
                    raise RequestFileError("legacy request alias changed during read")
                current = previous[1]
            elif platform_fs is not None:
                current = platform_fs.read_file(kind, path, maximum)
                final = path.lstat()
                if ((final.st_dev, final.st_ino, final.st_size, final.st_mtime_ns)
                        != (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)):
                    raise RequestFileError("legacy request changed during read")
                if len(current) > maximum:
                    raise RequestFileError(f"request exceeds {maximum} bytes")
                aliases[identity] = (revision, current)
            else:
                current, opened_identity, opened_revision = _read_bounded(path, maximum, project, details=True)
                if opened_identity != identity or opened_revision != revision:
                    raise RequestFileError("legacy request changed while opening")
                aliases[identity] = (revision, current)
            if hashlib.sha256(current).hexdigest() != source["sha256"]:
                raise RequestFileError("legacy request revision differs from its migration marker")
            if data is not None and current != data:
                raise RequestFileError("legacy request copies disagree")
            data = current
        if data is None or project.read_project_artifact(ctx, migration._marker(unit)) != marker_bytes:
            raise RequestFileError("project task migration changed during legacy read")
        return data
    except RequestFileError:
        raise
    except (KeyError, OSError, RuntimeError, TypeError, ValueError) as exc:
        raise RequestFileError("confirmed legacy request read failed") from exc


def read_request_file(path, maximum):
    if type(maximum) is not int or maximum < 0:
        raise RequestFileError("request limit is invalid")
    try:
        import cux_artifacts_binding as binding
        import cux_artifacts_migration as migration
        import cux_artifacts_project as project

        ctx = project.resolve_project_context()
        candidate = Path(path)
        if not candidate.is_absolute():
            raise RequestFileError("request-file must be an absolute project task path")
        try:
            relative = candidate.relative_to(ctx.project_root / ".cux").as_posix()
            parts = project._relative_parts(relative)
        except (ValueError, RuntimeError) as exc:
            raise RequestFileError("request-file must be under the confirmed project .cux/tasks tree") from exc
        if len(parts) < 3 or parts[0] != "tasks":
            raise RequestFileError("request-file must be under the confirmed project .cux/tasks/<task-id>")
        unit = f"tasks/{parts[1]}"
        member = "/".join(parts[2:])
        candidates = [(unit, member)]
        if len(parts) > 3:
            candidates.append((unit + "/" + parts[2], "/".join(parts[3:])))
        if binding.shared_owner_for(ctx, unit) != ctx.host_id:
            raise RequestFileError("request-file task ownership is not confirmed for this host")
        request_path = project.project_artifact_path(ctx, relative)
        try:
            request_path.lstat()
        except FileNotFoundError:
            request_exists = False
        else:
            request_exists = True
        markers = _request_markers(ctx, candidates, migration)
        present = [item for item in markers if item[2] is not None]
        matching = [item for item in present
                    if isinstance(item[2].get("sources"), dict) and item[1] in item[2]["sources"]]
        if not request_exists:
            if len(matching) != 1:
                raise RequestFileError("request file has no unique confirmed task or stage source")
            selected_unit, selected_member, _, _ = matching[0]
            raw = _legacy_request(ctx, selected_unit, selected_member, maximum, project, migration)
            _check_request_markers(ctx, markers, migration)
            return raw
        if not present:
            raw = _read_bounded(request_path, maximum, project)
            _check_request_markers(ctx, markers, migration)
            return raw
        if len(matching) != 1:
            raise RequestFileError("request path is ambiguous or lacks one attested task or stage membership")
        _, member, marker, _ = matching[0]
        if marker.get("state") != "complete":
            raise RequestFileError("project task or stage migration is not complete")
        sources = marker.get("sources")
        hashes = marker.get("hashes")
        if not isinstance(sources, dict) or not isinstance(hashes, dict) or set(sources) != set(hashes):
            raise RequestFileError("project task or stage membership and revision map disagree")
        expected = hashes.get(member)
        if (not isinstance(expected, str) or len(expected) != 64
                or any(char not in "0123456789abcdef" for char in expected)):
            raise RequestFileError("project request has no confirmed revision")
        raw = _read_bounded(request_path, maximum, project)
        if hashlib.sha256(raw).hexdigest() != expected:
            raise RequestFileError("project request differs from its confirmed revision")
        _check_request_markers(ctx, markers, migration)
        return raw
    except RequestFileError:
        raise
    except (KeyError, OSError, RuntimeError, TypeError, ValueError) as exc:
        raise RequestFileError("request-file requires a confirmed current project task") from exc
