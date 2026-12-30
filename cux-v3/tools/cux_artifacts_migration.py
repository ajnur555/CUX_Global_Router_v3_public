"""One-owner migration and revision checks for ordinary project artifact files.

Only the actual main may attest a unit. The attestation is a projection of
evidence main has independently checked; paths, hashes and a reference alone
do not establish provenance or uninterrupted ownership. Callers must never
pass unprotected secret material. Every writer of a managed unit must use this
module and must not already hold its unit lock.
"""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import threading
import uuid

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)

import cux_artifacts_project as project


class MigrationError(ValueError):
    pass


_writer_state = threading.local()
_NO_EXPECTED_MARKER = object()


@contextmanager
def handoff_writers(ctx, unit):
    """Serialize handoff writers on this confirmed project and device.

    Lock order: project handoff writers, operation, unit. Other artifact
    groups keep their existing locks. This is not a cross-device lock.
    """
    if not isinstance(unit, str) or not unit.startswith("handoffs/"):
        yield
        return
    key = (os.getpid(), ctx.project_root, ctx.project_id, ctx.host_id)
    held = getattr(_writer_state, "key", None)
    if held is not None:
        if held != key:
            raise MigrationError("nested handoff writer context differs")
        yield
        return
    with project.project_lock(ctx, "locks/" + ctx.host_id + "/handoff-writers"):
        _writer_state.key = key
        try:
            yield
        finally:
            del _writer_state.key


_HANDOFF_MEMBERS = frozenset({
    "HANDOFF.md",
    "CREATION-RECEIPT.json",
    "DIRECTION-RECONCILIATION.json",
})
_HANDOFF_REQUIRED = frozenset({"HANDOFF.md", "CREATION-RECEIPT.json"})
_HANDOFF_INTENT = "DIRECTION-RECONCILIATION.json"


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _json(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise MigrationError("duplicate marker field")
        result[key] = value
    return result


def _unit(ctx, unit):
    if project.resolve_project_context() != ctx:
        raise MigrationError("confirmed current project binding required")
    parts = project._relative_parts(unit)
    if len(parts) < 2 or parts[0] in {"migrations", "project-bindings", "locks"}:
        raise MigrationError("invalid unit")
    if (parts[0] == "rotation" and len(parts) == 3 and "." not in parts[2]
            and parts[2] != ctx.thread_id):
        raise MigrationError("rotation unit belongs to another thread")
    if parts[0] == "credentials":
        raise MigrationError("credentials require their protected owner-specific storage")
    # Apply the same scope and shared-owner checks as writes to the real unit.
    project._validate_scope(ctx, parts, writing=True)
    project._require_shared_owner(ctx, unit, parts)
    return unit


def _member(unit, name):
    if name == ".":
        return unit
    project._relative_parts(name)
    if name.startswith("/"):
        raise MigrationError("invalid member")
    return unit + "/" + name


def _marker(unit):
    return "migrations/" + _digest(unit.encode("utf-8")) + ".json"


def _text(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 1024 or any(c in value for c in "\r\n\x00"):
        raise MigrationError("nonempty evidence reference required")
    return value


def _read_marker(ctx, unit):
    raw = project.read_project_artifact(ctx, _marker(unit))
    try:
        envelope = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
        if (not isinstance(envelope, dict) or set(envelope) != {"body", "sha256"}
                or _digest(_json(envelope["body"])) != envelope["sha256"]):
            raise MigrationError("unit marker integrity mismatch")
        obj = envelope["body"]
        if (not isinstance(obj, dict) or obj.get("version") != 1 or obj.get("unit") != unit
                or obj.get("project_id") != ctx.project_id or obj.get("host_id") != ctx.host_id
                or obj.get("device_id") != ctx.device_id or obj.get("state") not in {"authorized", "started", "complete"}):
            raise MigrationError("unit marker identity or state mismatch")
        return obj, raw
    except (UnicodeError, ValueError, TypeError) as exc:
        raise MigrationError("invalid unit marker") from exc


def _put_marker(ctx, unit, obj, *, expected_previous=_NO_EXPECTED_MARKER):
    envelope = {"body": obj, "sha256": _digest(_json(obj))}
    encoded = _json(envelope)
    if expected_previous is _NO_EXPECTED_MARKER:
        project.atomic_write_project_artifact(ctx, _marker(unit), encoded)
    else:
        project.atomic_write_project_artifact(
            ctx, _marker(unit), encoded, expected_previous=expected_previous
        )
    if project.read_project_artifact(ctx, _marker(unit)) != encoded:
        raise MigrationError("unit marker readback mismatch")
    return encoded


def _hashes(files):
    if not isinstance(files, dict) or not files:
        raise MigrationError("the complete unit must be nonempty")
    if any(not isinstance(name, str) or (data is not None and not isinstance(data, bytes)) for name, data in files.items()):
        raise MigrationError("members must map names to bytes or declared absence")
    if "." in files and len(files) != 1:
        raise MigrationError("a single-file unit cannot contain other members")
    return {name: None if data is None else _digest(data) for name, data in sorted(files.items())}


def _read_members(ctx, unit, hashes):
    files = {}
    for name, digest in hashes.items():
        try:
            data = project.read_project_artifact(ctx, _member(unit, name))
        except FileNotFoundError:
            if digest is not None:
                raise
            data = None
        if digest is None and data is not None:
            raise MigrationError("unexpected previously absent member")
        files[name] = data
    return files


def _read_exact(path, *, aliases=None, name=None):
    """Open precisely one attested source, without creating anything in A."""
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise MigrationError("legacy source must be an exact absolute path")
    for component in tuple(reversed(path.parents)) + (path,):
        info = component.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise MigrationError("legacy source contains a link or reparse point")
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise MigrationError("legacy source is not a regular file")
    if not before.st_ino:
        raise MigrationError("legacy physical identity is unavailable")
    project._require_current_owner(path, before)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(fd)
        after = path.lstat()
        if ((before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
                or (after.st_dev, after.st_ino) != (opened.st_dev, opened.st_ino)
                or not stat.S_ISREG(opened.st_mode)):
            raise MigrationError("legacy source changed during open")
        identity = (opened.st_dev, opened.st_ino)
        revision = (opened.st_size, opened.st_mtime_ns)
        if aliases is not None and identity in aliases:
            previous_name, previous_revision, data = aliases[identity]
            if previous_name != name or previous_revision != revision:
                raise MigrationError("legacy physical alias differs in member or revision")
        else:
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read()
        end = os.fstat(fd)
        final_path = path.lstat()
        if ((end.st_size, end.st_mtime_ns) != (opened.st_size, opened.st_mtime_ns)
                or (final_path.st_dev, final_path.st_ino) != (opened.st_dev, opened.st_ino)):
            raise MigrationError("legacy source changed during read")
        if aliases is not None:
            aliases[identity] = (name, revision, data)
        return data, identity
    finally:
        os.close(fd)


def _legacy(ctx, marker):
    unit, sources = marker["unit"], _legacy_handoff_sources(marker["unit"], marker["sources"])
    roots = _validate_legacy_sources(unit, sources)
    kind = _legacy_parts(unit, sources)[0]
    platform_kind = kind if sys.platform in {"linux", "darwin"} and kind != "zone-bindings" else None
    return _read_legacy_roots(roots, sources, platform_kind=platform_kind)


def _legacy_handoff_sources(unit, sources):
    """Project an omitted legacy direction key as absence without changing its marker."""
    parts = project._relative_parts(unit)
    if len(parts) != 2 or parts[0] != "handoffs":
        return sources
    if not isinstance(sources, dict) or not _HANDOFF_REQUIRED <= set(sources):
        raise MigrationError("legacy handoff pair sources are required")
    effective = dict(sources)
    effective.setdefault(_HANDOFF_INTENT, None)
    for name, source in effective.items():
        _member(unit, name)
        if name == _HANDOFF_INTENT and source is None:
            continue
        if (not isinstance(source, dict) or set(source) != {"sha256", "paths"}
                or not isinstance(source.get("sha256"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", source["sha256"])
                or not isinstance(source.get("paths"), list) or not source["paths"]
                or any(not isinstance(path, str) or not Path(path).is_absolute() or ".." in Path(path).parts
                       for path in source["paths"])):
            raise MigrationError("legacy handoff source evidence is incomplete")
    return effective


def _validate_handoff_composition(unit, marker, files):
    """Keep the working triple and every attested historical member in one revision."""
    parts = project._relative_parts(unit)
    if len(parts) != 2 or parts[0] != "handoffs":
        return
    sources = marker.get("sources")
    if marker.get("kind") == "new":
        if (not isinstance(sources, dict) or set(sources) != _HANDOFF_MEMBERS
                or any(source is not None for source in sources.values())
                or set(files) != _HANDOFF_MEMBERS):
            raise MigrationError("new handoff composition must be the canonical triple")
    elif marker.get("kind") == "legacy":
        effective = _legacy_handoff_sources(unit, sources)
        source_names = set(sources)
        names = set(files)
        if (not _HANDOFF_REQUIRED <= names or not source_names <= names
                or not names <= source_names | {_HANDOFF_INTENT}):
            raise MigrationError("legacy handoff composition lost or added a historical member")
        for name in set(effective) - _HANDOFF_MEMBERS:
            source = effective[name]
            data = files.get(name)
            if not isinstance(data, bytes) or _digest(data) != source["sha256"]:
                raise MigrationError("legacy handoff history revision differs")
    else:
        raise MigrationError("handoff unit kind is invalid")
    if (not isinstance(files.get("HANDOFF.md"), bytes)
            or not isinstance(files.get("CREATION-RECEIPT.json"), bytes)
            or (files.get(_HANDOFF_INTENT) is not None
                and not isinstance(files.get(_HANDOFF_INTENT), bytes))):
        raise MigrationError("handoff pair and optional intent have invalid members")


def _read_legacy_roots(roots, sources, *, platform_kind):
    """Compare complete roots independently, sharing bytes only for physical aliases."""
    result = None
    aliases = {}
    for root in roots:
        candidate, missing = {}, []
        for name, source in sources.items():
            path = root if name == "." else root / Path(*project._relative_parts(name))
            if source is None:
                try:
                    path.lstat()
                except FileNotFoundError:
                    candidate[name] = None
                    continue
                raise MigrationError("legacy member declared absent is present")
            try:
                if platform_kind is not None:
                    fs = __import__("cux_linux_fs" if sys.platform == "linux" else "cux_macos_fs")
                    data = fs.read_file(platform_kind, path, None)
                    checked, _ = _read_exact(path)
                    if checked != data:
                        raise MigrationError("legacy source changed during platform-checked read")
                else:
                    data, _ = _read_exact(path, aliases=aliases, name=name)
            except FileNotFoundError:
                missing.append(name)
                continue
            if _digest(data) != source["sha256"]:
                raise MigrationError("legacy source revision differs")
            candidate[name] = data
        present_count = sum(1 for name, source in sources.items() if source is not None and name in candidate)
        if missing and present_count:
            raise MigrationError("legacy root has an incomplete unit")
        if missing:
            continue
        if result is not None and result != candidate:
            raise MigrationError("legacy root compositions disagree")
        result = candidate
    if result is None:
        raise MigrationError("legacy unit is absent")
    return result


def _check_msix_redirect(path, checked, expected):
    if len(expected) != 2 or path != expected[0] or checked != expected[1]:
        raise MigrationError("legacy redirect differs from exact nominal/MSIX location")
    nominal = project._existing_info(path)
    cached = project._existing_info(checked)
    if nominal is None and cached is None:
        return  # A declared absence still has two exact locations.
    if nominal is None or cached is None or not nominal.st_ino or not project._same_file(nominal, cached):
        raise MigrationError("legacy nominal/MSIX redirect is not a physical alias")


def ctx_rotation_id(sources):
    """Return the UUID only for the complete, exact legacy rotation pair."""
    if not isinstance(sources, dict) or len(sources) != 2:
        return None
    for name in sources:
        match = re.fullmatch(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.json", name)
        if match and set(sources) == {name, match.group(1) + ".sticky.json"}:
            return match.group(1)
    return None


def _legacy_parts(unit, sources):
    parts = project._relative_parts(unit)
    if (len(parts) == 3 and parts[0] == "tasks"
            and re.fullmatch(r"routine-[0-9a-f-]{36}", parts[1])):
        source, operation = parts[1][8:], parts[2]
        if (str(uuid.UUID(source)) != source or str(uuid.UUID(operation)) != operation
                or any(not re.fullmatch(r"(?:routine|APP4|roles)-" + operation + r"-[a-z4-]+\.json", name)
                       for name in sources)):
            raise MigrationError("invalid legacy Routine journal address")
        return "handoffs", source
    return parts


def _validate_legacy_sources(unit, sources):
    """Map a unit to exact previous locations; never create old storage."""
    parts = _legacy_parts(unit, sources)
    kind = parts[0]
    if kind == "tasks" and len(parts) not in (2, 3):
        raise MigrationError("task unit must identify a task or stage")
    if kind == "handoffs" and len(parts) != 2:
        raise MigrationError("handoff unit must identify a handoff")
    if kind in {"rotation", "zone-bindings"} and len(parts) < 2:
        raise MigrationError("host unit required")
    if kind not in {"tasks", "handoffs", "rotation", "zone-bindings"}:
        raise MigrationError("legacy unit root is not supported")
    if not isinstance(sources, dict) or not sources:
        raise MigrationError("legacy composition required")
    suffix = parts[1:] if kind in {"tasks", "handoffs"} else parts[2:]
    rotation_pair = (kind == "rotation" and len(parts) == 3
                     and parts[2] == ctx_rotation_id(sources))
    if kind == "zone-bindings":
        home = Path(os.environ.get("CODEX_HOME") or (Path.home() / ".codex"))
        if not home.is_absolute() or ".." in home.parts:
            raise MigrationError("CODEX_HOME must be absolute")
        roots = [home / "cux-zone-bindings"]
    elif os.name == "nt":
        import cux_artifacts as artifacts
        root_kind = "cux_tasks"
        if kind == "handoffs":
            keys = [key for key in artifacts._PRIVATE_ARTIFACT_ROOTS if key.endswith("_handoffs")]
            if len(keys) != 1:
                raise MigrationError("one allowlisted legacy handoff root required")
            root_kind = keys[0]
        nominal, _, family, api = artifacts._allowlisted_root_context(root_kind)
        if kind == "rotation":
            nominal = nominal.parent / "rotation"
        roots = [nominal]
        if family == artifacts._CODEX_PACKAGE_FAMILY_NAME:
            private = (Path(api.known_local_app_data()) / "Packages" / family / "LocalCache" / "Local")
            private = private.joinpath(*artifacts._PRIVATE_ARTIFACT_ROOTS[root_kind])
            roots.append(private.parent / "rotation" if kind == "rotation" else private)
    elif sys.platform in {"linux", "darwin"}:
        fs = __import__("cux_linux_fs" if sys.platform == "linux" else "cux_macos_fs")
        roots = [fs.root(kind, create=False)]
    else:
        raise MigrationError("legacy platform root is not supported")
    base_roots = roots
    roots = base_roots if rotation_pair else [root.joinpath(*suffix) for root in base_roots]
    for name, source in sources.items():
        if name == "." and kind in {"tasks", "handoffs"}:
            raise MigrationError("legacy shared unit requires explicit members")
        expected = [root if name == "." else root / Path(*project._relative_parts(name)) for root in roots]
        if kind == "rotation" and any(
            not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?:\.sticky)?\.json" if rotation_pair else r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\.json", path.name)
            or path.parent != base for path, base in zip(expected, base_roots)
        ):
            raise MigrationError("rotation source must be an exact state file")
        if kind == "zone-bindings" and any(
            not re.fullmatch(r"[0-9a-f]+-(?:[0-9a-f]+|main)\.json", path.name)
            or path.parent != base for path, base in zip(expected, base_roots)
        ):
            raise MigrationError("zone binding source must be an exact principal file")
        if os.name == "nt" and kind != "zone-bindings":
            for path in expected:
                if kind == "rotation":
                    checked = artifacts.validate_artifact_path(path, legacy_read=True)
                else:
                    checked = artifacts._validate_allowlisted_artifact_path(path, root_kind=root_kind)
                if checked != path:
                    _check_msix_redirect(path, checked, expected)
        if source is None:
            continue
        paths = source["paths"]
        if len(paths) != len(expected) or any(Path(path) != expected[i] for i, path in enumerate(paths)):
            raise MigrationError("legacy path differs from exact nominal/MSIX location")
    if not any(source is not None for source in sources.values()):
        raise MigrationError("legacy composition needs an existing member")
    return roots


def attest_unit(ctx, unit, evidence):
    """Save main's independently checked first-use evidence, once per unit.

    evidence: {kind: 'new'|'legacy', evidence_ref, revision, members}.
    members maps names to null for new/absent members, or to {sha256, paths}
    for existing legacy members. The name '.' denotes exactly the unit file.
    Each paths list is the exact nominal/MSIX location(s) verified by main;
    this function does not search for other files or validate provenance.
    """
    if os.environ.get("CODEX_THREAD_ID") != ctx.thread_id or project.resolve_project_context() != ctx:
        raise MigrationError("actual confirmed main is required")
    _unit(ctx, unit)
    if not isinstance(evidence, dict) or set(evidence) != {"kind", "evidence_ref", "revision", "members"}:
        raise MigrationError("complete main evidence required")
    kind = evidence["kind"]
    if kind not in {"new", "legacy"}:
        raise MigrationError("invalid first-use kind")
    _text(evidence["evidence_ref"])
    _text(evidence["revision"])
    members = evidence["members"]
    if not isinstance(members, dict) or not members:
        raise MigrationError("exact unit members required")
    if kind == "new" and unit.startswith("handoffs/") and set(members) != _HANDOFF_MEMBERS:
        raise MigrationError("new handoff composition must be the canonical triple")
    for name, source in members.items():
        _member(unit, name)
        if kind == "new":
            if source is not None:
                raise MigrationError("new unit cannot have legacy sources")
        elif source is not None and (not isinstance(source, dict) or set(source) != {"sha256", "paths"}
              or not isinstance(source["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", source["sha256"])
              or not isinstance(source["paths"], list) or not source["paths"]
              or any(not isinstance(p, str) or not Path(p).is_absolute() or ".." in Path(p).parts for p in source["paths"])):
            raise MigrationError("exact legacy locations and revision hashes required")
    if kind == "legacy":
        _validate_legacy_sources(unit, _legacy_handoff_sources(unit, members))
    marker = {"version": 1, "unit": unit, "project_id": ctx.project_id, "host_id": ctx.host_id,
              "device_id": ctx.device_id, "thread_id": ctx.thread_id, "kind": kind,
              "evidence_ref": evidence["evidence_ref"], "revision": evidence["revision"],
              "sources": members, "state": "authorized", "hashes": {}}
    with handoff_writers(ctx, unit), project.project_lock(ctx, unit + "/.unit"):
        _unit(ctx, unit)
        try:
            old, _ = _read_marker(ctx, unit)
        except FileNotFoundError:
            for name in members:
                try:
                    project.read_project_artifact(ctx, _member(unit, name))
                except FileNotFoundError:
                    continue
                raise MigrationError("unmarked project member already exists")
            _put_marker(ctx, unit, marker, expected_previous=None)
        else:
            if old != marker:
                raise MigrationError("unit already attested or transitioned")


def _read_unit_contents(ctx, unit, *, allow_new=False, single_file=False):
    marker, raw = _read_marker(ctx, unit)
    if unit.startswith("handoffs/"):
        parts = project._relative_parts(unit)
        if len(parts) != 2:
            raise MigrationError("handoff unit must use a source UUID")
        marker_thread = marker.get("thread_id")
        if marker_thread != parts[1]:
            read_handoff_receipt(ctx, unit)
    if single_file and (not isinstance(marker.get("sources"), dict) or set(marker["sources"]) != {"."}):
        raise MigrationError("zone binding must be a single-file unit")
    if marker["state"] == "authorized" and marker["kind"] == "new" and allow_new:
        if unit.startswith("handoffs/") and (
                not isinstance(marker.get("sources"), dict)
                or set(marker["sources"]) != _HANDOFF_MEMBERS
                or any(source is not None for source in marker["sources"].values())):
            raise MigrationError("new handoff composition must be the canonical triple")
        for name in marker["sources"]:
            try:
                project.read_project_artifact(ctx, _member(unit, name))
            except FileNotFoundError:
                continue
            raise MigrationError("unmarked destination member already exists")
        if project.read_project_artifact(ctx, _marker(unit)) != raw:
            raise MigrationError("unit changed during new-unit read")
        return None
    if marker["state"] == "authorized" and marker["kind"] == "legacy":
        files = _legacy(ctx, marker)
        _validate_handoff_composition(unit, marker, files)
        for name in files:
            try:
                project.read_project_artifact(ctx, _member(unit, name))
            except FileNotFoundError:
                continue
            raise MigrationError("unmarked destination member already exists")
        # A concurrent start must never return the older state.
        if project.read_project_artifact(ctx, _marker(unit)) != raw:
            raise MigrationError("unit changed during legacy read")
        if single_file and (set(files) != {"."} or not isinstance(files["."], bytes)):
            raise MigrationError("zone binding must be a single-file unit")
        return files
    if marker["state"] != "complete":
        raise MigrationError("unit transition is incomplete")
    hashes = marker.get("hashes")
    if not isinstance(hashes, dict) or not hashes:
        raise MigrationError("unit composition missing")
    files = _read_members(ctx, unit, hashes)
    _validate_handoff_composition(unit, marker, files)
    if _hashes(files) != hashes or project.read_project_artifact(ctx, _marker(unit)) != raw:
        raise MigrationError("unit revision or composition changed")
    if (unit.startswith("handoffs/") and marker.get("kind") == "legacy"
            and _HANDOFF_INTENT not in hashes):
        intent_path = project.project_artifact_path(ctx, _member(unit, _HANDOFF_INTENT))
        if project._existing_info(intent_path) is not None:
            raise MigrationError("unlisted handoff intent member is present")
    if single_file and (set(files) != {"."} or not isinstance(files["."], bytes)):
        raise MigrationError("zone binding must be a single-file unit")
    return files


def read_unit(ctx, unit, *, allow_new=False):
    """Read a complete unit; absence or damage never revives older state."""
    _unit(ctx, unit)
    return _read_unit_contents(ctx, unit, allow_new=allow_new)


def read_handoff_receipt(ctx, unit):
    """Read only the creation receipt for a preliminary handoff orphan check."""
    parts = project._relative_parts(unit)
    if (len(parts) != 2 or parts[0] != "handoffs"
            or not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", parts[1])):
        raise MigrationError("handoff unit must use a canonical UUID")
    _unit(ctx, unit)
    marker, raw = _read_marker(ctx, unit)
    marker_thread = marker.get("thread_id")
    if marker_thread != parts[1]:
        try:
            if not isinstance(marker_thread, str) or str(uuid.UUID(marker_thread)) != marker_thread:
                raise ValueError
        except (ValueError, TypeError, AttributeError) as exc:
            raise MigrationError("handoff marker owner is not a canonical thread UUID") from exc
    names = _HANDOFF_MEMBERS
    sources = marker.get("sources")
    kind, state = marker.get("kind"), marker.get("state")
    source_names = None
    if kind == "legacy" and state in {"authorized", "complete"}:
        sources = _legacy_handoff_sources(unit, sources)
        source_names = set(marker["sources"])
    elif kind == "new" and state == "complete":
        if not isinstance(sources, dict) or set(sources) != names or any(
                source is not None for source in sources.values()):
            raise MigrationError("new handoff source declaration is invalid")
    else:
        if marker_thread != parts[1]:
            raise MigrationError("handoff marker source identity differs from its unit")
        raise MigrationError("handoff transition is not an authorized legacy or complete unit")

    def file_stamp(info):
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns

    def legacy_stamp(path):
        path = Path(path)
        try:
            for component in tuple(reversed(path.parents)) + (path,):
                info = component.lstat()
                if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                    raise MigrationError("legacy handoff source contains a link or reparse point")
            info = path.lstat()
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(info.st_mode) or not info.st_ino:
            raise MigrationError("legacy handoff source is not a stable regular file")
        project._require_current_owner(path, info)
        return file_stamp(info)

    def destination_absent(member_names):
        for name in member_names:
            path = project.project_artifact_path(ctx, _member(unit, name))
            if project._existing_info(path) is not None:
                raise MigrationError("authorized legacy handoff already has destination members")

    if state == "authorized":
        if marker.get("hashes") != {} or "target" in marker:
            raise MigrationError("authorized legacy handoff has an unexpected transition")
        roots = _validate_legacy_sources(unit, sources)
        source_hashes = {
            name: None if source is None else source["sha256"]
            for name, source in sources.items()
        }
        before = []
        complete_roots = []
        for root in roots:
            row = {}
            missing = False
            present = 0
            for name in sources:
                path = root / Path(*project._relative_parts(name))
                stamp = legacy_stamp(path)
                row[name] = stamp
                if sources[name] is None:
                    if stamp is not None:
                        raise MigrationError("legacy handoff member declared absent is present")
                elif stamp is None:
                    missing = True
                else:
                    present += 1
            if missing and present:
                raise MigrationError("legacy handoff root has an incomplete unit")
            before.append(row)
            if not missing:
                complete_roots.append(root)
        if not complete_roots:
            raise MigrationError("legacy handoff is absent")
        destination_absent(set(sources) | set(names))

        receipt_name = "CREATION-RECEIPT.json"
        receipt = None
        aliases = {}
        for root in complete_roots:
            path = root / receipt_name
            data, _ = _read_exact(Path(path), aliases=aliases, name=receipt_name)
            if _digest(data) != source_hashes[receipt_name]:
                raise MigrationError("legacy creation receipt revision differs")
            if receipt is not None and receipt != data:
                raise MigrationError("legacy creation receipt roots disagree")
            receipt = data
        if receipt is None:
            raise MigrationError("legacy creation receipt is absent")

        for root, previous in zip(roots, before):
            after = {name: legacy_stamp(root / Path(*project._relative_parts(name))) for name in sources}
            if after != previous:
                raise MigrationError("legacy handoff composition changed during receipt read")
        destination_absent(set(sources) | set(names))
        if project.read_project_artifact(ctx, _marker(unit)) != raw:
            raise MigrationError("handoff unit changed during legacy receipt read")
        _unit(ctx, unit)
        if marker_thread != parts[1]:
            _validate_handoff_successor_receipt(
                receipt, parts[1], marker_thread, ctx, source_hashes["HANDOFF.md"]
            )
        return receipt

    hashes = marker.get("hashes")
    if not isinstance(hashes, dict) or "target" in marker:
        raise MigrationError("complete handoff composition is invalid")
    if kind == "new":
        if set(hashes) != names:
            raise MigrationError("complete new handoff composition differs")
    else:
        if (not isinstance(sources, dict) or not _HANDOFF_REQUIRED <= set(sources)
                or not source_names <= set(hashes)
                or not set(hashes) <= source_names | {_HANDOFF_INTENT}):
            raise MigrationError("complete legacy handoff composition differs")
    if not _HANDOFF_REQUIRED <= set(hashes):
        raise MigrationError("complete handoff pair is incomplete")
    for name, value in hashes.items():
        if value is None and name == _HANDOFF_INTENT:
            if kind == "legacy" and _HANDOFF_INTENT in sources and sources[_HANDOFF_INTENT] is not None:
                raise MigrationError("complete legacy intent absence differs from its source")
            continue
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
            raise MigrationError("complete handoff member revision is invalid")

    paths = {name: project.project_artifact_path(ctx, _member(unit, name)) for name in hashes}
    if kind == "legacy" and _HANDOFF_INTENT not in hashes:
        intent_path = project.project_artifact_path(ctx, _member(unit, _HANDOFF_INTENT))
        if project._existing_info(intent_path) is not None:
            raise MigrationError("unlisted handoff intent member is present")
    before = {}
    for name, path in paths.items():
        if hashes[name] is None:
            if project._existing_info(path) is not None:
                raise MigrationError("absent optional handoff member is present")
            before[name] = None
            continue
        try:
            before[name] = file_stamp(project._regular_file(path))
        except FileNotFoundError as exc:
            raise MigrationError("complete handoff member is missing") from exc

    receipt = project.read_project_artifact(ctx, _member(unit, "CREATION-RECEIPT.json"))
    if _digest(receipt) != hashes["CREATION-RECEIPT.json"]:
        raise MigrationError("complete creation receipt revision differs")
    for name, path in paths.items():
        if hashes[name] is None:
            if project._existing_info(path) is not None:
                raise MigrationError("absent optional handoff member is present")
            continue
        try:
            after = file_stamp(project._regular_file(path))
        except FileNotFoundError as exc:
            raise MigrationError("complete handoff member is missing") from exc
        if after != before[name]:
            raise MigrationError("complete handoff composition changed during receipt read")
    if project.read_project_artifact(ctx, _marker(unit)) != raw:
        raise MigrationError("handoff unit changed during receipt read")
    _unit(ctx, unit)
    if marker_thread != parts[1]:
        _validate_handoff_successor_receipt(
            receipt, parts[1], marker_thread, ctx, hashes["HANDOFF.md"]
        )
    return receipt


def _validate_handoff_successor_receipt(raw, source_id, successor_id, ctx, expected_handoff_hash):
    """Require linked durable release and checked acceptance before successor reads."""
    try:
        receipt = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
    except (AttributeError, UnicodeError, ValueError, TypeError) as exc:
        raise MigrationError("successor handoff receipt is unreadable") from exc
    if isinstance(receipt, dict) and receipt.get("successor_thread_id") != successor_id:
        raise MigrationError("handoff marker source identity differs from its unit")
    if (not isinstance(receipt, dict) or receipt.get("schema_version") != 2
            or receipt.get("state") not in {"created", "archived", "navigated"}
            or receipt.get("source_thread_id") != source_id
            or receipt.get("project_id") != ctx.project_id
            or receipt.get("successor_thread_id") != successor_id):
        raise MigrationError("successor handoff receipt identity or state differs")
    try:
        if str(uuid.UUID(successor_id)) != successor_id:
            raise ValueError
    except (ValueError, TypeError, AttributeError) as exc:
        raise MigrationError("successor handoff thread UUID is not canonical") from exc
    handoff_hash = receipt.get("handoff_sha256")
    release = receipt.get("ownership_release")
    acceptance = receipt.get("successor_acceptance")
    if (not isinstance(handoff_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", handoff_hash)
            or handoff_hash != expected_handoff_hash
            or not isinstance(release, dict) or not isinstance(acceptance, dict)):
        raise MigrationError("successor handoff receipt hash, release or acceptance differs")
    release_id = release.get("release_id")
    try:
        if not isinstance(release_id, str) or str(uuid.UUID(release_id)) != release_id:
            raise ValueError
    except (ValueError, TypeError, AttributeError) as exc:
        raise MigrationError("successor handoff release ID is not canonical") from exc
    if (release.get("source_thread_id") != source_id
            or release.get("successor_thread_id") != successor_id
            or release.get("project_id") != ctx.project_id
            or release.get("checkpoint_sha256") != handoff_hash
            or release.get("source_may_continue_work") is not False
            or release.get("clean_checkpoint") is not True
            or release.get("cleanup_confirmed") is not True
            or release.get("active_subagents") != 0
            or release.get("pending_operations") != []):
        raise MigrationError("successor handoff ownership release is not durable")
    if (acceptance.get("successor_thread_id") != successor_id
            or acceptance.get("project_id") != ctx.project_id
            or acceptance.get("release_id") != release_id
            or acceptance.get("handoff_sha256") != handoff_hash
            or acceptance.get("handoff_hash_validated") is not True):
        raise MigrationError("successor handoff acceptance does not match the release")


def read_zone_binding(event):
    """Read only this runtime's attested main or direct-worker zone binding."""
    try:
        import cux_artifacts_binding as binding

        ctx, session = binding.resolve_zone_project_context(event)
        session_id = session["thread_id"]
        agent_id = event.get("agent_id")
        if agent_id is not None:
            agent_id = binding._id(agent_id)
        suffix = session_id.encode().hex() + "-" + (agent_id.encode().hex() if agent_id else "main")
        if len(suffix) > 240:
            raise MigrationError("zone binding identity is too long")
        unit = f"zone-bindings/{ctx.host_id}/{suffix}.json"
        parts = project._relative_parts(unit)
        if (len(parts) != 3 or parts[0] != "zone-bindings" or parts[1] != ctx.host_id
                or parts[2] != suffix + ".json"):
            raise MigrationError("zone binding is outside the current host")
        project._validate_scope(ctx, parts, writing=False)
        files = _read_unit_contents(ctx, unit, allow_new=True, single_file=True)
        if files is not None:
            if set(files) != {"."} or not isinstance(files["."], bytes):
                raise MigrationError("invalid zone binding unit")
            try:
                record = json.loads(files["."].decode("utf-8"), object_pairs_hook=_pairs)
            except (UnicodeError, ValueError, TypeError) as exc:
                raise MigrationError("invalid zone binding record") from exc
            if (not isinstance(record, dict) or record.get("session_id") != session_id
                    or record.get("agent_id") != agent_id or not isinstance(record.get("card"), dict)):
                raise MigrationError("zone binding identity mismatch")
            task_id = project._identifier(record["card"].get("id"), "task id")
            binding._verify_zone_task_owner(ctx, session, f"tasks/{task_id}")
        return ctx, files
    except MigrationError:
        raise
    except (OSError, ValueError, KeyError, TypeError, UnicodeError, RuntimeError) as exc:
        raise MigrationError("zone binding unavailable or invalid") from exc


def _commit(ctx, unit, marker, files, *, expected_members, expected_marker):
    hashes = _hashes(files)
    _validate_handoff_composition(unit, marker, files)
    if set(expected_members) != set(files):
        raise MigrationError("expected unit composition differs")
    for name in hashes:
        _member(unit, name)
    changed = {
        name: data for name, data in files.items()
        if data != expected_members[name]
    }
    if any(data is None and expected_members[name] is not None for name, data in changed.items()):
        raise MigrationError("existing unit members cannot be silently removed")
    marker = dict(marker, state="started", target=hashes)
    started_raw = _put_marker(ctx, unit, marker, expected_previous=expected_marker)
    for name, data in sorted(changed.items()):
        if data is not None:
            project.atomic_write_project_artifact(
                ctx, _member(unit, name), data, expected_previous=expected_members[name]
            )
    actual = _read_members(ctx, unit, hashes)
    if _hashes(actual) != hashes:
        raise MigrationError("unit readback failed")
    marker.update(state="complete", hashes=hashes)
    marker.pop("target")
    _put_marker(ctx, unit, marker, expected_previous=started_raw)


def migrate_unit(ctx, unit):
    _unit(ctx, unit)
    with handoff_writers(ctx, unit), project.project_lock(ctx, unit + "/.unit"):
        _unit(ctx, unit)
        marker, marker_raw = _read_marker(ctx, unit)
        if marker["state"] == "complete":
            return read_unit(ctx, unit)
        if marker["state"] != "authorized" or marker["kind"] != "legacy":
            raise MigrationError("legacy transition not authorized or interrupted")
        files = _legacy(ctx, marker)
        for name in files:
            try:
                project.read_project_artifact(ctx, _member(unit, name))
            except FileNotFoundError:
                continue
            raise MigrationError("unmarked destination member already exists")
        _commit(
            ctx, unit, marker, files,
            expected_members={name: None for name in files}, expected_marker=marker_raw,
        )
        return files


def write_unit(ctx, unit, files, *, expected=None):
    _unit(ctx, unit)
    with handoff_writers(ctx, unit), project.project_lock(ctx, unit + "/.unit"):
        _unit(ctx, unit)
        marker, marker_raw = _read_marker(ctx, unit)
        if marker["state"] == "authorized" and marker["kind"] == "new":
            if expected is not None:
                raise MigrationError("first write must not supply a prior revision")
            if set(files) != set(marker["sources"]):
                raise MigrationError("first composition differs from main evidence")
            for name in files:
                try:
                    project.read_project_artifact(ctx, _member(unit, name))
                except FileNotFoundError:
                    continue
                raise MigrationError("unmarked destination member already exists")
            expected_members = {name: None for name in files}
        elif (marker["state"] == "authorized" and marker["kind"] == "legacy"
              and unit.startswith(f"zone-bindings/{ctx.host_id}/")):
            # Commit the replacement itself, never a transient active copy of
            # the old grant. Recheck the attested source under the same lock.
            if (set(files) != {"."} or not isinstance(files["."], bytes)
                    or expected != _read_unit_contents(ctx, unit, single_file=True)):
                raise MigrationError("expected zone binding revision changed")
            expected_members = {".": None}
        elif marker["state"] == "complete":
            current = read_unit(ctx, unit)
            if expected is None or expected != current:
                raise MigrationError("expected unit revision changed")
            expected_members = current
            if set(files) != set(current):
                may_add_intent = (
                    unit.startswith("handoffs/") and marker.get("kind") == "legacy"
                    and _HANDOFF_INTENT not in current
                    and set(files) == set(current) | {_HANDOFF_INTENT}
                )
                if not may_add_intent:
                    raise MigrationError("changing the unit composition needs a separate transition")
                expected_members = dict(current, **{_HANDOFF_INTENT: None})
            if any(current[name] is not None and files[name] is None for name in current):
                raise MigrationError("existing unit members cannot be silently removed")
            if unit.startswith("handoffs/") and marker.get("kind") == "legacy":
                historical = set(current) - _HANDOFF_MEMBERS
                if any(files[name] != current[name] for name in historical):
                    raise MigrationError("legacy handoff history cannot be changed")
        else:
            raise MigrationError("unit transition is incomplete or legacy not migrated")
        _commit(
            ctx, unit, marker, files,
            expected_members=expected_members, expected_marker=marker_raw,
        )


def _finish_unit_locked(
    ctx, unit, expected_members=None, expected_thread_id=None, expected_marker_raw=None
):
    """Complete a started marker while its unit lock is already held."""
    _unit(ctx, unit)
    marker, marker_raw = _read_marker(ctx, unit)
    if expected_marker_raw is not None and marker_raw != expected_marker_raw:
        raise MigrationError("started unit marker revision changed before completion")
    target = marker.get("target")
    if marker["state"] != "started" or not isinstance(target, dict) or not target:
        raise MigrationError("no verifiable started transition")
    if expected_members is not None:
        sources = marker.get("sources")
        if (marker.get("thread_id") != expected_thread_id
                or not isinstance(sources, dict)
                or not _HANDOFF_REQUIRED <= set(target)):
            raise MigrationError("interrupted handoff identity or composition differs")
        previous = marker.get("hashes")
        if not isinstance(previous, dict) or not set(previous) <= set(target):
            raise MigrationError("interrupted handoff target lost a prior member")
        if any(target[name] != digest for name, digest in previous.items()
               if name not in _HANDOFF_MEMBERS):
            raise MigrationError("interrupted handoff history revision changed")
    actual = _read_members(ctx, unit, target)
    if _hashes(actual) != target:
        raise MigrationError("interrupted unit is incomplete or differs")
    if (unit.startswith("handoffs/") and marker.get("kind") == "legacy"
            and _HANDOFF_INTENT not in target):
        intent_path = project.project_artifact_path(ctx, _member(unit, _HANDOFF_INTENT))
        if project._existing_info(intent_path) is not None:
            raise MigrationError("unlisted handoff intent member is present")
    if expected_members is not None:
        _validate_handoff_composition(unit, marker, actual)
    marker.update(state="complete", hashes=target)
    marker.pop("target")
    _put_marker(ctx, unit, marker,
                expected_previous=expected_marker_raw if expected_marker_raw is not None else marker_raw)
    return target


def _finish_unit(ctx, unit, expected_members=None, expected_thread_id=None):
    """Finish only a fully present, independently verifiable interrupted write."""
    _unit(ctx, unit)
    with handoff_writers(ctx, unit), project.project_lock(ctx, unit + "/.unit"):
        return _finish_unit_locked(ctx, unit, expected_members, expected_thread_id)


def _rotation_members(ctx):
    return frozenset((ctx.thread_id + ".json", ctx.thread_id + ".sticky.json"))


def _rotation_hashes(value, members):
    if (not isinstance(value, dict) or set(value) != members
            or any(not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                   for digest in value.values())):
        raise MigrationError("rotation pair composition or hashes differ")
    return value


def _validate_rotation_files(ctx, files, members):
    """Apply the RotationStore.read JSON and sticky schema to both raw members."""
    if set(files) != members:
        raise MigrationError("rotation pair composition differs")
    records = []
    for name in (ctx.thread_id + ".json", ctx.thread_id + ".sticky.json"):
        raw = files[name]
        if not isinstance(raw, bytes) or len(raw) > 1024 * 1024:
            raise MigrationError("invalid rotation state size")
        try:
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
        except (UnicodeError, ValueError, TypeError) as exc:
            raise MigrationError("invalid rotation state JSON") from exc
        if (not isinstance(data, dict) or data.get("session_id") != ctx.thread_id
                or ("sticky_rotation_required" in data
                    and type(data["sticky_rotation_required"]) is not bool)
                or ("sticky_reasons" in data and (not isinstance(data["sticky_reasons"], list)
                    or any(not isinstance(item, str) or not item for item in data["sticky_reasons"])))):
            raise MigrationError("invalid rotation state identity or sticky schema")
        records.append(data)
    return records


def _rotation_complete_started_raw(marker, members):
    """Rebuild the exact started marker represented by this complete revision."""
    if (marker.get("state") != "complete" or "target" in marker
            or marker.get("kind") != "legacy"):
        raise MigrationError("rotation is not the expected complete legacy revision")
    target = _rotation_hashes(marker.get("hashes"), members)
    sources = marker.get("sources")
    if not isinstance(sources, dict) or set(sources) != members:
        raise MigrationError("completed rotation source composition differs")
    source_hashes = {}
    for name in members:
        source = sources[name]
        if (not isinstance(source, dict) or set(source) != {"paths", "sha256"}
                or not isinstance(source.get("sha256"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", source["sha256"])):
            raise MigrationError("completed rotation source evidence differs")
        source_hashes[name] = source["sha256"]
    if target != source_hashes:
        raise MigrationError("completed rotation target differs from its sources")
    _text(marker.get("revision"))
    _text(marker.get("evidence_ref"))
    started = dict(marker, state="started", target=target, hashes={})
    body = _json(started)
    return _json({"body": started, "sha256": _digest(body)})


def continue_rotation(ctx, started_marker_sha256):
    """Continue only this confirmed session's initial interrupted legacy rotation."""
    if (not isinstance(started_marker_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", started_marker_sha256)):
        raise MigrationError("exact started marker revision required")
    if os.environ.get("CODEX_THREAD_ID") != ctx.thread_id or project.resolve_project_context() != ctx:
        raise MigrationError("actual confirmed main is required")
    unit = f"rotation/{ctx.host_id}/{ctx.thread_id}"
    members = _rotation_members(ctx)
    _unit(ctx, unit)

    # RotationStore writers take .rotation before the shared unit writer lock.
    with project.project_lock(ctx, unit + "/.rotation"):
        with project.project_lock(ctx, unit + "/.unit"):
            if (os.environ.get("CODEX_THREAD_ID") != ctx.thread_id
                    or project.resolve_project_context() != ctx):
                raise MigrationError("confirmed rotation session changed")
            _unit(ctx, unit)
            marker, marker_raw = _read_marker(ctx, unit)
            if marker.get("thread_id") != ctx.thread_id:
                raise MigrationError("rotation marker belongs to another thread")

            if marker["state"] == "complete":
                canonical_raw = _json({"body": marker, "sha256": _digest(_json(marker))})
                if marker_raw != canonical_raw:
                    raise MigrationError("completed rotation marker is not canonical")
                started_raw = _rotation_complete_started_raw(marker, members)
                if _digest(started_raw) != started_marker_sha256:
                    raise MigrationError("rotation revision changed after the requested start")
                target = _rotation_hashes(marker.get("hashes"), members)
                actual = _read_members(ctx, unit, target)
                if _hashes(actual) != target:
                    raise MigrationError("completed rotation pair differs")
                _validate_rotation_files(ctx, actual, members)
                if (project.read_project_artifact(ctx, _marker(unit)) != marker_raw
                        or project.resolve_project_context() != ctx):
                    raise MigrationError("completed rotation changed during readback")
                _unit(ctx, unit)
                return target

            if marker["state"] != "started" or marker.get("kind") != "legacy":
                raise MigrationError("only an interrupted initial legacy rotation can continue")
            canonical_raw = _json({"body": marker, "sha256": _digest(_json(marker))})
            if marker_raw != canonical_raw:
                raise MigrationError("started rotation marker is not canonical")
            if _digest(marker_raw) != started_marker_sha256:
                raise MigrationError("rotation started marker revision changed")
            sources = marker.get("sources")
            target = _rotation_hashes(marker.get("target"), members)
            if (not isinstance(sources, dict) or set(sources) != members
                    or marker.get("hashes") != {}):
                raise MigrationError("rotation is not the initial legacy pair")
            _text(marker.get("revision"))
            _text(marker.get("evidence_ref"))
            source_hashes = {}
            for name in members:
                source = sources[name]
                if (not isinstance(source, dict) or set(source) != {"paths", "sha256"}
                        or not isinstance(source.get("sha256"), str)
                        or not re.fullmatch(r"[0-9a-f]{64}", source["sha256"])):
                    raise MigrationError("rotation legacy pair evidence is incomplete")
                source_hashes[name] = source["sha256"]
            if target != source_hashes:
                raise MigrationError("rotation target differs from its original sources")

            original = _legacy(ctx, marker)
            if (set(original) != members or any(not isinstance(original[name], bytes) for name in members)
                    or _hashes(original) != target):
                raise MigrationError("rotation original pair differs from its target")
            _validate_rotation_files(ctx, original, members)

            # Inspect both destinations before writing either one. Only a read
            # proving absence permits creation; existing bytes must already match.
            missing = set()
            for name in sorted(members):
                try:
                    existing = project.read_project_artifact(ctx, _member(unit, name))
                except FileNotFoundError:
                    missing.add(name)
                else:
                    if existing != original[name]:
                        raise MigrationError("rotation destination conflicts with its source")

            for name in sorted(missing):
                if (project.resolve_project_context() != ctx
                        or project.read_project_artifact(ctx, _marker(unit)) != marker_raw
                        or _legacy(ctx, marker) != original):
                    raise MigrationError("rotation context or source changed before write")
                try:
                    existing = project.read_project_artifact(ctx, _member(unit, name))
                except FileNotFoundError:
                    existing = None
                if existing is not None:
                    if existing != original[name]:
                        raise MigrationError("rotation destination changed before write")
                    continue
                project.atomic_write_project_artifact(
                    ctx, _member(unit, name), original[name], expected_previous=None
                )

            if (project.resolve_project_context() != ctx
                    or project.read_project_artifact(ctx, _marker(unit)) != marker_raw
                    or _legacy(ctx, marker) != original):
                raise MigrationError("rotation context or source changed before completion")
            actual = _read_members(ctx, unit, target)
            if actual != original or _hashes(actual) != target:
                raise MigrationError("rotation destination pair differs before completion")
            expected_complete = dict(marker, state="complete", hashes=target)
            expected_complete.pop("target")
            _finish_unit_locked(ctx, unit, expected_marker_raw=marker_raw)

            completed, completed_raw = _read_marker(ctx, unit)
            if (completed != expected_complete
                    or completed_raw != _json({"body": completed, "sha256": _digest(_json(completed))})
                    or project.resolve_project_context() != ctx):
                raise MigrationError("completed rotation marker readback differs")
            actual = _read_members(ctx, unit, target)
            if (actual != original or _hashes(actual) != target
                    or project.read_project_artifact(ctx, _marker(unit)) != completed_raw):
                raise MigrationError("completed rotation pair readback differs")
            _unit(ctx, unit)
            return target


def finish_unit(ctx, unit):
    _finish_unit(ctx, unit)


def finish_handoff(ctx, unit):
    """Finish only the exact, owned lifecycle handoff unit."""
    prefix = "handoffs/"
    if not isinstance(unit, str) or not unit.startswith(prefix):
        raise MigrationError("handoff unit must use a canonical UUID")
    source_id = unit[len(prefix):]
    try:
        canonical = str(uuid.UUID(source_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise MigrationError("handoff unit must use a canonical UUID") from exc
    if unit != prefix + canonical:
        raise MigrationError("handoff unit must use a canonical UUID")
    return _finish_unit(ctx, unit, expected_members=_HANDOFF_MEMBERS, expected_thread_id=canonical)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--stdin", action="store_true", required=True)
    parser.parse_args()
    request = json.load(sys.stdin, object_pairs_hook=_pairs)
    if (isinstance(request, dict) and set(request) == {"action", "started_marker_sha256"}
            and request["action"] == "continue_rotation"):
        ctx = project.resolve_project_context()
        hashes = continue_rotation(ctx, request["started_marker_sha256"])
        unit = f"rotation/{ctx.host_id}/{ctx.thread_id}"
        print(json.dumps({"status": "finished", "unit": unit, "hashes": hashes}))
        return
    if (isinstance(request, dict) and set(request) == {"action", "unit"}
            and request["action"] == "finish_handoff"):
        hashes = finish_handoff(project.resolve_project_context(), request["unit"])
        print(json.dumps({"status": "finished", "unit": request["unit"], "hashes": hashes}))
        return
    if not isinstance(request, dict) or set(request) != {"unit", "evidence"}:
        raise MigrationError("expected unit and evidence")
    attest_unit(project.resolve_project_context(), request["unit"], request["evidence"])
    print(json.dumps({"status": "attested"}))


if __name__ == "__main__":
    main()
