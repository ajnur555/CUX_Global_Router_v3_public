"""Owner-bound Routine slots and primary evidence. Only main attests first use."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import sys

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)

import cux_artifacts_migration as migration
import cux_artifacts_project as project
import cux_macos_keychain as macos_keychain
from cux_routine_client_device_grants import RoutineError


_WINDOWS_NAME = project._ROUTINE_WINDOWS_NAME


def context(identity=None, *, actor=None, error=RoutineError):
    try:
        ctx = project.resolve_project_context()
        def field(name):
            return identity.get(name) if isinstance(identity, dict) else getattr(identity, name, None)
        thread = (field("thread_id") or field("target_thread_id")) if identity is not None else actor
        if (not ctx.device_id or not thread or thread != ctx.thread_id
                or actor is not None and actor != ctx.thread_id):
            raise ValueError("thread or device binding mismatch")
        if identity is not None and (field("device_id") != ctx.device_id
                                     or field("native_project_id") != ctx.project_id):
            raise ValueError("device or native project binding mismatch")
        return ctx
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        raise error("confirmed Routine project binding required") from exc


def _root(ctx, kind):
    return f"{kind}/{project.device_key(ctx.device_id)}/{ctx.thread_id}"


def credential_path(actor, name, *, identity=None, create_parent=False, error=RoutineError):
    ctx = context(identity, actor=actor, error=error)
    try:
        if project._relative_parts(name) != (name,):
            raise ValueError("credential name must be one component")
        return project.project_artifact_path(ctx, _root(ctx, "credentials") + "/" + name,
                                             create_parent=create_parent)
    except (OSError, ValueError) as exc:
        raise error("Routine credential path unavailable") from exc


def record_path(identity, name, *, create_parent=False, error=RoutineError):
    ctx = context(identity, error=error)
    try:
        if project._relative_parts(name) != (name,) or name == ".unit":
            raise ValueError("record name must be one component")
        return project.project_artifact_path(ctx, _root(ctx, "routine-primary") + "/" + name,
                                             create_parent=create_parent)
    except (OSError, ValueError) as exc:
        raise error("Routine evidence path unavailable") from exc


def primary_members(ctx, token_id=None):
    names = {f"primary-{ctx.thread_id}-{event}.json": None
             for event in ("local", "binding", "intent", "denied")}
    if token_id is not None:
        if not re.fullmatch(r"[a-f0-9]{32}", token_id):
            raise RoutineError("invalid primary token")
        names[f"primary-{token_id}-verified.json"] = None
    return names


def _check_names(ctx, unit, members):
    parts = project._relative_parts(unit)
    if not ctx.device_id or not ctx.thread_id or not isinstance(members, dict):
        raise RoutineError("confirmed Routine unit required")
    if unit == _root(ctx, "routine-primary"):
        extra = set(members) - primary_members(ctx).keys()
        if (not primary_members(ctx).keys() <= members.keys() or len(extra) > 1
                or any(not project._ROUTINE_VERIFIED_NAME.fullmatch(n) for n in extra)):
            raise RoutineError("unexpected primary composition")
    elif (len(parts) != 4 or unit != _root(ctx, "credentials") + "/" + parts[-1]
          or set(members) != {"."} or not (
              sys.platform == "darwin" and project._ROUTINE_KEYCHAIN_NAME.fullmatch(parts[-1])
              or sys.platform == "win32" and _WINDOWS_NAME.fullmatch(parts[-1]))):
        raise RoutineError("unexpected Routine credential unit")
    project.project_artifact_path(ctx, unit)


def _windows_roots(ctx, unit, names):
    import cux_artifacts as artifacts
    nominal, _, family, api = artifacts._allowlisted_root_context("cux_tasks")
    roots = [nominal.parent / "RoutineCredentials" / ctx.thread_id]
    if family == artifacts._CODEX_PACKAGE_FAMILY_NAME:
        local = Path(api.known_local_app_data()) / "Packages" / family / "LocalCache" / "Local"
        roots.append(local / "CUX" / "RoutineCredentials" / ctx.thread_id)
    if "." in names:
        roots = [root / Path(unit).name for root in roots]
    for name in names:
        paths = [root if name == "." else root / name for root in roots]
        for path in paths:
            checked = artifacts.validate_artifact_path(path, legacy_read=True)
            if checked != path:
                migration._check_msix_redirect(path, checked, paths)
            info = project._existing_info(path)
            if info is not None and info.st_size > (16384 if path.name.endswith("-binding.dpapi") else 4096):
                raise RoutineError("oversized legacy Routine file")
    return roots


def _legacy(ctx, unit, sources, keychain=None):
    """Match one independently attested revision, including declared absences."""
    if unit.endswith(".keychain"):
        expected = sources["."]
        account = Path(unit).stem
        if expected is not None and expected["paths"] != ["CUX.Routine/" + account]:
            raise RoutineError("legacy Keychain service or account differs")
        files = {".": keychain(account)}
    else:
        if sys.platform == "win32":
            roots = _windows_roots(ctx, unit, sources)
        elif sys.platform == "darwin":
            import cux_macos_fs as mac
            roots = [mac._home() / "Library" / "Application Support" / "CUX" / "tasks"]
        else:
            import cux_linux_credentials as linux
            roots = [linux.root() / ctx.thread_id]
        for name, source in sources.items():
            paths = [str(root if name == "." else root / name) for root in roots]
            if source is not None and source["paths"] != paths:
                raise RoutineError("legacy Routine location differs")
        if sys.platform == "win32":
            files = migration._read_legacy_roots(roots, sources, platform_kind=None)
            if files.get(".") is not None:
                # Pin the opened DPAPI file to its exact physical path, including MSIX aliases.
                import cux_windows_dpapi as dpapi
                physical = next(path for path in reversed(roots) if project._existing_info(path) is not None)
                if dpapi.read_file(physical, limit=16384, error=RoutineError) != files["."]:
                    raise RoutineError("legacy protected file changed")
        else:
            files = {}
            for name in sources:
                path = roots[0] / name
                if sys.platform == "darwin":
                    files[name] = (None if project._existing_info(path) is None
                                   else mac.read_file("tasks", path, 4096))
                else:
                    try:
                        files[name] = linux.read(path)
                    except FileNotFoundError:
                        files[name] = None
    expected = {name: None if src is None else src["sha256"] for name, src in sources.items()}
    if migration._hashes(files) != expected:
        raise RoutineError("legacy Routine revision or composition changed")
    return files


def _check_sources(ctx, unit, kind, sources):
    _check_names(ctx, unit, sources)
    if kind not in ("new", "legacy") or (kind == "legacy") != any(v is not None for v in sources.values()):
        raise RoutineError("invalid Routine first-use evidence")
    for item in sources.values():
        if item is not None and (not isinstance(item, dict) or set(item) != {"paths", "sha256"}
                or not isinstance(item["paths"], list) or not item["paths"]
                or not isinstance(item["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"])):
            raise RoutineError("exact Routine source paths and hashes required")


def attest_unit(ctx, unit, evidence):
    """Same main evidence envelope as migration.attest_unit, without copying credentials."""
    if (os.environ.get("CODEX_THREAD_ID") != ctx.thread_id or project.resolve_project_context() != ctx
            or not isinstance(evidence, dict) or set(evidence) != {"kind", "evidence_ref", "revision", "members"}):
        raise RoutineError("actual main and independent first-use evidence required")
    sources = evidence["members"]
    _check_sources(ctx, unit, evidence["kind"], sources)
    marker = dict(version=1, unit=unit, project_id=ctx.project_id, host_id=ctx.host_id,
                  device_id=ctx.device_id, thread_id=ctx.thread_id, kind=evidence["kind"],
                  evidence_ref=migration._text(evidence["evidence_ref"]), revision=migration._text(evidence["revision"]),
                  sources=sources, state="authorized", hashes={})
    with project.project_lock(ctx, unit + "/.unit"):
        if project.resolve_project_context() != ctx:
            raise RoutineError("Routine owner changed")
        if project._existing_info(project.project_artifact_path(ctx, migration._marker(unit))) is not None:
            if migration._read_marker(ctx, unit)[0] != marker:
                raise RoutineError("Routine unit already attested or transitioned")
            return
        if any(value is not None for value in migration._read_members(ctx, unit, dict.fromkeys(sources)).values()):
            raise RoutineError("unmarked Routine destination")
        if unit.endswith(".keychain"):
            _legacy(ctx, unit, sources, lambda account: macos_keychain.keychain(account, error=RoutineError))
        else:
            _legacy(ctx, unit, sources)
        migration._put_marker(ctx, unit, marker)


def _read(ctx, unit, *, keychain=None, retiring=False):
    _check_names(ctx, unit, primary_members(ctx) if unit == _root(ctx, "routine-primary") else {".": None})
    marker, snapshot = migration._read_marker(ctx, unit)
    _check_sources(ctx, unit, marker["kind"], marker["sources"])
    migration._text(marker["evidence_ref"])
    migration._text(marker["revision"])
    if marker.get("thread_id") != ctx.thread_id:
        raise RoutineError("Routine owner changed")
    if marker["state"] == "authorized":
        empty = dict.fromkeys(marker["sources"])
        if (marker["hashes"] or "target" in marker
                or migration._read_members(ctx, unit, empty) != empty):
            raise RoutineError("unexpected Routine destination")
        files = _legacy(ctx, unit, marker["sources"], keychain)
    else:
        if marker["state"] != "complete" and not (retiring and marker.get("target") == {".": None}):
            raise RoutineError("Routine transition interrupted")
        hashes = marker["hashes"]
        _check_names(ctx, unit, hashes)
        if not marker["sources"].keys() <= hashes.keys():
            raise RoutineError("incomplete Routine composition")
        files = migration._read_members(ctx, unit, hashes)
        if keychain is not None:
            account = Path(unit).stem
            if files["."] is not None and files["."] != account.encode("ascii"):
                raise RoutineError("Keychain reference mismatch")
            actual = keychain(account)
            if (actual is None) != (files["."] is None):
                raise RoutineError("Keychain reference or item missing")
            files["."] = actual
        if migration._hashes(files) != hashes:
            raise RoutineError("Routine revision or composition changed")
    if (project.read_project_artifact(ctx, migration._marker(unit)) != snapshot
            or project.resolve_project_context() != ctx):
        raise RoutineError("Routine state changed during read")
    return marker, files, snapshot


def _records(path):
    ctx = project.resolve_project_context()
    unit = _root(ctx, "routine-primary")
    if path != project.project_artifact_path(ctx, unit + "/" + path.name):
        raise RoutineError("primary evidence location changed")
    marker, files, snapshot = _read(ctx, unit)
    if path.name not in files:
        # The token is not known at pre-grant time. Only one verified proof can join this unit.
        _check_names(ctx, unit, {**files, path.name: None})
        if project._existing_info(path) is not None:
            raise RoutineError("unmarked primary proof")
        if marker["state"] == "authorized":
            _legacy(ctx, unit, {path.name: None})
        files[path.name] = None
    if any(v is not None and not 0 < len(v) <= 4096 for v in files.values()):
        raise RoutineError("invalid primary record size")
    return ctx, unit, marker, files, snapshot


def read_record(path, *, missing=False, error=RoutineError):
    try:
        raw = _records(path)[3][path.name]
        if raw is not None or missing:
            return raw
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise error("Routine evidence is inaccessible") from exc
    raise error("Routine evidence is missing")


def create_record(path, raw, *, error=RoutineError):
    try:
        ctx, unit, _, _, _ = _records(path)
        with project.project_lock(ctx, unit + "/.unit"):
            owner, current, marker, files, snapshot = _records(path)
            if (owner != ctx or current != unit or files[path.name] is not None
                    or path.name.endswith("-local.json") and any(v is not None for v in files.values())):
                raise RoutineError("primary registration already exists")
            expected_members = dict.fromkeys(files) if marker["state"] == "authorized" else files
            migration._commit(ctx, unit, marker, {**files, path.name: raw},
                              expected_members=expected_members, expected_marker=snapshot)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise error("Routine evidence cannot be created") from exc


def check_slot(slot):
    core = slot._core
    ctx = context(slot._identity)
    if slot._account != core._storage_account(slot._identity, slot._purpose, slot._operation,
                                              unassigned_recipient=True):
        raise RoutineError("protected credential account changed")
    if core.sys.platform == "win32" and slot._purpose != "source":
        identity = slot._identity
        if slot._purpose == "device-grant":
            stem = slot._account
        elif slot._purpose == "primary-pregrant":
            stem = "primary-" + identity.profile + "-pregrant"
        elif slot._purpose == "primary":
            stem = "primary-" + identity.token_id
        elif slot._purpose == "named-pregrant":
            stem = slot._operation + ".pregrant"
        elif (slot._purpose == "recipient" and identity.profile in ("author", "reader")
              and slot._path.name == f"{slot._operation}.{identity.profile}.dpapi"):
            stem = slot._operation + "." + identity.profile
        else:
            stem = slot._operation
        if slot._path != credential_path(ctx.thread_id, stem + ".dpapi", identity=identity):
            raise RoutineError("protected credential path changed")
    return ctx


def _address(slot):
    ctx = check_slot(slot)
    if sys.platform == "darwin":
        return ctx, _root(ctx, "credentials") + "/" + slot._account + ".keychain", slot._core._keychain
    return ctx, _root(ctx, "credentials") + "/" + slot._path.name, None


def _credential(ctx, unit, keychain, *, retiring=False):
    marker, files, _ = _read(ctx, unit, keychain=keychain, retiring=retiring)
    data = files["."]
    limit = 16384 if unit.endswith("-binding.dpapi") else 4096
    if data is not None and not 0 < len(data) <= limit:
        raise RoutineError("invalid Routine slot size")
    return marker, data


def read_slot(slot, *, for_binding=False):
    try:
        ctx, unit, keychain = _address(slot)
        temporary = slot._purpose in ("primary-pregrant", "named-pregrant")
        marker, data = _credential(ctx, unit, keychain, retiring=temporary)
        if (for_binding and temporary and keychain is None and marker["state"] == "authorized"
                and marker["kind"] == "legacy"):
            raise RoutineError("read-only legacy pre-grant cannot be retired")
        return data
    except RoutineError:
        raise
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise RoutineError("protected Routine slot is unavailable or changed") from exc


def check_pregrant(slot):
    if sys.platform == "win32":
        read_slot(slot, for_binding=True)


def retire_pregrant(slot, expected):
    protected = read_slot(slot, for_binding=True)
    if not protected or not secrets.compare_digest(slot.read(), expected):
        raise RoutineError("pre-grant credential mismatch")
    publish_slot(slot, None, retire=protected)


def check_recipient_absent(actor, operation, core):
    path = core._recipient_path(actor, operation)
    if sys.platform.startswith("linux"):
        if core.linux_credentials.exists(path):
            raise RoutineError("recipient already exists")
        return
    try:
        ctx = context(actor=actor)
        unit = _root(ctx, "credentials") + "/" + path.name
        marker, data = _credential(ctx, unit, None)
        if data is not None or marker["state"] != "authorized":
            raise RoutineError("recipient already exists")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise RoutineError("recipient is unavailable or already exists") from exc


def binding_bytes(identity, path):
    try:
        ctx = context(identity)
        name = "legacy-" + identity.profile + "-binding.dpapi"
        if path != credential_path(ctx.thread_id, name, identity=identity):
            raise RoutineError("legacy binding owner changed")
        return _credential(ctx, _root(ctx, "credentials") + "/" + name, None)[1]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise RoutineError("legacy binding is unavailable or changed") from exc


def _change(ctx, unit, keychain, value, write, *, retire=None):
    """Mark the exact intent before changing an OS item. Never recreate a lost item."""
    with project.project_lock(ctx, unit + "/.unit"):
        marker, previous = _credential(ctx, unit, keychain, retiring=retire is not None)
        if retire is None:
            if (not isinstance(value, bytes) or not value or marker["state"] != "authorized"
                    or marker["kind"] != "new" or previous is not None):
                raise RoutineError("protected slot already exists or was retired")
        elif (previous != retire or previous is None
              or keychain is None and marker["state"] == "authorized"):
            raise RoutineError("pre-grant cannot be retired")
        target = migration._hashes({".": value})
        started = dict(marker, state="started", target=target)
        migration._put_marker(ctx, unit, started)
        path = project.project_artifact_path(ctx, unit, create_parent=retire is None)
        if keychain is not None:
            account = Path(unit).stem
            if retire is None:
                with path.open("xb") as stream:
                    stream.write(account.encode("ascii"))
                    stream.flush()
                    os.fsync(stream.fileno())
                keychain(account, value=value)
            else:
                keychain(account, delete_matching=retire)
                if keychain(account) is not None:
                    raise RoutineError("pre-grant Keychain cleanup failed")
                if marker["state"] != "authorized":
                    if project.read_project_artifact(ctx, unit) != account.encode("ascii"):
                        raise RoutineError("pre-grant Keychain reference changed")
                    path.unlink()
            if keychain(account) != value:
                raise RoutineError("Keychain item readback failed")
            expected = account.encode("ascii") if value is not None else None
        else:
            if retire is not None:
                path.unlink()
            else:
                write(path, value)
            expected = value
        if (migration._read_members(ctx, unit, {".": expected})["."] != expected
                or project.resolve_project_context() != ctx
                or migration._read_marker(ctx, unit)[0] != started):
            raise RoutineError("protected slot transition could not be verified")
        started.pop("target")
        migration._put_marker(ctx, unit, dict(started, state="complete", hashes=target))


def publish_slot(slot, value, *, retire=None):
    try:
        ctx, unit, keychain = _address(slot)
        def write(path, data):
            if slot._path != path:
                raise RoutineError("protected credential path changed")
            slot._core.grant_storage._publish_windows_device_key(slot, data)
        _change(ctx, unit, keychain, value, write, retire=retire)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise RoutineError("protected slot cannot be changed; reconcile exact binding") from exc


def publish_binding(identity, publisher, encoded):
    try:
        ctx = context(identity)
        if binding_bytes(identity, publisher._path) is not None:
            raise RoutineError("legacy binding already exists")
        def write(path, data):
            if path != publisher._path:
                raise RoutineError("legacy binding path changed")
            publisher._core.grant_storage._publish_windows_device_key(publisher, data)
        _change(ctx, _root(ctx, "credentials") + "/" + publisher._path.name, None, encoded, write)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise RoutineError("legacy binding cannot be created") from exc


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--stdin", action="store_true", required=True)
    parser.parse_args()
    request = json.load(sys.stdin, object_pairs_hook=migration._pairs)
    if not isinstance(request, dict) or set(request) != {"unit", "evidence"}:
        raise RoutineError("expected unit and evidence")
    attest_unit(project.resolve_project_context(), request["unit"], request["evidence"])
    print(json.dumps({"status": "attested"}))
