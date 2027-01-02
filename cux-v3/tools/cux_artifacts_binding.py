"""Project bindings issued by the main after native readback.

Native responses passed to ``bind`` are projections checked by the main; this
module checks their consistency, not their provenance. A hook can only read an
existing binding, and cannot issue or change one.
"""

import argparse
import json
import os
from pathlib import Path
import sys

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)

import cux_artifacts_binding_core as binding_core
from cux_artifacts_binding_core import (
    BindingError, ProjectContext, _context, _encode, _id, _machine_id, _owner_entry,
    _path, _registration_operator, _relative, _roots, _same_path, _seal, _session,
    _session_header, _session_source, _session_values, _text, _unique_pairs, _verify,
)


def _project():
    import cux_artifacts_project
    return cux_artifacts_project


def _read(ctx):
    return binding_core._read(ctx, _project().read_project_artifact)


def resolve_project_context(*, session_id=None, transcript_path=None, runtime_id=None):
    """Resolve the unique verified host/thread binding among confirmed runtime_roots, or fail closed."""
    return binding_core.resolve_project_context(
        _project().read_project_artifact, session_id=session_id,
        transcript_path=transcript_path, runtime_id=runtime_id,
    )


def _zone_main_session(session_id, transcript_path=None):
    payload, line = _session_header(session_id, transcript_path)
    if payload.get("session_id") is None or _id(payload["session_id"]) != session_id:
        raise BindingError("main session metadata is incomplete")
    source = _session_source(payload, strict=True)
    if (payload.get("thread_source") == "subagent"
            or isinstance(source, dict) and "subagent" in source
            or payload.get("agent_role") not in (None, "")):
        raise BindingError("main session required")
    return _session_values(session_id, payload, line)


def _zone_worker_session(agent_id, session_id, transcript_path=None):
    payload, line = _session_header(agent_id, transcript_path)
    if payload.get("session_id") is None or _id(payload["session_id"]) != session_id:
        raise BindingError("worker parent session mismatch")
    source = _session_source(payload, strict=True)
    subagent = source.get("subagent") if isinstance(source, dict) else None
    spawned = subagent.get("thread_spawn") if isinstance(subagent, dict) else None
    role = payload.get("agent_role")
    if (payload.get("thread_source") != "subagent" or not isinstance(spawned, dict)
            or _id(spawned.get("parent_thread_id")) != session_id
            or type(spawned.get("depth")) is not int or spawned["depth"] != 1
            or not isinstance(role, str) or not role.strip() or spawned.get("agent_role") != role):
        raise BindingError("worker session metadata is incomplete or inconsistent")
    return _session_values(agent_id, payload, line)


def resolve_zone_project_context(event):
    """Resolve a zone read from this runtime's main session or direct worker."""
    if not isinstance(event, dict):
        raise BindingError("zone event required")
    session_id = _id(event.get("session_id"))
    raw_agent_id = event.get("agent_id")
    agent_id = None if raw_agent_id is None else _id(raw_agent_id)
    actual_raw = os.environ.get("CODEX_THREAD_ID")
    if actual_raw is None:
        raise BindingError("actual runtime session required")
    actual_id = _id(actual_raw)
    transcript_path = event.get("transcript_path")
    parent_transcript = None
    worker_transcript = None
    if transcript_path is not None:
        if not isinstance(transcript_path, str) or not Path(transcript_path).is_absolute():
            raise BindingError("absolute transcript path required")
        name = Path(transcript_path).name.lower()
        if agent_id is None:
            if not name.endswith("-" + session_id + ".jsonl"):
                raise BindingError("main transcript does not match the event")
            parent_transcript = transcript_path
        elif name.endswith("-" + agent_id + ".jsonl"):
            worker_transcript = transcript_path
        elif name.endswith("-" + session_id + ".jsonl"):
            parent_transcript = transcript_path
        else:
            raise BindingError("worker transcript does not match either runtime identity")

    if agent_id is None:
        if actual_id != session_id:
            raise BindingError("main runtime session mismatch")
        session = _zone_main_session(session_id, parent_transcript)
    else:
        if actual_id != agent_id:
            raise BindingError("worker runtime session mismatch")
        session = _zone_main_session(session_id, parent_transcript)
        worker = _zone_worker_session(agent_id, session_id, worker_transcript)
        if (not _same_path(worker["cwd"], session["cwd"])
                or worker["runtime_roots"] != session["runtime_roots"]):
            raise BindingError("worker project roots differ from its main session")

    host_id = _machine_id()
    match = binding_core._find_binding(_project().read_project_artifact, session, host_id)
    if match is None:
        raise BindingError("binding unavailable")
    return match[0], session


def _verify_zone_task_owner(ctx, session, relative):
    try:
        parts = _project()._relative_parts(relative)
        if len(parts) != 2 or parts[0] != "tasks":
            raise BindingError("exact task owner required")
        body = _read(ctx)
        if _verify(body, session, _machine_id()) != ctx:
            raise BindingError("project binding changed")
        entry = body["owners"].get(relative)
        if entry is None:
            raise BindingError("task owner is absent")
        key, owner = _owner_entry(entry, ctx.host_id)
        if key != relative or owner["host_id"] != ctx.host_id:
            raise BindingError("task owner differs from the current host")
        return owner["host_id"]
    except BindingError:
        raise
    except (OSError, ValueError, TypeError) as exc:
        raise BindingError("task owner is unavailable or invalid") from exc


def bind(request):
    """Issue a binding from native projections that the actual main has checked."""
    if not os.environ.get("CODEX_THREAD_ID"):
        raise BindingError("actual main runtime ID required")
    session = _session()
    host_id = _machine_id()
    if not isinstance(request, dict) or set(request) != {"thread", "project", "membership", "native_ref", "connection", "device_id", "device_ref", "owners", "registration_operator"}:
        raise BindingError("invalid binding request")
    thread, project, membership = request["thread"], request["project"], request["membership"]
    if not all(isinstance(item, dict) for item in (thread, project, membership)):
        raise BindingError("native projections required")
    project_id = binding_core._project_id(project.get("projectId"))
    native_host = _text(project.get("hostId"))
    root = _path(project.get("path"))
    roots = _roots(project.get("rootPaths"))
    runtime_roots = set(map(os.path.normcase, session["runtime_roots"]))
    if (thread.get("id") != session["thread_id"] or thread.get("hostId") != native_host
            or membership.get("id") != session["thread_id"] or membership.get("hostId") != native_host
            or membership.get("projectId") != project_id or project.get("catalog_complete") is not True
            or membership.get("history_complete") is not True
            or ("projectId" in thread and thread["projectId"] != project_id)
            or not _same_path(_path(thread.get("cwd")), session["cwd"])
            or not _same_path(_path(membership.get("cwd")), session["cwd"])
            or not any(_same_path(root, item) for item in roots)
            or not any(_same_path(session["cwd"], item) for item in roots)
            or os.path.normcase(root) not in runtime_roots
            or os.path.normcase(session["cwd"]) not in runtime_roots
            or not set(map(os.path.normcase, roots)).issubset(runtime_roots)):
        raise BindingError("native identity, roots or membership mismatch")
    connection = request["connection"]
    if connection not in ("connected", "not_connected"):
        raise BindingError("project connection required")
    device_id, device_ref = request["device_id"], request["device_ref"]
    if connection == "connected":
        device_id, device_ref = _text(device_id), _text(device_ref)
    elif device_id is not None or device_ref is not None:
        raise BindingError("unexpected device assignment")
    owners = {}
    if not isinstance(request["owners"], list):
        raise BindingError("owners must be a list")
    for owner in request["owners"]:
        key, value = _owner_entry(owner, host_id)
        if key in owners:
            raise BindingError("duplicate owner")
        owners[key] = value
    body = {"version": 1, **session, "host_id": host_id, "native_host_id": native_host,
            "project_id": project_id, "project_root": root, "project_roots": roots,
            "native_ref": _text(request["native_ref"]), "connection": connection,
            "device_id": device_id, "device_ref": device_ref, "owners": owners,
            "registration_operator": _registration_operator(request["registration_operator"])}
    ctx = _context(body)
    rel = _relative(host_id, session["thread_id"])
    project_module = _project()
    def check_existing():
        match = binding_core._find_binding(project_module.read_project_artifact, session, host_id)
        if match is None:
            return False
        existing_ctx, existing = match
        existing_roots = existing_ctx.project_roots
        if (not any(_same_path(root, item) for item in existing_roots)
                or not any(_same_path(session["cwd"], item) for item in existing_roots)
                or any(not any(_same_path(item, existing_root) for existing_root in existing_roots)
                       for item in roots)):
            raise BindingError("existing binding roots conflict")
        old_identity = {key: value for key, value in existing.items() if key != "owners"}
        new_identity = {key: value for key, value in body.items() if key != "owners"}
        if old_identity != new_identity or any(existing.get("owners", {}).get(key) != value
                                               for key, value in owners.items()):
            raise BindingError("existing binding conflict")
        return True

    check_existing()
    try:
        with project_module.project_lock(ctx, rel, repair_git_ignore=True):
            if check_existing():
                return ctx
            project_module.atomic_write_project_artifact(ctx, rel, _encode(_seal(body)))
            if _read(ctx) != body:
                raise BindingError("binding readback mismatch")
    except project_module.ProjectArtifactPathError as exc:
        raise BindingError("binding path or Git policy is invalid") from exc
    return ctx


def assign_owner(owner):
    """Add, never replace, a main-confirmed shared-object owner."""
    if not os.environ.get("CODEX_THREAD_ID"):
        raise BindingError("actual main runtime ID required")
    ctx = resolve_project_context()
    key, entry = _owner_entry(owner, ctx.host_id)
    rel = _relative(ctx.host_id, ctx.thread_id)
    with _project().project_lock(ctx, rel):
        body = _read(ctx)
        _verify(body, _session(), _machine_id())
        existing = body["owners"].get(key)
        if existing is not None and existing != entry:
            raise BindingError("shared owner conflict")
        if existing is None:
            body["owners"][key] = entry
            _project().atomic_write_project_artifact(ctx, rel, _encode(_seal(body)))
            if _read(ctx) != body:
                raise BindingError("owner readback mismatch")


def shared_owner_for(ctx, relative):
    return binding_core.shared_owner_for(ctx, relative, _project().read_project_artifact)


def registration_operator_for(ctx):
    """Return the main-confirmed operator pair, or refuse the operation."""
    try:
        body = _read(ctx)
        checked = _verify(body, _session(session_id=ctx.thread_id), _machine_id())
        if checked != ctx:
            raise BindingError("project context changed")
        operator = _registration_operator(body.get("registration_operator"))
        if operator is None:
            raise BindingError("registration operator unavailable")
        return operator["project_id"], operator["direction_id"]
    except (OSError, ValueError, TypeError) as exc:
        raise BindingError("registration operator unavailable or unverified") from exc


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--stdin", action="store_true", required=True)
    parser.parse_args()
    request = json.load(sys.stdin, object_pairs_hook=_unique_pairs)
    if not isinstance(request, dict) or set(request) != {"action", "input"}:
        raise BindingError("expected action and input")
    if request["action"] == "bind":
        ctx = bind(request["input"])
        print(json.dumps({"status": "ok", "host_id": ctx.host_id}))
    elif request["action"] == "assign_owner":
        assign_owner(request["input"])
        print(json.dumps({"status": "ok"}))
    else:
        raise BindingError("unknown action")


if __name__ == "__main__":
    main()
