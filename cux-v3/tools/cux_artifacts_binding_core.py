"""Read and validate an existing binding using the caller's project artifact reader."""

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import uuid


class BindingError(ValueError):
    pass


@dataclass(frozen=True)
class ProjectContext:
    project_root: Path
    project_id: str
    thread_id: str
    host_id: str
    device_id: str | None
    project_roots: tuple[str, ...] = ()


def _id(value):
    try:
        text = str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise BindingError("invalid identifier") from exc
    if not isinstance(value, str) or value.lower() != text:
        raise BindingError("identifier must be canonical")
    return text


def _project_id(value):
    if isinstance(value, str) and re.fullmatch(r"local-[0-9a-f]{32}", value):
        return value
    return _id(value)


def _text(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 1024 or any(c in value for c in "\r\n\x00"):
        raise BindingError("invalid evidence")
    return value


def _path(value):
    if not isinstance(value, str) or not Path(value).is_absolute():
        raise BindingError("absolute path required")
    try:
        lexical = Path(os.path.abspath(value))
        for component in (*reversed(lexical.parents), lexical):
            info = component.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                raise BindingError("path contains a symlink or reparse point")
        path = lexical.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise BindingError("path unavailable") from exc
    if not path.is_dir() or os.path.normcase(os.path.abspath(value)) != os.path.normcase(str(path)):
        raise BindingError("directory required")
    return str(path)


def _roots(value):
    if not isinstance(value, list) or not value:
        raise BindingError("complete roots required")
    roots = [_path(item) for item in value]
    keys = [os.path.normcase(item) for item in roots]
    if len(set(keys)) != len(keys):
        raise BindingError("duplicate roots")
    return sorted(roots, key=os.path.normcase)


def _same_path(a, b):
    return isinstance(a, str) and isinstance(b, str) and os.path.normcase(a) == os.path.normcase(b)


def _machine_id():
    """Read an existing OS instance identifier; never create or emit it."""
    try:
        if sys.platform == "win32":
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0,
                                winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                raw, kind = winreg.QueryValueEx(key, "MachineGuid")
            if kind != winreg.REG_SZ:
                raise ValueError("unexpected machine identifier type")
            raw = str(uuid.UUID(raw))
        elif sys.platform == "darwin":
            result = subprocess.run(["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
                                    capture_output=True, check=True, timeout=5, text=True)
            matches = re.findall(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', result.stdout)
            if len(matches) != 1:
                raise ValueError("machine identifier unavailable")
            raw = str(uuid.UUID(matches[0]))
        elif sys.platform.startswith("linux"):
            raw = Path("/etc/machine-id").read_text(encoding="ascii").strip().lower()
            if not re.fullmatch(r"[0-9a-f]{32}", raw):
                raise ValueError("machine identifier unavailable")
        else:
            raise ValueError("unsupported platform")
        if int(raw.replace("-", ""), 16) == 0:
            raise ValueError("empty machine identifier")
    except (OSError, TypeError, ValueError, UnicodeError, subprocess.SubprocessError) as exc:
        raise BindingError("stable machine identity unavailable") from exc
    return "host-" + hashlib.sha256((platform.system() + ":" + raw).encode("ascii")).hexdigest()


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise BindingError("duplicate JSON key")
        result[key] = value
    return result


def _session_header(session_id, transcript_path=None):
    sid = _id(session_id)
    home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex").expanduser()
    try:
        root = (home.resolve(strict=True) / "sessions").resolve(strict=True)
        root.relative_to(home.resolve(strict=True))
        if transcript_path is None:
            candidates = list(root.rglob("*-" + sid + ".jsonl"))
            if len(candidates) != 1:
                raise ValueError("session is ambiguous")
            candidate = candidates[0]
        else:
            candidate = Path(transcript_path)
            if not candidate.is_absolute():
                raise ValueError("absolute transcript path required")
        path = candidate.resolve(strict=True)
        path.relative_to(root)
        for component in (candidate, *candidate.parents):
            if component == root.parent:
                break
            info = component.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                raise ValueError("unsafe transcript component")
        if not path.is_file() or not path.name.lower().endswith("-" + sid + ".jsonl"):
            raise ValueError("invalid transcript")
        with path.open("rb") as stream:
            line = stream.readline(1024 * 1024 + 1)
        if len(line) > 1024 * 1024:
            raise ValueError("oversized metadata")
        header = json.loads(line.decode("utf-8"), object_pairs_hook=_unique_pairs)
        payload = header["payload"]
        if (header["type"] != "session_meta" or not isinstance(payload, dict)
                or _id(payload["id"]) != sid):
            raise ValueError("session mismatch")
        return payload, line
    except (OSError, ValueError, KeyError, TypeError, UnicodeError, RuntimeError) as exc:
        raise BindingError("trusted session metadata unavailable") from exc


def _session_source(payload, *, strict=False):
    source = payload.get("source")
    if isinstance(source, str):
        try:
            source = json.loads(source, object_pairs_hook=_unique_pairs)
        except (json.JSONDecodeError, BindingError) as exc:
            if strict:
                raise ValueError("invalid session source") from exc
            source = None
    return source


def _session_values(sid, payload, line):
    return {"thread_id": sid, "cwd": _path(payload["cwd"]),
            "runtime_roots": _roots(payload["runtime_workspace_roots"]),
            "session_sha256": hashlib.sha256(line).hexdigest()}


def _session(session_id=None, transcript_path=None, runtime_id=None):
    env_id = os.environ.get("CODEX_THREAD_ID")
    if env_id is not None and runtime_id is not None and _id(env_id) != _id(runtime_id):
        raise BindingError("runtime session mismatch")
    actual = runtime_id if runtime_id is not None else env_id
    sid = _id(session_id or actual)
    if actual is not None and _id(actual) != sid:
        raise BindingError("runtime session mismatch")
    try:
        payload, line = _session_header(sid, transcript_path)
        if payload.get("session_id") is not None and _id(payload["session_id"]) != sid:
            raise ValueError("session mismatch")
        source = _session_source(payload)
        if payload.get("thread_source") == "subagent" or isinstance(source, dict) and "subagent" in source:
            raise ValueError("main session required")
        return _session_values(sid, payload, line)
    except (OSError, ValueError, KeyError, TypeError, UnicodeError, RuntimeError, BindingError) as exc:
        raise BindingError("trusted session metadata unavailable") from exc


def _relative(host_id, thread_id):
    return f"project-bindings/{host_id}/{thread_id}.json"


def _encode(record):
    return (json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


def _seal(body):
    return {"body": body, "sha256": hashlib.sha256(_encode(body)).hexdigest()}


def _read(ctx, read_artifact):
    try:
        raw = read_artifact(ctx, _relative(ctx.host_id, ctx.thread_id))
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs)
        if set(obj) != {"body", "sha256"} or _seal(obj["body"]) != obj:
            raise ValueError("binding integrity")
        return obj["body"]
    except FileNotFoundError:
        raise
    except (OSError, ValueError, KeyError, TypeError, UnicodeError) as exc:
        raise BindingError("binding unavailable or invalid") from exc


def _context(body):
    return ProjectContext(project_root=Path(body["project_root"]), project_id=body["project_id"],
                          thread_id=body["thread_id"], host_id=body["host_id"], device_id=body["device_id"],
                          project_roots=tuple(body["project_roots"]))


def _verify(body, session, host_id):
    fields = {"version", "thread_id", "cwd", "runtime_roots", "session_sha256", "host_id", "native_host_id",
              "project_id", "project_root", "project_roots", "native_ref", "connection", "device_id",
              "device_ref", "owners", "registration_operator"}
    if not isinstance(body, dict) or set(body) != fields:
        raise BindingError("invalid binding structure")
    if (body.get("version") != 1 or body.get("thread_id") != session["thread_id"]
            or body.get("host_id") != host_id or body.get("session_sha256") != session["session_sha256"]
            or body.get("runtime_roots") != session["runtime_roots"]
            or not _same_path(body.get("cwd", ""), session["cwd"])):
        raise BindingError("binding does not match the current session or machine")
    raw_project_roots = body.get("project_roots")
    project_root_value = body.get("project_root")
    runtime_roots = set(map(os.path.normcase, session["runtime_roots"]))
    if (not isinstance(raw_project_roots, list) or not raw_project_roots
            or not all(isinstance(item, str) for item in raw_project_roots)
            or not isinstance(project_root_value, str)):
        raise BindingError("binding project roots changed")
    raw_project_root_keys = list(map(os.path.normcase, raw_project_roots))
    project_root_key = os.path.normcase(project_root_value)
    if (len(set(raw_project_root_keys)) != len(raw_project_root_keys)
            or not set(raw_project_root_keys).issubset(runtime_roots)
            or project_root_key not in raw_project_root_keys
            or os.path.normcase(session["cwd"]) not in raw_project_root_keys):
        raise BindingError("binding project roots changed")
    project_roots_value = _roots(raw_project_roots)
    if project_roots_value != raw_project_roots:
        raise BindingError("binding project roots changed")
    _project_id(body.get("project_id"))
    _text(body.get("native_host_id"))
    _text(body.get("native_ref"))
    if not isinstance(body.get("owners"), dict):
        raise BindingError("invalid owners")
    for key, entry in body["owners"].items():
        actual_key, _ = _owner_entry(entry, host_id)
        if key != actual_key:
            raise BindingError("invalid owner scope")
    if body["connection"] == "connected":
        _text(body["device_id"])
        _text(body["device_ref"])
    elif body["connection"] != "not_connected" or body["device_id"] is not None or body["device_ref"] is not None:
        raise BindingError("invalid device assignment")
    _registration_operator(body["registration_operator"])
    return _context(body)


def _find_binding(read_artifact, session, host_id):
    """Find one exact host/thread binding among roots confirmed by this session."""
    matches = []
    for root in session["runtime_roots"]:
        candidate = ProjectContext(project_root=Path(root), project_id="unresolved",
                                   thread_id=session["thread_id"], host_id=host_id, device_id=None)
        try:
            body = _read(candidate, read_artifact)
        except FileNotFoundError:
            continue
        ctx = _verify(body, session, host_id)
        if not _same_path(str(ctx.project_root), root):
            raise BindingError("binding is stored outside its confirmed project root")
        matches.append((ctx, body))
    if len(matches) > 1:
        raise BindingError("project binding is ambiguous")
    return matches[0] if matches else None


def resolve_project_context(read_artifact, *, session_id=None, transcript_path=None, runtime_id=None):
    """Resolve one exact host/thread binding from this session's confirmed roots."""
    session = _session(session_id, transcript_path, runtime_id)
    host_id = _machine_id()
    match = _find_binding(read_artifact, session, host_id)
    if match is None:
        raise BindingError("binding unavailable")
    return match[0]


def _owner_entry(value, host_id):
    if not isinstance(value, dict) or set(value) != {"object", "host_id", "exclusive", "basis", "evidence_ref"}:
        raise BindingError("complete owner evidence required")
    key = value["object"]
    if not isinstance(key, str) or not re.fullmatch(r"(?:tasks|handoffs)/[A-Za-z0-9][A-Za-z0-9._-]{0,127}", key) or key.endswith("."):
        raise BindingError("invalid shared object")
    if value["host_id"] != host_id or value["exclusive"] is not True:
        raise BindingError("exclusive local owner must be confirmed by main")
    _text(value["basis"])
    _text(value["evidence_ref"])
    return key, dict(value)


def _registration_operator(value):
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != {"project_id", "direction_id", "basis", "evidence_ref"}:
        raise BindingError("registration operator evidence required")
    if any(not isinstance(value[k], str) or not re.fullmatch(r"[0-9a-f]{32}", value[k])
           for k in ("project_id", "direction_id")):
        raise BindingError("invalid registration operator identity")
    _text(value["basis"])
    _text(value["evidence_ref"])
    return dict(value)


def shared_owner_for(ctx, relative, read_artifact):
    parts = relative.split("/") if isinstance(relative, str) else []
    if len(parts) < 2 or parts[0] not in ("tasks", "handoffs"):
        return None
    try:
        session = _session(session_id=ctx.thread_id)
        body = _read(ctx, read_artifact)
        checked = _verify(body, session, _machine_id())
        if checked != ctx:
            return None
        entry = body["owners"].get("/".join(parts[:2]))
        if entry is None:
            return None
        _, owner = _owner_entry(entry, ctx.host_id)
        return owner["host_id"]
    except (BindingError, OSError, ValueError, TypeError):
        return None
