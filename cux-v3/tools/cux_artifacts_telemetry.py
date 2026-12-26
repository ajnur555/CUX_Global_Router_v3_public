"""Fail-open CUX invocation telemetry and read-only aggregate report."""
import argparse
from collections import Counter
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone
from functools import wraps
import json
import os
from pathlib import Path
import re
import sys

_active = ContextVar("cux_telemetry", default=None)
_tools = {"cux_zones", "cux_stream_guard", "cux_handoff", "cux_prompt_hook", "cux_packet"}
_stages = {"plan", "pre-install", "release", "wip", "tangle-report", "status", "hook",
           "prepare", "refresh_checkpoint", "pending_creation", "record_created", "reconcile_creation",
           "release_ownership", "accept_ownership", "bootstrap_status", "created_wait_release",
           "prepared_no_create", "creation_pending", "creation_unknown", "ownership_released",
           "successor_accepted", "required", "clear", "pending", "validate", "consume-read"}
_stages.update({"retry_ready", "record_created_ready", "record_no_creation_ready", "creation_error",
                "source_archived", "source_navigated", "existing_successor_awaiting_confirmation",
                "mark_creation_unknown", "record_creation_error", "record_no_creation", "record_archived",
                "record_navigated", "bind_existing_successor", "confirm_existing_successor", "status"})
_codes = {"CLEAN_LOC_WARN", "CLEAN_LOC", "ZONE_BOUNDARY", "LEGACY_RATCHET", "CB-1", "CB-2", "CB-3", "CB-4",
          "ZONES_FILE_PROTECTED", "UNMAPPED_PATH", "AMBIGUOUS_ZONE", "CLEAN_ZONE_ISOLATION", "TANGLE", "INPUT"}


def event_path():
    if os.name == "nt":
        root = Path(os.environ["LOCALAPPDATA"]) / "CUX"
    elif sys.platform == "darwin":
        root = Path.home() / "Library" / "Application Support" / "CUX"
    else:
        candidate = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
        root = (candidate if candidate.is_absolute() else Path.home() / ".local" / "share") / "cux"
    return root / "telemetry" / "events.jsonl"


def emit(event):
    try:
        path = event_path()
        if not path.is_absolute() or any(p.is_symlink() for p in (path, *path.parents)):
            return
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name != "nt":
            path.parent.chmod(0o700)
        fd = os.open(path, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
        try:
            if os.name != "nt":
                os.fchmod(fd, 0o600)
            os.write(fd, (json.dumps(event, separators=(",", ":")) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
    except Exception:
        pass


def _observe(stage=None, result=None):
    state = _active.get()
    if state is None:
        return
    if stage in _stages:
        state["stage"] = stage
    if isinstance(result, tuple) and len(result) == 2:
        scope, issues = result
        warn = isinstance(scope, dict) and scope.get("mode") == "warn"
        result = {"warnings": [i for i in issues if warn or i.get("code") == "CLEAN_LOC_WARN"],
                  "errors": [i for i in issues if not warn and i.get("code") != "CLEAN_LOC_WARN"],
                  "ok": warn or not any(i.get("code") != "CLEAN_LOC_WARN" for i in issues)}
    if isinstance(result, dict):
        if result.get("status") in ("clear", "pending", "required"):
            state["rotation_status"] = result["status"]
            state["stage"] = result["status"]
        if result.get("stage") in _stages:
            state["stage"] = result["stage"]
        for field in ("warnings", "errors"):
            for entry in result.get(field, []) if isinstance(result.get(field), list) else []:
                if isinstance(entry, dict) and entry.get("code") in _codes:
                    state[field].add(entry["code"])
        if isinstance(result.get("ok"), bool):
            state["status"] = "ok" if result["ok"] else "blocked"


def observe(stage=None, result=None):
    try:
        _observe(stage, result)
    except Exception:
        pass


def wrap(tool, function, stage_index=None):
    @wraps(function)
    def wrapped(*args, **kwargs):
        parent = _active.get()
        state = parent or {"tool": tool, "stage": "invoke", "status": "ok", "warnings": set(), "errors": set()}
        context_marker = _active.set(state) if parent is None else None
        if parent is None and tool == "cux_stream_guard" and "--tangle-report" in sys.argv:
            observe(stage="tangle-report")
        if stage_index is not None and len(args) > stage_index:
            observe(stage=args[stage_index])
        try:
            result = function(*args, **kwargs)
            observe(result=result)
            if parent is None and type(result) is int and result != 0:
                state["status"] = "blocked"
            return result
        except BaseException:
            state["status"] = "blocked"
            raise
        finally:
            if parent is None:
                event = {"utc": datetime.now(timezone.utc).isoformat(), "tool": state["tool"],
                         "stage": state["stage"], "status": state["status"],
                         "warnings": sorted(state["warnings"]), "errors": sorted(state["errors"])}
                if state.get("rotation_status"):
                    event["rotation_status"] = state["rotation_status"]
                try:
                    emit(event)
                except Exception:
                    pass
                finally:
                    _active.reset(context_marker)
    return wrapped


def capture(tool, stage_index=None):
    return lambda function: wrap(tool, function, stage_index)


def handoff_main(argv, read_request, handle, handoff_error):
    parser = argparse.ArgumentParser(description="Durable local CUX handoff lifecycle")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--request-file")
    source.add_argument("--stdin", action="store_true")
    args = parser.parse_args(argv)
    try:
        request = read_request(args)
        observe(stage=request.get("action") if isinstance(request, dict) else None)
        result = handle(request)
        sys.stdout.write(json.dumps(result, ensure_ascii=False, sort_keys=True) + "\n")
        return 0
    except (handoff_error, OSError) as exc:
        sys.stderr.write(f"handoff blocked: {exc}\n")
        return 2


def session_metadata():
    sid = os.environ.get("CODEX_THREAD_ID", "")
    if not re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", sid):
        return {"status": "unavailable"}
    home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    root = home / "sessions"
    try:
        if not root.is_absolute() or any(p.is_symlink() for p in (root, *root.parents)):
            return {"status": "unavailable"}
        candidates = [p for p in root.rglob("*.jsonl") if p.name.lower().endswith(sid.lower() + ".jsonl")]
        if len(candidates) != 1:
            return {"status": "unavailable"}
        path = candidates[0]
        if any(p.is_symlink() for p in (path, *path.parents)) or not path.is_file():
            return {"status": "unavailable"}
        steps = calls = 0
        latest = previous = None
        incomplete = False
        with path.open("rb") as source:
            first = source.readline(1048577)
            if len(first) > 1048576:
                return {"status": "unavailable"}
            meta = json.loads(first)
            payload = meta.get("payload", {})
            if meta.get("type") != "session_meta" or not isinstance(payload, dict) or str(payload.get("id", "")).lower() != sid.lower():
                return {"status": "unavailable"}
            while True:
                line = source.readline(1048577)
                if not line:
                    break
                if len(line) > 1048576:
                    incomplete = True
                    while line and not line.endswith(b"\n"):
                        line = source.readline(1048577)
                    continue
                try:
                    row = json.loads(line)
                    body = row.get("payload", {})
                    if not isinstance(body, dict):
                        continue
                    if row.get("type") == "response_item" and body.get("type") == "function_call" and body.get("name") == "spawn_agent":
                        calls += 1
                    if body.get("type") == "token_count":
                        info = body.get("info") or {}
                        total = info.get("total_token_usage") or {}
                        last = info.get("last_token_usage") or {}
                        signature = tuple(total.get(k) for k in ("input_tokens", "cached_input_tokens", "output_tokens", "reasoning_output_tokens", "total_tokens"))
                        if all(type(v) is int and v >= 0 for v in signature) and signature != previous:
                            steps += 1
                            previous = signature
                        if type(last.get("input_tokens")) is int:
                            latest = last["input_tokens"]
                except (ValueError, TypeError, AttributeError):
                    incomplete = True
        return {"status": "partial" if incomplete else "complete", "modelsteps": steps,
                "latest_input_tokens": latest, "total_tokens": previous[-1] if previous else None,
                "subagent_calls": calls}
    except (OSError, ValueError, TypeError, AttributeError):
        return {"status": "unavailable"}


def xray(hours=24):
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    tools, stages, statuses, codes, rotations = Counter(), Counter(), Counter(), Counter(), Counter()
    try:
        with event_path().open(encoding="utf-8") as source:
            for line in source:
                try:
                    event = json.loads(line)
                    when = datetime.fromisoformat(event["utc"].replace("Z", "+00:00"))
                    if when.tzinfo is None or when < cutoff or event.get("tool") not in _tools:
                        continue
                    tools[event["tool"]] += 1
                    if event.get("stage") in _stages:
                        stages[event["stage"]] += 1
                    if event.get("status") in ("ok", "blocked"):
                        statuses[event["status"]] += 1
                    if event.get("rotation_status") in ("clear", "pending", "required"):
                        rotations[event["rotation_status"]] += 1
                    codes.update(code for code in event.get("warnings", []) + event.get("errors", []) if code in _codes)
                except (ValueError, KeyError, TypeError, AttributeError):
                    continue
    except OSError:
        pass
    return {"hours": hours, "tools": dict(tools), "stages": dict(stages), "statuses": dict(statuses),
            "gates": dict(codes), "rotations": dict(rotations),
            "thresholds": {"warning": 800, "blocking": 1000}, "session": session_metadata()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xray", action="store_true", required=True)
    parser.add_argument("--hours", type=float, default=24)
    args = parser.parse_args(argv)
    if not 0 < args.hours <= 24 * 365:
        parser.error("--hours must be in (0, 8760]")
    print(json.dumps(xray(args.hours), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
