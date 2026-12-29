"""Project-bound storage for the PowerShell routing tools."""
import json
import hashlib
import os
import socket
from datetime import datetime
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cux_artifacts_project as project


def machine_id():
    if sys.platform == "win32":
        import ctypes
        size = ctypes.c_ulong(256)
        name = ctypes.create_unicode_buffer(size.value)
        if not ctypes.windll.advapi32.GetUserNameW(name, ctypes.byref(size)):
            raise OSError("current user unavailable")
        username = name.value
    else:
        import pwd
        username = pwd.getpwuid(os.geteuid()).pw_name
    home = os.environ.get("CODEX_HOME") or str(Path.home() / ".codex")
    seed = f"{socket.gethostname().split('.')[0]}|{username}|{os.path.abspath(home).lower()}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]


def main():
    operation = sys.argv[1] if len(sys.argv) == 2 else ""
    if operation not in {"read", "record", "review"}:
        raise ValueError("unsupported routing operation")
    request = json.load(sys.stdin)
    ctx = project.resolve_project_context()
    prefix = f"telemetry/{ctx.host_id}"
    events = f"{prefix}/routing-events.jsonl"
    if operation == "read":
        try:
            data = project.read_project_artifact(ctx, events).decode("utf-8")
            result = {"content": data, "present": True}
        except FileNotFoundError:
            result = {"content": "", "present": False}
    elif operation == "record":
        event = request["event"]
        if not isinstance(event, dict) or event.get("machine_id") != machine_id():
            raise ValueError("event machine identity mismatch")
        line = (json.dumps(event, ensure_ascii=True, separators=(",", ":")) + "\n").encode("utf-8")
        with project.project_lock(ctx, events):
            if project.resolve_project_context() != ctx:
                raise ValueError("project binding changed")
            try:
                previous = project.read_project_artifact(ctx, events)
            except FileNotFoundError:
                previous = b""
            path = project.atomic_write_project_artifact(ctx, events, previous + line)
        result = {"path": str(path)}
    else:
        report = request["report"]
        if not isinstance(report, dict) or report.get("reviewer_machine_id") != machine_id():
            raise ValueError("review machine identity mismatch")
        relative = f"{prefix}/daily-reviews/{datetime.now().strftime('%Y-%m-%d')}.json"
        with project.project_lock(ctx, relative):
            if project.resolve_project_context() != ctx:
                raise ValueError("project binding changed")
            path = project.atomic_write_project_artifact(
                ctx, relative, json.dumps(report, ensure_ascii=True, indent=2) + "\n"
            )
        result = {"path": str(path)}
    print(json.dumps(result, ensure_ascii=True))


if __name__ == "__main__":
    main()
