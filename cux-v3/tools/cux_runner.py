"""Bounded, receipt-producing foreground command runner for CUX.

Input is a JSON object on stdin (or --request-file); command execution always
uses argv with shell=False. Raw streams stay in a newly created private run
directory. Cache reuse defaults on only for explicitly deterministic,
provider-free read-only/test checks with complete fingerprints. ``wait_seconds`` bounds command execution;
cleanup gets up to one additional second, with the entire operation capped at
60 seconds. On Windows, completion is reported as cleanup_blocked because
the stdlib taskkill tree request cannot verify descendant exit.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import posixpath
import signal
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

if __name__ == "__main__":
    sys.dont_write_bytecode = True

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)

from cux_artifacts import ArtifactPathError, validate_artifact_path
from cux_rotation import inspect_rotation

MAX_WAIT_SECONDS = 60
DEFAULT_OUTPUT_CHARS = 8000
DEFAULT_OUTPUT_LINES = 120
_CACHE_VERSION = 3


class RequestError(ValueError):
    pass


def _is_windows():
    return os.name == "nt"


def _validate_windows_artifact_path(path: str, *, require_child: bool = True) -> Path:
    try:
        return validate_artifact_path(path, require_child=require_child)
    except ArtifactPathError as exc:
        raise RequestError(str(exc)) from exc


def _canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _receipt_reference(path: Path, log_root: Path, digest: str, size: int,
                       max_chars: int) -> dict[str, Any]:
    absolute = str(path.resolve())
    if len(absolute) <= min(320, max_chars // 3):
        location = {"path": absolute}
    else:
        relative = path.relative_to(log_root.resolve()).as_posix()
        location = {"path": relative, "path_base": "request.log_root"}
    return {**location, "sha256": digest, "bytes": size}


def _persist_receipt(run_dir: Path, receipt: dict[str, Any], log_root: Path,
                     max_chars: int) -> dict[str, Any]:
    path = run_dir / "receipt.json"
    payload = _canonical_json(receipt) + b"\n"
    with path.open("xb") as stream:
        if os.name != "nt":
            os.chmod(path, 0o600)
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    return _receipt_reference(path, log_root, hashlib.sha256(payload).hexdigest(),
                              len(payload), max_chars)


def _resolve_executable(argv0: str, cwd: Path, environment: dict[str, str]) -> Path | None:
    has_separator = os.sep in argv0 or (os.altsep is not None and os.altsep in argv0)
    if has_separator:
        requested = Path(argv0)
        candidate = requested if requested.is_absolute() else cwd / requested
        found = shutil.which(str(candidate))
    else:
        path_value = environment.get("PATH", os.defpath)
        absolute_path_parts = []
        for entry in path_value.split(os.pathsep):
            part = Path(entry or ".")
            if not part.is_absolute():
                part = cwd / part
            absolute_path_parts.append(str(part.resolve()))
        found = shutil.which(argv0, path=os.pathsep.join(absolute_path_parts))
    if found is None:
        return None
    try:
        resolved = Path(found).resolve(strict=True)
        return resolved if resolved.is_file() else None
    except OSError:
        return None


def _source_fingerprints(source_root: Path, entries: Any) -> list[dict[str, str]]:
    if not isinstance(entries, list) or not entries:
        raise RequestError("reuse requires a non-empty source_files list")
    root = source_root.resolve(strict=True)
    canonical: list[tuple[str, Path]] = []
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, str) or not entry.strip():
            raise RequestError("source_files entries must be non-empty paths")
        path = (root / entry).resolve(strict=True)
        try:
            relative = path.relative_to(root).as_posix()
        except ValueError as exc:
            raise RequestError("source file escapes source_root") from exc
        key = relative.casefold() if os.name == "nt" else relative
        if key in seen:
            raise RequestError("duplicate source file fingerprint")
        seen.add(key)
        if not path.is_file() or path.stat().st_size == 0:
            raise RequestError("source files must be regular, non-empty files")
        canonical.append((relative, path))
    canonical.sort(key=lambda item: item[0])
    return [{"path": name, "sha256": _sha256_file(path)} for name, path in canonical]


def _explicitly_disabled(value: Any) -> bool:
    if value is False or (isinstance(value, (int, float)) and not isinstance(value, bool) and value == 0):
        return True
    if isinstance(value, str):
        return value.strip().casefold() in {"false", "no", "none", "off", "disabled", "not-applicable"}
    if isinstance(value, (list, dict)):
        return len(value) == 0
    return False


def _safe_reuse_conditions(conditions: Any) -> bool:
    """Require explicit no-network and no-provider/mutation declarations."""
    if not isinstance(conditions, dict) or not conditions:
        return False
    if conditions.get("deterministic") is not True or conditions.get("effects") not in ("none", "read_only"):
        return False
    entries: list[tuple[str, Any]] = []

    def collect(value: Any) -> None:
        if not isinstance(value, dict):
            return
        for key, child in value.items():
            entries.append((str(key).casefold().replace("-", "_"), child))
            collect(child)

    collect(conditions)
    network_entries = [(key, value) for key, value in entries if "network" in key]
    if not network_entries or any(not _explicitly_disabled(value) for _, value in network_entries):
        return False
    denied_terms = ("provider", "external", "api", "mutation", "mutat", "write", "publish", "deploy")
    for key, value in entries:
        if any(term in key for term in denied_terms) and not _explicitly_disabled(value):
            return False
    return True


def _has_complete_reuse_context(request: dict[str, Any]) -> bool:
    mode = request.get("mode", "command")
    return (
        isinstance(mode, str)
        and mode in {"read_only", "test"}
        and _safe_reuse_conditions(request.get("conditions"))
        and isinstance(request.get("environment"), dict)
        and bool(request["environment"])
        and isinstance(request.get("source_root"), str)
        and bool(request["source_root"])
        and isinstance(request.get("source_files"), list)
        and bool(request["source_files"])
        and isinstance(request.get("cache_file"), str)
        and bool(request["cache_file"])
    )


def reuse_requested(request: dict[str, Any]) -> bool:
    """Return the requested/default cache behavior without opening source files."""
    if "reuse" in request:
        reuse = request["reuse"]
        if not isinstance(reuse, bool):
            raise RequestError("reuse must be a boolean")
    else:
        reuse = None
    role = request.get("role")
    if role in {"publisher", "capability"}:
        return reuse is True
    return _reuse_candidate(request) and not _is_final_release(request)


def _reuse_candidate(request: dict[str, Any]) -> bool:
    if "reuse" in request:
        return request["reuse"]
    if request.get("role") in {"publisher", "capability"}:
        return False
    return _has_complete_reuse_context(request)


def _is_final_release(request: dict[str, Any]) -> bool:
    override = request.get("final_release", False)
    if not isinstance(override, bool):
        raise RequestError("final_release must be a boolean")
    conditions = request.get("conditions")
    return override or (isinstance(conditions, dict) and conditions.get("final_release") is True)


def _load_cache(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"version": _CACHE_VERSION, "entries": {}}
    except (OSError, json.JSONDecodeError):
        return {"version": _CACHE_VERSION, "entries": {}}
    if not isinstance(value, dict) or value.get("version") != _CACHE_VERSION or not isinstance(value.get("entries"), dict):
        return {"version": _CACHE_VERSION, "entries": {}}
    return value


def _write_cache(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        with temp.open("x", encoding="utf-8") as stream:
            if os.name != "nt":
                os.chmod(temp, 0o600)
            json.dump(data, stream, sort_keys=True, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        try:
            temp.unlink()
        except FileNotFoundError:
            pass


def _clip(text: str, max_chars: int, max_lines: int) -> str:
    if max_chars <= 0 or max_lines <= 0:
        return ""
    lines = text.splitlines()
    if len(lines) > max_lines:
        text = "\n".join(lines[-max_lines:])
    if len(text) > max_chars:
        text = text[-max_chars:]
    return text


def _emit(request_id: str | None, status: str, *, exit_code: int | None = None,
          wait_seconds: float | None = None, stdout: str = "", stderr: str = "",
          receipt: dict[str, Any] | None = None, cache: str | None = None,
          receipt_ref: dict[str, Any] | None = None,
          error: str | None = None, max_chars: int = DEFAULT_OUTPUT_CHARS,
          max_lines: int = DEFAULT_OUTPUT_LINES) -> dict[str, Any]:
    request_id_truncated = isinstance(request_id, str) and len(request_id) > 128
    if request_id_truncated:
        request_id = request_id[:128]
    result: dict[str, Any] = {"request_id": request_id, "status": status,
                              "exit_code": exit_code, "wait_seconds": wait_seconds}
    if status != "completed":
        # Failures prioritize complete diagnostic evidence over the PASS noise cap.
        result.update({"stdout": stdout, "stderr": stderr,
                       "diagnostic_source": ("stderr" if stderr else ("stdout" if stdout else "none")),
                       "diagnostics_complete": receipt is not None})
        if receipt is not None:
            result["receipt"] = receipt
        if receipt_ref is not None:
            result["receipt_ref"] = receipt_ref
        if cache is not None:
            result["cache"] = cache
        if error is not None:
            result["error"] = error
        return result

    receipt_omitted = False
    compact_receipt = receipt
    if receipt is not None and len(_canonical_json(receipt)) > min(1200, max_chars // 2):
        receipt_sha256 = hashlib.sha256(_canonical_json(receipt)).hexdigest()
        compact_receipt = {"omitted": True, "receipt_sha256": receipt_sha256,
                           "reason": "receipt metadata omitted to honor output limit"}
        receipt_omitted = True
    if compact_receipt is not None:
        result["receipt"] = compact_receipt
    if receipt_ref is not None:
        result["receipt_ref"] = receipt_ref
    if cache is not None:
        result["cache"] = cache
    if request_id_truncated or receipt_omitted:
        result["omitted"] = {"request_id": request_id_truncated,
                             "receipt": receipt_omitted,
                             "receipt_ref": receipt_ref,
                             "limits": {"max_chars": max_chars, "max_lines": max_lines}}
    # Successful stdout/stderr are noise; their full raw logs and hashes are in receipt.
    if len(json.dumps(result, ensure_ascii=False, separators=(",", ":"))) > max_chars:
        fallback: dict[str, Any] = {"status": status, "exit_code": exit_code,
                                    "wait_seconds": wait_seconds,
                                    "omitted": {"receipt": receipt is not None,
                                                "request_id": request_id_truncated}}
        if receipt_ref is not None:
            fallback["receipt_ref"] = receipt_ref
        elif receipt is not None:
            fallback["omitted"]["receipt_sha256"] = hashlib.sha256(_canonical_json(receipt)).hexdigest()
        encoded = json.dumps(fallback, ensure_ascii=False, separators=(",", ":"))
        if len(encoded) > max_chars:
            if receipt_ref is not None:
                fallback = {"status": status, "receipt_ref": receipt_ref,
                            "omitted": {"metadata": True}}
            else:
                fallback = {"status": status, "omitted": True}
        result = fallback
    return result


def _read_text(path: Path, cap: int | None = 2_000_000) -> str:
    if cap is None:
        return path.read_bytes().decode("utf-8", errors="replace")
    with path.open("rb") as stream:
        stream.seek(0, os.SEEK_END)
        size = stream.tell()
        stream.seek(max(0, size - cap), os.SEEK_SET)
        data = stream.read(cap)
    return data.decode("utf-8", errors="replace")


def _group_exists(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _proc_start_time(pid: int) -> str:
    """Read Linux /proc stat starttime, handling spaces and ')' in comm."""
    raw = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    close = raw.rfind(")")
    if close < 0:
        raise OSError("malformed proc stat")
    fields = raw[close + 1:].split()  # starts with field 3 (state)
    if len(fields) <= 19:
        raise OSError("short proc stat")
    return fields[19]  # field 22: starttime since boot


def _cgroup_snapshot(procs_file: Path) -> dict[int, str]:
    snapshot: dict[int, str] = {}
    for raw_pid in procs_file.read_text(encoding="ascii").splitlines():
        if not raw_pid.isdecimal():
            raise OSError("malformed cgroup.procs")
        pid = int(raw_pid)
        snapshot[pid] = _proc_start_time(pid)
    return snapshot


def _is_cgroup_leaf(procs_file: Path) -> bool:
    return not any(child.is_dir() for child in procs_file.parent.iterdir())


def _validated_cgroup_parts(cgroup_rel: str) -> list[str] | None:
    """Accept only a systemd slice ancestry ending in our isolated test service."""
    if not isinstance(cgroup_rel, str) or not cgroup_rel.startswith("/"):
        return None
    parts = [part for part in cgroup_rel.split("/") if part]
    if len(parts) < 2 or parts[-2] != "codex-tests.slice":
        return None
    if not parts[-1].startswith("cux-") or not parts[-1].endswith(".service"):
        return None
    if any(not part.endswith(".slice") for part in parts[:-2]):
        return None
    if any(part in {".", ".."} for part in parts):
        return None
    return parts


def _runner_cgroup_scope() -> dict[str, Any] | None:
    """Discover this process's own isolated cux-*.service under codex-tests.slice."""
    if os.name == "nt":
        return None
    try:
        entries = Path("/proc/self/cgroup").read_text(encoding="ascii").splitlines()
        unified = [line.split("::", 1)[1] for line in entries if line.startswith("0::")]
        if len(unified) != 1:
            return None
        cgroup_rel = unified[0]
        parts = _validated_cgroup_parts(cgroup_rel)
        if parts is None:
            return None
        cgroup_root = Path("/sys/fs/cgroup").resolve(strict=True)
        procs_file = Path("/sys/fs/cgroup") / cgroup_rel.lstrip("/") / "cgroup.procs"
        resolved_procs = procs_file.resolve(strict=True)
        if not str(resolved_procs).startswith(str(cgroup_root) + os.sep):
            return None
        if not _is_cgroup_leaf(resolved_procs):
            return None
        baseline = _cgroup_snapshot(resolved_procs)
        owner_pid = os.getpid()
        owner_start = _proc_start_time(owner_pid)
        if baseline.get(owner_pid) != owner_start:
            return None
        return {"procs_file": resolved_procs, "unit": posixpath.join(*parts),
                "baseline": baseline, "owner_pid": owner_pid, "owner_start": owner_start}
    except (OSError, UnicodeError, ValueError):
        return None


def _verify_cgroup_cleanup(scope: dict[str, Any] | None) -> tuple[bool, int]:
    if scope is None:
        return False, -1
    try:
        if not _is_cgroup_leaf(scope["procs_file"]):
            return False, -1
        current = _cgroup_snapshot(scope["procs_file"])
        baseline: dict[int, str] = scope["baseline"]
        if current.get(scope["owner_pid"]) != scope["owner_start"]:
            return False, -1
        new_members = {pid: started for pid, started in current.items()
                       if baseline.get(pid) != started}
        return not new_members, len(new_members)
    except (OSError, UnicodeError, ValueError, KeyError, TypeError):
        return False, -1


def _stop_owned_process(process: subprocess.Popen[bytes], deadline: float | None = None) -> tuple[str, bool]:
    """Terminate and verify the owned process tree/group, including after parent exit."""
    if os.name == "nt":
        # Windows taskkill can request /T while the parent is alive, but cannot
        # independently prove no descendants remain after that parent exits.
        if process.poll() is None:
            try:
                remaining = max(0.01, deadline - time.monotonic()) if deadline is not None else 10
                subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=min(10, remaining), check=False, shell=False)
                remaining = max(0.01, deadline - time.monotonic()) if deadline is not None else 5
                process.wait(timeout=min(5, remaining))
            except (OSError, subprocess.TimeoutExpired):
                try:
                    process.kill()
                    remaining = max(0.01, deadline - time.monotonic()) if deadline is not None else 5
                    process.wait(timeout=min(5, remaining))
                except (OSError, subprocess.TimeoutExpired):
                    return "cleanup_unverified", False
        return "cleanup_unverified", False
    pgid = process.pid  # start_new_session makes the child the unique group leader.
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return "group_absent", True
    cleanup_deadline = min(time.monotonic() + 3.5, deadline) if deadline is not None else time.monotonic() + 3.5
    remaining = max(0.0, cleanup_deadline - time.monotonic())
    term_deadline = min(time.monotonic() + 1.5, time.monotonic() + remaining / 2)
    while _group_exists(pgid) and time.monotonic() < term_deadline:
        process.poll()  # Reap our direct child so its zombie does not mask group exit.
        time.sleep(0.05)
    if _group_exists(pgid):
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            return "group_absent", True
        while _group_exists(pgid) and time.monotonic() < cleanup_deadline:
            process.poll()
            time.sleep(0.05)
    if _group_exists(pgid):
        if process.poll() is None:
            try:
                remaining = max(0.001, cleanup_deadline - time.monotonic())
                process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                pass
        return "cleanup_unverified", False
    if process.poll() is None:
        try:
            remaining = max(0.001, deadline - time.monotonic()) if deadline is not None else 2
            process.wait(timeout=min(2, remaining))
        except subprocess.TimeoutExpired:
            return "cleanup_unverified", False
    return "process_group_stopped", True


def _safe_stop_owned_process(process: subprocess.Popen[bytes], deadline: float) -> tuple[str, bool]:
    try:
        return _stop_owned_process(process, deadline)
    except (OSError, subprocess.TimeoutExpired):
        return "cleanup_unverified", False


def _cache_entry_valid(entry: Any, key: str, log_root: Path) -> bool:
    if not isinstance(entry, dict) or entry.get("key") != key or entry.get("status") != "completed" or entry.get("exit_code") != 0:
        return False
    receipt = entry.get("receipt")
    if not isinstance(receipt, dict):
        return False
    if (receipt.get("cleanup_verified") is not True
            or receipt.get("cgroup_verified") is not True
            or receipt.get("process_group_verified") is not True
            or receipt.get("source_unchanged") is not True
            or receipt.get("cleanup_scope") != "systemd_cgroup+process_group"):
        return False
    try:
        run_dir = Path(receipt["run_dir"]).resolve(strict=True)
        run_dir.relative_to(log_root.resolve(strict=True))
        receipt_path = (run_dir / "receipt.json").resolve(strict=True)
        receipt_path.relative_to(run_dir)
        if not receipt_path.is_file() or _sha256_file(receipt_path) != entry.get("receipt_file_sha256"):
            return False
        saved_receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        if saved_receipt != receipt:
            return False
        for stream in ("stdout", "stderr"):
            info = receipt[stream]
            raw_path = (run_dir / info["file"]).resolve(strict=True)
            raw_path.relative_to(run_dir)
            if not raw_path.is_file() or _sha256_file(raw_path) != info["sha256"]:
                return False
    except (KeyError, OSError, ValueError, TypeError):
        return False
    return True


def _run_request_impl(request: dict[str, Any]) -> dict[str, Any]:
    request_id = request.get("request_id") if isinstance(request.get("request_id"), str) else None
    max_chars = request.get("output_max_chars", DEFAULT_OUTPUT_CHARS)
    max_lines = request.get("output_max_lines", DEFAULT_OUTPUT_LINES)
    if not isinstance(max_chars, int) or isinstance(max_chars, bool) or not 1024 <= max_chars <= DEFAULT_OUTPUT_CHARS:
        raise RequestError("output_max_chars must be between 1024 and 8000")
    if not isinstance(max_lines, int) or isinstance(max_lines, bool) or not 1 <= max_lines <= DEFAULT_OUTPUT_LINES:
        raise RequestError("output_max_lines must be between 1 and 120")
    argv = request.get("argv")
    if not isinstance(argv, list) or not argv or any(not isinstance(arg, str) or not arg for arg in argv):
        raise RequestError("argv must be a non-empty array of non-empty strings")
    log_root_value = request.get("log_root")
    if not isinstance(log_root_value, str) or not log_root_value:
        raise RequestError("log_root must be an explicit directory")
    if _is_windows():
        _validate_windows_artifact_path(log_root_value, require_child=False)
    wait_seconds = request.get("wait_seconds", 60)
    if (not isinstance(wait_seconds, (int, float)) or isinstance(wait_seconds, bool)
            or wait_seconds <= 0 or wait_seconds > MAX_WAIT_SECONDS):
        raise RequestError("wait_seconds must be finite, >0 and <=60")
    try:
        finite_wait = math.isfinite(float(wait_seconds))
    except OverflowError:
        finite_wait = False
    if not finite_wait:
        raise RequestError("wait_seconds must be >0 and <=60")
    cwd = Path(request.get("cwd", ".")).resolve(strict=True)
    if not cwd.is_dir():
        raise RequestError("cwd must be a directory")
    env_delta = request.get("env", {})
    if not isinstance(env_delta, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in env_delta.items()):
        raise RequestError("env must be an object of string keys and values")
    mode = request.get("mode", "command")
    if not isinstance(mode, str):
        raise RequestError("mode must be a string")
    reuse = request.get("reuse", False)
    if not isinstance(reuse, bool):
        raise RequestError("reuse must be a boolean")
    conditions = request.get("conditions")
    role = request.get("role")
    if role in {"publisher", "capability"} and reuse:
        raise RequestError("publisher and capability role execution cannot be reused")
    reuse_candidate = _reuse_candidate(request)
    final_release = _is_final_release(request)
    reuse_enabled = reuse_candidate and not final_release
    cache_path: Path | None = None
    cache_key: str | None = None
    source_before: list[dict[str, str]] | None = None
    if reuse_enabled:
        if mode not in {"read_only", "test"}:
            raise RequestError("reuse is only allowed for read_only or test mode")
        if not isinstance(conditions, dict) or not conditions:
            raise RequestError("reuse requires caller-defined non-empty conditions")
        if not _safe_reuse_conditions(conditions):
            raise RequestError("reuse conditions must explicitly declare deterministic, read-only, network-disabled, provider-free execution")
        if not isinstance(request.get("environment"), dict) or not request["environment"]:
            raise RequestError("reuse requires explicit non-empty environment definition")
        if not isinstance(request.get("source_root"), str) or not request["source_root"]:
            raise RequestError("reuse requires source_root")
        if not isinstance(request.get("cache_file"), str) or not request["cache_file"]:
            raise RequestError("reuse requires cache_file")
        if _is_windows():
            _validate_windows_artifact_path(request["cache_file"])
        log_root_value = request.get("log_root")
        if not isinstance(log_root_value, str) or not log_root_value:
            raise RequestError("reuse requires an explicit log_root")
        try:
            log_root_for_cache = Path(log_root_value).resolve(strict=True)
        except OSError as exc:
            raise RequestError("log_root must exist before cache lookup") from exc
        if not log_root_for_cache.is_dir():
            raise RequestError("log_root must be an existing directory for reuse")
        reuse_scope = _runner_cgroup_scope()
        if reuse_scope is None:
            return _emit(request_id, "cleanup_blocked", cache="miss",
                         error="reuse requires this process to be in its own cux-*.service under codex-tests.slice",
                         max_chars=max_chars, max_lines=max_lines)
        source_before = _source_fingerprints(Path(request["source_root"]), request.get("source_files"))
        cache_path = Path(request["cache_file"]).resolve()
        effective_env = {**os.environ, **env_delta}
        resolved_executable = _resolve_executable(argv[0], cwd, effective_env)
        if resolved_executable is None:
            raise RequestError("reuse requires argv[0] to resolve from request cwd and effective PATH")
        executable_identity: dict[str, Any] = {"requested": argv[0], "resolved": str(resolved_executable),
                                               "sha256": _sha256_file(resolved_executable)}
        effective_env_hash = hashlib.sha256(_canonical_json(effective_env)).hexdigest()
        identity = {"argv": argv, "cwd": str(cwd), "env": env_delta,
                    "environment": request["environment"], "conditions": conditions,
                    "source_fingerprints": source_before, "mode": mode,
                    "wait_seconds": float(wait_seconds),
                    "effective_env_sha256": effective_env_hash,
                    "executable": executable_identity,
                    "runtime": {"os_name": os.name, "platform": platform.platform(),
                                "python_version": sys.version, "implementation": sys.implementation.name}}
        cache_key = hashlib.sha256(_canonical_json(identity)).hexdigest()
        cache_data = _load_cache(cache_path)
        entry = cache_data["entries"].get(cache_key)
        if _cache_entry_valid(entry, cache_key, log_root_for_cache):
            current_clean, current_survivors = _verify_cgroup_cleanup(reuse_scope)
            if not current_clean:
                return _emit(request_id, "cleanup_blocked", cache="miss",
                             error=f"current cgroup readback found {current_survivors} new or unverifiable members",
                             max_chars=max_chars, max_lines=max_lines)
            receipt = entry["receipt"]
            receipt_path = Path(receipt["run_dir"]) / "receipt.json"
            receipt_ref = _receipt_reference(receipt_path, log_root_for_cache,
                                             entry["receipt_file_sha256"],
                                             receipt_path.stat().st_size, max_chars)
            return _emit(request_id, "completed", exit_code=0, wait_seconds=0,
                         receipt=receipt, receipt_ref=receipt_ref,
                         cache="hit", max_chars=max_chars, max_lines=max_lines)

    log_root = Path(log_root_value).resolve()
    try:
        log_root.mkdir(parents=True, exist_ok=True)
        run_dir = log_root / ("run-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + uuid.uuid4().hex)
        run_dir.mkdir(mode=0o700, exist_ok=False)
        if os.name != "nt":
            os.chmod(run_dir, 0o700)
    except OSError as exc:
        return _emit(request_id, "failed", error=f"log_creation_error: {type(exc).__name__}",
                     max_chars=max_chars, max_lines=max_lines)
    stdout_path, stderr_path = run_dir / "stdout.log", run_dir / "stderr.log"
    started = time.monotonic()
    command_deadline = started + float(wait_seconds)
    total_deadline = started + min(MAX_WAIT_SECONDS, float(wait_seconds) + 1.0)
    process: subprocess.Popen[bytes] | None = None
    lifecycle = "created"
    logs_ready = False
    cgroup_scope: dict[str, Any] | None = None
    cgroup_verified = False
    cgroup_survivors = -1
    status, exit_code, error = "unknown", None, None
    try:
        with stdout_path.open("xb") as out, stderr_path.open("xb") as err:
            if os.name != "nt":
                os.chmod(stdout_path, 0o600)
                os.chmod(stderr_path, 0o600)
            logs_ready = True
            kwargs: dict[str, Any] = {"cwd": str(cwd), "env": {**os.environ, **env_delta},
                                      "stdout": out, "stderr": err, "stdin": subprocess.DEVNULL,
                                      "shell": False, "close_fds": True}
            if os.name == "nt":
                kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
            else:
                kwargs["start_new_session"] = True
            cgroup_scope = _runner_cgroup_scope()
            process = subprocess.Popen(argv, **kwargs)
            lifecycle = "started"
            try:
                command_remaining = max(0.001, command_deadline - time.monotonic())
                exit_code = process.wait(timeout=command_remaining)
                status = "completed" if exit_code == 0 else "failed"
                lifecycle = "exited"
                cleanup, verified = _safe_stop_owned_process(process, total_deadline)
                lifecycle = cleanup
                if not verified:
                    status = "cleanup_blocked"
            except subprocess.TimeoutExpired:
                status = "timeout_unknown"
                lifecycle, verified = _safe_stop_owned_process(process, total_deadline)
                if not verified:
                    status = "cleanup_blocked"
    except KeyboardInterrupt:
        status = "cancelled_unknown"
        if process is not None:
            lifecycle, verified = _safe_stop_owned_process(process, total_deadline)
            if not verified:
                status = "cleanup_blocked"
    except OSError as exc:
        status, error = "failed", f"launch_or_log_error: {type(exc).__name__}"
        if process is not None:
            lifecycle, verified = _safe_stop_owned_process(process, total_deadline)
            if not verified:
                status = "cleanup_blocked"
    if not logs_ready:
        return _emit(request_id, status if status != "unknown" else "failed",
                     exit_code=exit_code, wait_seconds=round(time.monotonic() - started, 3),
                     error=error or "log_creation_error: raw log receipt unavailable",
                     max_chars=max_chars, max_lines=max_lines)
    elapsed = round(time.monotonic() - started, 3)
    process_group_verified = lifecycle in {"process_group_stopped", "group_absent"}
    if process is not None:
        cgroup_verified, cgroup_survivors = _verify_cgroup_cleanup(cgroup_scope)
        cleanup_verified = process_group_verified and cgroup_verified and cgroup_scope is not None
        if not cleanup_verified:
            status = "cleanup_blocked"
    else:
        cleanup_verified = False
    # Source files are checked again after execution; only unchanged inputs can be cached.
    source_unchanged = False
    if source_before is not None:
        try:
            source_after = _source_fingerprints(Path(request["source_root"]), request["source_files"])
            source_unchanged = source_before == source_after
        except (OSError, RequestError):
            source_unchanged = False
        if not source_unchanged and status == "completed":
            status = "source_changed_unknown"
    receipt = {"run_dir": str(run_dir), "stdout": {"file": "stdout.log", "sha256": _sha256_file(stdout_path), "bytes": stdout_path.stat().st_size},
               "stderr": {"file": "stderr.log", "sha256": _sha256_file(stderr_path), "bytes": stderr_path.stat().st_size},
               "lifecycle": lifecycle,
               "cleanup_scope": ("systemd_cgroup+process_group" if cleanup_verified
                                 else ("systemd_cgroup_unverified" if cgroup_scope is not None
                                       else ("unverified_windows_tree" if os.name == "nt"
                                             else "process_group_only"))),
               "cgroup_unit": cgroup_scope["unit"] if cgroup_scope is not None else None,
               "cgroup_baseline_count": len(cgroup_scope["baseline"]) if cgroup_scope is not None else None,
               "cgroup_verified": cgroup_verified,
               "process_group_verified": process_group_verified,
               "cleanup_verified": cleanup_verified,
               "cgroup_survivor_count": cgroup_survivors if cgroup_survivors >= 0 else None,
               "source_unchanged": source_unchanged if source_before is not None else None}
    receipt_ref: dict[str, Any] | None = None
    receipt_file_sha256: str | None = None
    try:
        receipt_ref = _persist_receipt(run_dir, receipt, log_root, max_chars)
        receipt_file_sha256 = receipt_ref["sha256"]
    except OSError as exc:
        status = "receipt_unavailable"
        error = f"receipt_persist_error: {type(exc).__name__}"
    if reuse_enabled and status == "completed" and exit_code == 0 and source_unchanged and cache_path is not None and cache_key is not None:
        cache_data = _load_cache(cache_path)
        cache_data["entries"][cache_key] = {"key": cache_key, "status": status, "exit_code": exit_code,
                                             "receipt": receipt,
                                             "receipt_file_sha256": receipt_file_sha256}
        _write_cache(cache_path, cache_data)
    stdout = _read_text(stdout_path, cap=None) if status != "completed" else ""
    stderr = _read_text(stderr_path, cap=None) if status != "completed" else ""
    return _emit(request_id, status, exit_code=exit_code, wait_seconds=elapsed,
                 stdout=stdout, stderr=stderr, receipt=receipt,
                 receipt_ref=receipt_ref,
                 cache="stored" if reuse_enabled and status == "completed" and source_unchanged else ("miss" if reuse_candidate else None),
                 error=error, max_chars=max_chars, max_lines=max_lines)


def attach_rotation(result: dict[str, Any], request: dict[str, Any] | None = None) -> dict[str, Any]:
    """Add the always-present sensor result without changing execution status."""
    if "rotation_required" in result and isinstance(result.get("rotation"), dict):
        return result
    try:
        result.update(inspect_rotation(request or {}))
    except Exception as exc:  # Sensor failure must remain visible, never mask runner diagnostics.
        result["rotation_required"] = None if sys.platform == "darwin" else False
        if sys.platform == "darwin":
            result["rotation_pending"] = True
        result["rotation"] = {"metrics": {"latest_step_input_tokens": None,
                                              "session_file_bytes": None, "modelsteps": None},
                              "reasons": [],
                              "coverage": {"overall": "unknown", "sensor_error": type(exc).__name__}}
    max_chars = (request or {}).get("output_max_chars", DEFAULT_OUTPUT_CHARS)
    if not isinstance(max_chars, int) or isinstance(max_chars, bool):
        max_chars = DEFAULT_OUTPUT_CHARS
    if result.get("status") == "completed" and isinstance(max_chars, int):
        encoded = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
        if len(encoded) > max_chars:
            compact = {"status": "completed", "rotation_required": result["rotation_required"],
                       "rotation": result["rotation"], "omitted": {"metadata": True}}
            if result.get("rotation_pending"):
                compact["rotation_pending"] = True
            if "exit_code" in result:
                compact["exit_code"] = result["exit_code"]
            if "wait_seconds" in result:
                compact["wait_seconds"] = result["wait_seconds"]
            if "receipt_ref" in result:
                compact["receipt_ref"] = result["receipt_ref"]
            if len(json.dumps(compact, ensure_ascii=False, separators=(",", ":"))) > max_chars:
                compact.pop("wait_seconds", None)
                compact.pop("exit_code", None)
                coverage = compact.get("rotation", {}).get("coverage", {})
                if isinstance(coverage, dict):
                    compact["rotation"]["coverage"] = {
                        key: coverage[key] for key in
                        ("overall", "metrics_known", "metrics_total", "session_identity", "usage_scan", "state_error", "sensor_error")
                        if key in coverage}
            result = compact
    return result


def run_request(request: dict[str, Any]) -> dict[str, Any]:
    """Run a request and attach sensor status to every returned result variant."""
    return attach_rotation(_run_request_impl(request), request)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request-file", help="JSON request file; default reads stdin")
    parser.add_argument("--final-release", action="store_true",
                        help="force a fresh execution without reading or writing the reuse cache")
    args = parser.parse_args(argv)
    try:
        if args.request_file and _is_windows():
            request_path = _validate_windows_artifact_path(args.request_file)
        else:
            request_path = Path(args.request_file) if args.request_file else None
        raw = request_path.read_text(encoding="utf-8") if request_path else sys.stdin.read()
        request = json.loads(raw)
        if not isinstance(request, dict):
            raise RequestError("request must be a JSON object")
        if args.final_release:
            request["final_release"] = True
        result = run_request(request)
    except (OSError, json.JSONDecodeError, RequestError) as exc:
        result = _emit(None, "failed", error=f"{type(exc).__name__}: {exc}")
    except KeyboardInterrupt:
        result = _emit(None, "cancelled_unknown", error="interrupted before command receipt")
    result = attach_rotation(result, request if "request" in locals() and isinstance(request, dict) else {})
    print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
    return 0 if result["status"] == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
