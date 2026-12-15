"""Low-data CUX session rotation sensor.

Only trusted usage metadata and bounded JSONL metadata are observed. Prompts
and model output are never copied into the checkpoint.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import uuid

from cux_artifacts import ArtifactPathError, validate_artifact_path

INPUT_LIMIT = 500_000
FILE_LIMIT = 500 * 1024 * 1024
STEP_LIMIT = 450
SCAN_BUDGET = 1024 * 1024
LINE_LIMIT = 256 * 1024
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_USAGE_FIELDS = ("input_tokens", "cached_input_tokens", "output_tokens",
                 "reasoning_output_tokens", "total_tokens")
_OBSOLETE_ROTATION_REASONS = {
    "latest_step_input_tokens>=180000",
    "session_file_bytes>=50MiB",
    "latest_step_input_tokens>=260000",
    "session_file_bytes>=300MiB",
}


def _normalize_sticky_state(state):
    if not isinstance(state, dict):
        return {}
    raw = state.get("sticky_reasons", [])
    reasons = [item for item in raw if isinstance(item, str)] if isinstance(raw, list) else []
    obsolete_only = bool(reasons) and all(item in _OBSOLETE_ROTATION_REASONS for item in reasons)
    state["sticky_reasons"] = [item for item in reasons if item not in _OBSOLETE_ROTATION_REASONS]
    if obsolete_only:
        state["sticky_rotation_required"] = False
    elif state["sticky_reasons"]:
        state["sticky_rotation_required"] = True
    return state


def _nonnegative_int(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _state_dir(request):
    explicit = request.get("rotation_state_dir")
    if sys.platform == "darwin":
        import cux_macos_fs as mac
        return mac.root("rotation", create=True)
    if os.name == "nt":
        try:
            if not isinstance(os.environ.get("LOCALAPPDATA"), str):
                return None
            base = Path(os.environ["LOCALAPPDATA"]) / "CUX" / "rotation"
            return validate_artifact_path(str(base), require_child=False)
        except (ArtifactPathError, OSError, ValueError):
            return None
    # DEV state must live in the run's isolated temporary directory and is
    # explicitly supplied by that run so its owner can remove it after testing.
    if not isinstance(explicit, str) or not explicit:
        return None
    try:
        temp_root = Path(tempfile.gettempdir()).resolve(strict=True)
        candidate = Path(explicit).resolve(strict=False)
        candidate.relative_to(temp_root)
        if candidate == temp_root:
            return None
        return candidate
    except (OSError, RuntimeError, ValueError):
        return None


def _state_path(state_dir, sid):
    return state_dir / (sid + ".json") if state_dir is not None else None


def _load_state(path, sid):
    if path is None:
        return {}
    if sys.platform == "darwin":
        import cux_macos_fs as mac
        def read_record(record_path):
            # child validates the parent chain even when the final file is absent.
            mac.child("rotation", record_path, file=True)
            limit = 1024 * 1024
            try:
                raw = mac.read_file("rotation", record_path, limit)
            except FileNotFoundError:
                return None
            if len(raw) > limit:
                raise OSError("rotation state exceeds the size limit")
            try:
                record = json.loads(raw.decode("utf-8"))
            except (UnicodeError, json.JSONDecodeError) as exc:
                raise OSError("unsafe or corrupt rotation state") from exc
            if (not isinstance(record, dict) or record.get("session_id") != sid
                    or not isinstance(record.get("sticky_rotation_required"), bool)
                    or not isinstance(record.get("sticky_reasons"), list)
                    or any(not isinstance(reason, str) or not reason for reason in record["sticky_reasons"])):
                raise OSError("invalid rotation state identity or sticky schema")
            return record
        data = read_record(path)
        sticky = read_record(path.with_suffix(".sticky.json"))
        if (data is None) != (sticky is None):
            raise OSError("incomplete rotation state pair")
        if data is None:
            return {}
        for key, value in sticky.items():
            if key not in {"session_id", "sticky_rotation_required", "sticky_reasons"}:
                data.setdefault(key, value)
        _normalize_sticky_state(data)
        _merge_sticky(data, _normalize_sticky_state(sticky))
        if isinstance(data.get("last_usage_signature"), list):
            data["last_usage_signature"] = tuple(data["last_usage_signature"])
        return data
    try:
        if sys.platform == "darwin":
            import cux_macos_fs as mac
            mac.child("rotation", path, file=True)
            data = json.loads(mac.read_file("rotation", path, 1024 * 1024).decode("utf-8"))
        else:
            data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        if sys.platform == "darwin" and os.path.lexists(path):
            raise OSError("unsafe or corrupt rotation state")
        data = {}
    if not isinstance(data, dict) or data.get("session_id") != sid:
        if sys.platform == "darwin" and os.path.lexists(path):
            raise OSError("invalid rotation state identity")
        data = {}
    data = _normalize_sticky_state(data)
    # Sticky threshold reasons have a separate tiny record, so a damaged or
    # truncated scan checkpoint cannot clear an already-issued rotation flag.
    try:
        if sys.platform == "darwin":
            sticky_path = path.with_suffix(".sticky.json")
            mac.child("rotation", sticky_path, file=True)
            sticky = json.loads(mac.read_file("rotation", sticky_path, 1024 * 1024).decode("utf-8"))
            if not isinstance(sticky, dict) or sticky.get("session_id") != sid:
                raise OSError("invalid sticky state identity")
        else:
            sticky = json.loads(path.with_suffix(".sticky.json").read_text(encoding="utf-8"))
        if isinstance(sticky, dict) and sticky.get("session_id") == sid:
            for key, value in sticky.items():
                if key not in {"session_id", "sticky_rotation_required", "sticky_reasons"}:
                    data.setdefault(key, value)
            sticky = _normalize_sticky_state(sticky)
            _merge_sticky(data, sticky)
            signature = data.get("last_usage_signature")
            if isinstance(signature, list):
                data["last_usage_signature"] = tuple(signature)
    except (OSError, json.JSONDecodeError):
        if sys.platform == "darwin" and os.path.lexists(path.with_suffix(".sticky.json")):
            raise OSError("unsafe or corrupt sticky rotation state")
        pass
    return _normalize_sticky_state(data)


def _atomic_state(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp-" + uuid.uuid4().hex)
    try:
        if sys.platform == "darwin":
            import cux_macos_fs as mac
            mac.child("rotation", path, file=True)
        stream = (os.fdopen(mac.create_file(tmp), "w", encoding="utf-8") if sys.platform == "darwin"
                  else tmp.open("x", encoding="utf-8"))
        with stream:
            if os.name != "nt" and sys.platform != "darwin":
                os.chmod(tmp, 0o600)
            json.dump(data, stream, separators=(",", ":"), sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        if sys.platform == "darwin":
            mac.sync_dir(path.parent)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def _metadata_id(path):
    try:
        with path.open("rb") as stream:
            line = stream.readline(LINE_LIMIT + 1)
        if len(line) > LINE_LIMIT:
            return None
        obj = json.loads(line.decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    if not isinstance(obj, dict) or obj.get("type") != "session_meta":
        return None
    payload = obj.get("payload") if isinstance(obj.get("payload"), dict) else {}
    if payload.get("thread_source") == "subagent":
        return None
    source = payload.get("source")
    if isinstance(source, str):
        try:
            source = json.loads(source)
        except json.JSONDecodeError:
            source = None
    if isinstance(source, dict) and "subagent" in source:
        return None
    return obj.get("id") or payload.get("id") or payload.get("session_id")


def _session_root(codex_home):
    home = Path(codex_home).expanduser().resolve(strict=True)
    root = (home / "sessions").resolve(strict=True)
    root.relative_to(home)
    if not root.is_dir():
        raise ValueError("CODEX_HOME/sessions is not a directory")
    return root


def _valid_session_path(path, root, sid):
    try:
        resolved = Path(path).expanduser().resolve(strict=True)
        resolved.relative_to(root)
    except (OSError, RuntimeError, ValueError):
        return None
    if (not resolved.is_file() or resolved.suffix.casefold() != ".jsonl"
            or sid.casefold() not in resolved.name.casefold()):
        return None
    metadata_id = _metadata_id(resolved)
    if not isinstance(metadata_id, str) or metadata_id.casefold() != sid.casefold():
        return None
    return resolved


def _resolve_session(session, state_path):
    sid = session.get("id") if isinstance(session, dict) else None
    if not isinstance(sid, str) or not _UUID.fullmatch(sid):
        return None, "session_id_unverified"
    codex_home = (session.get("codex_home") or os.environ.get("CODEX_HOME")
                  or str(Path.home() / ".codex"))
    try:
        root = _session_root(codex_home)
    except (OSError, RuntimeError, ValueError):
        return None, "session_root_unavailable"
    candidate = session.get("file")
    if isinstance(candidate, str) and candidate:
        path = _valid_session_path(candidate, root, sid)
        return (path, None) if path else (None, "session_file_identity_mismatch")
    # Reuse only an ID-keyed local path after fresh root, filename and first-line
    # identity checks. This avoids traversing session filenames on every call.
    saved = _load_state(state_path, sid).get("session_file")
    if isinstance(saved, str):
        path = _valid_session_path(saved, root, sid)
        if path:
            return path, None
    try:
        matches = [p for p in root.rglob("*.jsonl") if sid.casefold() in p.name.casefold()]
    except OSError:
        return None, "session_discovery_failed"
    if len(matches) != 1:
        return None, "session_file_ambiguous_or_missing"
    path = _valid_session_path(matches[0], root, sid)
    return (path, None) if path else (None, "session_file_identity_mismatch")


def _token_metadata(obj):
    """Return latest-step input count and cumulative usage signature only."""
    if not isinstance(obj, dict):
        return None, None
    payload = obj.get("payload") if isinstance(obj.get("payload"), dict) else obj
    if payload.get("type") != "token_count" and obj.get("type") != "token_count":
        return None, None
    info = payload.get("info") if isinstance(payload.get("info"), dict) else {}
    last = info.get("last_token_usage")
    if not isinstance(last, dict):
        last = payload.get("last_token_usage")
    latest_input = last.get("input_tokens") if isinstance(last, dict) else None
    if not _nonnegative_int(latest_input):
        latest_input = None
    total = info.get("total_token_usage")
    signature = None
    if isinstance(total, dict):
        values = tuple(total.get(key) for key in _USAGE_FIELDS)
        if all(_nonnegative_int(value) for value in values):
            signature = values
    return latest_input, signature


def _line_records(chunk, max_lines=None):
    """Yield bounded JSON records; bodies are parsed but never retained."""
    lines = chunk.splitlines()
    if max_lines is not None:
        lines = lines[-max_lines:]
    for line in lines:
        if len(line) <= LINE_LIMIT:
            try:
                yield json.loads(line.decode("utf-8"))
            except (UnicodeError, json.JSONDecodeError):
                continue


def _try_lock(lock_path):
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        if sys.platform == "darwin":
            import cux_macos_fs as mac
            fd = mac.create_file(lock_path)
        else:
            fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(fd, str(os.getpid()).encode("ascii"))
        except OSError:
            os.close(fd)
            try:
                lock_path.unlink()
            except OSError:
                pass
            return None
        return fd
    except FileExistsError:
        # Never infer that another lock is stale from a PID check. On Windows,
        # os.kill(pid, 0) can terminate the owner; PID reuse also makes that
        # check unsafe on other platforms. A pre-existing lock means unknown.
        return None
    except OSError:
        return None


def _merge_sticky(target, *sources):
    """Sticky rotation state is monotonic even when a caller holds a stale snapshot."""
    values = target.get("sticky_reasons", [])
    reasons = {item for item in values if isinstance(item, str)} if isinstance(values, list) else set()
    obsolete_only = bool(reasons) and reasons.issubset(_OBSOLETE_ROTATION_REASONS)
    reasons.difference_update(_OBSOLETE_ROTATION_REASONS)
    required = ((target.get("sticky_rotation_required") is True and not obsolete_only)
                or bool(reasons))
    for source in sources:
        if not isinstance(source, dict):
            continue
        values = source.get("sticky_reasons", [])
        source_reasons = set()
        if isinstance(values, list):
            source_reasons = {item for item in values if isinstance(item, str)}
            source_obsolete_only = bool(source_reasons) and source_reasons.issubset(_OBSOLETE_ROTATION_REASONS)
            reasons.update(source_reasons.difference(_OBSOLETE_ROTATION_REASONS))
        else:
            source_obsolete_only = False
        required = (required or bool(source_reasons.difference(_OBSOLETE_ROTATION_REASONS))
                    or (source.get("sticky_rotation_required") is True and not source_obsolete_only))
    target["sticky_rotation_required"] = required
    target["sticky_reasons"] = sorted(reasons)
    return target


def _scan_usage(path, sid, state_path, state):
    metrics = {"latest_step_input_tokens": None, "modelsteps": None}
    coverage = {"usage_scan": "unknown"}
    if state_path is None:
        coverage["usage_scan"] = "state_unavailable"
        return metrics, coverage, state
    lock_path = state_path.with_suffix(".lock")
    lock_fd = _try_lock(lock_path)
    if lock_fd is None:
        if sys.platform == "darwin":
            coverage["state_error"] = "rotation state lock unavailable"
            coverage["usage_scan"] = "concurrent_scan_skipped"
            return metrics, coverage, state
        coverage["usage_scan"] = "concurrent_scan_skipped"
        return metrics, coverage, state
    try:
        # The caller's snapshot may predate a concurrent threshold latch. Reload
        # while holding the lock and preserve sticky state from both snapshots.
        fresh_state = _load_state(state_path, sid)
        prior_state = state
        if fresh_state:
            state = fresh_state
        _merge_sticky(state, prior_state, fresh_state)
        st = path.stat()
        offset = state.get("offset", 0)
        steps = state.get("steps", 0)
        if not _nonnegative_int(offset):
            offset = 0
        if not _nonnegative_int(steps):
            steps = 0
        same_file = state.get("device") == st.st_dev and state.get("inode") == st.st_ino
        if not same_file:
            # Same verified session ID; retain the sticky flag and accumulated
            # lower bound, but rescan the replacement file from its start.
            offset = 0
            state["resync_signature"] = bool(state.get("last_usage_signature") or steps > 0)
            state["skipped_overlong"] = bool(state.get("skipped_overlong"))
        checkpoint_hash = state.get("checkpoint_hash")
        checkpoint_ok = True
        if offset and isinstance(checkpoint_hash, str) and same_file and offset <= st.st_size:
            with path.open("rb") as stream:
                start_hash = max(0, offset - 64)
                stream.seek(start_hash)
                checkpoint_ok = hashlib.sha256(stream.read(offset - start_hash)).hexdigest() == checkpoint_hash
        if offset > st.st_size or not checkpoint_ok:
            # Truncation/rewrite of the same session invalidates the offset, not
            # the session's prior count or already-latched rotation reasons.
            offset = 0
            state["resync_signature"] = bool(state.get("last_usage_signature") or steps > 0)
        state.update(session_id=sid, device=st.st_dev, inode=st.st_ino,
                     session_file=str(path), steps=steps, offset=offset)

        # A large session needs only stat and the already-verified bounded first
        # metadata line. Avoid body scanning and write only the small sticky state.
        if st.st_size >= FILE_LIMIT:
            state["file_limit_seen"] = True
            metrics["modelsteps"] = None
            coverage["usage_scan"] = "skipped_file_threshold"
            _atomic_state(state_path, state)
            return metrics, coverage, state

        discard_partial = bool(state.get("discard_partial_line"))
        scan_budget = SCAN_BUDGET // 2
        cursor = min(offset, st.st_size)
        buffer_start = cursor
        pending = bytearray()
        scan_bytes = 0
        first_chunk_size = None
        skipped = bool(state.get("skipped_overlong"))
        stopped_at_limit = steps >= STEP_LIMIT
        with path.open("rb") as stream:
            while cursor < st.st_size and not stopped_at_limit:
                chunk_start = cursor
                stream.seek(chunk_start)
                chunk = stream.read(min(scan_budget, st.st_size - chunk_start))
                if first_chunk_size is None:
                    first_chunk_size = len(chunk)
                if not chunk:
                    break
                cursor += len(chunk)
                scan_bytes += len(chunk)
                records = chunk
                if discard_partial:
                    newline = chunk.find(b"\n")
                    if newline < 0:
                        state["offset"] = cursor
                        skipped = True
                        break
                    consumed = newline + 1
                    buffer_start = chunk_start + consumed
                    state["offset"] = buffer_start
                    records = chunk[consumed:]
                    discard_partial = False
                if records:
                    if not pending:
                        buffer_start = chunk_start + (len(chunk) - len(records))
                    pending.extend(records)
                    while True:
                        newline = pending.find(b"\n")
                        if newline < 0:
                            break
                        line = bytes(pending[:newline])
                        if line.endswith(b"\r"):
                            line = line[:-1]
                        line_end = buffer_start + newline + 1
                        del pending[:newline + 1]
                        buffer_start = line_end
                        state["offset"] = line_end
                        if len(line) > LINE_LIMIT:
                            skipped = True
                            continue
                        try:
                            obj = json.loads(line.decode("utf-8"))
                        except (UnicodeError, json.JSONDecodeError):
                            continue
                        _, signature = _token_metadata(obj)
                        if signature is not None:
                            previous = state.get("last_usage_signature")
                            if state.get("resync_signature"):
                                if isinstance(previous, (tuple, list)) and len(previous) == len(_USAGE_FIELDS):
                                    if signature[-1] <= previous[-1]:
                                        if tuple(signature) == tuple(previous):
                                            state["resync_signature"] = False
                                        continue
                                    state["resync_signature"] = False
                                else:
                                    continue
                            if signature != previous:
                                steps += 1
                                state["last_usage_signature"] = signature
                                if steps >= STEP_LIMIT:
                                    stopped_at_limit = True
                                    break
                    if stopped_at_limit:
                        break
                    if pending and len(pending) > LINE_LIMIT:
                        # Yield at an unfinished overlong line; the next call
                        # resumes in bounded chunks until its newline arrives.
                        state["offset"] = cursor
                        discard_partial = True
                        skipped = True
                        pending.clear()
                        break
        state["discard_partial_line"] = discard_partial
        state["steps"] = steps
        state["skipped_overlong"] = skipped

        new_offset = state.get("offset", cursor)
        checkpoint_start = max(0, new_offset - 64)
        with path.open("rb") as stream:
            stream.seek(checkpoint_start)
            state["checkpoint_hash"] = hashlib.sha256(stream.read(new_offset - checkpoint_start)).hexdigest()

        # Tail sampling is independent of the incremental checkpoint. Walk every
        # bounded line backwards; if no usage snapshot is present, report unknown.
        tail_budget = max(0, SCAN_BUDGET - (first_chunk_size or 0))
        tail_start = max(0, st.st_size - tail_budget)
        with path.open("rb") as stream:
            stream.seek(tail_start)
            tail = stream.read(min(tail_budget, st.st_size - tail_start))
        if tail_start:
            first_newline = tail.find(b"\n")
            tail = tail[first_newline + 1:] if first_newline >= 0 else b""
        lines = tail.splitlines()
        if tail and not tail.endswith(b"\n") and lines:
            # JSONL may end in a complete line without a trailing newline.
            pass
        for line in reversed(lines):
            if len(line) > LINE_LIMIT:
                continue
            try:
                obj = json.loads(line.decode("utf-8"))
            except (UnicodeError, json.JSONDecodeError):
                continue
            latest_input, _ = _token_metadata(obj)
            if latest_input is not None:
                metrics["latest_step_input_tokens"] = latest_input
                break
        metrics["modelsteps"] = steps
        state["checkpoint_hash"] = state.get("checkpoint_hash")
        _atomic_state(state_path, state)
        sticky_backup = {"session_id": sid,
                         "sticky_rotation_required": state.get("sticky_rotation_required") is True,
                         "sticky_reasons": state.get("sticky_reasons", []),
                         "device": state.get("device"), "inode": state.get("inode"),
                         "session_file": state.get("session_file"),
                         "offset": state.get("offset", 0), "steps": state.get("steps", 0),
                         "last_usage_signature": state.get("last_usage_signature"),
                         "checkpoint_hash": state.get("checkpoint_hash"),
                         "resync_signature": state.get("resync_signature", False),
                         "discard_partial_line": state.get("discard_partial_line", False),
                         "skipped_overlong": state.get("skipped_overlong", False)}
        _atomic_state(state_path.with_suffix(".sticky.json"), sticky_backup)
        if (state.get("discard_partial_line") or state.get("offset", 0) < st.st_size
                or skipped or state.get("resync_signature")):
            coverage["usage_scan"] = "lower_bound"
        else:
            coverage["usage_scan"] = "complete"
        coverage["count_definition"] = "distinct consecutive cumulative total_token_usage tuples"
        coverage["scanned_bytes"] = scan_bytes + len(tail)
        return metrics, coverage, state
    except OSError as exc:
        if sys.platform == "darwin":
            coverage["state_error"] = str(exc)
            coverage["usage_scan"] = "read_or_state_error"
            return metrics, coverage, state
        coverage["usage_scan"] = "read_or_state_error"
        return metrics, coverage, state
    finally:
        os.close(lock_fd)
        try:
            lock_path.unlink()
        except OSError:
            pass


def _latch_reasons(state_path, sid, state, reasons):
    if state_path is None or not reasons:
        return state
    lock_fd = _try_lock(state_path.with_suffix(".lock"))
    if lock_fd is None:
        if sys.platform == "darwin":
            raise OSError("rotation state lock unavailable")
        return state
    try:
        current = _load_state(state_path, sid)
        prior = current.copy()
        current.update(state)
        _merge_sticky(current, prior, state,
                      {"sticky_rotation_required": bool(reasons), "sticky_reasons": reasons})
        _atomic_state(state_path.with_suffix(".sticky.json"), current)
        _atomic_state(state_path, current)
        return current
    except OSError:
        if sys.platform == "darwin":
            raise
        return state
    finally:
        os.close(lock_fd)
        try:
            state_path.with_suffix(".lock").unlink()
        except OSError:
            pass


def _inspect_rotation(request=None, environ=None):
    """Return a compact independent-threshold decision and coverage diagnostic."""
    request = request if isinstance(request, dict) else {}
    env = os.environ if environ is None else environ
    supplied = request.get("session") if isinstance(request.get("session"), dict) else {}
    metrics = {"latest_step_input_tokens": None, "session_file_bytes": None, "modelsteps": None}
    explicit_input = supplied.get("input_tokens")
    explicit_steps = supplied.get("modelsteps")
    if _nonnegative_int(explicit_input):
        metrics["latest_step_input_tokens"] = explicit_input
    if _nonnegative_int(explicit_steps):
        metrics["modelsteps"] = explicit_steps
    coverage = {"session_identity": "actual_id_unavailable", "usage_scan": "not_scanned"}
    requested_id = supplied.get("id")
    actual_id = env.get("CODEX_THREAD_ID")
    sid = None
    if isinstance(actual_id, str) and _UUID.fullmatch(actual_id):
        if requested_id is not None and (not isinstance(requested_id, str)
                                         or requested_id.casefold() != actual_id.casefold()):
            coverage["session_identity"] = "requested_id_mismatch"
        else:
            sid = actual_id.casefold()
    elif actual_id is not None:
        coverage["session_identity"] = "invalid_actual_id"
    elif requested_id is not None:
        coverage["session_identity"] = "provided_id_unverified"

    # Do not derive state paths or touch session files unless the current thread
    # ID comes from the runtime environment and agrees with the request.
    state_dir = _state_dir(request) if sid is not None else None
    state_path = _state_path(state_dir, sid) if sid is not None else None
    state = _load_state(state_path, sid) if state_path is not None else {}
    if sid is not None:
        session = dict(supplied)
        session["id"] = sid
        session["codex_home"] = env.get("CODEX_HOME") or str(Path.home() / ".codex")
        try:
            path, error = _resolve_session(session, state_path)
        except OSError as exc:
            if sys.platform != "darwin":
                raise
            path, error = None, "session_resolution_failed"
            coverage["state_error"] = str(exc)
        if path is not None:
            coverage["session_identity"] = "verified"
            try:
                metrics["session_file_bytes"] = path.stat().st_size
                # If the session exceeds the size limit, only stat and bounded
                # first-line identity were needed. Do not scan its body.
                if metrics["session_file_bytes"] >= FILE_LIMIT:
                    state.update(session_id=sid, session_file=str(path), file_limit_seen=True)
                    coverage["usage_scan"] = "skipped_file_threshold"
                else:
                    scanned, scan_coverage, state = _scan_usage(path, sid, state_path, state)
                    coverage.update(scan_coverage)
                    for field, value in scanned.items():
                        if metrics[field] is None:
                            metrics[field] = value
            except OSError as exc:
                if sys.platform == "darwin":
                    coverage["state_error"] = str(exc)
                else:
                    coverage["session_identity"] = "stat_failed"
        else:
            coverage["session_identity"] = error
    reasons = []
    if metrics["latest_step_input_tokens"] is not None and metrics["latest_step_input_tokens"] >= INPUT_LIMIT:
        reasons.append("latest_step_input_tokens>=500000")
    if metrics["session_file_bytes"] is not None and metrics["session_file_bytes"] >= FILE_LIMIT:
        reasons.append("session_file_bytes>=500MiB")
    if metrics["modelsteps"] is not None and metrics["modelsteps"] >= STEP_LIMIT:
        reasons.append("modelsteps>=450")
    if state_path is not None and coverage["session_identity"] == "verified" and "state_error" not in coverage:
        try:
            state = _latch_reasons(state_path, sid, state, reasons)
        except OSError as exc:
            if sys.platform != "darwin":
                raise
            coverage["state_error"] = str(exc)
    sticky = state.get("sticky_rotation_required") is True
    saved_reasons = state.get("sticky_reasons", [])
    if sticky and isinstance(saved_reasons, list):
        reasons = sorted(set(reasons).union(str(item) for item in saved_reasons))
    known = sum(value is not None for value in metrics.values())
    coverage["metrics_known"] = known
    coverage["metrics_total"] = 3
    coverage["overall"] = "partial" if known < 3 else "complete"
    result = {"rotation_required": bool(reasons) or sticky,
              "rotation": {"metrics": metrics, "reasons": reasons, "coverage": coverage}}
    if "state_error" in coverage:
        result["rotation_pending"] = True
        if not result["rotation_required"]:
            result["rotation_required"] = None
    return result


def inspect_rotation(request=None, environ=None):
    try:
        return _inspect_rotation(request, environ)
    except (OSError, UnicodeError, ValueError) as exc:
        if sys.platform != "darwin":
            raise
        supplied = request.get("session", {}) if isinstance(request, dict) else {}
        supplied = supplied if isinstance(supplied, dict) else {}
        inputs = supplied.get("input_tokens")
        steps = supplied.get("modelsteps")
        inputs = inputs if _nonnegative_int(inputs) else None
        steps = steps if _nonnegative_int(steps) else None
        reasons = []
        if inputs is not None and inputs >= INPUT_LIMIT:
            reasons.append("latest_step_input_tokens>=500000")
        if steps is not None and steps >= STEP_LIMIT:
            reasons.append("modelsteps>=450")
        return {"rotation_required": True if reasons else None, "rotation_pending": True,
                "rotation": {"metrics": {"latest_step_input_tokens": inputs,
                "session_file_bytes": None, "modelsteps": steps}, "reasons": reasons,
                "coverage": {"overall": "unknown", "state_error": str(exc)}}}
