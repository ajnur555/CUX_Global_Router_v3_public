"""Low-data CUX session rotation sensor.

Only trusted usage metadata and bounded JSONL metadata are observed. Prompts
and model output are never copied into the checkpoint.
"""
from __future__ import annotations

import codecs
from contextlib import nullcontext
from contextvars import ContextVar
import hashlib
import json
import os
from pathlib import Path
import re
import sys

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)

from cux_usage_json import USAGE_FIELDS as _USAGE_FIELDS, UsageJSON

INPUT_LIMIT = 650_000
FILE_LIMIT = 650 * 1024 * 1024
STEP_LIMIT = 585
SCAN_BUDGET = 1024 * 1024
LINE_LIMIT = 256 * 1024
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_store = ContextVar("cux_rotation_store", default=None)
_OBSOLETE_ROTATION_REASONS = {
    "latest_step_input_tokens>=180000",
    "session_file_bytes>=50MiB",
    "latest_step_input_tokens>=260000",
    "session_file_bytes>=300MiB",
    "latest_step_input_tokens>=500000",
    "session_file_bytes>=500MiB",
    "modelsteps>=450",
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


def _state_dir(request, environ):
    from cux_rotation_store import RotationStore
    session = request.get("session") if isinstance(request.get("session"), dict) else {}
    sid = environ.get("CODEX_THREAD_ID").casefold()
    store = RotationStore(sid, session.get("file"), sid)
    _store.set(store)
    return store.ctx.project_root / ".cux" / store.unit


def _state_path(state_dir, sid):
    return state_dir / (sid + ".json") if state_dir is not None else None


def _private_fs(path):
    return _store.get() if path is not None else None


def _load_state(path, sid):
    if path is None:
        return {}
    try:
        data, sticky = _store.get().read()
        for key, value in sticky.items():
            if key not in {"session_id", "sticky_rotation_required", "sticky_reasons"}:
                data.setdefault(key, value)
        _normalize_sticky_state(data)
        _merge_sticky(data, _normalize_sticky_state(sticky))
        if isinstance(data.get("last_usage_signature"), list):
            data["last_usage_signature"] = tuple(data["last_usage_signature"])
        return data
    except (OSError, ValueError, UnicodeError, TypeError) as exc:
        raise OSError("rotation state unavailable or invalid") from exc


def _atomic_state(path, data):
    if path is None:
        return
    try:
        _store.get().write(path.name.endswith(".sticky.json"), data)
    except (OSError, ValueError, UnicodeError, TypeError) as exc:
        raise OSError("rotation state update unavailable") from exc

def _metadata_id(path):
    try:
        with path.open("rb") as stream:
            line = stream.readline(LINE_LIMIT + 1)
            if len(line) <= LINE_LIMIT:
                obj = json.loads(line.decode("utf-8"))
            else:
                paths = {("type",), ("id",), ("payload", "id"),
                         ("payload", "session_id"), ("payload", "thread_source"),
                         ("payload", "source"), ("payload", "source", "subagent")}
                parser = UsageJSON(_decode_chunks(_record_chunks(stream, line, path.stat().st_size)), paths)
                obj = parser.parse()
                if parser.oversized:
                    return None
    except (OSError, UnicodeError, ValueError, RecursionError):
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
    """Return input count, cumulative signature and whether usage is incomplete."""
    if not isinstance(obj, dict):
        return None, None, False
    payload = obj.get("payload") if isinstance(obj.get("payload"), dict) else obj
    if payload.get("type") != "token_count" and obj.get("type") != "token_count":
        return None, None, False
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
    return latest_input, signature, total is not None and signature is None


_SCAN_VERSION = 2


def _record_chunks(stream, first, end):
    chunk = first
    while chunk:
        yield chunk
        if chunk.endswith(b"\n") or stream.tell() >= end:
            return
        chunk = stream.readline(min(SCAN_BUDGET // 2, end - stream.tell()))


def _decode_chunks(chunks):
    decoder = codecs.getincrementaldecoder("utf-8")()
    for chunk in chunks:
        yield decoder.decode(chunk)
    yield decoder.decode(b"", final=True)


def _ends_with_newline(stream):
    pos = stream.tell()
    stream.seek(pos - 1)
    last = stream.read(1)
    stream.seek(pos)
    return last == b"\n"


def _try_lock(lock_path):
    try:
        lock = _store.get().lock()
        lock.__enter__()
        return lock
    except (OSError, ValueError, RuntimeError):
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


def _usage_sequence(value):
    if not isinstance(value, list) or len(value) > STEP_LIMIT:
        return []
    if any(not isinstance(item, (list, tuple)) or len(item) != len(_USAGE_FIELDS)
           for item in value):
        return []
    return [tuple(item) for item in value]


def _replay_extra(old, current):
    """Keep the greatest suffix proven new at any replay prefix."""
    if not old or not current:
        return 0
    # All starts that can still explain the whole observed prefix as old
    # history must be ruled out before counting from an anchor.
    starts = list(range(len(old)))
    last_anchor = None
    fixed_anchor = None
    for index, value in enumerate(current):
        if fixed_anchor is not None:
            continue
        starts = [start for start in starts
                  if start + index < len(old) and old[start + index] == value]
        if value == old[-1]:
            last_anchor = index
        if not starts and last_anchor is not None:
            fixed_anchor = last_anchor
    return len(current) - fixed_anchor - 1 if fixed_anchor is not None else 0


def _scan_usage(path, sid, state_path, state):
    metrics = {"latest_step_input_tokens": None, "modelsteps": None}
    coverage = {"usage_scan": "unknown"}
    if state_path is None:
        lock_fd = nullcontext()
        lock_fd.__enter__()
    else:
        lock_fd = _try_lock(state_path.with_suffix(".lock"))
    if lock_fd is None:
        if _private_fs(state_path) is not None:
            coverage["state_error"] = "rotation state lock unavailable"
            coverage["usage_scan"] = "concurrent_scan_skipped"
            return metrics, coverage, state
        coverage["usage_scan"] = "concurrent_scan_skipped"
        return metrics, coverage, state
    capped_input_state = None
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
        if st.st_size >= FILE_LIMIT:
            state.update(session_id=sid, session_file=str(path), file_limit_seen=True)
            coverage["usage_scan"] = "skipped_file_threshold"
            _atomic_state(state_path, state)
            return metrics, coverage, state
        same_file = state.get("device") == st.st_dev and state.get("inode") == st.st_ino
        checkpoint_hash = state.get("checkpoint_hash")
        checkpoint_ok = same_file
        if offset and isinstance(checkpoint_hash, str) and offset <= st.st_size:
            with path.open("rb") as stream:
                start_hash = max(0, offset - 64)
                stream.seek(start_hash)
                checkpoint_ok = hashlib.sha256(stream.read(offset - start_hash)).hexdigest() == checkpoint_hash

        # Older scans could discard a line or save an offset inside it. Rebuild
        # from the beginning once; keep any already-issued threshold latch.
        changed = not same_file or offset > st.st_size or not checkpoint_ok
        discard_partial = state.get("discard_partial_line")
        skipped = state.get("skipped_overlong") or discard_partial
        legacy = (state.get("scan_version") != _SCAN_VERSION or skipped or
                  state.get("resync_signature"))
        previous = state.get("last_usage_signature")
        if isinstance(previous, list):
            previous = tuple(previous)
        target = state.get("resync_target")
        floor = state.get("resync_floor", 0)
        sequence = _usage_sequence(state.get("usage_sequence"))
        old_sequence = _usage_sequence(state.get("resync_sequence"))
        if not _nonnegative_int(floor):
            floor = 0
        # v3.5.21 stored at most 450 signatures, even when its step count
        # continued to advance. Recount once while the original checkpoint is
        # still available, so later replacement can use the complete history.
        capped_prefix = (sequence if same_file and checkpoint_ok and offset
                         and isinstance(checkpoint_hash, str)
                         and len(sequence) == 450 and 450 < steps < STEP_LIMIT
                         and not (target or floor or old_sequence or legacy)
                         else None)
        replay_offset = None
        lost_position = False
        if changed or legacy or capped_prefix is not None:
            if offset or steps:
                # Only a recount at the saved byte position can confirm a copy.
                # A signature can recur earlier in the very same history.
                lost_position = True
                if checkpoint_ok and offset and not (target or floor or state.get("resync_signature")):
                    replay_offset = offset
                if not target:
                    target = previous
                floor = max(floor, steps)
                if not old_sequence and len(sequence) == steps:
                    old_sequence = sequence
            if steps >= STEP_LIMIT:
                _merge_sticky(state, {"sticky_reasons": ["modelsteps>=585"]})
            old_input = state.get("latest_step_input_tokens")
            if _nonnegative_int(old_input) and old_input >= INPUT_LIMIT:
                if capped_prefix is not None:
                    capped_input_state = state.copy()
                else:
                    _merge_sticky(state, {"sticky_reasons": ["latest_step_input_tokens>=650000"]})
            offset = steps = 0
            previous = None
            sequence = []
            state["latest_step_input_tokens"] = None
        if isinstance(target, list):
            target = tuple(target)
        if not isinstance(target, tuple) or len(target) != len(_USAGE_FIELDS):
            target = None
        state.update(session_id=sid, device=st.st_dev, inode=st.st_ino,
                     session_file=str(path), steps=steps, offset=offset,
                     scan_version=_SCAN_VERSION, skipped_overlong=False,
                     discard_partial_line=False, resync_signature=False)
        incomplete = bool(state.get("usage_incomplete"))
        tail_step = False
        tail_pending = False
        latest = state.get("latest_step_input_tokens")
        visible_latest = latest
        scan_bytes = 0
        # Read each record in bounded chunks. Long records are validated and
        # projected to usage fields without keeping their message bodies.
        with path.open("rb") as stream:
            stream.seek(offset)
            while stream.tell() < st.st_size:
                start = stream.tell()
                first = stream.readline(min(LINE_LIMIT + 1, st.st_size - start))
                if not first:
                    incomplete = True
                    break
                chunks = _record_chunks(stream, first, st.st_size)
                obj = None
                invalid = False
                try:
                    if len(first) <= LINE_LIMIT:
                        obj = json.loads(first.decode("utf-8"))
                    else:
                        obj = UsageJSON(_decode_chunks(chunks)).parse()
                except (UnicodeError, ValueError, RecursionError):
                    invalid = True
                # A failed parser may have stopped before the end of the record.
                for _ in chunks:
                    pass
                end = stream.tell()
                scan_bytes += end - start
                if end <= start:
                    incomplete = True
                    break
                complete = _ends_with_newline(stream)
                if not complete:
                    # An unfinished append is retried from its beginning. A valid
                    # final JSON value is visible for this inspection only.
                    if not invalid:
                        input_value, signature, bad_usage = _token_metadata(obj)
                        tail_pending = bad_usage
                        if input_value is not None:
                            visible_latest = input_value
                        tail_step = signature is not None and signature != previous
                    else:
                        tail_pending = True
                elif invalid:
                    incomplete = True
                else:
                    input_value, signature, bad_usage = _token_metadata(obj)
                    incomplete = incomplete or bad_usage
                    if input_value is not None:
                        latest = input_value
                        visible_latest = input_value
                    if signature is not None:
                        if signature != previous:
                            steps += 1
                            if len(sequence) == steps - 1 and len(sequence) < STEP_LIMIT:
                                sequence.append(signature)
                        previous = signature
                if replay_offset is not None and end >= replay_offset:
                    # The old scanner could checkpoint inside a discarded line
                    # and miss usage records. The new count may then be higher.
                    if ((skipped and steps >= floor and (discard_partial or end == replay_offset)) or
                            (complete and end == replay_offset and steps == floor and previous == target
                             and (capped_prefix is None or sequence[:450] == capped_prefix))):
                        lost_position = False
                        floor = 0
                        target = None
                        old_sequence = []
                    replay_offset = None
                if not complete:
                    break
                offset = end
        if capped_input_state is not None and lost_position:
            _merge_sticky(state, {"sticky_reasons": ["latest_step_input_tokens>=650000"]})
        incomplete = incomplete or lost_position
        state.update(offset=offset, steps=steps, last_usage_signature=previous,
                     latest_step_input_tokens=latest, usage_incomplete=incomplete,
                     resync_target=target, resync_floor=floor,
                     usage_sequence=sequence, resync_sequence=old_sequence)
        checkpoint_start = max(0, offset - 64)
        with path.open("rb") as stream:
            stream.seek(checkpoint_start)
            state["checkpoint_hash"] = hashlib.sha256(stream.read(offset - checkpoint_start)).hexdigest()
        metrics["latest_step_input_tokens"] = visible_latest
        current_sequence = sequence + ([signature] if tail_step and len(sequence) == steps
                                       and len(sequence) < STEP_LIMIT else [])
        metrics["modelsteps"] = max(steps + tail_step, floor + _replay_extra(old_sequence, current_sequence))
        if tail_step and metrics["modelsteps"] >= STEP_LIMIT:
            _merge_sticky(state, {"sticky_reasons": ["modelsteps>=585"]})
        _atomic_state(state_path, state)
        capped_input_state = None
        sticky_backup = {"session_id": sid,
                         "sticky_rotation_required": state.get("sticky_rotation_required") is True,
                         "sticky_reasons": state.get("sticky_reasons", []),
                         "device": state.get("device"), "inode": state.get("inode"),
                         "session_file": state.get("session_file"),
                         "offset": state.get("offset", 0), "steps": state.get("steps", 0),
                         "last_usage_signature": state.get("last_usage_signature"),
                         "checkpoint_hash": state.get("checkpoint_hash"),
                         "scan_version": state.get("scan_version"),
                         "latest_step_input_tokens": state.get("latest_step_input_tokens"),
                         "usage_incomplete": state.get("usage_incomplete", False),
                         "resync_target": state.get("resync_target"),
                         "resync_floor": state.get("resync_floor", 0),
                         "usage_sequence": state.get("usage_sequence", []),
                         "resync_sequence": state.get("resync_sequence", []),
                         "resync_signature": False, "discard_partial_line": False,
                         "skipped_overlong": False}
        _atomic_state(state_path.with_suffix(".sticky.json") if state_path is not None else None, sticky_backup)
        coverage["usage_scan"] = "lower_bound" if incomplete or target or floor or tail_pending else "complete"
        coverage["count_definition"] = "distinct consecutive cumulative total_token_usage tuples"
        coverage["scanned_bytes"] = scan_bytes
        return metrics, coverage, state
    except OSError as exc:
        if capped_input_state is not None:
            state = capped_input_state
            if lost_position:
                _merge_sticky(state, {"sticky_reasons": ["latest_step_input_tokens>=650000"]})
        if _private_fs(state_path) is not None:
            coverage["state_error"] = str(exc)
            coverage["usage_scan"] = "read_or_state_error"
            return metrics, coverage, state
        coverage["usage_scan"] = "read_or_state_error"
        return metrics, coverage, state
    finally:
        lock_fd.__exit__(None, None, None)


def _latch_reasons(state_path, sid, state, reasons):
    if state_path is None or not reasons:
        return state
    lock_fd = _try_lock(state_path.with_suffix(".lock"))
    if lock_fd is None:
        if _private_fs(state_path) is not None:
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
        if _private_fs(state_path) is not None:
            raise
        return state
    finally:
        lock_fd.__exit__(None, None, None)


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
    state_dir = None
    if sid is not None:
        try:
            state_dir = _state_dir(request, env)
        except (OSError, ValueError, UnicodeError) as exc:
            coverage["state_error"] = str(exc)
    state_path = _state_path(state_dir, sid) if sid is not None else None
    surviving_sticky = {}
    try:
        state = _load_state(state_path, sid) if state_path is not None else {}
    except OSError as exc:
        coverage["state_error"] = str(exc)
        try:
            surviving_sticky = _normalize_sticky_state(_store.get().read_surviving_sticky())
        except (OSError, ValueError, UnicodeError, TypeError):
            pass
        # Never use the backup's progress or write a damaged unit. Independent
        # transcript metrics can still be counted without a state path.
        state_path = None
        state = {}
    if sid is not None:
        session = dict(supplied)
        session["id"] = sid
        session["codex_home"] = env.get("CODEX_HOME") or str(Path.home() / ".codex")
        try:
            path, error = _resolve_session(session, state_path)
        except OSError as exc:
            if _private_fs(state_path) is None:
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
                if _private_fs(state_path) is not None:
                    coverage["state_error"] = str(exc)
                else:
                    coverage["session_identity"] = "stat_failed"
        else:
            coverage["session_identity"] = error
    reasons = []
    if metrics["latest_step_input_tokens"] is not None and metrics["latest_step_input_tokens"] >= INPUT_LIMIT:
        reasons.append("latest_step_input_tokens>=650000")
    if metrics["session_file_bytes"] is not None and metrics["session_file_bytes"] >= FILE_LIMIT:
        reasons.append("session_file_bytes>=650MiB")
    if metrics["modelsteps"] is not None and metrics["modelsteps"] >= STEP_LIMIT:
        reasons.append("modelsteps>=585")
    if state_path is not None and coverage["session_identity"] == "verified" and "state_error" not in coverage:
        try:
            state = _latch_reasons(state_path, sid, state, reasons)
        except OSError as exc:
            if _private_fs(state_path) is None:
                raise
            coverage["state_error"] = str(exc)
    _merge_sticky(state, surviving_sticky)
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
    if "state_error" in coverage or state_path is None:
        result["rotation_pending"] = True
        if not result["rotation_required"]:
            result["rotation_required"] = None
    return result


def inspect_rotation(request=None, environ=None):
    token = _store.set(None)
    try:
        return _inspect_rotation(request, environ)
    except (OSError, UnicodeError, ValueError) as exc:
        supplied = request.get("session", {}) if isinstance(request, dict) else {}
        supplied = supplied if isinstance(supplied, dict) else {}
        inputs = supplied.get("input_tokens")
        steps = supplied.get("modelsteps")
        inputs = inputs if _nonnegative_int(inputs) else None
        steps = steps if _nonnegative_int(steps) else None
        reasons = []
        if inputs is not None and inputs >= INPUT_LIMIT:
            reasons.append("latest_step_input_tokens>=650000")
        if steps is not None and steps >= STEP_LIMIT:
            reasons.append("modelsteps>=585")
        return {"rotation_required": True if reasons else None, "rotation_pending": True,
                "rotation": {"metrics": {"latest_step_input_tokens": inputs,
                "session_file_bytes": None, "modelsteps": steps}, "reasons": reasons,
                "coverage": {"overall": "unknown", "state_error": str(exc)}}}
    finally:
        _store.reset(token)
