"""Operation-scoped adapter between lifecycle transitions and the pair CAS."""
from contextlib import nullcontext
from functools import wraps
import hashlib
import json
import os
import time

import cux_artifacts_binding as binding
import cux_artifacts_migration as migration
import cux_artifacts_project as project
import cux_handoff_store as store
from cux_handoff_context import _current, active

_MACHINE_LOCK_ACTIONS = frozenset({
    "bind_existing_successor",
    "confirm_existing_successor",
})

_MACHINE_TRANSITION_ACTIONS = frozenset({
    "mark_pending_creation", "record_created", "record_creation_error",
    "record_no_creation", "reconcile_creation", "correct_prepared_project",
    "reconcile_prepared_direction",
})

_STORAGE_ERRORS = (
    binding.BindingError,
    migration.MigrationError,
    project.ProjectArtifactPathError,
    project.ProjectArtifactOwnerError,
    OSError,
)


def root():
    return _current.get().root


def acquire(root_override, source, env):
    if active():
        return root(), None, None
    error, fs = env["HandoffError"], env["_private_fs"]
    folder = env["_safe_root"](env["_test_root"](root_override, source))
    try:
        folder.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise error(f"cannot create handoff directory: {exc}") from exc
    folder = env["_safe_root"](folder)
    lock = folder / ".lock"
    try:
        mac = fs(lock)
        fd = mac.create_file(lock) if mac is not None else os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise error("handoff is locked by another operation; retry only after reconciliation") from exc
    except OSError as exc:
        raise error(f"cannot acquire handoff lock: {exc}") from exc
    try:
        os.write(fd, str(os.getpid()).encode("ascii"))
    except BaseException:
        os.close(fd)
        lock.unlink()
        raise
    os.close(fd)
    return folder, lock, None


def release(lock, fd):
    if lock is not None:
        try:
            lock.unlink()
        except FileNotFoundError:
            pass


def _encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def _digest(value):
    return hashlib.sha256(value).hexdigest()


class Operation:
    def __init__(self, source, root, pair, ctx):
        self.source, self.root, self.expected, self.ctx = source, root, pair, ctx
        self.files = dict(pair) if pair is not None else {name: None for name in store.MEMBERS}

    def member(self, path):
        if path.parent != self.root or path.name not in store.MEMBERS:
            raise ValueError("path is outside the current handoff unit")
        return path.name

    def read(self, path):
        value = self.files[self.member(path)]
        if value is None:
            raise FileNotFoundError(str(path))
        return value

    def commit(self):
        intent = self.files[store.INTENT]
        if intent is not None:
            obj = json.loads(intent)
            if isinstance(obj, dict) and obj.get("state") == "complete":
                obj["handoff_sha256"] = _digest(self.files[store.HANDOFF])
                obj["receipt_sha256"] = _digest(self.files[store.RECEIPT])
                self.files[store.INTENT] = _encoded(obj)
        store.write_pair(self.source, self.files, expected=self.expected, ctx=self.ctx)
        self.expected = dict(self.files)


def exists(path):
    op = _current.get()
    return path.is_file() if op is None else op.files[op.member(path)] is not None


def read(path):
    return _current.get().read(path)


def receipt(path, error):
    try:
        value = json.loads(read(path).decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise error("existing creation receipt is unreadable; reconcile manually") from exc
    if not isinstance(value, dict):
        raise error("existing creation receipt is malformed; reconcile manually")
    return value


def _read_receipt(ctx, unit, source, project_id, error, *, allow_empty_new=False, correction=None):
    try:
        raw = migration.read_handoff_receipt(ctx, unit)
    except migration.MigrationError:
        if allow_empty_new:
            try:
                marker, _ = migration._read_marker(ctx, unit)
            except _STORAGE_ERRORS:
                raise error("project handoff storage is unavailable or invalid") from None
            if (
                marker.get("unit") == unit
                and marker.get("thread_id") == source
                and marker.get("project_id") == project_id
                and marker.get("kind") == "new"
                and marker.get("state") == "authorized"
                and marker.get("hashes") == {}
                and isinstance(marker.get("sources"), dict)
                and set(marker["sources"]) == store.MEMBERS
                and all(value is None for value in marker["sources"].values())
            ):
                return None, None
        raise error("project handoff storage is unavailable or invalid") from None
    except _STORAGE_ERRORS:
        raise error("project handoff storage is unavailable or invalid") from None
    try:
        value = json.loads(raw.decode("utf-8"))
    except (AttributeError, UnicodeError, json.JSONDecodeError):
        raise error("existing creation receipt is unreadable; reconcile manually") from None
    if not isinstance(value, dict):
        raise error("existing creation receipt is malformed; reconcile manually")
    if value.get("source_thread_id") != source:
        raise error("handoff receipt source does not match the requested source")
    prior_project = correction.get("old_project_id") if isinstance(correction, dict) else None
    correction_allowed = (isinstance(correction, dict) and correction.get("current_project_id") == project_id
                          and isinstance(prior_project, str) and value.get("project_id") == prior_project)
    if value.get("project_id") != project_id and not correction_allowed:
        raise error("handoff receipt project does not match the current project")
    return raw, value


def text(path, value):
    op = _current.get()
    if op.member(path) != store.HANDOFF:
        raise ValueError("text write is not a handoff")
    op.files[store.HANDOFF] = value.encode("utf-8")


def write_json(path, value):
    op = _current.get()
    name = op.member(path)
    if name not in (store.RECEIPT, store.INTENT):
        raise ValueError("unexpected handoff JSON member")
    op.files[name] = _encoded(value)
    op.commit()


def intent_pending(root):
    op = _current.get()
    if root != op.root:
        raise ValueError("wrong handoff root")
    raw = op.files[store.INTENT]
    if raw is None:
        return False
    obj = json.loads(raw)
    if not isinstance(obj, dict) or obj.get("state") != "complete":
        return True
    if (set(obj) != {"state", "intent", "handoff_sha256", "receipt_sha256"}
            or obj["handoff_sha256"] != _digest(op.files[store.HANDOFF])
            or obj["receipt_sha256"] != _digest(op.files[store.RECEIPT])):
        raise ValueError("completed direction intent does not match the pair")
    return False


def finish_intent(path):
    op = _current.get()
    if op.member(path) != store.INTENT:
        raise ValueError("unexpected direction intent path")
    intent = json.loads(op.read(path))
    op.files[store.INTENT] = _encoded({"state": "complete", "intent": intent,
                                      "handoff_sha256": _digest(op.files[store.HANDOFF]),
                                      "receipt_sha256": _digest(op.files[store.RECEIPT])})
    op.commit()


class _ReceiptView:
    def __init__(self, path):
        self.path = path

    def read_bytes(self):
        return read(self.path)


def receipt_view(path):
    return _ReceiptView(path) if active() else path


def record_creation_error(request, receipt, path, root_override, env):
    error, source = env["HandoffError"], receipt["source_thread_id"]
    if env["_current_thread_id"]() != source:
        raise error("only the source may record a terminal creation result")
    state, attempts = receipt.get("state"), receipt.get("creation_attempts")
    last = attempts[-1] if isinstance(attempts, list) and attempts else None
    repeated = (state == "creation_error" and isinstance(last, dict)
                and last.get("operation_id") == request["operation_id"]
                and last.get("result") == "creation_error"
                and last.get("error_ref") == request["error_ref"]
                and last.get("error_reason") == request["error_reason"]
                and last.get("completion_kind") == request.get("completion_kind"))
    if not repeated:
        if state not in {"pending_creation", "creation_unknown"}:
            raise error("record_creation_error requires a pending or unknown create_thread call")
        if request["operation_id"] != receipt.get("operation_id"):
            raise error("record_creation_error operation_id does not match the active attempt")
        if not isinstance(last, dict) or last.get("operation_id") != request["operation_id"]:
            raise error("durable creation attempt is missing; reconcile manually")
        last.update(result="creation_error", terminal_result="creation_error",
                    error_ref=env["_text"](request["error_ref"], "error_ref", 512),
                    error_reason=env["_text"](request["error_reason"], "error_reason", 1000),
                    completion_kind=request.get("completion_kind"),
                    failed_at_epoch_ms=time.time_ns() // 1_000_000)
        receipt["state"] = "creation_error"
        env["_atomic_json"](path, receipt)
    if last.get("completion_kind") in {"rpc_error", "rpc_timeout", "permission_denied"}:
        if not env["_release_create_lock"](source, last["operation_id"], root_override):
            raise error("creation result recorded but machine lock belongs to another operation")
    result = {"status": "creation_error", "receipt": receipt}
    if repeated:
        result["idempotent"] = True
    return result


def operation(fn):
    @wraps(fn)
    def wrapper(request, *, root_override=None):
        if root_override is not None:
            return fn(request, root_override=root_override)
        env = fn.__globals__
        data, action = env["_check_request"](request)
        source = data["source_thread_id"]
        if action == "successor_profile":
            return fn(request, root_override=None)
        if action in _MACHINE_LOCK_ACTIONS:
            expected = data["successor_thread_id"] if action == "confirm_existing_successor" else source
            if env["_current_thread_id"]() != expected:
                raise env["HandoffError"]("actual runtime thread ID does not match the existing successor operation")
        if action in _MACHINE_TRANSITION_ACTIONS | _MACHINE_LOCK_ACTIONS:
            try:
                import cux_handoff_machine as machine
                machine.verify_transition(machine.directory())
            except (ValueError, OSError):
                raise env["HandoffError"]("machine create-thread transition is unavailable") from None
        try:
            ctx = project.resolve_project_context()
        except binding.BindingError:
            raise env["HandoffError"]("current project binding is unavailable; handoff is blocked") from None
        except (project.ProjectArtifactPathError, project.ProjectArtifactOwnerError, OSError):
            raise env["HandoffError"]("project handoff storage is unavailable; handoff is blocked") from None
        project_id = getattr(ctx, "project_id", None)
        if not isinstance(project_id, str) or not project_id or project_id != project_id.strip():
            raise env["HandoffError"]("current project identity is unavailable; handoff is blocked")
        if "project_id" in data and data["project_id"] != project_id:
            raise env["HandoffError"]("request project does not match the current project")
        unit = store._unit(source)
        root = ctx.project_root / ".cux" / "handoffs" / source
        if action == "bootstrap_status":
            if env["_current_thread_id"]() != data["successor_thread_id"]:
                raise env["HandoffError"]("actual runtime thread ID does not match the requested successor")
        guard = nullcontext() if action in {"bootstrap_status", "status"} else project.project_lock(ctx, unit + "/.operation")
        writers = nullcontext() if action in {"bootstrap_status", "status"} else migration.handoff_writers(ctx, unit)
        try:
            with writers, guard:
                raw_receipt, current_receipt = _read_receipt(
                    ctx, unit, source, project_id, env["HandoffError"], allow_empty_new=(action == "prepare"),
                    correction=data.get("project_correction") if action == "correct_prepared_project" else None,
                )
                if action == "bootstrap_status":
                    orphan = env["_orphan_bootstrap_result"](data, current_receipt)
                    if orphan is not None:
                        return orphan
                pair = store.read_pair(source, allow_new=True, ctx=ctx)
                if pair is None:
                    if action != "prepare":
                        raise env["HandoffError"]("checkpoint is missing; prepare it before lifecycle transitions")
                elif raw_receipt is None or pair[store.RECEIPT] != raw_receipt:
                    raise env["HandoffError"]("handoff receipt revision changed")
                op = Operation(source, root, pair, ctx)
                token = _current.set(op)
                try:
                    if action == "bootstrap_status":
                        env["_validate_checkpoint"](root / store.HANDOFF, current_receipt, source)
                        return env["_bootstrap_status_result"](data, current_receipt)
                    return fn(request, root_override=None)
                finally:
                    _current.reset(token)
        except env["HandoffError"]:
            raise
        except _STORAGE_ERRORS:
            raise env["HandoffError"]("project handoff storage is unavailable or invalid") from None
    return wrapper
