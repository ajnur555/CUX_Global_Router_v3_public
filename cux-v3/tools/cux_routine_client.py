"""Role-bound Routine succession client; CUX ownership remains separate."""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
import sys
import uuid
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)

import cux_handoff as handoff
from cux_native_epoch import MAX_RECORD_BYTES, parse_native_session_meta


# The server's existing Routine-36-4 receipt contract, shared with the Panel
# scenario client.  Neither the name of a subject nor this response proves it.
BINDING = ("operation_id", "creation_attempt", "handoff_sha256", "project_id",
           "native_project_id", "direction_id", "subject_id", "device_id",
           "predecessor_thread_id", "successor_thread_id", "successor_title",
           "created_epoch", "project_token_hash", "profile", "api_only",
           "courier_continuity")


class RoutineError(ValueError):
    pass


class AuthorityUnavailable(RoutineError):
    """The verified own-assignment/credential adapter is not yet supplied."""


def _uuid(value):
    if not isinstance(value, str):
        raise RoutineError("invalid UUID")
    try:
        if str(uuid.UUID(value)) != value:
            raise ValueError
    except ValueError:
        raise RoutineError("invalid UUID") from None
    return value


def _guard_path(path, *, directory=False, missing=False):
    """Check every component without following a Windows reparse point."""
    if not path.is_absolute() or ".." in path.parts:
        raise RoutineError("Routine storage path is invalid")
    for component in (*reversed(path.parents), path):
        try:
            attributes = component.lstat()
        except FileNotFoundError:
            if component == path and missing:
                return False
            raise RoutineError("Routine storage is missing") from None
        except OSError:
            raise RoutineError("Routine storage is inaccessible") from None
        if (stat.S_ISLNK(attributes.st_mode)
                or getattr(attributes, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise RoutineError("Routine storage is redirected")
        if component != path or directory:
            if not stat.S_ISDIR(attributes.st_mode):
                raise RoutineError("Routine storage directory is invalid")
        elif not stat.S_ISREG(attributes.st_mode):
            raise RoutineError("Routine storage file is invalid")
    return True


def _before_release(receipt):
    # A malformed or partial ownership marker also requires reconciliation.
    if any(key not in receipt or receipt[key] is not None
           for key in ("ownership_release", "successor_acceptance")):
        raise RoutineError("ownership release or acceptance already recorded")


@dataclass(frozen=True)
class LocalContext:
    root: Path
    role: str
    actor: str
    receipt: dict
    created_epoch: int


def _native_epoch(thread_id):
    root = handoff._codex_data_root()
    candidates = list(root.glob(f"sessions/*/*/*/rollout-*-{thread_id}.jsonl"))
    candidates += list(root.glob(f"archived_sessions/rollout-*-{thread_id}.jsonl"))
    paths = [handoff._confirmed_rollout_path(root, str(p.absolute()), thread_id,
             archived=p.parent.name == "archived_sessions") for p in candidates]
    paths = [p for p in paths if p is not None]
    if len(paths) != 1:
        raise RoutineError("native successor record is missing or ambiguous")
    with paths[0].open("rb") as stream:
        first = stream.readline(MAX_RECORD_BYTES + 1)
    epoch = parse_native_session_meta(first, thread_id)["created_at_unix_seconds"]
    if epoch <= 0:
        raise RoutineError("native successor epoch is invalid")
    return epoch


def prepared_source(source_id, project_id, direction):
    """Check only the local CUX source before creation; this is not API readiness."""
    source_id = _uuid(source_id)
    if handoff._current_thread_id() != source_id:
        raise RoutineError("actual actor is not the source")
    root = handoff._safe_root(handoff._test_root(None, source_id, create=False), create=False)
    receipt_path, checkpoint_path = root / "CREATION-RECEIPT.json", root / "HANDOFF.md"
    handoff._assert_under_root(receipt_path, root, "creation receipt")
    handoff._assert_under_root(checkpoint_path, root, "handoff")
    _guard_path(receipt_path)
    _guard_path(checkpoint_path)
    receipt = handoff._read_receipt(receipt_path)
    handoff._validate_checkpoint(checkpoint_path, receipt, source_id)
    _before_release(receipt)
    digest = receipt.get("handoff_sha256")
    if (receipt.get("schema_version") != 2 or receipt.get("state") != "prepared"
            or receipt.get("project_connection") != "connected"
            or receipt.get("project_id") != project_id or not direction
            or receipt.get("canonical_direction") != direction
            or type(receipt.get("creation_attempt")) is not int or receipt["creation_attempt"] != 0
            or receipt.get("creation_attempts") != [] or receipt.get("successor_thread_id") is not None
            or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or receipt.get("operation_id") != str(uuid.uuid5(uuid.UUID(source_id), digest))):
        raise RoutineError("source receipt is not a connected first-attempt preparation")
    return {"operation_id": receipt["operation_id"], "handoff_sha256": digest}


def created_context(source_id, project_id, direction, role):
    """Validate the actual actor and CUX first-created receipt; no ownership changes."""
    source_id = _uuid(source_id)
    if role not in ("source", "successor") or not isinstance(direction, str) or not direction:
        raise RoutineError("invalid role or direction")
    root = handoff._safe_root(handoff._test_root(None, source_id, create=False), create=False)
    receipt_path, checkpoint_path = root / "CREATION-RECEIPT.json", root / "HANDOFF.md"
    handoff._assert_under_root(receipt_path, root, "creation receipt")
    handoff._assert_under_root(checkpoint_path, root, "handoff")
    _guard_path(receipt_path)
    _guard_path(checkpoint_path)
    receipt = handoff._read_receipt(receipt_path)
    handoff._validate_checkpoint(checkpoint_path, receipt, source_id)
    _before_release(receipt)
    successor = _uuid(receipt.get("successor_thread_id"))
    actor = handoff._current_thread_id()
    if actor != (source_id if role == "source" else successor) or source_id == successor:
        raise RoutineError("actual actor does not match role")
    if (receipt.get("schema_version") != 2 or receipt.get("state") != "created"
            or receipt.get("project_id") != project_id
            or receipt.get("project_connection") != "connected"
            or receipt.get("canonical_direction") != direction):
        raise RoutineError("CUX project, direction or state mismatch")
    attempt = receipt.get("creation_attempts")
    digest = receipt.get("handoff_sha256")
    if (type(receipt.get("creation_attempt")) is not int or receipt["creation_attempt"] != 1
            or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or receipt.get("operation_id") != str(uuid.uuid5(uuid.UUID(source_id), digest))
            or not isinstance(attempt, list) or len(attempt) != 1
            or not isinstance(attempt[0], dict) or attempt[0].get("result") != "created"
            or type(attempt[0].get("creation_attempt")) is not int or attempt[0]["creation_attempt"] != 1
            or attempt[0].get("operation_id") != receipt["operation_id"]
            or attempt[0].get("successor_thread_id") != successor):
        raise RoutineError("only the exact first creation is supported")
    if role == "successor":
        status = handoff.handle({"action": "bootstrap_status", "source_thread_id": source_id,
                                 "successor_thread_id": successor, "project_id": project_id,
                                 "operation_id": receipt["operation_id"], "handoff_sha256": digest})
        if (status.get("action") == "self_archive_and_exit" or status.get("status") != "created"
                or status.get("ownership_released") is not False
                or status.get("successor_accepted") is not False
                or status.get("handoff_sha256") != digest):
            raise RoutineError("successor is not the canonical created actor")
    return LocalContext(root, role, actor, receipt, _native_epoch(successor))


def checked_receipt(receipt, expected, state):
    if not isinstance(receipt, dict) or not isinstance(expected, dict) or set(BINDING) - expected.keys():
        raise RoutineError("incomplete expected binding")
    if state not in ("pending", "confirmed") or any(
        k not in receipt or type(receipt[k]) is not type(expected[k]) or receipt[k] != expected[k]
        for k in BINDING
    ):
        raise RoutineError("operation binding mismatch")
    if receipt.get("state") != state or receipt.get("old_credential_revoked") is not (state == "confirmed"):
        raise RoutineError("unexpected operation state")
    return receipt


def _revalidate(context):
    if not isinstance(context, LocalContext) or context.role not in ("source", "successor"):
        raise RoutineError("validated local role required")
    receipt = context.receipt
    fresh = created_context(receipt.get("source_thread_id"), receipt.get("project_id"),
                            receipt.get("canonical_direction"), context.role)
    if fresh != context:
        raise RoutineError("local CUX context changed")


@contextmanager
def _before_write(context):
    """Serialize short local writes with CUX's existing ownership-transition lock."""
    _revalidate(context)
    lock = context.root / ".lock"
    _guard_path(lock, missing=True)
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except OSError:
        raise RoutineError("handoff is locked or inaccessible; reconcile before continuing") from None
    try:
        try:
            os.write(fd, str(os.getpid()).encode("ascii"))
        finally:
            os.close(fd)
        # A release could have completed between the initial check and lock acquisition.
        _revalidate(context)
        yield
    finally:
        _guard_path(lock)
        lock.unlink()


def _expected_binding(context, expected):
    if not isinstance(expected, dict) or set(BINDING) - expected.keys():
        raise RoutineError("incomplete expected binding")
    receipt = context.receipt
    local = {key: receipt.get(key) for key in ("operation_id", "creation_attempt",
             "handoff_sha256", "successor_thread_id", "successor_title")}
    local.update(native_project_id=receipt.get("project_id"),
                 predecessor_thread_id=receipt.get("source_thread_id"),
                 created_epoch=context.created_epoch)
    if any(type(expected[key]) is not type(value) or expected[key] != value for key, value in local.items()):
        raise RoutineError("expected binding does not match local CUX context")
    for key in BINDING:
        value = expected[key]
        if key in ("creation_attempt", "created_epoch"):
            valid = type(value) is int and value > 0
        elif key in ("api_only", "courier_continuity"):
            valid = type(value) is bool
        else:
            valid = isinstance(value, str) and bool(value.strip())
        if not valid:
            raise RoutineError("expected binding is invalid")
    if (expected["creation_attempt"] != 1 or expected["profile"] not in ("author", "reader", "coordinator")
            or any(not re.fullmatch(r"[0-9a-f]{64}", expected[k])
                   for k in ("handoff_sha256", "project_token_hash"))):
        raise RoutineError("expected binding is not an ordinary first attempt")
    return {key: expected[key] for key in BINDING}


def _unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON field")
    return result


def _read_record(path):
    _guard_path(path)
    try:
        with path.open("rb") as stream:
            raw = stream.read(16385)
        if len(raw) > 16384:
            raise ValueError
        data = json.loads(raw, object_pairs_hook=_unique_fields)
        if not isinstance(data, dict):
            raise ValueError
        return data
    except (OSError, UnicodeError, ValueError):
        raise RoutineError("Routine record is unreadable; reconcile exact operation") from None


def _write_record(path, data, *, idempotent=False):
    serialized = json.dumps(data, sort_keys=True, separators=(",", ":"))
    if len(serialized.encode("utf-8")) > 16384:
        raise RoutineError("Routine record exceeds the supported size")
    _guard_path(path, missing=True)
    try:
        with path.open("x", encoding="utf-8") as stream:
            stream.write(serialized)
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        if not idempotent or _read_record(path) != data:
            raise RoutineError("Routine record already exists; only exact-operation readback is allowed") from None
    except OSError:
        raise RoutineError("Routine record is inaccessible; reconcile exact operation") from None


class Journal:
    """Durable intent, result and exact-operation readbacks for one local role.

    The expected server binding must come from the verified authority adapter;
    this local journal neither acquires nor authenticates that assignment.
    """

    def __init__(self, context):
        if not isinstance(context, LocalContext) or context.role not in ("source", "successor"):
            raise RoutineError("validated local context required")
        _uuid(context.receipt.get("operation_id"))
        if handoff._current_thread_id() != context.actor:
            raise RoutineError("actor changed")
        _revalidate(context)
        self._context = deepcopy(context)
        self._path = context.root / ("routine-" + context.receipt["operation_id"] + "-" + context.role + ".json")
        handoff._assert_under_root(self._path, context.root, "Routine intent")

    def claim(self, expected, *, pending=None):
        context = self._context
        with _before_write(context):
            binding = _expected_binding(context, expected)
            if context.role == "successor":
                checked_receipt(pending, binding, "pending")
            elif pending is not None:
                raise RoutineError("source cannot claim a confirmation")
            for event in ("result", "readback-pending", "readback-confirmed", "readback-unavailable"):
                if _guard_path(self._event_path(event), missing=True):
                    raise RoutineError("prior evidence exists; only exact-operation readback is allowed")
            _write_record(self._path, {"role": context.role, "actor": context.actor, "binding": binding})

    def _binding(self):
        context = self._context
        record = _read_record(self._path)
        if (set(record) != {"role", "actor", "binding"} or record["role"] != context.role
                or record["actor"] != context.actor):
            raise RoutineError("Routine intent does not belong to this actor")
        binding = _expected_binding(context, record["binding"])
        if record["binding"] != binding:
            raise RoutineError("invalid saved Routine binding")
        return binding

    def _event_path(self, event):
        return self._path.with_name(self._path.stem + "-" + event + ".json")

    def _proof(self, binding, receipt, state):
        checked_receipt(receipt, binding, state)
        return dict(binding, state=state, old_credential_revoked=(state == "confirmed"))

    def record_result(self, status, receipt=None):
        """Persist a single write response; a failed/unknown response never permits retry."""
        context = self._context
        with _before_write(context):
            binding = self._binding()
            state = "pending" if context.role == "source" else "confirmed"
            allowed = (200, 201) if context.role == "source" else (200,)
            path = self._event_path("result")
            try:
                if type(status) is not int or status not in allowed:
                    raise RoutineError("write result unavailable; exact-operation readback required")
                proof = self._proof(binding, receipt, state)
            except RoutineError:
                _write_record(path, {"status": "unavailable"}, idempotent=True)
                raise
            _write_record(path, {"status": "verified", "receipt": proof}, idempotent=True)
            return proof

    def record_readback(self, status, receipt=None):
        """Persist a checked read after intent, including uncertainty without inferring absence."""
        context = self._context
        with _before_write(context):
            binding = self._binding()
            try:
                if type(status) is not int or status != 200 or not isinstance(receipt, dict):
                    raise RoutineError("readback unavailable; reconcile exact operation")
                state = receipt.get("state")
                if state not in ("pending", "confirmed") or (state == "confirmed" and context.role != "successor"):
                    raise RoutineError("readback state is not visible to this role")
                proof = self._proof(binding, receipt, state)
                if state == "pending":
                    result_path = self._event_path("result")
                    if _guard_path(self._event_path("readback-confirmed"), missing=True):
                        raise RoutineError("readback cannot regress from confirmed to pending")
                    if context.role == "successor" and _guard_path(result_path, missing=True):
                        result = _read_record(result_path)
                        if result != {"status": "unavailable"}:
                            raise RoutineError("write result requires confirmed readback")
            except RoutineError:
                _write_record(self._event_path("readback-unavailable"), {"status": "unavailable"}, idempotent=True)
                raise
            _write_record(self._event_path("readback-" + state), {"status": "verified", "receipt": proof}, idempotent=True)
            return proof

    def status(self):
        """Read durable evidence on restart, without treating missing evidence as server absence."""
        _revalidate(self._context)
        binding = self._binding()
        result = {"binding": binding, "result": {"status": "unknown"}}
        for event in ("result", "readback-pending", "readback-confirmed", "readback-unavailable"):
            path = self._event_path(event)
            if not _guard_path(path, missing=True):
                continue
            record = _read_record(path)
            if record == {"status": "unavailable"} and event in ("result", "readback-unavailable"):
                result[event] = record
                continue
            if event == "result":
                expected_state = "pending" if self._context.role == "source" else "confirmed"
            else:
                expected_state = event.removeprefix("readback-")
            if (set(record) != {"status", "receipt"} or record["status"] != "verified"
                    or (expected_state == "confirmed" and self._context.role != "successor")
                    or record["receipt"] != self._proof(binding, record["receipt"], expected_state)):
                raise RoutineError("invalid durable Routine evidence")
            result[event] = record
        return result


@dataclass(frozen=True)
class PreviousAssignment:
    id: str
    predecessor_thread: str
    source_host: str
    predecessor_token_id: str


@dataclass(frozen=True)
class AssignmentIdentity:
    """Independent registration facts, never populated from the response being checked."""
    project_id: str
    native_project_id: str
    thread_id: str
    device_id: str
    direction_id: str
    principal_user_id: str
    token_id: str
    profile: str
    created_epoch: int
    api_only: bool
    courier_continuity: bool
    previous_known: bool
    previous: PreviousAssignment | None
    issuer_grant_id: str | None = None


def compare_project_context(response: dict, identity: AssignmentIdentity) -> None:
    """Compare a project read with independently established facts.

    This comparison cannot establish authority or resolve a protected assignment.
    """
    def require(actual, expected):
        if type(actual) is not type(expected) or actual != expected:
            raise RoutineError("project context does not match independent registration")

    if not isinstance(identity, AssignmentIdentity):
        raise RoutineError("independent assignment required")
    strings = (identity.project_id, identity.native_project_id, identity.thread_id,
               identity.device_id, identity.direction_id, identity.principal_user_id,
               identity.token_id, identity.profile)
    if (any(type(value) is not str or not value.strip() for value in strings)
            or (identity.profile not in ("author", "reader", "coordinator")
                and not (identity.profile in ("designer", "security") and identity.api_only is True
                         and _hex_id(identity.issuer_grant_id) and _hex_id(identity.token_id)))
            or type(identity.created_epoch) is not int or not 1 <= identity.created_epoch <= 2**53 - 1
            or type(identity.api_only) is not bool
            or identity.courier_continuity is not (not identity.api_only)
            or identity.previous_known is not True
            or not isinstance(response, dict)):
        raise RoutineError("ordinary independent assignment required")
    try:
        binding = response["native_binding"]
        routing = response["routing"]
        if not isinstance(binding, dict) or not isinstance(routing, dict):
            raise RoutineError("project context is incomplete")
        grant = identity.issuer_grant_id
        if grant is not None:
            if type(grant) is not str or not grant.strip():
                raise RoutineError("independent ordinary grant required")
            require(response["issuer_grant_id"], grant)
            require(binding["issuer_grant_id"], grant)
            if ("access_succession" in response or "scopes" in response
                    or any(key in routing for key in ("thread_id", "ready", "api_only", "courier_continuity"))
                    or identity.previous is not None):
                raise RoutineError("mixed or unverified grant context")
        elif "issuer_grant_id" in response or binding.get("issuer_grant_id") is not None:
            raise RoutineError("unexpected grant context")
        for key, value in (("project_id", identity.project_id), ("author_thread", identity.thread_id),
                           ("profile", identity.profile)):
            require(response[key], value)
        require(routing["host_id"], identity.device_id)
        for key in ("native_project_id", "thread_id", "device_id", "direction_id", "token_id",
                    "created_epoch", "api_only", "courier_continuity"):
            require(binding[key], getattr(identity, key))
        for key in ("current", "confirmed"):
            if type(binding[key]) not in (int, bool) or binding[key] != 1:
                raise RoutineError("project binding is not current and confirmed")
        if grant is not None:
            previous = None
        elif identity.api_only:
            require(routing["thread_id"], identity.thread_id)
            require(routing["api_only"], True)
            require(routing["courier_continuity"], False)
            previous = response["access_succession"]
        else:
            if "access_succession" in response:
                raise RoutineError("unexpected succession receipt")
            previous = None
        expected = identity.previous
        if expected is None:
            if previous is not None:
                raise RoutineError("unexpected previous succession")
        else:
            if (not identity.api_only or not isinstance(expected, PreviousAssignment)
                    or any(type(value) is not str or not value.strip() for value in
                           (expected.id, expected.predecessor_thread, expected.source_host,
                            expected.predecessor_token_id)) or not isinstance(previous, dict)):
                raise RoutineError("previous succession proof required")
            fields = {"version": 1, "id": expected.id, "project_id": identity.project_id,
                      "native_project_id": identity.native_project_id, "direction_id": identity.direction_id,
                      "principal_user_id": identity.principal_user_id, "profile": identity.profile,
                      "predecessor_thread": expected.predecessor_thread, "source_host": expected.source_host,
                      "predecessor_token_id": expected.predecessor_token_id, "successor_thread": identity.thread_id,
                      "target_host": identity.device_id, "successor_token_id": identity.token_id,
                      "created_epoch": identity.created_epoch, "state": "confirmed", "principal_preserved": True,
                      "history_rewritten": False, "old_credential_revoked": True,
                      "api_only": identity.api_only, "courier_continuity": identity.courier_continuity}
            for key, value in fields.items():
                require(previous[key], value)
    except KeyError:
        raise RoutineError("project context is incomplete") from None


def source_authority():
    # A bare call cannot establish independent registration facts.
    raise AuthorityUnavailable("verified own source assignment and protected credential adapter required")


def _dpapi(data, *, protect):
    """Use Windows CurrentUser DPAPI, never the machine-wide option."""
    if os.name != "nt":
        raise RoutineError("Windows CurrentUser DPAPI is required")
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    free = kernel.LocalFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = ctypes.c_void_p
    data_buffer = ctypes.create_string_buffer(data)
    input_blob = Blob(len(data), ctypes.cast(data_buffer, ctypes.POINTER(ctypes.c_ubyte)))
    output_blob = Blob()
    function = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    function.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p,
                         ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD,
                         ctypes.POINTER(Blob)]
    function.restype = wintypes.BOOL
    if not function(ctypes.byref(input_blob), None, None, None, None, 1, ctypes.byref(output_blob)):
        raise RoutineError("Windows DPAPI operation failed")
    try:
        return ctypes.string_at(output_blob.pbData, output_blob.cbData)
    finally:
        free(output_blob.pbData)


def _storage_account(identity, purpose, operation=None):
    if purpose == "named-pregrant":
        _named_check(type(identity) is NamedPreGrant and identity.operation_id == _uuid(operation))
        return _document_hash(dict(purpose=purpose, identity=asdict(identity)))
    if not isinstance(identity, AssignmentIdentity) or purpose not in ("source", "recipient", "named-bound"):
        raise RoutineError("independent storage binding required")
    if purpose in ("recipient", "named-bound"):
        _uuid(operation)
    elif operation is not None:
        raise RoutineError("invalid source storage binding")
    # Validate independent facts before constructing any protected-store lookup.
    strings = (identity.project_id, identity.native_project_id, identity.thread_id,
               identity.device_id, identity.direction_id, identity.principal_user_id,
               identity.token_id, identity.profile)
    if (any(type(v) is not str or not v.strip() for v in strings)
            or identity.profile not in (("author", "reader", "coordinator", "designer", "security")
                                        if purpose == "named-bound" else ("author", "reader", "coordinator"))
            or identity.previous_known is not True or type(identity.created_epoch) is not int
            or identity.created_epoch <= 0 or type(identity.api_only) is not bool
            or identity.courier_continuity is not (not identity.api_only)):
        raise RoutineError("invalid independent storage binding")
    if identity.previous is not None and (not isinstance(identity.previous, PreviousAssignment)
            or any(type(v) is not str or not v.strip() for v in asdict(identity.previous).values())):
        raise RoutineError("invalid prior assignment")
    stable = {key: getattr(identity, key) for key in (
        "project_id", "native_project_id", "thread_id", "device_id", "direction_id",
        "principal_user_id", "profile", "api_only", "courier_continuity")}
    if purpose == "named-bound":
        _named_check(identity.api_only is True
                     and _hex_id(identity.issuer_grant_id) and _hex_id(identity.token_id))
        stable.update(token_id=identity.token_id, grant_id=identity.issuer_grant_id,
                      created_epoch=identity.created_epoch)
    encoded = json.dumps({"identity": stable, "purpose": purpose, "operation": operation},
                         sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _keychain(account, *, value=None, delete_matching=None):
    """Use one exact generic-password item in the current user's default Keychain."""
    if sys.platform != "darwin" or not re.fullmatch(r"[0-9a-f]{64}", account):
        raise RoutineError("current-user Keychain is unavailable")
    import ctypes
    import pwd
    from ctypes import byref, c_char_p, c_int32, c_uint32, c_void_p

    security = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
    core = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    security.SecKeychainCopyDomainDefault.argtypes = [c_uint32, ctypes.POINTER(c_void_p)]
    security.SecKeychainCopyDomainDefault.restype = c_int32
    security.SecKeychainGetPath.argtypes = [c_void_p, ctypes.POINTER(c_uint32), c_void_p]
    security.SecKeychainGetPath.restype = c_int32
    security.SecKeychainFindGenericPassword.argtypes = [c_void_p, c_uint32, c_char_p, c_uint32,
        c_char_p, ctypes.POINTER(c_uint32), ctypes.POINTER(c_void_p), ctypes.POINTER(c_void_p)]
    security.SecKeychainFindGenericPassword.restype = c_int32
    security.SecKeychainAddGenericPassword.argtypes = [c_void_p, c_uint32, c_char_p, c_uint32,
        c_char_p, c_uint32, c_void_p, ctypes.POINTER(c_void_p)]
    security.SecKeychainAddGenericPassword.restype = c_int32
    security.SecKeychainItemFreeContent.argtypes = [c_void_p, c_void_p]
    security.SecKeychainItemFreeContent.restype = c_int32
    security.SecKeychainItemDelete.argtypes = [c_void_p]
    security.SecKeychainItemDelete.restype = c_int32
    core.CFRelease.argtypes = [c_void_p]
    core.CFRelease.restype = None
    chain = c_void_p()
    if security.SecKeychainCopyDomainDefault(0, byref(chain)) != 0 or not chain.value:
        raise RoutineError("current-user Keychain is unavailable")
    try:
        path_buffer = ctypes.create_string_buffer(4096)
        path_size = c_uint32(len(path_buffer))
        if security.SecKeychainGetPath(chain, byref(path_size), path_buffer) != 0:
            raise RoutineError("current-user Keychain path unavailable")
        path = Path(os.fsdecode(path_buffer.value)).resolve()
        keychains = (Path(pwd.getpwuid(os.getuid()).pw_dir) / "Library" / "Keychains").resolve()
        if (path.parent != keychains or path.stat().st_uid != os.getuid()
                or keychains.stat().st_uid != os.getuid()):
            raise RoutineError("default Keychain is outside the current user scope")
        service, account_bytes = b"CUX.Routine", account.encode("ascii")
        if value is not None:
            if not isinstance(value, bytes) or not value or len(value) > 4096:
                raise RoutineError("invalid Keychain credential")
            buffer = ctypes.create_string_buffer(value)
            status = security.SecKeychainAddGenericPassword(chain, len(service), service,
                len(account_bytes), account_bytes, len(value), buffer, None)
            if status != 0:
                raise RoutineError("Keychain item cannot be created; reconcile exact binding")
            return None
        length, data, item = c_uint32(), c_void_p(), c_void_p()
        status = security.SecKeychainFindGenericPassword(chain, len(service), service,
            len(account_bytes), account_bytes, byref(length), byref(data),
            byref(item) if delete_matching is not None else None)
        if status == -25300:
            return None
        try:
            if status != 0 or not data.value:
                raise RoutineError("Keychain item is unavailable")
            if not 0 < length.value <= 4096:
                raise RoutineError("Keychain credential is invalid")
            raw = ctypes.string_at(data, length.value)
            if delete_matching is None:
                return raw
            _named_check(item.value and secrets.compare_digest(raw, delete_matching))
            if security.SecKeychainItemDelete(item) != 0:
                raise RoutineError("pre-grant Keychain cleanup failed")
        finally:
            if data.value:
                security.SecKeychainItemFreeContent(None, data)
            if item.value:
                core.CFRelease(item)
    finally:
        core.CFRelease(chain)


class ProtectedStorage:
    """One exact source or recipient item in the operating system's own store."""

    def __init__(self, identity, purpose, *, operation=None, path=None):
        self._account = _storage_account(identity, purpose, operation)
        self._purpose = purpose
        self._path = Path(path) if path is not None else None
        if sys.platform == "darwin":
            if path is not None:
                raise RoutineError("Keychain does not accept a file path")
        elif os.name == "nt" or self._path is not None:
            if self._path is None:
                raise RoutineError("explicit DPAPI path required")
        else:
            raise RoutineError("protected storage is unsupported")

    def read(self):
        if sys.platform == "darwin":
            return _keychain(self._account)
        _guard_path(self._path)
        try:
            with self._path.open("rb") as stream:
                data = stream.read(4097)
            if not data or len(data) > 4096:
                raise RoutineError("protected credential is invalid")
            clear = _dpapi(data, protect=False)
            if self._purpose == "source":
                return clear
            record = json.loads(clear, object_pairs_hook=_unique_fields)
            if set(record) != {"account", "secret"} or record["account"] != self._account:
                raise RoutineError("protected credential binding mismatch")
            return record["secret"].encode("ascii")
        except (OSError, UnicodeError, ValueError, TypeError, KeyError, AttributeError):
            raise RoutineError("protected credential is unreadable") from None

    def create(self, value):
        if self._purpose not in ("recipient", "named-pregrant", "named-bound"):
            raise RoutineError("source credential creation is unsupported")
        if sys.platform == "darwin":
            return _keychain(self._account, value=value)
        record = json.dumps({"account": self._account, "secret": value.decode("ascii")},
                            sort_keys=True, separators=(",", ":")).encode("utf-8")
        protected = _dpapi(record, protect=True)
        _guard_path(self._path, missing=True)
        try:
            with self._path.open("xb") as stream:
                stream.write(protected)
                stream.flush()
                os.fsync(stream.fileno())
        except OSError:
            raise RoutineError("protected credential cannot be created; reconcile exact binding") from None

    def exists(self):
        if self._path is None:
            return self.read() is not None
        return _guard_path(self._path, missing=True)

    def remove_pregrant(self, expected):
        _named_check(self._purpose == "named-pregrant")
        if self._path is None:
            _keychain(self._account, delete_matching=expected)
        else:
            _named_check(secrets.compare_digest(self.read(), expected))
            try:
                self._path.unlink()
            except OSError:
                raise RoutineError("pre-grant DPAPI cleanup failed") from None
        _named_check(not self.exists())


def _recipient_path(actor, operation):
    _uuid(actor)
    _uuid(operation)
    local = os.environ.get("LOCALAPPDATA")
    if not local:
        raise RoutineError("LOCALAPPDATA is unavailable")
    root = Path(local)
    _guard_path(root, directory=True)
    return root / "CUX" / "RoutineCredentials" / actor / (operation + ".dpapi")


def _ensure_recipient_directory(path):
    if path is not None:
        for directory in (path.parents[2], path.parents[1], path.parent):
            if not _guard_path(directory, directory=True, missing=True):
                directory.mkdir(exist_ok=True)
                _guard_path(directory, directory=True)


class RecipientStore:
    """Recipient-only operation secret; only its verifier leaves this store."""

    def __init__(self, context, identity, *, named_bound=False):
        if not isinstance(context, LocalContext) or context.role != "successor":
            raise RoutineError("recipient context required")
        if (handoff._current_thread_id() != context.actor or not isinstance(identity, AssignmentIdentity)
                or identity.thread_id != context.actor
                or identity.native_project_id != context.receipt.get("project_id")):
            raise RoutineError("actual recipient assignment required")
        if (type(context.created_epoch) is not int or context.created_epoch <= 0
                or type(identity.created_epoch) is not int or identity.created_epoch != context.created_epoch):
            raise RoutineError("recipient creation epoch does not match local CUX context")
        _revalidate(context)
        _uuid(context.actor)
        _uuid(context.receipt.get("operation_id"))
        self._context = deepcopy(context)
        self._path = self._recipient_path() if sys.platform != "darwin" else None
        self._storage = ProtectedStorage(identity, "named-bound" if named_bound else "recipient",
                                         operation=context.receipt["operation_id"],
                                         path=self._path)

    def _recipient_path(self):
        return _recipient_path(self._context.actor, self._context.receipt["operation_id"])

    def _checked_path(self):
        _revalidate(self._context)
        if (self._context.role != "successor" or (self._path is not None
                and self._recipient_path() != self._path)):
            raise RoutineError("recipient context or storage changed")
        return self._path

    def _own_secret(self):
        self._checked_path()
        try:
            raw = self._storage.read()
            if not raw:
                raise RoutineError("recipient credential is invalid")
            value = raw.decode("ascii")
            if not re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
                raise RoutineError("recipient credential is invalid")
            return value
        except (OSError, UnicodeError):
            raise RoutineError("recipient credential is unreadable") from None

    def prepare_verifier(self):
        with _before_write(self._context):
            path = self._checked_path()
            _named_check(not _guard_path(_named_path(self._context, "pregrant"), missing=True))
            _ensure_recipient_directory(path)
            if self._storage.exists():
                secret = self._own_secret()
            else:
                secret = secrets.token_urlsafe(32)
                self._storage.create(secret.encode("ascii"))
            return hashlib.sha256(secret.encode("ascii")).hexdigest()


_ORIGIN = "https://dev.<PRIVATE_DOMAIN>"
_ROUTINE_PATH = "/api/project/routine-successions"
_ROLE_SET_PATH = "/api/project/role-set-successions"
_STAGE_FIELDS = ("operation_id", "creation_attempt", "handoff_sha256",
                 "successor_thread_id", "successor_title", "created_epoch", "project_token_hash")
_CONFIRM_FIELDS = ("operation_id", "creation_attempt", "handoff_sha256",
                   "successor_thread_id", "project_token_hash")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _Transport:
    """The official protocol's fixed origin, no proxy and no redirects."""

    def __init__(self, project_id, secret):
        if not isinstance(project_id, str) or not project_id or not isinstance(secret, str) or not secret:
            raise RoutineError("project credential is invalid")
        self._project_id, self._secret = project_id, secret
        self._opener = build_opener(ProxyHandler({}), _NoRedirect())

    def _request(self, method, operation=None, *, body=None):
        if method == "context":
            path, verb = "/api/project", "GET"
        elif method == "named-confirm" and operation is None and type(body) is dict and not body:
            path, verb = "/api/project/center/confirm", "POST"
        elif method == "read":
            path, verb = _ROUTINE_PATH + "/" + _uuid(operation), "GET"
        elif method == "stage":
            path, verb = _ROUTINE_PATH, "POST"
        elif method == "confirm":
            path, verb = _ROUTINE_PATH + "/" + _uuid(operation) + "/confirm", "POST"
        elif method == "roles-stage":
            path, verb = _ROLE_SET_PATH, "POST"
        elif method in ("roles-read", "roles-confirm"):
            path = _ROLE_SET_PATH + "/" + _uuid(operation)
            if method == "roles-confirm":
                path, verb = path + "/confirm", "POST"
            else:
                verb = "GET"
        else:
            raise RoutineError("unsupported Routine request")
        data = None if body is None else json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers = {"X-Panel-Project-ID": self._project_id, "X-Panel-Project-Key": self._secret}
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = Request(_ORIGIN + path, data=data, headers=headers, method=verb)
        try:
            with self._opener.open(request, timeout=15) as response:
                raw = response.read(65537)
                if len(raw) > 65536:
                    raise ValueError
                return response.status, json.loads(raw, object_pairs_hook=_unique_fields)
        except HTTPError as exc:
            return exc.code, None
        except (URLError, TimeoutError, OSError, ValueError, UnicodeError):
            return None, None


def _identity_binding(identity, expected, *, successor=False):
    """Compare caller's independently established registration to the operation."""
    if not isinstance(identity, AssignmentIdentity):
        raise RoutineError("independent assignment required")
    fields = {"project_id": identity.project_id, "native_project_id": identity.native_project_id,
              "direction_id": identity.direction_id, "subject_id": identity.principal_user_id,
              "device_id": identity.device_id, "profile": identity.profile,
              "api_only": identity.api_only, "courier_continuity": identity.courier_continuity,
              "successor_thread_id" if successor else "predecessor_thread_id": identity.thread_id}
    if successor:
        if type(identity.created_epoch) is not int or identity.created_epoch <= 0:
            raise RoutineError("invalid independent successor creation epoch")
        fields["created_epoch"] = identity.created_epoch
    if any(type(expected.get(key)) is not type(value) or expected.get(key) != value
           for key, value in fields.items()):
        raise RoutineError("operation does not match independent assignment")


def _project_check(transport, identity):
    status, response = transport._request("context")
    if status != 200:
        raise RoutineError("own project context is unavailable")
    compare_project_context(response, identity)


def _accepted_recipient(identity, direction, predecessor, operation):
    """Resolve only the named, accepted CUX operation for the actual successor."""
    predecessor, operation = _uuid(predecessor), _uuid(operation)
    if handoff._current_thread_id() != identity.thread_id or predecessor == identity.thread_id:
        raise RoutineError("actual successor required")
    root = handoff._safe_root(handoff._test_root(None, predecessor, create=False), create=False)
    path = root / ("routine-" + operation + "-successor.json")
    handoff._assert_under_root(path, root, "Routine intent")
    record = _read_record(path)
    if (set(record) != {"role", "actor", "binding"} or record["role"] != "successor"
            or record["actor"] != identity.thread_id or not isinstance(record["binding"], dict)):
        raise RoutineError("previous recipient intent does not belong to this actor")
    binding = record["binding"]
    if (set(binding) != set(BINDING) or binding.get("operation_id") != operation
            or binding.get("predecessor_thread_id") != predecessor
            or binding.get("created_epoch") != identity.created_epoch
            or type(binding.get("creation_attempt")) is not int or binding["creation_attempt"] != 1
            or not isinstance(binding.get("handoff_sha256"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", binding["handoff_sha256"])
            or not isinstance(binding.get("project_token_hash"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", binding["project_token_hash"])):
        raise RoutineError("previous recipient binding is invalid")
    _identity_binding(identity, binding, successor=True)
    receipt_path = root / "CREATION-RECEIPT.json"
    handoff._assert_under_root(receipt_path, root, "creation receipt")
    _guard_path(receipt_path)
    receipt = handoff._read_receipt(receipt_path)
    if (receipt.get("source_thread_id") != predecessor or receipt.get("operation_id") != operation
            or receipt.get("canonical_direction") != direction
            or receipt.get("project_connection") != "connected"
            or receipt.get("successor_title") != binding["successor_title"]):
        raise RoutineError("previous CUX binding mismatch")
    status = handoff.handle({"action": "bootstrap_status", "source_thread_id": predecessor,
        "successor_thread_id": identity.thread_id, "project_id": identity.native_project_id,
        "operation_id": operation, "handoff_sha256": binding["handoff_sha256"]})
    if status.get("ownership_released") is not True or status.get("successor_accepted") is not True:
        raise RoutineError("previous CUX ownership is not accepted")
    confirmed = False
    for event in ("result", "readback-confirmed"):
        evidence_path = path.with_name(path.stem + "-" + event + ".json")
        if _guard_path(evidence_path, missing=True):
            evidence = _read_record(evidence_path)
            if evidence == {"status": "unavailable"} and event == "result":
                continue
            if set(evidence) != {"status", "receipt"} or evidence["status"] != "verified":
                raise RoutineError("previous confirmation evidence is invalid")
            checked_receipt(evidence["receipt"], binding, "confirmed")
            if evidence["receipt"] != dict(binding, state="confirmed", old_credential_revoked=True):
                raise RoutineError("previous confirmation evidence is invalid")
            confirmed = True
    if not confirmed:
        raise RoutineError("previous recipient confirmation is missing")
    return binding


class SourceClient:
    """Source preflight and first-created stage; identity is independent prior evidence.

    The explicit DPAPI file must be selected by its current source owner. No
    historical store discovery or credential output is provided.
    """

    def __init__(self, source_id, native_project_id, direction, identity, own_dpapi_file=None, *,
                 readback_only=False, previous_source_id=None, previous_operation_id=None):
        if type(readback_only) is not bool:
            raise RoutineError("invalid source mode")
        if (not isinstance(identity, AssignmentIdentity) or identity.thread_id != source_id
                or identity.native_project_id != native_project_id):
            raise RoutineError("independent source assignment does not match CUX")
        if readback_only:
            context = created_context(source_id, native_project_id, direction, "source")
            binding = Journal(context).status()["binding"]
            _identity_binding(identity, binding)
            prepared = {key: context.receipt[key] for key in ("operation_id", "handoff_sha256")}
        else:
            prepared = prepared_source(source_id, native_project_id, direction)
        if (previous_source_id is None) != (previous_operation_id is None):
            raise RoutineError("exact previous source and operation are required")
        prior = None
        if previous_source_id is not None:
            if own_dpapi_file is not None:
                raise RoutineError("previous recipient uses its exact CUX store")
            prior = _accepted_recipient(identity, direction, previous_source_id, previous_operation_id)
            path = None if sys.platform == "darwin" else _recipient_path(source_id, previous_operation_id)
            storage = ProtectedStorage(identity, "recipient", operation=previous_operation_id, path=path)
        else:
            storage = ProtectedStorage(identity, "source", path=own_dpapi_file)
        try:
            raw = storage.read()
            if not raw:
                raise RoutineError("source credential is invalid")
            secret = raw.decode("utf-8")
            if not secret or any(ord(char) < 33 or ord(char) > 126 for char in secret):
                raise RoutineError("source credential is invalid")
            if prior is not None and (not re.fullmatch(r"[A-Za-z0-9_-]{43}", secret)
                    or hashlib.sha256(raw).hexdigest() != prior["project_token_hash"]):
                raise RoutineError("previous recipient verifier mismatch")
        except (OSError, UnicodeError):
            raise RoutineError("source credential is unreadable") from None
        self._transport = _Transport(identity.project_id, secret)
        _project_check(self._transport, identity)
        if prior is not None and _accepted_recipient(identity, direction, previous_source_id,
                                                     previous_operation_id) != prior:
            raise RoutineError("previous recipient evidence changed")
        # Ensure the source was not changed during the network read.
        if readback_only:
            _revalidate(context)
            if Journal(context).status()["binding"] != binding:
                raise RoutineError("saved operation changed")
        elif prepared_source(source_id, native_project_id, direction) != prepared:
            raise RoutineError("source preparation changed")
        self._prepared, self._identity = prepared, identity
        self._source, self._project, self._direction = source_id, native_project_id, direction
        self._readback_only = readback_only

    def stage_once(self, expected):
        if self._readback_only:
            raise RoutineError("recovered source is restricted to readback")
        context = created_context(self._source, self._project, self._direction, "source")
        if any(context.receipt.get(key) != value for key, value in self._prepared.items()):
            raise RoutineError("created operation differs from source preflight")
        binding = _expected_binding(context, expected)
        _identity_binding(self._identity, binding)
        _project_check(self._transport, self._identity)
        journal = Journal(context)
        journal.claim(binding)
        _revalidate(context)
        status, response = self._transport._request("stage", body={key: binding[key] for key in _STAGE_FIELDS})
        return journal.record_result(status, response)

    def readback(self):
        context = created_context(self._source, self._project, self._direction, "source")
        if any(context.receipt.get(key) != value for key, value in self._prepared.items()):
            raise RoutineError("created operation differs from source preflight")
        journal = Journal(context)
        binding = journal.status()["binding"]
        _identity_binding(self._identity, binding)
        status, response = self._transport._request("read", binding["operation_id"])
        return journal.record_readback(status, response)


class RecipientClient:
    """Recipient reads and confirms only its own created operation."""

    def __init__(self, source_id, native_project_id, direction, identity, expected):
        context = created_context(source_id, native_project_id, direction, "successor")
        binding = _expected_binding(context, expected)
        _identity_binding(identity, binding, successor=True)
        store = RecipientStore(context, identity)
        secret = store._own_secret()
        if hashlib.sha256(secret.encode("ascii")).hexdigest() != binding["project_token_hash"]:
            raise RoutineError("recipient verifier mismatch")
        self._context, self._binding, self._identity = context, binding, identity
        self._transport = _Transport(identity.project_id, secret)

    def confirm_once(self):
        context = self._context
        _revalidate(context)
        binding = _expected_binding(context, self._binding)
        _identity_binding(self._identity, binding, successor=True)
        status, pending = self._transport._request("read", binding["operation_id"])
        if status != 200:
            raise RoutineError("pending operation unavailable; do not confirm")
        checked_receipt(pending, binding, "pending")
        journal = Journal(context)
        journal.claim(binding, pending=pending)
        _revalidate(context)
        status, response = self._transport._request("confirm", binding["operation_id"],
            body={key: binding[key] for key in _CONFIRM_FIELDS})
        proof = journal.record_result(status, response)
        _project_check(self._transport, self._identity)
        return proof

    def readback(self):
        _revalidate(self._context)
        journal = Journal(self._context)
        if journal.status()["binding"] != self._binding:
            raise RoutineError("operation binding changed")
        status, response = self._transport._request("read", self._binding["operation_id"])
        proof = journal.record_readback(status, response)
        if proof["state"] == "confirmed":
            _project_check(self._transport, self._identity)
        return proof


# V7 uses the same local lifecycle and protected stores as 0025. The two
# assignments are supplied by the caller's independent registration evidence.
_ROLES = ("reader", "author")
_READ = ("records.read", "revisions.read", "attachments.read", "project_audit.read",
         "workflow.read", "responsibility.read", "handoffs.read")
_ROLE_SCOPES = {
    "reader": sorted(_READ),
    "author": sorted(_READ + ("own_records.write", "own_records.archive", "own_comments.write",
                              "own_attachments.write", "own_workflow.write", "assigned_records.write",
                              "handoffs.ready", "handoffs.send", "own_publication_request.register")),
}


def _require(condition, message="V7 assignment or receipt mismatch"):
    if not condition:
        raise RoutineError(message)


def _hex_id(value, size=32):
    return isinstance(value, str) and len(value) == size and re.fullmatch("[0-9a-f]+", value)


def _document_hash(document):
    raw = json.dumps(document, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class OrdinaryRoles:
    """The original reader and registered_reader_author link, or two prior V7 edges."""
    reader: AssignmentIdentity
    author: AssignmentIdentity
    registered_reader_token_id: str | None = None

    def __post_init__(self):
        shared = ("project_id", "native_project_id", "direction_id", "device_id",
                  "principal_user_id", "thread_id", "created_epoch")
        for role in _ROLES:
            item = getattr(self, role)
            _storage_account(item, "source")
            _uuid(item.thread_id)
            _uuid(item.native_project_id)
            _require(item.profile == role and item.api_only is True
                     and item.courier_continuity is False and _hex_id(item.token_id)
                     and item.created_epoch >= 1_500_000_000
                     and all(getattr(item, k) == getattr(self.reader, k) for k in shared))
        _require(self.reader.token_id != self.author.token_id)
        if self.reader.previous is None:
            _require(self.author.previous is None
                     and self.registered_reader_token_id == self.reader.token_id
                     and _hex_id(self.reader.issuer_grant_id) and _hex_id(self.author.issuer_grant_id)
                     and self.reader.issuer_grant_id != self.author.issuer_grant_id)
        else:
            first, second = self.reader.previous, self.author.previous
            _require(self.registered_reader_token_id is None and self.reader.issuer_grant_id is None
                     and self.author.issuer_grant_id is None and second is not None
                     and _uuid(first.id) == second.id
                     and _uuid(first.predecessor_thread) == second.predecessor_thread
                     and first.predecessor_thread != self.reader.thread_id
                     and first.source_host == second.source_host == self.reader.device_id
                     and _hex_id(first.predecessor_token_id) and _hex_id(second.predecessor_token_id)
                     and first.predecessor_token_id != second.predecessor_token_id)

    def origin(self, role):
        item = getattr(self, role)
        return item.previous.id if item.previous else item.issuer_grant_id


def _role_path(actor, operation, role):
    _require(role in _ROLES)
    return _recipient_path(actor, operation).with_suffix("." + role + ".dpapi")


class _RoleStore(RecipientStore):
    def __init__(self, context, source):
        self._profile = source.profile
        # The server allocates the successor token ID only after staging.
        # The OS account is bound to the operation, actor, device and profile.
        slot = replace(source, thread_id=context.actor, created_epoch=context.created_epoch,
                       native_project_id=context.receipt["project_id"], issuer_grant_id=None, previous=None)
        super().__init__(context, slot)

    def _recipient_path(self):
        return _role_path(self._context.actor, self._context.receipt["operation_id"], self._profile)


def _roles_path(root, operation, event):
    path = root / ("roles-" + _uuid(operation) + "-" + event + ".json")
    handoff._assert_under_root(path, root, "role set record")
    return path


def _roles_context(assignments, native_project_id, actor):
    _require(isinstance(assignments, OrdinaryRoles))
    source = assignments.reader
    ctx = created_context(source.thread_id, _uuid(native_project_id), source.direction_id, actor)
    _require(type(ctx.created_epoch) is int and source.created_epoch < ctx.created_epoch
             and isinstance(ctx.receipt.get("successor_title"), str)
             and 0 < len(ctx.receipt["successor_title"].strip()) <= 240
             and len(ctx.receipt["successor_title"]) <= 240)
    return ctx


def _roles_document(context, assignments, targets):
    _require(type(targets) is dict and targets.keys() == set(_ROLES))
    for role, target in targets.items():
        _require(type(target) is dict and target.keys() == {"source_token_id", "project_token_hash"}
                 and target["source_token_id"] == getattr(assignments, role).token_id
                 and _hex_id(target["project_token_hash"], 64))
    _require(targets["reader"]["project_token_hash"] != targets["author"]["project_token_hash"])
    receipt = context.receipt
    document = {key: receipt[key] for key in ("operation_id", "handoff_sha256", "creation_attempt",
                                               "successor_thread_id", "successor_title")}
    document.update(native_project_id=receipt["project_id"], created_epoch=context.created_epoch,
                    targets=deepcopy(targets))
    return document


def _roles_binding(assignments, document):
    return {"assignments": asdict(assignments), "document": document}


def prepare_role_set(assignments, native_project_id):
    """Called by the created recipient only. Return the public V7 document."""
    ctx = _roles_context(assignments, native_project_id, "successor")
    path = _roles_path(ctx.root, ctx.receipt["operation_id"], "binding")
    existing = _guard_path(path, missing=True)
    targets = {}
    for role in _ROLES:
        item = getattr(assignments, role)
        store = _RoleStore(ctx, item)
        if existing:
            verifier = hashlib.sha256(store._own_secret().encode("ascii")).hexdigest()
        else:
            verifier = store.prepare_verifier()
        targets[role] = dict(source_token_id=item.token_id, project_token_hash=verifier)
    document = _roles_document(ctx, assignments, targets)
    with _before_write(ctx):
        _write_record(path, _roles_binding(assignments, document), idempotent=True)
    return document


def _check_members(members, assignments):
    _require(type(members) is dict and members.keys() == set(_ROLES))
    ids = set()
    for role, member in members.items():
        _require(type(member) is dict and _hex_id(member.get("successor_token_id")))
        ids.update((getattr(assignments, role).token_id, member["successor_token_id"]))
        _require(member == dict(source_token_id=getattr(assignments, role).token_id,
                                successor_token_id=member["successor_token_id"],
                                origin=assignments.origin(role), scopes=_ROLE_SCOPES[role]))
    _require(len(ids) == 4)


def _roles_status(data, assignments, document, role):
    source = assignments.reader
    expected = dict(operation_id=document["operation_id"], handoff_sha256=document["handoff_sha256"],
                    document_sha256=_document_hash(document), profile=role, source_thread=source.thread_id,
                    successor_thread=document["successor_thread_id"], native_project_id=document["native_project_id"],
                    subject_id=source.principal_user_id, project_id=source.project_id,
                    direction_id=source.direction_id, device_id=source.device_id)
    _require(type(data) is dict and data.keys() == expected.keys() | {
        "members", "source_votes", "recipient_votes", "state", "confirmed_at"})
    _require(all(data[key] == value for key, value in expected.items()))
    _check_members(data["members"], assignments)
    for votes in (data["source_votes"], data["recipient_votes"]):
        _require(type(votes) is list and all(v in _ROLES for v in votes)
                 and len(set(votes)) == len(votes))
    _require(data["source_votes"] and (not data["recipient_votes"] or len(data["source_votes"]) == 2))
    if len(data["recipient_votes"]) == 2:
        _require(data["state"] == "confirmed" and isinstance(data["confirmed_at"], str)
                 and data["confirmed_at"].strip())
    else:
        _require(data["state"] == "pending" and data["confirmed_at"] is None)
    return {k: v for k, v in data.items() if k != "profile"}


def _check_role_project(data, identity, proof):
    """Require one common atomic receipt and the full permissions under each role."""
    _require(type(data) is dict and data.keys() == {"project_id", "author_thread", "profile",
             "native_binding", "routing", "scopes", "access_succession"})
    _require(data["project_id"] == identity.project_id and data["author_thread"] == identity.thread_id
             and data["profile"] == identity.profile)
    routing = data["routing"]
    _require(type(routing) is dict and routing == dict(host_id=identity.device_id, thread_id=identity.thread_id,
             ready=False, api_only=True, courier_continuity=False) and routing["api_only"] is True
             and routing["ready"] is False and routing["courier_continuity"] is False)
    native = data["native_binding"]
    binding = {key: getattr(identity, key) for key in ("thread_id", "device_id", "native_project_id",
               "direction_id", "token_id", "created_epoch", "api_only", "courier_continuity")}
    _require(type(native) is dict and native.keys() == binding.keys() | {"current", "confirmed"}
             and all(type(native[k]) is type(v) and native[k] == v for k, v in binding.items())
             and all(type(native[k]) in (int, bool) and native[k] == 1 for k in ("current", "confirmed")))
    scopes = data["scopes"]
    _require(type(scopes) is list and all(type(s) is str for s in scopes)
             and sorted(scopes) == _ROLE_SCOPES[identity.profile])
    receipt = data["access_succession"]
    _require(type(receipt) is dict and _hex_id(receipt.get("receipt_sha256"), 64))
    _require(receipt == dict(proof, profile=identity.profile, receipt_sha256=receipt["receipt_sha256"]))
    return receipt["receipt_sha256"]


def _role_project(transport, identity, proof):
    code, data = transport._request("context")
    _require(code == 200, "own V7 project context unavailable")
    return _check_role_project(data, identity, proof)


def _accepted_roles(assignments):
    """Only an already accepted full V7 pair can serve as the next source."""
    item = assignments.reader
    prev = item.previous
    _require(handoff._current_thread_id() == item.thread_id)
    root = handoff._safe_root(handoff._test_root(None, prev.predecessor_thread, create=False), create=False)
    receipt = _read_record(_roles_path(root, prev.id, "verified"))
    proof = receipt.get("proof")
    _require(type(proof) is dict and _hex_id(proof.get("handoff_sha256"), 64)
             and _hex_id(receipt.get("receipt_sha256"), 64)
             and proof.get("predecessor_thread") == prev.predecessor_thread
             and proof.get("operation_id") == prev.id and proof.get("subject_id") == item.principal_user_id
             and receipt.get("successor_thread") == item.thread_id)
    status = handoff.handle(dict(action="bootstrap_status", source_thread_id=prev.predecessor_thread,
        successor_thread_id=item.thread_id, project_id=item.native_project_id,
        operation_id=prev.id, handoff_sha256=proof["handoff_sha256"]))
    _require(status.get("ownership_released") is True and status.get("successor_accepted") is True
             and status.get("handoff_sha256") == proof["handoff_sha256"])
    saved = _read_record(_roles_path(root, prev.id, "binding"))
    doc = saved.get("document")
    _require(type(doc) is dict and doc.get("operation_id") == prev.id
             and doc.get("handoff_sha256") == proof["handoff_sha256"]
             and doc.get("successor_thread_id") == item.thread_id and doc.get("created_epoch") == item.created_epoch
             and doc.get("native_project_id") == item.native_project_id
             and _document_hash(doc) == receipt.get("document_sha256"))
    members = proof.get("members")
    _require(type(members) is dict and members.keys() == set(_ROLES))
    for role in _ROLES:
        identity, member = getattr(assignments, role), members[role]
        _require(type(member) is dict and member.get("source_token_id") == identity.previous.predecessor_token_id
                 and member.get("successor_token_id") == identity.token_id
                 and member.get("scopes") == _ROLE_SCOPES[role])
    return receipt, doc


class _RoleSetTransfer:
    """One local actor. A lost response can only be resolved through exact GET."""

    def _bind(self, ctx, assignments):
        self._ctx, self._assignments = ctx, assignments
        self._operation = ctx.receipt["operation_id"]
        saved = _read_record(self._path("binding"))
        doc = saved.get("document")
        _require(type(doc) is dict)
        self._document = _roles_document(ctx, assignments, doc.get("targets"))
        self._validate()

    def _path(self, event):
        return _roles_path(self._ctx.root, self._operation, event)

    def _validate(self):
        _revalidate(self._ctx)
        _require(_document_hash(_read_record(self._path("binding")))
                 == _document_hash(_roles_binding(self._assignments, self._document)),
                 "V7 document or independent registration changed")

    def _status(self, role, method):
        self._validate()
        is_read = method == "roles-read"
        code, response = self._transports[role]._request(
            method, self._operation, body=None if is_read else deepcopy(self._document))
        _require(code == 200, "V7 result unavailable, reconcile the same operation before continuing")
        result = _roles_status(response, self._assignments, self._document, role)
        with _before_write(self._ctx):
            _write_record(self._path("members"), result["members"], idempotent=True)
        return result

    def _intent(self, role):
        return {"actor": self._ctx.actor, "role": role, "document_sha256": _document_hash(self._document)}

    def _claimed(self):
        claimed = set()
        for role in _ROLES:
            path = self._path(self._ctx.role + "-" + role)
            if _guard_path(path, missing=True):
                _require(_read_record(path) == self._intent(role))
                claimed.add(role)
        return claimed

    def _read_votes(self):
        results = [self._status(role, "roles-read") for role in _ROLES]
        _require(results[0] == results[1], "the two V7 readbacks disagree")
        return results[0]

    def _votes(self, status):
        if self._ctx.role == "source":
            _require(status["state"] == "pending")
            return set(status["source_votes"])
        _require(set(status["source_votes"]) == set(_ROLES))
        return set(status["recipient_votes"])

    def _cast(self):
        self._validate()
        prior = self._claimed()
        source = self._ctx.role == "source"
        if prior or not source:
            status = self._read_votes()
            _require(self._votes(status) == prior, "uncertain V7 vote, readback required")
            if source:
                _require(not status["recipient_votes"] or len(prior) == len(_ROLES))
        else:
            _require(not _guard_path(self._path("members"), missing=True), "missing V7 source intent")
        for role in _ROLES:
            if role in prior:
                continue
            with _before_write(self._ctx):
                _require(self._claimed() == prior and _read_record(self._path("binding"))
                         == _roles_binding(self._assignments, self._document))
                _write_record(self._path(self._ctx.role + "-" + role), self._intent(role))
            status = self._status(role, "roles-stage" if source else "roles-confirm")
            prior.add(role)
            _require(self._votes(status) == prior)
        return self.readback()


class RoleSetSource(_RoleSetTransfer):
    """Preflight both own grants while prepared. Reopen a created operation by exact ID."""

    def __init__(self, assignments, native_project_id, own_dpapi_files=None, *, resume_operation=None):
        _require(isinstance(assignments, OrdinaryRoles))
        self._assignments = assignments
        item = assignments.reader
        self._args = (item.thread_id, _uuid(native_project_id), item.direction_id)
        self._prior = None
        if resume_operation is None:
            self._prepared = prepared_source(*self._args)
        else:
            ctx = _roles_context(assignments, native_project_id, "source")
            _require(ctx.receipt["operation_id"] == _uuid(resume_operation))
            self._bind(ctx, assignments)
            _require(self._claimed(), "missing V7 source intent")
            self._prepared = {k: ctx.receipt[k] for k in ("operation_id", "handoff_sha256")}
        if item.previous:
            self._prior = _accepted_roles(assignments)
        if self._prior or sys.platform == "darwin":
            _require(own_dpapi_files is None)
        else:
            _require(type(own_dpapi_files) is dict and own_dpapi_files.keys() == set(_ROLES)
                     and Path(own_dpapi_files["reader"]) != Path(own_dpapi_files["author"]))
        self._transports = {}
        for role in _ROLES:
            identity = getattr(assignments, role)
            if self._prior:
                op = identity.previous.id
                path = None if sys.platform == "darwin" else _role_path(identity.thread_id, op, role)
                storage = ProtectedStorage(identity, "recipient", operation=op, path=path)
            else:
                storage = ProtectedStorage(identity, "source",
                                           path=own_dpapi_files[role] if own_dpapi_files else None)
            raw = storage.read()
            _require(isinstance(raw, bytes) and re.fullmatch(rb"[!-~]{40,200}", raw),
                     "invalid V7 source credential")
            if self._prior:
                target = self._prior[1]["targets"][role]
                _require(hashlib.sha256(raw).hexdigest() == target["project_token_hash"])
            self._transports[role] = _Transport(identity.project_id, raw.decode("ascii"))
        if resume_operation is None:
            self._check_source()
            _require(prepared_source(*self._args) == self._prepared)
        else:
            self.readback()

    def _check_source(self):
        _require(handoff._current_thread_id() == self._assignments.reader.thread_id)
        if self._prior:
            _require(self._prior == _accepted_roles(self._assignments))
        for role, transport in self._transports.items():
            item = getattr(self._assignments, role)
            if self._prior:
                verified = self._prior[0]
                _require(_role_project(transport, item, verified["proof"]) == verified["receipt_sha256"])
            else:
                _project_check(transport, item)

    def _created(self):
        ctx = _roles_context(self._assignments, self._args[1], "source")
        _require(all(ctx.receipt[key] == value for key, value in self._prepared.items()))
        self._bind(ctx, self._assignments)

    def stage_once(self):
        self._created()
        if self._claimed():
            self.readback()
        self._check_source()
        return self._cast()

    def readback(self):
        self._created()
        result = self._read_votes()
        _require(self._votes(result) == self._claimed())
        return result


class RoleSetRecipient(_RoleSetTransfer):
    """Confirm only the pair prepared locally by this actual successor."""

    def __init__(self, assignments, native_project_id):
        ctx = _roles_context(assignments, native_project_id, "successor")
        self._bind(ctx, assignments)
        self._transports = {}
        for role in _ROLES:
            item = getattr(assignments, role)
            value = _RoleStore(ctx, item)._own_secret()
            _require(hashlib.sha256(value.encode("ascii")).hexdigest()
                     == self._document["targets"][role]["project_token_hash"])
            self._transports[role] = _Transport(item.project_id, value)

    def confirm_once(self):
        return self._cast()

    def readback(self):
        result = self._read_votes()
        _require(self._votes(result) == self._claimed())
        if result["state"] != "confirmed":
            return result
        proof = dict(operation_id=self._operation, members=result["members"],
                     predecessor_thread=result["source_thread"], subject_id=result["subject_id"],
                     handoff_sha256=self._document["handoff_sha256"])
        hashes = set()
        for role, transport in self._transports.items():
            source = getattr(self._assignments, role)
            identity = replace(source, thread_id=self._ctx.actor, created_epoch=self._ctx.created_epoch,
                native_project_id=self._document["native_project_id"], issuer_grant_id=None,
                token_id=proof["members"][role]["successor_token_id"],
                previous=PreviousAssignment(self._operation, source.thread_id, source.device_id, source.token_id))
            hashes.add(_role_project(transport, identity, proof))
        _require(len(hashes) == 1, "V7 project receipts disagree")
        evidence = dict(proof=proof, successor_thread=self._ctx.actor, receipt_sha256=hashes.pop(),
                        document_sha256=_document_hash(self._document))
        self._validate()
        with _before_write(self._ctx):
            _write_record(self._path("verified"), evidence, idempotent=True)
        return dict(result, receipt_sha256=evidence["receipt_sha256"])


# APP v4 named profiles. Server map: project_access.scopes(profile).
_COORDINATOR_SCOPES = (
    "records.read", "records.write", "records.archive", "records.restore", "responsibility.read",
    "handoffs.read", "revisions.read", "comments.write", "attachments.read", "attachments.write",
    "publication_evidence.write", "project_audit.read", "workflow.read", "workflow.write",
    "coverage.close", "responsibility.assign", "handoffs.accept", "handoffs.stage", "handoffs.disposition",
)
_READER_SCOPES = ("records.read", "revisions.read", "attachments.read", "project_audit.read",
                  "workflow.read", "responsibility.read", "handoffs.read")
_CONTRIBUTOR_SCOPES = _READER_SCOPES + (
    "own_records.write", "own_records.archive", "own_comments.write", "own_attachments.write",
    "own_workflow.write", "assigned_records.write", "handoffs.ready", "handoffs.send",
    "own_publication_request.register",
)
_NAMED_SCOPES = {"coordinator": _COORDINATOR_SCOPES, "author": _CONTRIBUTOR_SCOPES,
                 "designer": _CONTRIBUTOR_SCOPES, "security": _CONTRIBUTOR_SCOPES,
                 "reader": _READER_SCOPES}


def _named_check(condition):
    if not condition:
        raise RoutineError("named recipient evidence does not match the authorized assignment")


def _named_equal(document, expected):
    # JSON equality alone treats true, 1 and 1.0 as interchangeable.
    _named_check(type(document) is dict and document == expected
                 and _document_hash(document) == _document_hash(expected))


def _named_evidence(ctx, identity, native, previous, staged, entry, pin, scopes):
    local = ctx.receipt
    _named_check(isinstance(identity, AssignmentIdentity) and type(identity.profile) is str
                 and identity.profile in _NAMED_SCOPES)
    profile = identity.profile
    op = _uuid(local["operation_id"])
    grant_id, token_id = identity.issuer_grant_id, identity.token_id
    _named_check(all(type(item) is dict for item in (native, previous, staged, entry)))
    _named_check(type(entry.get("receipt")) is dict and _hex_id(pin, 64)
                 and _document_hash(entry["receipt"]) == pin)
    issued, request_id = entry["receipt"], entry.get("request_id")
    _named_equal(entry, dict(request_id=request_id, receipt=issued, created=True))
    _named_check(all(_hex_id(value) for value in (grant_id, token_id, identity.project_id, identity.direction_id,
                 identity.principal_user_id, previous.get("token_id"), previous.get("succession_id"), request_id))
                 and len({token_id, grant_id, previous["token_id"], previous["succession_id"]}) == 4)
    _named_check(identity.api_only is True and identity.direction_id == local["canonical_direction"]
                 and identity.courier_continuity is False and identity.previous is None
                 and identity.previous_known is True and ctx.role == "successor"
                 and ctx.actor == identity.thread_id == local["successor_thread_id"]
                 and _uuid(identity.native_project_id) == local["project_id"]
                 and type(identity.created_epoch) is int and identity.created_epoch == ctx.created_epoch
                 and type(identity.device_id) is str and identity.device_id.strip()
                 and type(local["successor_title"]) is str and local["successor_title"].strip())
    _named_equal(native, dict(thread_id=ctx.actor, project_id=identity.native_project_id, host_id="local",
                              title=local["successor_title"], created_epoch=ctx.created_epoch))
    if local.get("native_identity") is not None:
        source_native = local["native_identity"]
        _named_check(type(source_native) is dict and source_native.get("host_id") == "local"
                     and source_native.get("project_id") == identity.native_project_id)
    _named_check(type(scopes) in (tuple, list) and tuple(scopes) == _NAMED_SCOPES[profile])
    shared = dict(native_project_id=identity.native_project_id, host_id=identity.device_id,
                  direction_id=identity.direction_id, principal_user=identity.principal_user_id,
                  profile=profile)
    authority = dict(**shared, api_only=True, courier_continuity=False, project_id=identity.project_id)
    source = local["source_thread_id"]
    _named_check(type(previous.get("created_epoch")) is int
                 and 0 < previous["created_epoch"] < ctx.created_epoch
                 and _hex_id(previous.get("namespace_receipt_sha256"), 64))
    _named_equal(previous, dict(**authority, thread_id=source, confirmed=True,
        token_id=previous["token_id"], succession_id=previous["succession_id"],
        namespace_receipt_sha256=previous["namespace_receipt_sha256"], created_epoch=previous["created_epoch"]))
    human = issued.get("human_request")
    _named_check(type(human) is dict and human.get("actor") == "human"
                 and set(human) == {"actor", "source", "at", "quote"}
                 and all(type(value) is str and value.strip() for value in human.values())
                 and type(issued.get("created_at")) is str and issued["created_at"].strip()
                 and _hex_id(issued.get("namespace_receipt_sha256"), 64))
    _named_equal(issued, dict(**authority, version=1, mode="registered_direction",
        client_id=hashlib.sha256(("issuer-queue-v1:" + request_id).encode("ascii")).hexdigest()[:32],
        grant_id=grant_id, thread_id=ctx.actor, token_id=token_id, queued_thread_id=source,
        confirmation_required=True, human_request=human, created_at=issued["created_at"],
        namespace_receipt_sha256=issued["namespace_receipt_sha256"],
        staged_attestation_id=uuid.UUID(op).hex, source_succession_id=previous["succession_id"],
        preserved_predecessor_token_id=previous["token_id"]))
    path = ctx.root / "CREATION-RECEIPT.json"
    _guard_path(path)
    fingerprint = hashlib.sha256(path.read_bytes()).hexdigest()
    verifier = staged.get("project_token_hash")
    _named_check(_hex_id(verifier, 64))
    _named_equal(staged, dict(**shared, operation="issuer-staged-successor-v1", operation_id=op,
        workspace_id=identity.project_id, source_thread_id=source, source_token_id=previous["token_id"],
        successor_thread_id=ctx.actor, successor_title=local["successor_title"], created_epoch=ctx.created_epoch,
        creation_receipt_sha256=fingerprint, handoff_sha256=local["handoff_sha256"],
        human_request=human, project_token_hash=verifier))
    return dict(operation_id=op, thread_id=ctx.actor, grant_id=grant_id, request_id=request_id,
                issuer_receipt_sha256=pin, creation_receipt_sha256=fingerprint,
                staged_sha256=_document_hash(staged), previous_sha256=_document_hash(previous),
                scope_sha256=_document_hash(scopes))


def _named_path(ctx, event):
    return ctx.root / ("APP4-" + _uuid(ctx.receipt["operation_id"]) + "-" + event + ".json")


@dataclass(frozen=True)
class NamedPreGrant:
    """Independent recipient registration before a manual coordinator grant."""
    operation_id: str
    source_thread_id: str
    target_thread_id: str
    project_id: str
    native_project_id: str
    direction_id: str
    device_id: str
    principal_user_id: str
    created_epoch: int

    def _checked_slot(self, ctx, native):
        local = ctx.receipt
        _named_check(ctx.role == "successor" and ctx.actor == handoff._current_thread_id()
                     and _uuid(self.target_thread_id) == ctx.actor == local["successor_thread_id"]
                     and _uuid(self.source_thread_id) == local["source_thread_id"]
                     and _uuid(self.native_project_id) == local["project_id"]
                     and _uuid(self.operation_id) == local["operation_id"]
                     and self.direction_id == local["canonical_direction"]
                     and all(_hex_id(k) for k in (self.project_id, self.direction_id, self.principal_user_id))
                     and type(self.device_id) is str and self.device_id.strip() == self.device_id != ""
                     and type(self.created_epoch) is int and self.created_epoch == ctx.created_epoch
                     and 0 < self.created_epoch <= 2**53 - 1
                     and type(local["successor_title"]) is str and local["successor_title"].strip())
        _named_equal(native, dict(thread_id=ctx.actor, project_id=self.native_project_id, host_id="local",
                                  title=local["successor_title"], created_epoch=self.created_epoch))
        source = local.get("native_identity")
        if source is not None:
            _named_check(type(source) is dict and source.get("host_id") == "local"
                         and source.get("project_id") == self.native_project_id)
        path = None
        if sys.platform != "darwin":
            path = _recipient_path(ctx.actor, self.operation_id).with_suffix(".pregrant.dpapi")
        slot = ProtectedStorage(self, "named-pregrant", operation=self.operation_id, path=path)
        receipt = ctx.root / "CREATION-RECEIPT.json"
        _guard_path(receipt)
        pin = dict(identity_sha256=_document_hash(asdict(self)), native_sha256=_document_hash(native),
                   creation_receipt_sha256=hashlib.sha256(receipt.read_bytes()).hexdigest())
        return slot, pin

    def prepare_verifier(self, *, native):
        """Create once under the ownership lock. Only the public verifier is returned."""
        ctx = created_context(_uuid(self.source_thread_id), _uuid(self.native_project_id),
                              self.direction_id, "successor")
        with _before_write(ctx):
            slot, pin = self._checked_slot(ctx, native)
            for event in ("binding", "bound", "intent", "denied", "verified"):
                _named_check(not _guard_path(_named_path(ctx, event), missing=True))
            _ensure_recipient_directory(slot._path)
            if slot._path is not None:
                _named_check(not _guard_path(_recipient_path(ctx.actor, self.operation_id), missing=True))
            path = _named_path(ctx, "pregrant")
            if not _guard_path(path, missing=True):
                _named_check(not slot.exists())
                candidate = secrets.token_urlsafe(32).encode("ascii")
                verifier = hashlib.sha256(candidate).hexdigest()
                _write_record(path, dict(pin, verifier_sha256=_document_hash(verifier)))
                slot.create(candidate)
            return _pregrant_verifier(ctx, slot, pin)


def _pregrant_verifier(ctx, slot, pin):
    _revalidate(ctx)
    raw = slot.read()
    _named_check(type(raw) is bytes and re.fullmatch(rb"[A-Za-z0-9_-]{43}", raw))
    verifier = hashlib.sha256(raw).hexdigest()
    _named_equal(_read_record(_named_path(ctx, "pregrant")),
                 dict(pin, verifier_sha256=_document_hash(verifier)))
    return verifier


class NamedRecipient:
    """Explicit local binding and APP v4 confirmation after manual issuance.

    The caller supplies independent native readback, registered identity, confirmed_assignment,
    the attested request, one registered_queue_batch result and the canonical receipt SHA-256
    obtained separately from the authorized issuer. Call bind_pregrant() for a prepared item.
    """

    def __init__(self, identity, *, native, previous, staged, entry, issuer_receipt_sha256, scopes,
                 canonical_direction):
        _named_check(isinstance(identity, AssignmentIdentity) and type(previous) is dict)
        self._ctx = created_context(_uuid(previous.get("thread_id")), _uuid(identity.native_project_id),
                                    canonical_direction, "successor")
        self._facts = deepcopy((identity, native, previous, staged, entry, issuer_receipt_sha256, scopes))
        self._intent = _named_evidence(self._ctx, *self._facts)
        self._prepared = _guard_path(self._path("pregrant"), missing=True)
        self._store = RecipientStore(self._ctx, identity, named_bound=self._prepared or identity.profile != "coordinator")

    def _path(self, event):
        return _named_path(self._ctx, event)

    def _validate(self):
        _revalidate(self._ctx)
        _named_check(handoff._current_thread_id() == self._ctx.actor)
        _named_equal(_named_evidence(self._ctx, *self._facts), self._intent)
        _named_check(not _guard_path(self._path("denied"), missing=True))
        _named_check(self._prepared == _guard_path(self._path("pregrant"), missing=True))
        if not self._prepared:
            for event in ("binding", "bound"):
                _named_check(not _guard_path(self._path(event), missing=True))

    def _binding(self):
        identity, native, previous, staged = self._facts[:4]
        pre = NamedPreGrant(self._intent["operation_id"], previous["thread_id"], identity.thread_id,
                            identity.project_id, identity.native_project_id, identity.direction_id,
                            identity.device_id, identity.principal_user_id, identity.created_epoch)
        slot, pin = pre._checked_slot(self._ctx, native)
        _named_equal(_read_record(self._path("pregrant")),
                     dict(pin, verifier_sha256=_document_hash(staged["project_token_hash"])))
        return slot, dict(self._intent, assignment_sha256=_document_hash(asdict(identity)))

    def bind_pregrant(self):
        """Pin the independently verified grant, then retire only this operation's temporary item."""
        with _before_write(self._ctx):
            self._validate()
            _named_check(self._prepared)
            for event in ("intent", "verified"):
                _named_check(not _guard_path(self._path(event), missing=True))
            slot, binding = self._binding()
            self._store._checked_path()
            final = self._store._storage
            pending = _guard_path(self._path("binding"), missing=True)
            done = _guard_path(self._path("bound"), missing=True)
            if pending:
                _named_equal(_read_record(self._path("binding")), binding)
            else:
                _named_check(not done and not final.exists())
            if done:
                _named_equal(_read_record(self._path("bound")), binding)
                _named_check(not slot.exists())
            expected = self._facts[3]["project_token_hash"]
            if slot.exists():
                raw = slot.read()
                _named_check(type(raw) is bytes and re.fullmatch(rb"[A-Za-z0-9_-]{43}", raw)
                             and secrets.compare_digest(hashlib.sha256(raw).hexdigest(), expected))
                if not pending:
                    _write_record(self._path("binding"), binding)
                if not final.exists():
                    final.create(raw)
            else:
                _named_check(pending)
            protected = self._store._own_secret().encode("ascii")
            _named_check(secrets.compare_digest(hashlib.sha256(protected).hexdigest(), expected))
            self._validate()
            if slot.exists():
                slot.remove_pregrant(protected)
            _named_check(not slot.exists())
            _write_record(self._path("bound"), binding, idempotent=True)

    def _transport(self):
        self._validate()
        if self._prepared:
            slot, binding = self._binding()
            for event in ("binding", "bound"):
                _named_equal(_read_record(self._path(event)), binding)
            _named_check(not slot.exists())
        secret = self._store._own_secret()
        _named_check(secrets.compare_digest(hashlib.sha256(secret.encode("ascii")).hexdigest(),
                                            self._facts[3]["project_token_hash"]))
        return _Transport(self._facts[0].project_id, secret)

    def confirm_once(self):
        """One explicit action. On an uncertain result use readback(), never repeat the POST."""
        with _before_write(self._ctx):
            transport = self._transport()
            _named_check(not _guard_path(self._path("verified"), missing=True))
            _write_record(self._path("intent"), self._intent)
            status, data = transport._request("named-confirm", body={})
            if status is None or status >= 500:
                raise RoutineError("named confirmation uncertain; read back the same assignment")
            try:
                _named_check(status == 200)
                _named_equal(data, dict(confirmed=True, grant_id=self._intent["grant_id"]))
            except RoutineError:
                _write_record(self._path("denied"), self._intent)
                raise
        return self.readback()

    def readback(self):
        """Read the exact grant under its own credential. No repeat confirmation or new key."""
        with _before_write(self._ctx):
            _named_equal(_read_record(self._path("intent")), self._intent)
            transport = self._transport()
            status, data = transport._request("context")
            _named_check(status == 200 and type(data) is dict and set(data) == {
                "project_id", "author_thread", "profile", "routing", "native_binding", "issuer_grant_id"})
            identity = self._facts[0]
            compare_project_context(data, identity)
            _named_equal(data["routing"], dict(host_id=identity.device_id))
            binding = {key: getattr(identity, key) for key in ("thread_id", "device_id", "direction_id",
                       "token_id", "created_epoch", "native_project_id", "api_only", "courier_continuity",
                       "issuer_grant_id")}
            _named_equal(data["native_binding"], dict(binding, current=1, confirmed=1))
            self._validate()
            result = dict(self._intent, confirmed=True, current=True, profile=identity.profile,
                          api_only=True, courier_continuity=False, scopes=list(_NAMED_SCOPES[identity.profile]))
            _write_record(self._path("verified"), result, idempotent=True)
            return result
