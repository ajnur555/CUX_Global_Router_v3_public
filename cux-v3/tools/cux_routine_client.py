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
from dataclasses import asdict, dataclass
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


def _read_record(path):
    _guard_path(path)
    try:
        with path.open("rb") as stream:
            raw = stream.read(16385)
        if len(raw) > 16384:
            raise ValueError
        data = json.loads(raw)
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
            or identity.profile not in ("author", "reader", "coordinator")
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
    if not isinstance(identity, AssignmentIdentity) or purpose not in ("source", "recipient"):
        raise RoutineError("independent storage binding required")
    if purpose == "recipient":
        _uuid(operation)
    elif operation is not None:
        raise RoutineError("invalid source storage binding")
    # Validate independent facts before constructing any protected-store lookup.
    strings = (identity.project_id, identity.native_project_id, identity.thread_id,
               identity.device_id, identity.direction_id, identity.principal_user_id,
               identity.token_id, identity.profile)
    if (any(type(v) is not str or not v.strip() for v in strings)
            or identity.profile not in ("author", "reader", "coordinator")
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
    encoded = json.dumps({"identity": stable, "purpose": purpose, "operation": operation},
                         sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _keychain(account, *, value=None):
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
        length, data = c_uint32(), c_void_p()
        status = security.SecKeychainFindGenericPassword(chain, len(service), service,
            len(account_bytes), account_bytes, byref(length), byref(data), None)
        if status == -25300:
            return None
        if status != 0 or not data.value:
            raise RoutineError("Keychain item is unavailable")
        try:
            if not 0 < length.value <= 4096:
                raise RoutineError("Keychain credential is invalid")
            return ctypes.string_at(data, length.value)
        finally:
            security.SecKeychainItemFreeContent(None, data)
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
            record = json.loads(clear)
            if set(record) != {"account", "secret"} or record["account"] != self._account:
                raise RoutineError("protected credential binding mismatch")
            return record["secret"].encode("ascii")
        except (OSError, UnicodeError, ValueError, TypeError, KeyError, AttributeError):
            raise RoutineError("protected credential is unreadable") from None

    def create(self, value):
        if self._purpose != "recipient":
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


def _recipient_path(actor, operation):
    _uuid(actor)
    _uuid(operation)
    local = os.environ.get("LOCALAPPDATA")
    if not local:
        raise RoutineError("LOCALAPPDATA is unavailable")
    root = Path(local)
    _guard_path(root, directory=True)
    return root / "CUX" / "RoutineCredentials" / actor / (operation + ".dpapi")


class RecipientStore:
    """Recipient-only operation secret; only its verifier leaves this store."""

    def __init__(self, context, identity):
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
        self._storage = ProtectedStorage(identity, "recipient", operation=context.receipt["operation_id"],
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
            if path is not None:
                for directory in (path.parents[2], path.parents[1], path.parent):
                    if not _guard_path(directory, directory=True, missing=True):
                        directory.mkdir(exist_ok=True)
                        _guard_path(directory, directory=True)
                exists = _guard_path(path, missing=True)
            else:
                exists = self._storage.read() is not None
            if exists:
                secret = self._own_secret()
            else:
                secret = secrets.token_urlsafe(32)
                self._storage.create(secret.encode("ascii"))
            return hashlib.sha256(secret.encode("ascii")).hexdigest()


_ORIGIN = "https://dev.<PRIVATE_DOMAIN>"
_ROUTINE_PATH = "/api/project/routine-successions"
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
        elif method == "read":
            path, verb = _ROUTINE_PATH + "/" + _uuid(operation), "GET"
        elif method == "stage":
            path, verb = _ROUTINE_PATH, "POST"
        elif method == "confirm":
            path, verb = _ROUTINE_PATH + "/" + _uuid(operation) + "/confirm", "POST"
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
                return response.status, json.loads(raw)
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
