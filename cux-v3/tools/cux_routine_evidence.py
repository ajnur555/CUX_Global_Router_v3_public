"""Resolve exact local evidence for a confirmed source, without searching secrets."""
import hashlib
import json
import os
import sys
import uuid
from dataclasses import asdict, replace
from pathlib import Path

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)


def read_legacy_windows(identity, requested_path, *, core):
    """Use only the separately protected, owner-prepared binding for this thread and role."""
    core._uuid(identity.thread_id)
    if core.handoff._current_thread_id() != identity.thread_id:
        raise core.RoutineError("actual source thread required")
    root = Path(core.windows_dpapi.local_appdata(error=core.RoutineError))
    binding_path = root / "CUX" / "RoutineCredentials" / identity.thread_id / (
        "legacy-" + identity.profile + "-binding.dpapi")
    core._guard_path(binding_path)
    protected = core.windows_dpapi.read_file(binding_path, limit=16384, error=core.RoutineError)
    record = json.loads(core._dpapi(protected, protect=False), object_pairs_hook=core._unique_fields)
    expected = asdict(identity)
    if (type(record) is not dict or set(record) != {"version", "identity", "path", "sha256"}
            or type(record["version"]) is not int or record["version"] != 1
            or type(record["identity"]) is not dict or record["identity"] != expected
            or core._document_hash(record["identity"]) != core._document_hash(expected)
            or type(record["path"]) is not str or not core._hex_id(record["sha256"], 64)):
        raise core.RoutineError("legacy source binding mismatch")
    path = Path(record["path"])
    if (not path.is_absolute() or ".." in path.parts or
            (requested_path is not None and os.path.normcase(os.path.normpath(str(requested_path))) !=
             os.path.normcase(os.path.normpath(str(path))))):
        raise core.RoutineError("legacy source path mismatch")
    core._guard_path(path)
    data = core.windows_dpapi.read_file(path, limit=4096, error=core.RoutineError)
    if hashlib.sha256(data).hexdigest() != record["sha256"]:
        raise core.RoutineError("legacy source protected bytes changed")
    return core._dpapi(data, protect=False)


def primary_pregrant_path(binding, core):
    if not isinstance(binding, core.PrimaryPreGrantBinding):
        raise core.RoutineError("primary pre-grant binding required")
    core._storage_account(binding, "primary-pregrant")
    if core.sys.platform == "darwin":
        return None
    anchor = core._recipient_path(binding.thread_id, binding.thread_id)
    suffix = ".json" if core.sys.platform.startswith("linux") else ".dpapi"
    return anchor.with_name("primary-" + binding.profile + "-pregrant" + suffix)


def primary_paths(identity, core):
    core._uuid(identity.thread_id)
    if not core._hex_id(identity.token_id):
        raise core.RoutineError("primary token id is invalid")
    name = "primary-" + identity.token_id
    if core.sys.platform == "darwin":
        import cux_macos_fs as mac
        proof = mac.root("tasks", create=False) / (name + "-verified.json")
        mac.child("tasks", proof, file=True)
        return None, proof
    anchor = core._recipient_path(identity.thread_id, str(uuid.UUID(identity.token_id)))
    suffix = ".json" if core.sys.platform.startswith("linux") else ".dpapi"
    return anchor.with_name(name + suffix), anchor.with_name(name + "-verified.json")


def read_primary_record(path, core):
    try:
        if core.sys.platform.startswith("linux"):
            data = core.linux_credentials.read(path)
        elif core.sys.platform == "darwin":
            import cux_macos_fs as mac
            data = mac.read_file("tasks", path, 4096)
        else:
            return core._read_record(path)
        if len(data) <= 4096:
            record = json.loads(data, object_pairs_hook=core._unique_fields)
            if type(record) is dict:
                return record
    except (OSError, ValueError):
        pass
    raise core.RoutineError("primary record is invalid or inaccessible")


def accepted_primary(identity, core):
    path, proof_path = primary_paths(identity, core)
    proof = read_primary_record(proof_path, core)
    required = {"version", "kind", "identity", "project_token_hash", "issuer_receipt_sha256", "confirmed"}
    if (set(proof) != required or type(proof["version"]) is not int or proof["version"] != 1
            or proof["kind"] != "primary" or proof["identity"] != asdict(identity)
            or core._document_hash(proof["identity"]) != core._document_hash(asdict(identity))
            or identity.previous is not None
            or proof["confirmed"] is not True or not core._hex_id(proof["project_token_hash"], 64)
            or not core._hex_id(proof["issuer_receipt_sha256"], 64)
            or identity.thread_id != core.handoff._current_thread_id()):
        raise core.RoutineError("confirmed primary evidence does not match the assignment")
    return core.ProtectedStorage(identity, "primary", path=path), proof["project_token_hash"]


def accepted_named(identity, direction, predecessor, operation, core):
    predecessor, operation = core._uuid(predecessor), core._uuid(operation)
    if core.handoff._current_thread_id() != identity.thread_id or predecessor == identity.thread_id:
        raise core.RoutineError("actual successor required")
    root = core.handoff._safe_root(core.handoff._test_root(None, predecessor, create=False), create=False)
    path = root / ("APP4-" + operation + "-verified.json")
    proof = core._read_record(path)
    base = {"operation_id", "thread_id", "grant_id", "request_id", "issuer_receipt_sha256",
            "creation_receipt_sha256", "staged_sha256", "previous_sha256", "scope_sha256"}
    required = base | {"confirmed", "current", "profile", "api_only", "courier_continuity", "scopes"}
    if (type(proof) is not dict or set(proof) != required or proof["operation_id"] != operation
            or proof["thread_id"] != identity.thread_id or proof["grant_id"] != identity.issuer_grant_id
            or proof["confirmed"] is not True or proof["current"] is not True
            or proof["profile"] != identity.profile or proof["api_only"] is not True
            or proof["courier_continuity"] is not False or identity.api_only is not True
            or identity.courier_continuity is not False or identity.previous is not None
            or proof["scopes"] != list(core._NAMED_SCOPES.get(identity.profile, ()))
            or proof["scope_sha256"] != core._document_hash(proof["scopes"])
            or not core._hex_id(proof["request_id"])
            or any(not core._hex_id(proof[k], 64) for k in
                   ("issuer_receipt_sha256", "creation_receipt_sha256", "staged_sha256", "previous_sha256"))):
        raise core.RoutineError("confirmed named evidence does not match the assignment")
    receipt_path = root / "CREATION-RECEIPT.json"
    core._guard_path(receipt_path)
    receipt = core.handoff._read_receipt(receipt_path)
    if (receipt.get("source_thread_id") != predecessor or receipt.get("operation_id") != operation
            or receipt.get("canonical_direction") != direction or receipt.get("project_id") != identity.native_project_id
            or receipt.get("successor_thread_id") != identity.thread_id or receipt.get("project_connection") != "connected"):
        raise core.RoutineError("named CUX binding mismatch")
    status = core.handoff.handle({"action": "bootstrap_status", "source_thread_id": predecessor,
        "successor_thread_id": identity.thread_id, "project_id": identity.native_project_id,
        "operation_id": operation, "handoff_sha256": receipt.get("handoff_sha256")})
    if status.get("ownership_released") is not True or status.get("successor_accepted") is not True:
        raise core.RoutineError("named CUX ownership is not accepted")
    intent = {k: proof[k] for k in base}
    bound_path = path.with_name("APP4-" + operation + "-bound.json")
    prepared = core._guard_path(bound_path, missing=True)
    purpose = "named-bound" if prepared else "recipient"
    if prepared:
        expected = dict(intent, assignment_sha256=core._document_hash(asdict(identity)))
        if core._read_record(bound_path) != expected:
            raise core.RoutineError("named protected binding changed")
    elif identity.profile != "coordinator":
        raise core.RoutineError("named protected binding is missing")
    slot_path = None if core.sys.platform == "darwin" else core._recipient_path(identity.thread_id, operation)
    return core.ProtectedStorage(identity, purpose, operation=operation, path=slot_path), proof


def resolve_source(identity, direction, *, kind, predecessor=None, operation=None, legacy_path=None, core):
    """Return the precise protected slot, its verifier (if recorded), and local proof."""
    if kind == "legacy" and predecessor is None and operation is None:
        return core.ProtectedStorage(identity, "source", path=legacy_path), None, None
    if legacy_path is not None:
        raise core.RoutineError("a confirmed source uses its exact CUX store")
    if kind == "primary" and predecessor is None and operation is None:
        slot, verifier = accepted_primary(identity, core)
        return slot, verifier, verifier
    if kind == "named" and predecessor is not None and operation is not None:
        slot, proof = accepted_named(identity, direction, predecessor, operation, core)
        return slot, None, proof
    if kind == "routine" and predecessor is not None and operation is not None:
        proof = core._accepted_recipient(identity, direction, predecessor, operation)
        path = None if core.sys.platform == "darwin" else core._recipient_path(identity.thread_id, operation)
        return core.ProtectedStorage(identity, "recipient", operation=operation, path=path), proof["project_token_hash"], proof
    raise core.RoutineError("exact confirmed source kind and operation required")


def _pin_path(root, operation):
    return root / ("routine-" + operation + "-successor-token-pin.json")


def _marker_path(root, operation):
    return root / ("routine-" + operation + "-successor-r4.json")


def _r4_previous_id(context, identity, core):
    previous = identity.previous
    if identity.api_only is False and previous is None:
        return None
    if (identity.api_only is not True or type(previous) is not core.PreviousAssignment
            or previous.id != context.receipt["operation_id"]
            or previous.predecessor_thread != context.receipt["source_thread_id"]
            or previous.source_host != identity.device_id
            or not core._hex_id(previous.predecessor_token_id)):
        raise core.RoutineError("independent Routine predecessor does not match the operation")
    return previous.predecessor_token_id


def r4_predecessor_id(context, identity, predecessor_id, *, core):
    previous_id = _r4_previous_id(context, identity, core)
    if predecessor_id is None:
        predecessor_id = previous_id
    if not core._hex_id(predecessor_id) or (previous_id is not None and predecessor_id != previous_id):
        raise core.RoutineError("independent Routine predecessor token id mismatch")
    return predecessor_id


def recipient_marker(context, identity, *, create=False, core):
    if create:
        _r4_previous_id(context, identity, core)
    path = _marker_path(context.root, context.receipt["operation_id"])
    expected = dict(actor=context.actor, operation_id=context.receipt["operation_id"],
                    identity_sha256=core._document_hash(asdict(replace(identity, token_id=None))))
    if create:
        core._write_record(path, expected, idempotent=True)
    if not core._guard_path(path, missing=True):
        return False
    if core._read_record(path) != expected:
        raise core.RoutineError("Routine pre-stage marker mismatch")
    return True


def pin_recipient(context, binding, identity, response, predecessor_token_id, *, core):
    try:
        token_id = response["native_binding"]["token_id"]
    except (KeyError, TypeError):
        raise core.RoutineError("own confirmed token id is missing") from None
    predecessor_id = r4_predecessor_id(context, identity, predecessor_token_id, core=core)
    if (not core._hex_id(token_id) or (identity.token_id is not None and identity.token_id != token_id)
            or predecessor_id == token_id):
        raise core.RoutineError("confirmed token does not match independent assignment")
    complete = replace(identity, token_id=token_id)
    core.compare_project_context(response, complete)
    record = dict(actor=context.actor, operation_id=binding["operation_id"],
                  binding_sha256=core._document_hash(binding), identity=asdict(complete),
                  predecessor_token_id=predecessor_id)
    with core._before_write(context):
        core._write_record(_pin_path(context.root, binding["operation_id"]), record, idempotent=True)
    return complete


def check_recipient_pin(root, binding, identity, *, r4, core):
    marker = _marker_path(root, binding["operation_id"])
    pin = _pin_path(root, binding["operation_id"])
    marked = core._guard_path(marker, missing=True)
    if r4 != marked:
        raise core.RoutineError("Routine pre-stage marker is missing or unexpected")
    if marked:
        expected = dict(actor=identity.thread_id, operation_id=binding["operation_id"],
                        identity_sha256=core._document_hash(asdict(replace(identity, token_id=None))))
        if core._read_record(marker) != expected:
            raise core.RoutineError("Routine pre-stage marker mismatch")
    if not r4 and not core._guard_path(pin, missing=True):
        return
    record = core._read_record(pin)
    if (set(record) != {"actor", "operation_id", "binding_sha256", "identity", "predecessor_token_id"}
            or record["actor"] != identity.thread_id or record["operation_id"] != binding["operation_id"]
            or record["binding_sha256"] != core._document_hash(binding)
            or record["identity"] != asdict(identity)
            or core._document_hash(record["identity"]) != core._document_hash(asdict(identity))
            or not core._hex_id(identity.token_id)
            or (record["predecessor_token_id"] is not None and
                (not core._hex_id(record["predecessor_token_id"])
                 or record["predecessor_token_id"] == identity.token_id))):
        raise core.RoutineError("confirmed recipient token pin mismatch")
    if identity.previous is not None and identity.previous.predecessor_token_id != record["predecessor_token_id"]:
        raise core.RoutineError("confirmed predecessor token pin mismatch")


def compare_project_context(response, identity, *, core):
    """Compare a project read with independently established facts.

    This comparison cannot establish authority or resolve a protected assignment.
    """
    RoutineError, AssignmentIdentity, PreviousAssignment = core.RoutineError, core.AssignmentIdentity, core.PreviousAssignment
    def require(actual, expected):
        if type(actual) is not type(expected) or actual != expected:
            raise RoutineError("project context does not match independent registration")

    if not isinstance(identity, AssignmentIdentity):
        raise RoutineError("independent assignment required")
    strings = (identity.project_id, identity.native_project_id, identity.thread_id,
               identity.device_id, identity.direction_id, identity.principal_user_id,
               identity.token_id, identity.profile)
    if (any(type(value) is not str or not value.strip() for value in strings)
            or identity.profile not in ("author", "reader", "coordinator", "designer", "security")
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
            atomic = {"operation_id": expected.id, "source_thread_id": expected.predecessor_thread,
                      "successor_thread_id": identity.thread_id, "project_id": identity.project_id,
                      "native_project_id": identity.native_project_id, "direction_id": identity.direction_id,
                      "device_id": identity.device_id, "profile": identity.profile,
                      "current": True, "confirmed": True, "courier_continuity": False}
            if set(previous) == set(atomic):
                for key, value in atomic.items():
                    require(previous[key], value)
                scopes = response.get("scopes")
                if (routing.get("ready") is not False or type(scopes) is not list
                        or not all(type(scope) is str for scope in scopes)
                        or sorted(scopes) != sorted(core._NAMED_SCOPES[identity.profile])):
                    raise RoutineError("confirmed Routine permissions or routing mismatch")
                return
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
