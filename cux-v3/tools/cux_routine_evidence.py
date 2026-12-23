"""Resolve exact local evidence for a confirmed source, without searching secrets."""
import hashlib
import json
import os
import sys
import uuid
from dataclasses import asdict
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
