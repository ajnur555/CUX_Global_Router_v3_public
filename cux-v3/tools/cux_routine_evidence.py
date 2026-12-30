"""Resolve exact local evidence for a confirmed source, without searching secrets."""
import hashlib
import json
import ntpath
import os
import re
import sys
import uuid
from dataclasses import asdict, replace
from datetime import datetime, timezone
from pathlib import Path

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)

from cux_routine_evidence_legacy import materialize_legacy_binding, source_secret


def source_mode(purpose, require_legacy_binding, *, core):
    if (type(require_legacy_binding) is not bool
            or (require_legacy_binding and (purpose != "source" or core.sys.platform == "darwin"))):
        raise core.RoutineError("legacy binding requires a supported source")
    return purpose, require_legacy_binding


def legacy_path(value, *, core):
    if type(value) is not str:
        raise core.RoutineError("legacy source path is invalid")
    if os.name == "nt":
        drive, tail = ntpath.splitdrive(value)
        parts = re.split(r"[\\/]", tail)
        reserved = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$", re.I)
        if (not re.fullmatch(r"[A-Za-z]:", drive) or not tail.startswith(("\\", "/"))
                or not value.lower().endswith(".dpapi")
                or any(not p or p in (".", "..") or p[-1] in " ." or reserved.fullmatch(p)
                       or any(c in ':*?"<>|' or ord(c) < 32 for c in p) for p in parts[1:])):
            raise core.RoutineError("legacy source path is invalid")
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise core.RoutineError("legacy source path is invalid")
    return path


def _legacy_source_context(value, identity, *, core):
    fields = {"source_kind", "appointment_id", "workspace_id", "assignment_sha256", "profile"}
    if type(value) is not dict or set(value) != fields:
        raise core.RoutineError("legacy source assignment evidence mismatch")
    expected_profiles = {"designer-dcs1-v1": "designer", "mcp-v1.3-securestring": "author"}
    if (value["source_kind"] not in expected_profiles
            or value["profile"] != expected_profiles[value["source_kind"]]
            or value["profile"] != identity.profile
            or type(value["appointment_id"]) is not str or not value["appointment_id"]
            or value["appointment_id"] != value["appointment_id"].strip()
            or type(value["workspace_id"]) is not str or not value["workspace_id"]
            or value["workspace_id"] != value["workspace_id"].strip()
            or not core._hex_id(value["assignment_sha256"], 64)):
        raise core.RoutineError("legacy source assignment evidence mismatch")
    return value


def parse_legacy_binding_context(clear, identity, requested_path, *, core):
    """Validate the exact owner binding before opening its one historical source."""
    record = json.loads(clear, object_pairs_hook=core._unique_fields)
    expected = asdict(identity)
    base = {"version", "identity", "path", "sha256"}
    if (type(record) is not dict or set(record) not in (base, base | {"legacy_source"})
            or type(record["version"]) is not int or record["version"] != 1
            or type(record["identity"]) is not dict or record["identity"] != expected
            or core._document_hash(record["identity"]) != core._document_hash(expected)
            or type(record["path"]) is not str or not core._hex_id(record["sha256"], 64)):
        raise core.RoutineError("legacy source binding mismatch")
    path = legacy_path(record["path"], core=core)
    if ((requested_path is not None and os.path.normcase(os.path.normpath(str(requested_path))) !=
             os.path.normcase(os.path.normpath(str(path))))):
        raise core.RoutineError("legacy source path mismatch")
    legacy_source = (_legacy_source_context(record["legacy_source"], identity, core=core)
                     if "legacy_source" in record else None)
    return path, record["sha256"], legacy_source


def parse_legacy_binding(clear, identity, requested_path, *, core):
    path, digest, _ = parse_legacy_binding_context(clear, identity, requested_path, core=core)
    return path, digest


def read_legacy_windows(identity, requested_path, *, core):
    """Use only the separately protected, owner-prepared binding for this thread and role."""
    core._uuid(identity.thread_id)
    if core.handoff._current_thread_id() != identity.thread_id:
        raise core.RoutineError("actual source thread required")
    binding_path = core.project_storage.credential_path(identity.thread_id,
        "legacy-" + identity.profile + "-binding.dpapi", identity=identity, error=core.RoutineError)
    protected = core.project_storage.binding_bytes(identity, binding_path)
    if not protected:
        raise core.RoutineError("legacy binding is missing")
    path, digest, legacy_source = parse_legacy_binding_context(
        core._dpapi(protected, protect=False), identity, requested_path, core=core)
    core._guard_path(path)
    data = core.windows_dpapi.read_file(path, limit=4096, error=core.RoutineError)
    if hashlib.sha256(data).hexdigest() != digest:
        raise core.RoutineError("legacy source protected bytes changed")
    return source_secret(data, identity, legacy_source, core=core)


def legacy_source_context(slot, assignment, *, core):
    """Rebind historical source metadata to the current complete A-0028 assignment."""
    if type(slot) is not core.ProtectedStorage or slot._purpose != "source":
        return None
    if core.sys.platform != "win32":
        return None
    identity = slot._identity
    if core.handoff._current_thread_id() != identity.thread_id:
        raise core.RoutineError("actual legacy source owner required")
    binding_path = core.project_storage.credential_path(
        identity.thread_id, "legacy-" + identity.profile + "-binding.dpapi",
        identity=identity, error=core.RoutineError)
    protected = core.project_storage.binding_bytes(identity, binding_path)
    if not protected:
        if slot._require_legacy_binding:
            raise core.RoutineError("legacy binding is missing")
        return None
    clear = core._dpapi(protected, protect=False)
    _, _, legacy_source = parse_legacy_binding_context(clear, identity, slot._path, core=core)
    if legacy_source is None:
        return None
    current = core.grant_flow._assignment(assignment)
    wire = core.grant_flow.wire
    if (legacy_source["assignment_sha256"] != core._document_hash(current)
            or any(not wire._same(current[key], getattr(identity, key)) for key in wire._B)):
        raise core.RoutineError("historical source assignment changed")
    if (len(current["bindings"]) != 1 or current["bindings"][0]["profile"] != identity.profile
            or current["bindings"][0]["token_id"] != identity.token_id
            or tuple(current["bindings"][0]["scope"]) != tuple(sorted(core._NAMED_SCOPES[identity.profile]))
            or len(current["bindings"][0]["scope"]) != 16):
        raise core.RoutineError("complete historical source assignment is required")
    return legacy_source


def read_linux_source(slot, *, core):
    """Read exactly one source slot, recognizing either its existing format or v1."""
    data = core.linux_credentials.read(slot._path)
    if not data or len(data) > 4096:
        raise core.RoutineError("protected credential is invalid")
    record = json.loads(data, object_pairs_hook=core._unique_fields)
    if not slot._require_legacy_binding and type(record) is dict and set(record) == {"account", "secret"}:
        if record["account"] != slot._account or type(record["secret"]) is not str:
            raise core.RoutineError("protected credential binding mismatch")
        return record["secret"].encode("ascii")
    canonical = core.linux_credentials.root() / slot._identity.thread_id / (slot._account + ".json")
    if slot._path != canonical or core.handoff._current_thread_id() != slot._identity.thread_id:
        raise core.RoutineError("legacy source binding location mismatch")
    path, digest = parse_legacy_binding(data, slot._identity, None, core=core)
    if path == canonical:
        raise core.RoutineError("legacy source cannot point to its own binding")
    protected = core.linux_credentials.read(path)
    if not protected or len(protected) > 4096 or hashlib.sha256(protected).hexdigest() != digest:
        raise core.RoutineError("legacy source protected bytes changed")
    target = json.loads(protected, object_pairs_hook=core._unique_fields)
    if (type(target) is not dict or set(target) != {"account", "secret"}
            or target["account"] != slot._account or type(target["secret"]) is not str):
        raise core.RoutineError("legacy source credential binding mismatch")
    return target["secret"].encode("ascii")


def read_source(slot, *, core):
    if core.sys.platform.startswith("linux"):
        return read_linux_source(slot, core=core)
    return read_legacy_windows(slot._identity, slot._path, core=core)


def primary_pregrant_path(binding, core):
    if not isinstance(binding, core.PrimaryPreGrantBinding):
        raise core.RoutineError("primary pre-grant binding required")
    core._storage_account(binding, "primary-pregrant")
    core.project_storage.context(binding, error=core.RoutineError)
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
    proof = core.project_storage.record_path(identity, name + "-verified.json", error=core.RoutineError)
    if core.sys.platform == "darwin":
        return None, proof
    anchor = core._recipient_path(identity.thread_id, str(uuid.UUID(identity.token_id)))
    suffix = ".json" if core.sys.platform.startswith("linux") else ".dpapi"
    return anchor.with_name(name + suffix), proof


def read_primary_record(path, core):
    try:
        data = core.project_storage.read_record(path, error=core.RoutineError)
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
    core.project_storage.context(identity, error=core.RoutineError)
    predecessor, operation = core._uuid(predecessor), core._uuid(operation)
    if core.handoff._current_thread_id() != identity.thread_id or predecessor == identity.thread_id:
        raise core.RoutineError("actual successor required")
    root, receipt = core.creation.load_checkpoint(core, predecessor, r2_device_journal=True)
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
    prepared = core.routine_store.exists(bound_path)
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
    core.project_storage.context(identity, error=core.RoutineError)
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


def resolve_r2_assignment(identity, direction, assignment, slot, *, core, wire):
    """Resolve one independently supplied R2 assignment and its exact protected key slot."""
    if (not isinstance(identity, core.AssignmentIdentity) or direction != identity.direction_id
            or identity.profile not in ("author", "reader", "coordinator", "designer", "security")
            or identity.previous_known is not True):
        raise core.RoutineError("independent R2 assignment required")
    assignment = core.grant_flow._assignment(assignment)
    expected_owner = {key: getattr(identity, key) for key in wire._B}
    if any(type(assignment[key]) is not type(value) or assignment[key] != value
           for key, value in expected_owner.items()):
        raise core.RoutineError("R2 assignment does not match the independent owner")
    matches = [binding for binding in assignment["bindings"]
               if binding["token_id"] == identity.token_id]
    if (len(matches) != 1 or matches[0]["profile"] != identity.profile
            or identity.token_id is None):
        raise core.RoutineError("one matching R2 token binding is required")
    if not isinstance(slot, core.ProtectedStorage):
        raise core.RoutineError("one protected R2 token slot is required")
    slot_identity = slot._identity
    if slot._purpose == "device-grant":
        if (type(slot_identity) is not core.grant_storage.DeviceSlot
                or slot_identity.binding != core._document_hash(expected_owner)
                or not slot_identity.label.startswith("key:")
                or slot_identity.thread_id != identity.thread_id):
            raise core.RoutineError("protected R2 slot does not match the current owner")
    elif (slot._purpose not in ("primary", "recipient", "named-bound")
          or slot_identity != identity):
        raise core.RoutineError("protected R2 slot does not match the current binding")
    try:
        secret = slot.read().decode("ascii")
    except (OSError, UnicodeError, AttributeError):
        raise core.RoutineError("protected R2 token is unavailable") from None
    if not wire._KEY_FORMAT.fullmatch(secret):
        raise core.RoutineError("protected R2 token is invalid")
    return assignment, matches[0], secret


def check_migrated_assignment(assignment, migration, *, core, wire):
    """Compare the old public projection, migrate event and current confirmed row."""
    assignment = core.grant_flow._assignment(assignment)
    wire._fields(migration, {"previous", "event", "current"})
    previous, event, current = (migration[key] for key in ("previous", "event", "current"))
    wire._fields(previous, wire._B | {"bindings"})
    wire._fields(current, wire._B | {"grant_id", "status", "bindings", "bindings_digest"})
    wire._fields(event, {"event_id", "grant_id", "kind", "operation_id", "request_digest", "payload"})
    wire._uuid(event["operation_id"])
    wire._digest(event["request_digest"])
    if (type(event["event_id"]) is not str or not re.fullmatch(r"[0-9a-f]{32}", event["event_id"])
            or event["kind"] != "migrate" or current["status"] != "confirmed"
            or event["grant_id"] != assignment["grant_id"] or current["grant_id"] != assignment["grant_id"]
            or event["request_digest"] != current["bindings_digest"]
            or any(not wire._same(row[key], assignment[key]) for row in (previous, current) for key in wire._B)):
        raise core.RoutineError("R2 migration owner, event or current grant mismatch")

    fields = {"token_id", "profile", "scope", "restrictions"}
    if type(current["bindings"]) is not list:
        raise core.RoutineError("invalid migrated binding list")
    public = []
    for item in current["bindings"]:
        if type(item) is not dict:
            raise core.RoutineError("invalid migrated binding")
        expected = fields | {"token_name", "created_epoch", "api_only", "courier_continuity"}
        if "issuer_grant_id" in item:
            wire._text(item["issuer_grant_id"])
            expected.add("issuer_grant_id")
        if item.get("profile") == "issuer":
            expected.update({"issuer_authority", "issuer_workspace_id"})
            if (item.get("created_epoch") is not None or item.get("issuer_authority") is not True
                    or item.get("api_only") is not True or item.get("courier_continuity") is not False):
                raise core.RoutineError("invalid migrated issuer authority")
            wire._text(item["issuer_workspace_id"])
        elif type(item.get("created_epoch")) is not int or not 1 <= item["created_epoch"] <= 2**53 - 1:
            raise core.RoutineError("invalid migrated creation epoch")
        wire._fields(item, expected)
        wire._text(item["token_name"])
        if type(item["api_only"]) is not bool or type(item["courier_continuity"]) is not bool:
            raise core.RoutineError("invalid migrated transport attributes")
        public.append({key: item[key] for key in fields})
    if not wire._same(public, assignment["bindings"]):
        raise core.RoutineError("R2 migration does not match the complete independent assignment")
    ordered = sorted(current["bindings"], key=lambda item: item["token_id"])
    if (not wire._same(previous["bindings"], ordered)
            or not wire._same(event["payload"], {"thread_id": assignment["thread_id"], "bindings": ordered})):
        raise core.RoutineError("R2 migration does not match the previous assignment and event")
    return ordered


def check_r2_migration(identity, assignment, migration, *, core, wire):
    """Bind the independently read migration to the exact locally confirmed slot identity."""
    bindings = check_migrated_assignment(assignment, migration, core=core, wire=wire)
    if (not isinstance(identity, core.AssignmentIdentity) or identity.previous_known is not True
            or any(not wire._same(assignment[key], getattr(identity, key)) for key in wire._B)):
        raise core.RoutineError("independent R2 migration identity required")
    item = next((b for b in bindings if b["token_id"] == identity.token_id), None)
    if (item is None or item["profile"] != identity.profile
            or not wire._same(item.get("issuer_grant_id"), identity.issuer_grant_id)
            or not wire._same(item["api_only"], identity.api_only)
            or not wire._same(item["courier_continuity"], identity.courier_continuity)
            or (identity.profile != "issuer" and not wire._same(item["created_epoch"], identity.created_epoch))):
        raise core.RoutineError("migrated binding does not match the confirmed slot")
    previous = identity.previous
    if (identity.profile != "issuer" and previous is not None
            and (type(previous) is not core.PreviousAssignment
                 or item["restrictions"]["approval_ref"] != previous.id)):
        raise core.RoutineError("migrated binding does not match the previous operation")
    return item


def check_r2_current(identity, assignment, binding, secret, *, wire):
    """Confirm the single supplied key against R2 /me; the response never supplies A."""
    expected = {key: assignment[key] for key in wire._B | {"grant_id"}}
    transport = wire.DeviceGrantTransport()
    code, response = transport.request(
        "me", [secret], identity={key: assignment[key] for key in wire._KEYS})
    if code != 200 or type(response) is not dict:
        raise wire.RoutineError("individual device-grant readback failed")
    wire.check_me(response, expected, binding)


def _load_r2_device_journal_record(journal, name, *, core):
    if name not in ("T", "source"):
        return journal.load(name)
    storage = core.project_storage

    def present(label):
        try:
            slot = journal._slot(label)
            if core.sys.platform.startswith("linux"):
                return (slot.exists(),)
            context, unit, keychain = storage._address(slot)
            marker = storage.project.project_artifact_path(context, storage.migration._marker(unit))
            path = storage.project.project_artifact_path(context, unit)
            if core.sys.platform == "win32" and slot._path != path:
                raise core.RoutineError("confirmed rotation journal path changed")
            marker_exists = storage.project._existing_info(marker) is not None
            file_exists = storage.project._existing_info(path) is not None
            keychain_exists = (keychain(slot._account) is not None
                               if core.sys.platform == "darwin" else False)
            if storage.project.resolve_project_context() != context:
                raise core.RoutineError("confirmed rotation project context changed")
            return marker_exists, file_exists, keychain_exists
        except core.RoutineError:
            raise
        except (OSError, TypeError, ValueError, AttributeError):
            raise core.RoutineError("confirmed rotation journal absence cannot be verified") from None

    before = present(name)
    if not any(before):
        for offset in range(0, 87384, 2048):
            if any(present(f"{name}:{offset}")):
                raise core.RoutineError("confirmed rotation journal has a partial record")
        if any(present(name)):
            raise core.RoutineError("confirmed rotation journal changed during absence check")
        return None
    if core.sys.platform.startswith("linux"):
        existed = before[0]
    else:
        if not before[0]:
            raise core.RoutineError("confirmed rotation journal has a partial record")
        existed = journal._slot(name).exists()
    value = journal.load(name)
    if value is None:
        if existed or present(name) != before:
            raise core.RoutineError("confirmed rotation journal record disappeared")
        for offset in range(0, 87384, 2048):
            if any(present(f"{name}:{offset}")):
                raise core.RoutineError("confirmed rotation journal has a partial record")
    return value


def _read_current_r2_rotation_proofs(identity, operation, *, core, wire, legacy_without_journal=False):
    predecessor = identity.previous.predecessor_thread
    unit = core.routine_store.journal_unit(predecessor, operation)
    try:
        context = core.project_storage.context(identity, actor=identity.thread_id, error=core.RoutineError)
        migration = core.routine_store.migration
        if legacy_without_journal:
            project = core.project_storage.project
            binding_core = project._binding_module()
            body = binding_core._read(context, project.read_project_artifact)
            if binding_core._verify(body, binding_core._session(session_id=context.thread_id),
                                    binding_core._machine_id()) != context:
                raise ValueError("current project binding changed")
            parent = unit.rsplit("/", 1)[0]
            if parent not in body["owners"]:
                paths = (parent, migration._marker(unit))
                before = tuple(project._existing_info(project.project_artifact_path(context, path))
                               for path in paths)
                if any(info is not None for info in before):
                    raise ValueError("unassigned routine artifacts are present")
                body_after = binding_core._read(context, project.read_project_artifact)
                verified_after = binding_core._verify(
                    body_after, binding_core._session(session_id=context.thread_id), binding_core._machine_id())
                after = tuple(project._existing_info(project.project_artifact_path(context, path))
                              for path in paths)
                if verified_after != context or body_after != body or any(info is not None for info in after):
                    raise ValueError("legacy routine absence changed")
                return None
        migration._unit(context, unit)
        marker, marker_raw = migration._read_marker(context, unit)
        expected_names = core.routine_store.members(operation)
        if (marker.get("thread_id") != predecessor or marker.get("state") != "complete"
                or type(marker.get("sources")) is not dict
                or set(marker["sources"]) != set(expected_names)
                or type(marker.get("hashes")) is not dict
                or set(marker["hashes"]) != set(expected_names)):
            raise core.RoutineError("current rotation proof unit is incomplete or changed")
        proofs = []
        for event in ("stage", "confirmed"):
            name = f"routine-{operation}-grant-{event}.json"
            if name not in expected_names:
                raise core.RoutineError("current rotation proof member is unavailable")
            raw = core.project_storage.project.read_project_artifact(context, unit + "/" + name)
            if (type(raw) is not bytes or len(raw) > 16384
                    or hashlib.sha256(raw).hexdigest() != marker["hashes"][name]):
                raise core.RoutineError("current rotation proof changed")
            value = json.loads(raw, object_pairs_hook=wire._unique_fields)
            if type(value) is not dict:
                raise core.RoutineError("current rotation proof is invalid")
            proofs.append(value)
        _, marker_after = migration._read_marker(context, unit)
        if marker_after != marker_raw:
            raise core.RoutineError("current rotation proof unit changed during read")
        return tuple(proofs)
    except (OSError, TypeError, UnicodeError, ValueError):
        raise core.RoutineError("current rotation proof is unavailable or invalid") from None


def _check_r2_rotation_compatibility(identity, assignment, binding, confirmed, stage, source_raw,
                                    slot, secret, operation, *, core, wire):
    previous = identity.previous
    predecessor = previous.predecessor_thread
    source_owner = dict(project_id=assignment["project_id"], direction_id=assignment["direction_id"],
                        device_id=previous.source_host, native_project_id=assignment["native_project_id"],
                        thread_id=predecessor, principal_user_id=assignment["principal_user_id"])
    source = None
    if source_raw is not None:
        try:
            source = core.grant_flow._assignment(json.loads(source_raw, object_pairs_hook=wire._unique_fields))
        except (ValueError, UnicodeError, TypeError):
            raise core.RoutineError("confirmed rotation source assignment is invalid") from None
        if (not wire._same({key: source[key] for key in wire._B}, source_owner)
                or source["grant_id"] != assignment["grant_id"]):
            raise core.RoutineError("confirmed rotation source owner differs from the independent predecessor")
    staged = wire._saved(stage, wire.stage_bytes) if stage is not None else None
    proofs = _read_current_r2_rotation_proofs(
        identity, operation, core=core, wire=wire, legacy_without_journal=stage is None and source_raw is None)
    proof, confirmed_proof = proofs if proofs is not None else (None, None)
    if proof is not None:
        proof_fields = {"device_id", "native_project_id", "operation_id", "source_sha256", "source_thread_id",
                        "stage_digest", "stage_handoff_sha256", "stage_sha256", "successor_thread_id"}
        wire._fields(proof, proof_fields)
        for field in ("source_sha256", "stage_digest", "stage_handoff_sha256", "stage_sha256"):
            wire._digest(proof[field])

    confirmed_fields = (wire._R | {"stage_handoff_sha256", "stage_digest", "status", "event_id",
                                   "old_credential_revoked", "bindings", "principal_user_id"})
    wire._fields(confirmed, confirmed_fields)
    wire._identity(confirmed, wire._R)
    wire._digest(confirmed["stage_handoff_sha256"])
    wire._digest(confirmed["stage_digest"])
    if (confirmed["status"] != "confirmed" or confirmed["old_credential_revoked"] is not True
            or confirmed["operation_id"] != operation or confirmed["source_thread_id"] != predecessor
            or confirmed["successor_thread_id"] != identity.thread_id
            or confirmed["principal_user_id"] != assignment["principal_user_id"]):
        raise core.RoutineError("confirmed rotation identity or state mismatch")
    wire._text(confirmed["event_id"])
    wire._text(confirmed["principal_user_id"])
    if type(confirmed["bindings"]) is not list or not confirmed["bindings"]:
        raise core.RoutineError("confirmed rotation source binding list is invalid")
    for item in confirmed["bindings"]:
        wire._fields(item, {"source_token_id", "token_id", "profile", "scope", "restrictions"})
        wire._text(item["source_token_id"])
        wire._text(item["token_id"])
    if proof is not None:
        if (proof["device_id"] != previous.source_host
                or proof["native_project_id"] != assignment["native_project_id"]
                or proof["operation_id"] != operation or proof["source_thread_id"] != predecessor
                or proof["successor_thread_id"] != identity.thread_id
                or proof["stage_digest"] != confirmed["stage_digest"]
                or proof["stage_handoff_sha256"] != confirmed["stage_handoff_sha256"]
                or (source is not None and proof["source_sha256"] != core._document_hash(source))):
            raise core.RoutineError("current rotation proofs do not match the confirmed operation")
        if staged is not None and (proof["stage_digest"] != wire.request_digest(stage)
                                   or proof["stage_sha256"] != hashlib.sha256(stage).hexdigest()
                                   or proof["stage_handoff_sha256"] != staged["handoff_sha256"]):
            raise core.RoutineError("current rotation stage proof does not match the saved stage")
        if proof["stage_sha256"] != proof["stage_digest"]:
            raise core.RoutineError("current rotation stage proof digest mismatch")

    target = {key: confirmed[key] for key in wire._KEYS}
    target.update(native_project_id=confirmed["native_project_id"], thread_id=confirmed["successor_thread_id"],
                  principal_user_id=confirmed["principal_user_id"], grant_id=confirmed["grant_id"],
                  bindings=[{key: value for key, value in item.items() if key != "source_token_id"}
                            for item in confirmed["bindings"]])
    if not wire._same(target, assignment):
        raise core.RoutineError("confirmed rotation differs from the independent assignment")
    source_ids, target_ids = [], []
    for item in confirmed["bindings"]:
        wire._fields(item, {"source_token_id", "token_id", "profile", "scope", "restrictions"})
        wire._text(item["source_token_id"])
        wire._text(item["token_id"])
        source_ids.append(item["source_token_id"])
        target_ids.append(item["token_id"])
    if (source_ids != sorted(source_ids) or len(set(source_ids)) != len(source_ids)
            or len(set(target_ids)) != len(target_ids)
            or set(source_ids) & set(target_ids)):
        raise core.RoutineError("confirmed rotation has duplicate token ids")
    if source is not None:
        if len(source["bindings"]) != len(confirmed["bindings"]):
            raise core.RoutineError("confirmed rotation source binding count mismatch")
        for actual, original in zip(confirmed["bindings"], source["bindings"]):
            if (actual["source_token_id"] != original["token_id"]
                    or any(not wire._same(actual[key], original[key])
                           for key in ("profile", "scope", "restrictions"))):
                raise core.RoutineError("confirmed rotation changed source bindings")
    if staged is not None:
        if (not wire._same({key: staged[key] for key in wire._R},
                           {key: confirmed[key] for key in wire._R})
                or len(staged["bindings"]) != len(confirmed["bindings"])
                or [item["source_token_id"] for item in staged["bindings"]] != source_ids):
            raise core.RoutineError("confirmed rotation differs from the saved stage")

    matches = [item for item in confirmed["bindings"] if item["token_id"] == identity.token_id]
    label = slot._identity.label
    if (len(matches) != 1 or label != "key:" + matches[0]["source_token_id"]
            or matches[0]["source_token_id"] != previous.predecessor_token_id
            or matches[0]["profile"] != binding["profile"]
            or not wire._same(matches[0]["scope"], binding["scope"])
            or not wire._same(matches[0]["restrictions"], binding["restrictions"])):
        raise core.RoutineError("protected slot does not match the confirmed rotation source token")
    if staged is not None:
        staged_keys = [item for item in staged["bindings"]
                       if item["source_token_id"] == matches[0]["source_token_id"]]
        if (len(staged_keys) != 1
                or hashlib.sha256(secret.encode("ascii")).hexdigest() != staged_keys[0]["new_token_hash"]):
            raise core.RoutineError("protected slot does not match the confirmed rotation source token")
    if proof is not None and not wire._same(
            confirmed_proof, dict(proof, confirmed_sha256=core.grant_flow.Rotation._confirmed_digest(confirmed))):
        raise core.RoutineError("current confirmed rotation proof is missing or changed")


def check_r2_device_journal(identity, assignment, binding, slot, secret, operation, *, core, wire):
    """Bind a newly registered or rotated key slot to its exact confirmed journal entry."""
    operation = core._uuid(operation)
    owner = {key: assignment[key] for key in wire._B}
    journal = core.grant_flow.DeviceJournal(core, owner, operation)
    raw = journal.load("confirmed")
    if type(raw) is not bytes:
        raise core.RoutineError("confirmed device-grant journal entry is required")
    try:
        confirmed = json.loads(raw, object_pairs_hook=wire._unique_fields)
    except (ValueError, UnicodeError, TypeError):
        raise core.RoutineError("confirmed device-grant journal entry is invalid") from None
    label = slot._identity.label
    if slot._account != slot._identity.account(operation):
        raise core.RoutineError("protected slot operation does not match the confirmed journal")
    if "request_id" in confirmed:
        request = core.grant_flow.DeviceJournal(core, owner, operation).load("I")
        if type(request) is not bytes:
            raise core.RoutineError("confirmed registration request is missing")
        wire.check_registration(confirmed, request, status="confirmed")
        matched = {key: confirmed[key] for key in wire._B | {"grant_id", "bindings"}}
        if not wire._same(matched, assignment):
            raise core.RoutineError("confirmed registration differs from the independent assignment")
        intent = wire._saved(request, wire.registration_bytes)
        candidates = [item for item, active in zip(intent["bindings"], confirmed["bindings"])
                      if active["token_id"] == identity.token_id and active["profile"] == binding["profile"]
                      and wire._same(active["scope"], binding["scope"])
                      and wire._same(active["restrictions"], binding["restrictions"])]
        if (intent["request_id"] != operation or len(candidates) != 1
                or hashlib.sha256(secret.encode("ascii")).hexdigest() != candidates[0]["verifier_hash"]):
            raise core.RoutineError("protected slot does not match the confirmed registration key")
        return
    if "operation_id" not in confirmed or identity.previous is None or identity.previous.id != operation:
        raise core.RoutineError("confirmed rotation does not match the independent assignment")
    predecessor = identity.previous.predecessor_thread
    stage = _load_r2_device_journal_record(journal, "T", core=core)
    source_raw = _load_r2_device_journal_record(journal, "source", core=core)
    if ((stage is not None and type(stage) is not bytes)
            or (source_raw is not None and type(source_raw) is not bytes)):
        raise core.RoutineError("confirmed rotation journal evidence is invalid")
    if stage is None or source_raw is None:
        _check_r2_rotation_compatibility(identity, assignment, binding, confirmed, stage, source_raw,
                                         slot, secret, operation, core=core, wire=wire)
        return
    source_owner = dict(project_id=assignment["project_id"], direction_id=assignment["direction_id"],
                        device_id=identity.previous.source_host, native_project_id=assignment["native_project_id"],
                        thread_id=predecessor, principal_user_id=assignment["principal_user_id"])
    if type(stage) is not bytes or type(source_raw) is not bytes:
        raise core.RoutineError("confirmed rotation source journal is missing")
    try:
        source = core.grant_flow._assignment(json.loads(source_raw, object_pairs_hook=wire._unique_fields))
    except (ValueError, UnicodeError, TypeError):
        raise core.RoutineError("confirmed rotation source assignment is invalid") from None
    if (not wire._same({key: source[key] for key in wire._B}, source_owner)
            or source["grant_id"] != assignment["grant_id"]):
        raise core.RoutineError("confirmed rotation source owner differs from the independent predecessor")
    wire.check_rotation(confirmed, stage, source["bindings"], source["principal_user_id"], status="confirmed")
    target = {key: confirmed[key] for key in wire._KEYS}
    target.update(native_project_id=confirmed["native_project_id"], thread_id=confirmed["successor_thread_id"],
                  principal_user_id=confirmed["principal_user_id"], grant_id=confirmed["grant_id"],
                  bindings=[{key: value for key, value in item.items() if key != "source_token_id"}
                            for item in confirmed["bindings"]])
    if not wire._same(target, assignment):
        raise core.RoutineError("confirmed rotation differs from the independent assignment")
    matches = [item for item in confirmed["bindings"] if item["token_id"] == identity.token_id]
    staged = wire._saved(stage, wire.stage_bytes)
    root, receipt = core.creation.load_checkpoint(core, predecessor, r2_device_journal=True)
    try:
        core.creation.validate_created(receipt, predecessor, identity.thread_id)
        stage_binding = receipt["device_grant_rotation"]
        if (receipt["operation_id"] != operation
                or receipt["project_id"] != identity.native_project_id
                or receipt["canonical_direction"] != identity.direction_id
                or staged["operation_id"] != operation
                or staged["source_thread_id"] != predecessor
                or staged["successor_thread_id"] != identity.thread_id
                or staged["creation_attempt"] != receipt["creation_attempt"]
                or stage_binding["operation_id"] != operation
                or stage_binding["stage_digest"] != wire.request_digest(stage)
                or stage_binding["stage_handoff_sha256"] != staged["handoff_sha256"]
                or not core.creation.known_binding_digest(receipt, staged["handoff_sha256"])):
            raise core.RoutineError("confirmed rotation creation or stage binding mismatch")
    except (KeyError, TypeError, ValueError):
        raise core.RoutineError("confirmed rotation creation or stage evidence is invalid") from None
    context = core.LocalContext(root, "successor", identity.thread_id, receipt, identity.created_epoch)
    proof = dict(device_id=source["device_id"], native_project_id=receipt["project_id"],
                 operation_id=operation, source_sha256=core._document_hash(source),
                 source_thread_id=predecessor, stage_digest=wire.request_digest(stage),
                 stage_handoff_sha256=staged["handoff_sha256"],
                 stage_sha256=hashlib.sha256(stage).hexdigest(), successor_thread_id=identity.thread_id)
    stage_proof = core._read_record(core.routine_store.grant_record_path(context, "stage"))
    confirmed_proof = core._read_record(core.routine_store.grant_record_path(context, "confirmed"))
    expected_confirmed = dict(proof, confirmed_sha256=core.grant_flow.Rotation._confirmed_digest(confirmed))
    if not wire._same(stage_proof, proof) or not wire._same(confirmed_proof, expected_confirmed):
        raise core.RoutineError("confirmed rotation proofs are missing or changed")
    staged_keys = [item for item in staged["bindings"]
                   if len(matches) == 1 and item["source_token_id"] == matches[0]["source_token_id"]]
    if (len(matches) != 1 or label != "key:" + matches[0]["source_token_id"]
            or matches[0]["source_token_id"] != identity.previous.predecessor_token_id
            or len(staged_keys) != 1
            or hashlib.sha256(secret.encode("ascii")).hexdigest() != staged_keys[0]["new_token_hash"]
            or matches[0]["profile"] != binding["profile"]
            or not wire._same(matches[0]["scope"], binding["scope"])
            or not wire._same(matches[0]["restrictions"], binding["restrictions"])):
        raise core.RoutineError("protected slot does not match the confirmed rotation source token")


def compare_r2_project_context(response, identity, assignment, binding, *, core):
    """Compare GET /api/project with the independently supplied current A and one binding."""
    if not isinstance(response, dict):
        raise core.RoutineError("R2 project context is incomplete")

    def exact(actual, expected):
        if type(actual) is not type(expected) or actual != expected:
            raise core.RoutineError("R2 project context does not match the confirmed assignment")

    expected_fields = {"project_id", "author_thread", "profile", "routing", "native_binding", "scopes"}
    issuer_grant_id = identity.issuer_grant_id
    if issuer_grant_id is not None:
        expected_fields.add("issuer_grant_id")
    if set(response) != expected_fields:
        raise core.RoutineError("R2 project context fields are incomplete or unexpected")
    exact(response["project_id"], identity.project_id)
    exact(response["author_thread"], identity.thread_id)
    exact(response["profile"], identity.profile)
    if issuer_grant_id is not None:
        exact(response["issuer_grant_id"], issuer_grant_id)

    native = response["native_binding"]
    routing = response["routing"]
    if not isinstance(native, dict) or not isinstance(routing, dict):
        raise core.RoutineError("R2 native binding is incomplete")
    native_fields = {"grant_id", "thread_id", "device_id", "direction_id", "native_project_id",
                     "token_id", "created_epoch", "api_only", "courier_continuity", "current", "confirmed"}
    if issuer_grant_id is not None:
        native_fields.add("issuer_grant_id")
    if set(native) != native_fields:
        raise core.RoutineError("R2 native binding fields are incomplete or unexpected")
    for key, expected in (
            ("grant_id", assignment["grant_id"]), ("thread_id", identity.thread_id),
            ("device_id", identity.device_id), ("direction_id", identity.direction_id),
            ("native_project_id", identity.native_project_id), ("token_id", identity.token_id),
            ("created_epoch", identity.created_epoch), ("api_only", identity.api_only),
            ("courier_continuity", identity.courier_continuity)):
        exact(native[key], expected)
    for key in ("current", "confirmed"):
        if type(native[key]) not in (bool, int) or native[key] != 1:
            raise core.RoutineError("R2 assignment is not current and confirmed")
    if issuer_grant_id is not None:
        exact(native["issuer_grant_id"], issuer_grant_id)
    exact(routing.get("host_id"), identity.device_id)
    if identity.api_only:
        expected_routing = {"host_id": identity.device_id, "thread_id": identity.thread_id,
                            "ready": False, "api_only": True,
                            "courier_continuity": identity.courier_continuity}
        exact(routing, expected_routing)
    else:
        exact(routing, {"host_id": identity.device_id})

    restrictions = binding["restrictions"]
    now = datetime.now(timezone.utc)
    for key, compare in (("not_before", lambda when: now < when), ("expires_at", lambda when: now >= when)):
        value = restrictions[key]
        if value is not None:
            when = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if compare(when):
                raise core.RoutineError("R2 assignment is outside its permitted time")
    allowed = sorted(set(binding["scope"]) - set(restrictions["deny"]))
    exact(response["scopes"], allowed)
    conditions = restrictions["conditions"]
    if type(conditions) is not dict:
        raise core.RoutineError("R2 assignment conditions are invalid")


def check_registration_operator(identity, binding, *, core):
    """Require independent evidence of the designated operator before target access."""
    try:
        import cux_artifacts_binding as project_binding
        ctx = project_binding.resolve_project_context()
        expected = project_binding.registration_operator_for(ctx)
        if (not isinstance(identity, core.AssignmentIdentity)
                or identity.thread_id != ctx.thread_id
                or identity.native_project_id != ctx.project_id
                or identity.device_id != ctx.device_id
                or (identity.project_id, identity.direction_id) != expected):
            raise ValueError("registration operator does not match confirmed context")
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        raise core.RoutineError("designated registration operator is unavailable or mismatched") from exc


def check_r2_route(identity, binding, method, path, *, has_query, workspace, core):
    """Apply the one binding's effective right and restrictions before the route call."""
    if workspace is not None:
        selected = (method, path) in {
            ("GET", "/api/records"), ("POST", "/api/records"),
            ("POST", "/api/project/work-hygiene/preflight"),
            ("POST", "/api/project/work-hygiene/decisions"),
        } or method == "GET" and re.fullmatch(
            r"/api/(?:records/[0-9a-f]{32}(?:/revisions/[0-9]+)?|attachments/[0-9a-f]{32})", path)
        if identity.profile != "designer" or not selected:
            raise core.RoutineError("selected designer workspace is not allowed for this route")
    limits = binding["restrictions"]
    if limits["conditions"]:
        raise core.RoutineError("R2 assignment has conditions outside the project-context route")
    profile = identity.profile
    if path == "/api/project/workspace-registrations" or path.startswith("/api/project/workspace-registrations/"):
        required = "own_workflow.write" if method == "POST" else "records.read"
        if (profile != "author" or set(binding["scope"]) != set(core._NAMED_SCOPES["author"])
                or workspace is not None or has_query
                or method not in ("GET", "POST")
                or required not in set(binding["scope"]) - set(limits["deny"])):
            raise core.RoutineError("registration requires the operator's own author binding")
        check_registration_operator(identity, binding, core=core)
        return
    if method == "GET":
        permission = "records.read"
        if path.startswith("/api/attachments/") or "/attachments/" in path:
            permission = "attachments.read"
        elif "/revisions/" in path:
            permission = "revisions.read"
        elif "/handoffs" in path:
            permission = "handoffs.read"
        elif path in ("/api/project/workflow", "/api/project/preflight") or "/work-hygiene/" in path:
            permission = "workflow.read"
        elif path == "/api/project/audit":
            permission = "project_audit.read"
        elif path in ("/api/project/responsibility", "/api/project/directions"):
            permission = "responsibility.read"
    else:
        if profile == "reader":
            raise core.RoutineError("reader profile is read-only")
        coordinator = profile == "coordinator"
        if path.endswith("/comments"):
            permission = "comments.write" if coordinator else "own_comments.write"
        elif path.endswith("/attachments"):
            permission = "attachments.write" if coordinator else "own_attachments.write"
        elif path == "/api/records":
            permission = "records.write" if coordinator else "own_records.write"
        elif path.endswith("/archive-publication"):
            permission = "records.archive" if coordinator else "own_records.archive"
        elif path == "/api/project/handoffs":
            permission = "handoffs.stage" if coordinator else "handoffs.ready"
        elif path.endswith("/stage"):
            permission = "handoffs.stage" if coordinator else "handoffs.send"
        elif path.endswith("/approve") and "/center/publications/" in path:
            permission = "own_publication_request.register"
        elif path.endswith(("/progress", "/clarifications", "/site-operations")):
            permission = "records.write" if coordinator else "assigned_records.write"
        else:
            permission = "workflow.write" if coordinator else "own_workflow.write"
    allowed = set(binding["scope"]) - set(limits["deny"])
    if permission not in allowed:
        raise core.RoutineError("R2 binding does not permit this request")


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
    if not core.routine_store.exists(path):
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
    marked = core.routine_store.exists(marker)
    if r4 != marked:
        raise core.RoutineError("Routine pre-stage marker is missing or unexpected")
    if marked:
        expected = dict(actor=identity.thread_id, operation_id=binding["operation_id"],
                        identity_sha256=core._document_hash(asdict(replace(identity, token_id=None))))
        if core._read_record(marker) != expected:
            raise core.RoutineError("Routine pre-stage marker mismatch")
    if not r4 and not core.routine_store.exists(pin):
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
