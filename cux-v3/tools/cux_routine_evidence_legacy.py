"""Owner-only materialization of an exact legacy source binding."""
import hashlib
import json
import re
import secrets
from copy import deepcopy
from dataclasses import asdict
from types import SimpleNamespace


LEGACY_DCS1_ENTROPY_CONTEXT_PREFIX = "CUX/DEV-Center/"


def _snapshot(identity, assignment, expected_operation, expected_sha256, expected_revision, core):
    prepared = core.prepared_source(identity.thread_id, identity.native_project_id, identity.direction_id)
    if prepared != {"operation_id": expected_operation, "handoff_sha256": expected_sha256}:
        raise core.RoutineError("prepared source revision changed")
    _, receipt = core.creation.load_checkpoint(core, identity.thread_id)
    if (type(expected_revision) is not int or expected_revision < 0
            or type(receipt.get("checkpoint_revisions")) is not list
            or len(receipt["checkpoint_revisions"]) != expected_revision
            or any(receipt.get(key) != [] for key in ("creation_attempts", "creation_reconciliations", "orphan_duplicates"))
            or any(receipt.get(key, []) != [] for key in ("superseded_operation_ids", "aborted_timeout_attempts"))
            or any(receipt.get(key) is not None for key in (
                "successor_thread_id", "successor_client_thread_id", "tool_ref", "native_identity",
                "pre_creation_assertions", "first_create_started_at_epoch_ms", "ownership_release",
                "successor_acceptance", "post_dedup", "succession_readback_ref", "device_grant_rotation"))
            or receipt.get("succession_readback_confirmed") is not False):
        raise core.RoutineError("untouched prepared source revision required")
    records = receipt.get("direction_reconciliations", [])
    if (type(records) is not list or len(records) > min(40, expected_revision)
            or any(type(record) is not dict for record in records)):
        raise core.RoutineError("direction reconciliation history is invalid")
    if records:
        record = records[-1]
        fields = {"operation_id", "old_direction", "new_direction", "expected_revision_count",
                  "old_handoff_sha256", "new_handoff_sha256", "evidence_ref", "evidence_sha256", "assignment_sha256"}
        if (type(record) is not dict or set(record) != fields
                or receipt.get("source_thread_id") != identity.thread_id
                or receipt.get("project_id") != identity.native_project_id
                or receipt.get("operation_id") != expected_operation
                or receipt.get("canonical_direction") != identity.direction_id
                or receipt.get("handoff_sha256") != expected_sha256
                or record["operation_id"] != expected_operation
                or record["new_direction"] != identity.direction_id
                or type(record["old_direction"]) is not str or not record["old_direction"].strip()
                or record["old_direction"] == record["new_direction"]
                or type(record["expected_revision_count"]) is not int
                or record["expected_revision_count"] != expected_revision or expected_revision < 1
                or record["old_handoff_sha256"] != receipt["checkpoint_revisions"][-1]
                or record["new_handoff_sha256"] != expected_sha256
                or any(not core._hex_id(record[key], 64) for key in (
                    "old_handoff_sha256", "new_handoff_sha256", "evidence_sha256", "assignment_sha256"))
                or type(record["evidence_ref"]) is not str or not record["evidence_ref"].strip()
                or record["assignment_sha256"] != core._document_hash(assignment)):
            raise core.RoutineError("direction reconciliation does not match the prepared assignment")
    create_lock = core.handoff._create_lock_path(None)
    fd = core.handoff._open_create_lock_file(create_lock, create=False)
    if fd is not None:
        try:
            busy = core.handoff._read_create_lock(create_lock, fd)
            if busy is not None and busy["source_thread_id"] == identity.thread_id:
                raise core.RoutineError("source creation is already reserved")
        finally:
            core.handoff._close_create_lock_file(fd)
    return deepcopy(receipt)


def _target_bytes(path, core):
    if core.sys.platform.startswith("linux"):
        data = core.linux_credentials.read(path)
        if not data or len(data) > 4096:
            raise core.RoutineError("legacy source is unavailable")
        return data
    core._guard_path(path)
    return core.windows_dpapi.read_file(path, limit=4096, error=core.RoutineError)


def source_secret(data, identity, legacy_source, *, core):
    if core.sys.platform.startswith("linux"):
        if legacy_source is not None:
            raise core.RoutineError("historical Windows source format is unsupported")
        obj = json.loads(data, object_pairs_hook=core._unique_fields)
        if (type(obj) is not dict or set(obj) != {"account", "secret"}
                or obj["account"] != core._storage_account(identity, "source")
                or type(obj["secret"]) is not str):
            raise core.RoutineError("legacy source credential binding mismatch")
        return obj["secret"].encode("ascii")
    if legacy_source is None:
        return core._dpapi(data, protect=False)
    source_kind = legacy_source["source_kind"]
    if source_kind == "designer-dcs1-v1":
        context = "{}{}/{}/{}".format(
            LEGACY_DCS1_ENTROPY_CONTEXT_PREFIX,
            legacy_source["appointment_id"], identity.thread_id, legacy_source["workspace_id"])
        clear = core.windows_dpapi.dpapi(data, protect=False, error=core.RoutineError,
                                         entropy=hashlib.sha256(context.encode("ascii")).digest())
        if type(clear) is not bytes or re.fullmatch(rb"dcs1\.[0-9a-f]{64}", clear) is None:
            raise core.RoutineError("Designer legacy credential format mismatch")
        return clear
    if source_kind == "mcp-v1.3-securestring":
        try:
            encoded = data.decode("ascii")
            if not encoded or len(encoded) % 2 or re.fullmatch(r"[0-9A-Fa-f]+", encoded) is None:
                raise ValueError
            clear = core._dpapi(bytes.fromhex(encoded), protect=False)
            if type(clear) is not bytes or len(clear) % 2:
                raise ValueError
            decoded_ascii = clear.decode("utf-16-le", errors="strict").encode("ascii", errors="strict")
        except (UnicodeError, ValueError, TypeError):
            raise core.RoutineError("MCP v1.3 legacy credential format mismatch") from None
        if not decoded_ascii or any(byte < 0x21 or byte > 0x7e for byte in decoded_ascii):
            raise core.RoutineError("MCP v1.3 legacy credential format mismatch")
        return decoded_ascii
    raise core.RoutineError("unsupported historical source credential format")


def _owner_legacy_source(owner_evidence, identity, source, core):
    base = {"thread_id", "device_id", "profile", "path", "confirmed"}
    historical = {"source_kind", "appointment_id", "workspace_id"}
    if set(owner_evidence) == base:
        return None
    if set(owner_evidence) != base | historical:
        raise core.RoutineError("confirmed local source owner evidence mismatch")
    expected_profiles = {"designer-dcs1-v1": "designer", "mcp-v1.3-securestring": "author"}
    source_kind = owner_evidence["source_kind"]
    if (source_kind not in expected_profiles or identity.profile != expected_profiles[source_kind]
            or type(owner_evidence["appointment_id"]) is not str
            or not owner_evidence["appointment_id"]
            or owner_evidence["appointment_id"] != owner_evidence["appointment_id"].strip()
            or type(owner_evidence["workspace_id"]) is not str
            or not owner_evidence["workspace_id"]
            or owner_evidence["workspace_id"] != owner_evidence["workspace_id"].strip()):
        raise core.RoutineError("confirmed historical source assignment mismatch")
    return {"source_kind": source_kind, "appointment_id": owner_evidence["appointment_id"],
            "workspace_id": owner_evidence["workspace_id"], "profile": identity.profile,
            "assignment_sha256": core._document_hash(source)}


class _InitialLegacySource:
    """The already verified input during the single initial /me read."""
    def __init__(self, core, identity, source, owner, path, protected):
        self.core, self.identity = core, identity
        self.source, self.owner = deepcopy(source), deepcopy(owner)
        self.path, self.protected = path, protected

    def check(self, source, legacy_source, key):
        core = self.core
        if (core.sys.platform != "win32" or core.handoff._current_thread_id() != self.identity.thread_id
                or not core.grant_flow.wire._same(source, self.source)
                or any(not core.grant_flow.wire._same(source[field], getattr(self.identity, field))
                       for field in core.grant_flow.wire._B)
                or source["bindings"][0]["token_id"] != self.identity.token_id
                or source["bindings"][0]["profile"] != self.identity.profile
                or _owner_legacy_source(self.owner, self.identity, source, core) != legacy_source
                or self.owner["thread_id"] != self.identity.thread_id
                or self.owner["device_id"] != self.identity.device_id
                or self.owner["profile"] != self.identity.profile
                or self.owner["confirmed"] is not True
                or core.source_evidence.legacy_path(self.owner["path"], core=core) != self.path
                or _target_bytes(self.path, core) != self.protected
                or source_secret(self.protected, self.identity, legacy_source, core=core) != key.encode("ascii")):
            raise core.RoutineError("historical source evidence changed")


def _materialize(identity, assignment, independent_identity, owner_evidence, path, *,
                 expected_operation, expected_sha256, expected_revision, prior_sha256=None, core):
    """Use independently confirmed owner facts and one GET /me, then publish B once.

    The caller must establish the provenance and freshness of both independent inputs.
    Neither the supplied records nor this function establish those facts by themselves.
    """
    wire = core.grant_flow.wire
    if core.sys.platform != "win32" and not core.sys.platform.startswith("linux"):
        raise core.RoutineError("legacy materialization platform unsupported")
    if type(identity) is not core.AssignmentIdentity:
        raise core.RoutineError("independent identity required")
    core._storage_account(identity, "source")
    core._uuid(identity.thread_id)
    core._native_project_id(identity.native_project_id)
    if (identity.created_epoch > 2**53 - 1 or
            (identity.issuer_grant_id is not None and
             (type(identity.issuer_grant_id) is not str or not identity.issuer_grant_id.strip()))):
        raise core.RoutineError("invalid independent identity")
    if not wire._same(independent_identity, asdict(identity)):
        raise core.RoutineError("independent identity evidence mismatch")
    if (type(assignment) is not dict or set(assignment) != {"assignment", "current", "confirmed"}
            or assignment["current"] is not True or assignment["confirmed"] is not True):
        raise core.RoutineError("independently confirmed current assignment required")
    source = core.grant_flow._assignment(assignment["assignment"])
    if any(not wire._same(source[key], getattr(identity, key)) for key in wire._B):
        raise core.RoutineError("independent assignment owner mismatch")
    matching = [b for b in source["bindings"] if b["token_id"] == identity.token_id]
    if len(matching) != 1 or matching[0]["profile"] != identity.profile:
        raise core.RoutineError("exact independent assignment binding required")
    previous = identity.previous
    if previous is not None and (identity.api_only is not True or identity.courier_continuity is not False
            or type(previous) is not core.PreviousAssignment
            or previous.predecessor_thread == identity.thread_id
            or previous.predecessor_token_id == identity.token_id
            or matching[0]["restrictions"]["approval_ref"] != previous.id):
        raise core.RoutineError("previous assignment evidence is inconsistent")
    owner_fields = {"thread_id", "device_id", "profile", "path", "confirmed"}
    historical_fields = owner_fields | {"source_kind", "appointment_id", "workspace_id"}
    if (type(path) is not str or type(owner_evidence) is not dict
            or set(owner_evidence) not in (owner_fields, historical_fields)
            or any(owner_evidence.get(key) != expected for key, expected in (
                ("thread_id", identity.thread_id), ("device_id", identity.device_id),
                ("profile", identity.profile), ("path", path), ("confirmed", True)))
            or owner_evidence["confirmed"] is not True
            or core.handoff._current_thread_id() != identity.thread_id):
        raise core.RoutineError("confirmed local source owner and exact historical path required")
    legacy_source = _owner_legacy_source(owner_evidence, identity, source, core)
    if legacy_source is not None:
        if (core.sys.platform != "win32" or len(source["bindings"]) != 1
                or tuple(matching[0]["scope"]) != tuple(sorted(core._NAMED_SCOPES[identity.profile]))
                or len(matching[0]["scope"]) != 16):
            raise core.RoutineError("complete historical Windows assignment is required")
        core.source_evidence._legacy_source_context(legacy_source, identity, core=core)
    target = core.source_evidence.legacy_path(path, core=core)
    core._uuid(expected_operation)
    if not core._hex_id(expected_sha256, 64) or (prior_sha256 is not None and not core._hex_id(prior_sha256, 64)):
        raise core.RoutineError("invalid expected digest")
    evidence_snapshot = deepcopy((assignment, independent_identity, owner_evidence))
    slot = core.ProtectedStorage(identity, "source", require_legacy_binding=True)
    if core.sys.platform.startswith("linux"):
        binding_path = slot._path
    else:
        binding_path = core.project_storage.credential_path(identity.thread_id, "legacy-" + identity.profile + "-binding.dpapi", identity=identity, error=core.RoutineError)
    if target == binding_path:
        raise core.RoutineError("legacy source cannot point to its own binding")
    existing = None
    with core.routine_store.locked(identity.thread_id):
        before = _snapshot(identity, assignment, expected_operation, expected_sha256, expected_revision, core)
        linux = core.sys.platform.startswith("linux")
        if linux:
            saved = core.linux_credentials.read(binding_path) if core.linux_credentials.exists(binding_path) else None
        else:
            encoded = core.project_storage.binding_bytes(identity, binding_path)
            saved = core._dpapi(encoded, protect=False) if encoded is not None else None
        if saved is not None:
            saved_path, saved_digest, saved_source = core.source_evidence.parse_legacy_binding_context(
                saved, identity, path, core=core)
            if (saved_path != target or saved_source != legacy_source
                    or (prior_sha256 is not None and prior_sha256 != saved_digest)):
                raise core.RoutineError("existing legacy binding conflicts")
            if not slot.read():
                raise core.RoutineError("existing legacy binding readback failed")
            existing = json.loads(saved, object_pairs_hook=core._unique_fields)
        protected = _target_bytes(target, core)
    digest = hashlib.sha256(protected).hexdigest()
    if existing is not None and digest != saved_digest:
        raise core.RoutineError("existing legacy source changed")
    if prior_sha256 is not None and digest != prior_sha256:
        raise core.RoutineError("previously confirmed legacy source digest mismatch")
    try:
        secret_bytes = source_secret(protected, identity, legacy_source, core=core)
        secret = secret_bytes.decode("ascii")
    except (UnicodeError, ValueError, TypeError, KeyError):
        raise core.RoutineError("legacy source credential is unreadable") from None
    if (legacy_source is None and not wire._KEY_FORMAT.fullmatch(secret)):
        raise core.RoutineError("legacy source credential is invalid")
    if legacy_source is not None and not wire._legacy_source_key_valid(secret, legacy_source):
        raise core.RoutineError("legacy source credential is invalid")
    if legacy_source is None:
        transport = wire.DeviceGrantTransport()
        code, response = transport.request("me", [secret], identity={key: source[key] for key in wire._KEYS})
    else:
        transport = core._HistoricalGrantTransport()
        initial = _InitialLegacySource(core, identity, source, owner_evidence, target, protected)
        code, response = transport.request(
            "me", [secret], identity={key: source[key] for key in wire._KEYS},
            legacy_source=legacy_source, source_slot=initial, assignment=source)
    if code != 200:
        raise core.RoutineError("individual device-grant readback failed")
    wire.check_me(response, {key: source[key] for key in wire._B | {"grant_id"}}, matching[0])
    record = {"version": 1, "identity": asdict(identity), "path": path, "sha256": digest}
    if legacy_source is not None:
        record["legacy_source"] = legacy_source
    clear = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(clear) > 4096:
        raise core.RoutineError("legacy binding is oversized")
    with core.routine_store.locked(identity.thread_id):
        if (core.handoff._current_thread_id() != identity.thread_id
                or any(not wire._same(old, new) for old, new in zip(
                    evidence_snapshot, (assignment, independent_identity, owner_evidence)))
                or not wire._same(before, _snapshot(identity, assignment, expected_operation, expected_sha256, expected_revision, core))
                or _target_bytes(target, core) != protected):
            raise core.RoutineError("source evidence changed during readback")
        if existing is not None:
            if core.sys.platform.startswith("linux"):
                saved = core.linux_credentials.read(binding_path)
            else:
                saved = core._dpapi(core.project_storage.binding_bytes(identity, binding_path), protect=False)
            if (not wire._same(json.loads(saved, object_pairs_hook=core._unique_fields), record)
                    or slot.read() != secret_bytes):
                raise core.RoutineError("existing legacy binding changed during readback")
            return {"status": "ready"}
        core._ensure_recipient_directory(binding_path)
        publisher = SimpleNamespace(_core=core, _path=binding_path)
        if core.sys.platform.startswith("linux"):
            temporary = "." + binding_path.name + "." + secrets.token_hex(16) + ".tmp"
            core.grant_storage._publish_linux_device_key(publisher, temporary, clear)
            saved = core.linux_credentials.read(binding_path)
        else:
            encoded = core._dpapi(clear, protect=True)
            if len(encoded) > 16384:
                raise core.RoutineError("legacy binding is oversized")
            core.project_storage.publish_binding(identity, publisher, encoded)
            saved = core._dpapi(core.project_storage.binding_bytes(identity, binding_path), protect=False)
        if not wire._same(json.loads(saved, object_pairs_hook=core._unique_fields), record):
            raise core.RoutineError("existing legacy binding conflicts or is damaged")
        if slot.read() != secret_bytes:
            raise core.RoutineError("legacy binding readback failed")
    return {"status": "ready"}


def materialize_legacy_binding(identity, assignment, independent_identity, owner_evidence, path, *,
                               expected_operation, expected_sha256, expected_revision, prior_sha256=None, core):
    try:
        return _materialize(identity, assignment, independent_identity, owner_evidence, path,
                            expected_operation=expected_operation, expected_sha256=expected_sha256,
                            expected_revision=expected_revision, prior_sha256=prior_sha256, core=core)
    except (OSError, ValueError, TypeError, KeyError, core.RoutineError, core.handoff.HandoffError):
        raise core.RoutineError("legacy materialization could not be verified") from None
