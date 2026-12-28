"""Owner-only materialization of an exact legacy source binding."""
import hashlib
import json
import os
import secrets
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace


@contextmanager
def _handoff_lock(root, core):
    lock = root / ".lock"
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except OSError:
        raise core.RoutineError("source handoff is locked or unavailable") from None
    try:
        os.write(fd, str(os.getpid()).encode("ascii"))
        yield
    finally:
        own = os.fstat(fd)
        os.close(fd)
        current = os.stat(lock, follow_symlinks=False)
        if (own.st_dev, own.st_ino) != (current.st_dev, current.st_ino):
            raise core.RoutineError("source handoff lock changed")
        lock.unlink()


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


def _source_secret(data, identity, core):
    if core.sys.platform.startswith("linux"):
        obj = json.loads(data, object_pairs_hook=core._unique_fields)
        if (type(obj) is not dict or set(obj) != {"account", "secret"}
                or obj["account"] != core._storage_account(identity, "source")
                or type(obj["secret"]) is not str):
            raise core.RoutineError("legacy source credential binding mismatch")
        return obj["secret"].encode("ascii")
    return core._dpapi(data, protect=False)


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
    core._uuid(identity.native_project_id)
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
    if (type(path) is not str or type(owner_evidence) is not dict
            or set(owner_evidence) != {"thread_id", "device_id", "profile", "path", "confirmed"}
            or owner_evidence != {"thread_id": identity.thread_id, "device_id": identity.device_id,
                                  "profile": identity.profile, "path": path, "confirmed": True}
            or owner_evidence["confirmed"] is not True
            or core.handoff._current_thread_id() != identity.thread_id):
        raise core.RoutineError("confirmed local source owner and exact historical path required")
    target = core.source_evidence.legacy_path(path, core=core)
    core._uuid(expected_operation)
    if not core._hex_id(expected_sha256, 64) or (prior_sha256 is not None and not core._hex_id(prior_sha256, 64)):
        raise core.RoutineError("invalid expected digest")
    evidence_snapshot = deepcopy((assignment, independent_identity, owner_evidence))
    root = core.handoff._safe_root(core.handoff._test_root(None, identity.thread_id, create=False), create=False)
    slot = core.ProtectedStorage(identity, "source", require_legacy_binding=True)
    if core.sys.platform.startswith("linux"):
        binding_path = slot._path
    else:
        binding_path = Path(core.windows_dpapi.local_appdata(error=core.RoutineError)) / "CUX" / "RoutineCredentials" / identity.thread_id / ("legacy-" + identity.profile + "-binding.dpapi")
    if target == binding_path:
        raise core.RoutineError("legacy source cannot point to its own binding")
    existing = None
    with _handoff_lock(root, core):
        before = _snapshot(identity, assignment, expected_operation, expected_sha256, expected_revision, core)
        if os.path.lexists(binding_path):
            if core.sys.platform.startswith("linux"):
                saved = core.linux_credentials.read(binding_path)
            else:
                saved = core._dpapi(core.windows_dpapi.read_file(binding_path, limit=16384,
                                                                  error=core.RoutineError), protect=False)
            saved_path, saved_digest = core.source_evidence.parse_legacy_binding(saved, identity, path, core=core)
            if saved_path != target or (prior_sha256 is not None and prior_sha256 != saved_digest):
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
        secret = _source_secret(protected, identity, core).decode("ascii")
    except (UnicodeError, ValueError, TypeError, KeyError):
        raise core.RoutineError("legacy source credential is unreadable") from None
    if not wire._KEY_FORMAT.fullmatch(secret):
        raise core.RoutineError("legacy source credential is invalid")
    code, response = wire.DeviceGrantTransport().request(
        "me", [secret], identity={key: source[key] for key in wire._KEYS})
    if code != 200:
        raise core.RoutineError("individual device-grant readback failed")
    wire.check_me(response, {key: source[key] for key in wire._B | {"grant_id"}}, matching[0])
    record = {"version": 1, "identity": asdict(identity), "path": path, "sha256": digest}
    clear = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(clear) > 4096:
        raise core.RoutineError("legacy binding is oversized")
    with _handoff_lock(root, core):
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
                saved = core._dpapi(core.windows_dpapi.read_file(binding_path, limit=16384,
                                                                  error=core.RoutineError), protect=False)
            if (not wire._same(json.loads(saved, object_pairs_hook=core._unique_fields), record)
                    or slot.read() != secret.encode("ascii")):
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
            core.grant_storage._publish_windows_device_key(publisher, encoded)
            saved = core._dpapi(core.windows_dpapi.read_file(binding_path, limit=16384,
                                                              error=core.RoutineError), protect=False)
        if not wire._same(json.loads(saved, object_pairs_hook=core._unique_fields), record):
            raise core.RoutineError("existing legacy binding conflicts or is damaged")
        if slot.read() != secret.encode("ascii"):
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
