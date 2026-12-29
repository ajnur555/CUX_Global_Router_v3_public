"""Read the existing G9 preparation using its original CurrentUser DPAPI format."""
from __future__ import annotations

import hashlib
import hmac
import json
import ntpath
import os
import re
import socket
from pathlib import Path

import cux_routine_client_device_grants as wire

PLAN_FIELDS = {"source_thread_id", "successor_thread_id", "project_id", "operation_id",
               "handoff_sha256", "creation_receipt_sha256", "install_manifest_sha256",
               "canonical_direction", "scope", "host_id", "computer_name", "cwd",
               "created_epoch", "device_id", "device_id_sha256", "receipt_name",
               "credential_version", "successor_title"}
_G8_G9_SOURCE = "<INTERNAL_ID>"
_G8_G9_SUCCESSOR = "<INTERNAL_ID>"
_G8_G9_OPERATION = "f4b12168-885d-5aba-ab83-d45161d58de4"


def _require(condition):
    if not condition:
        raise wire.RoutineError("existing G9 preparation does not match the authorized pair")


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def custody_entropy(plan_sha, plan):
    fields = ["issuer.rotate", plan_sha, plan["operation_id"],
              plan["successor_thread_id"], plan["device_id"]]
    return hashlib.sha256((json.dumps(fields, separators=(",", ":"), ensure_ascii=True) + "\n").encode()).digest()


def _decode(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=wire._unique_fields)
    except (ValueError, UnicodeError, TypeError):
        raise wire.RoutineError("existing G9 preparation is unreadable") from None


def _validated_plan(plan_bytes, plan_sha, ready_sha):
    wire._digest(ready_sha)
    wire._digest(plan_sha)
    _require(type(plan_bytes) is bytes and hmac.compare_digest(_digest(plan_bytes), plan_sha))
    plan = _decode(plan_bytes)
    wire._fields(plan, PLAN_FIELDS)
    for field in ("creation_receipt_sha256", "install_manifest_sha256", "handoff_sha256"):
        wire._digest(plan[field])
    return plan


def _read(core, path):
    core._guard_path(path)
    return core.windows_dpapi.read_file(path, limit=65536, error=core.RoutineError)


def _unprotect(core, data, entropy=b""):
    return core.windows_dpapi.dpapi(data, protect=False, error=core.RoutineError, entropy=entropy)


def _legacy_roots(core, receipt):
    """Only the edition's allowlisted handoff roots and the matching MSIX root."""
    import cux_artifacts as artifacts

    try:
        keys = [key for key, parts in artifacts._PRIVATE_ARTIFACT_ROOTS.items()
                if parts and parts[-1].casefold() == "handoffs"]
        if len(keys) != 1:
            raise ValueError("ambiguous handoff root")
        kind = keys[0]
        local_app_data = core.windows_dpapi.local_appdata(error=core.RoutineError)
        nominal, _, family, api = artifacts._allowlisted_root_context(
            kind, local_app_data=local_app_data)
        source = core._uuid(receipt["source_thread_id"])
        roots = [nominal / source]
        if family == artifacts._CODEX_PACKAGE_FAMILY_NAME:
            if api is None:
                raise ValueError("Codex package root context is unavailable")
            private = (Path(api.known_local_app_data()) / "Packages" / family
                       / "LocalCache" / "Local").joinpath(*artifacts._PRIVATE_ARTIFACT_ROOTS[kind])
            roots.append(private / source)
        return tuple(roots)
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        raise wire.RoutineError("G9 legacy root is unavailable or ambiguous") from None


def _existing_directory(core, path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        raise wire.RoutineError("G9 preparation is inaccessible") from None
    core._guard_path(path, directory=True)
    return True


def _existing_file(core, path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        raise wire.RoutineError("G9 preparation is inaccessible") from None
    core._guard_path(path)
    return True


def _ready_for_operation(core, path, source, operation):
    ready = _decode(_read(core, path))
    _require(type(ready) is dict)
    _require(core._uuid(ready.get("source_thread_id")) == source)
    return core._uuid(ready.get("operation_id")) == operation


def _prepared_root(core, receipt, ready_name):
    roots = []
    source = core._uuid(receipt["source_thread_id"])
    operation = core._uuid(receipt["operation_id"])
    for root in _legacy_roots(core, receipt):
        ready_path = root / ready_name
        if (_existing_directory(core, root) and _existing_file(core, ready_path)
                and _ready_for_operation(core, ready_path, source, operation)):
            try:
                duplicate = any(os.path.samefile(root, item) for item in roots)
            except OSError:
                raise wire.RoutineError("G9 preparation is inaccessible") from None
            if not duplicate:
                roots.append(root)
    if len(roots) != 1:
        raise wire.RoutineError("G9 preparation is missing or ambiguous")
    return roots[0]


def is_prepared(core, context):
    """Refuse a new key if either exact legacy location has a preparation."""
    if os.name != "nt":
        return False
    operation = core._uuid(context.receipt["operation_id"])
    source = core._uuid(context.receipt["source_thread_id"])
    try:
        for root in _legacy_roots(core, context.receipt):
            parent = root.parent.parent / "IssuerRecipient"
            if _existing_directory(core, root):
                for path in root.iterdir():
                    if (path.match("ISSUER-V*-TARGET-VERIFIER-READY-*.json")
                            and _existing_file(core, path)
                            and _ready_for_operation(core, path, source, operation)):
                        return True
            if _existing_directory(core, parent / operation):
                return True
        return False
    except OSError:
        raise wire.RoutineError("G9 preparation is inaccessible") from None


def check_migration(context, source, document, evidence, *, source_slot_validated=False):
    """Compare an independent migration readback with the current source and exact pair."""
    projection_only = (source_slot_validated is True
                       and source["thread_id"] == _G8_G9_SOURCE
                       and document["operation_id"] == _G8_G9_OPERATION
                       and document["successor_thread_id"] == _G8_G9_SUCCESSOR)
    if projection_only:
        fields = {"source", "operation_id", "successor_thread_id", "creation_attempt", "legacy_status"}
        if "stage_digest" in evidence:
            fields.add("stage_digest")
        wire._fields(evidence, fields)
        status = evidence["legacy_status"]
        _require(context.role == "source" and context.receipt["creation_attempt"] == 1
                 and wire._same(evidence["source"], source)
                 and evidence["operation_id"] == _G8_G9_OPERATION
                 and evidence["successor_thread_id"] == _G8_G9_SUCCESSOR
                 and type(evidence["creation_attempt"]) is int and evidence["creation_attempt"] == 1
                 and status in ("absent", "pending", "confirmed"))
        digest = evidence.get("stage_digest")
        if status == "absent":
            _require(digest is None)
        else:
            _require(digest == wire.request_digest(wire.stage_bytes(document)))
        return

    wire._fields(evidence, {"source", "operation_id", "successor_thread_id", "creation_attempt",
                           "legacy_status", "stage_bytes", "new_token_hash"})
    _require(context.role == "source" and context.receipt["creation_attempt"] == 1
             and wire._same(evidence["source"], source)
             and evidence["operation_id"] == document["operation_id"]
             and evidence["successor_thread_id"] == document["successor_thread_id"]
             and type(evidence["creation_attempt"]) is int and evidence["creation_attempt"] == 1
             and evidence["new_token_hash"] == document["bindings"][0]["new_token_hash"])
    if evidence["legacy_status"] == "absent":
        _require(evidence["stage_bytes"] is None)
    else:
        _require(evidence["legacy_status"] in ("pending", "confirmed"))
        prior = wire._saved(evidence["stage_bytes"], wire.stage_bytes)
        _require(wire._same(prior, dict(document, handoff_sha256=prior["handoff_sha256"])))


def read_existing(core, context, source, plan_bytes, plan_sha, ready_sha, *, source_projection=None):
    """No creation or migration of the prepared secret or its verifier."""
    _require(source is not None)
    core._revalidate(context)
    receipt = context.receipt
    if receipt["operation_id"] == _G8_G9_OPERATION:
        wire._fields(source_projection, {"source", "operation_id", "successor_thread_id",
                                         "creation_attempt", "confirmed"})
        _require(receipt["source_thread_id"] == _G8_G9_SOURCE
                 and receipt["successor_thread_id"] == _G8_G9_SUCCESSOR
                 and type(receipt["creation_attempt"]) is int and receipt["creation_attempt"] == 1
                 and source_projection["operation_id"] == _G8_G9_OPERATION
                 and source_projection["successor_thread_id"] == _G8_G9_SUCCESSOR
                 and type(source_projection["creation_attempt"]) is int
                 and source_projection["creation_attempt"] == 1
                 and source_projection["confirmed"] is True
                 and wire._same(source_projection["source"], source))
    else:
        _require(source_projection is None)
    _require(source["thread_id"] == receipt["source_thread_id"]
             and source["native_project_id"] == receipt["project_id"]
             and source["direction_id"] == receipt["canonical_direction"]
             and len(source["bindings"]) == 1 and source["bindings"][0]["profile"] == "issuer")
    plan = _validated_plan(plan_bytes, plan_sha, ready_sha)
    _require(core.creation.receipt_revision(
        receipt, core.routine_store.receipt_bytes(context),
        plan["creation_receipt_sha256"], plan["handoff_sha256"]))
    expected_device_id = source["device_id"]
    token = _read_prepared(core, context, plan, plan_sha, ready_sha,
                           expected_device_id=expected_device_id)
    core._revalidate(context)
    if not core.creation.receipt_revision(
            context.receipt, core.routine_store.receipt_bytes(context),
            plan["creation_receipt_sha256"], plan["handoff_sha256"]):
        raise wire.RoutineError("G9 creation receipt revision changed during prepared-key read")
    if source_projection is None:
        return token
    verifier_hash, plan_after = _read_prepared_verifier(
        core, context, plan, plan_sha, ready_sha, expected_device_id=expected_device_id,
        role="successor")
    core._revalidate(context)
    if (verifier_hash != _digest(token.encode("ascii")).encode("ascii") or plan_after != plan
            or not core.creation.receipt_revision(
                context.receipt, core.routine_store.receipt_bytes(context),
                plan["creation_receipt_sha256"], plan["handoff_sha256"])):
        raise wire.RoutineError("G9 preparation or receipt revision changed during key read")
    return token


def _read_prepared(core, context, plan, plan_sha, ready_sha, *, expected_device_id):
    """Validate and read the one common G9 prepared slot without changing it."""
    verifier_hash, plan = _read_prepared_verifier(
        core, context, plan, plan_sha, ready_sha, expected_device_id=expected_device_id,
        role="successor")
    receipt = context.receipt
    root = _prepared_root(core, receipt, plan["receipt_name"])
    parent = root.parent.parent / "IssuerRecipient"
    recipient_dpapi_path = parent / receipt["operation_id"] / "recipient.dpapi"
    recipient_dpapi_blob = _read(core, recipient_dpapi_path)
    token = _unprotect(core, recipient_dpapi_blob, custody_entropy(plan_sha, plan))
    _require(re.fullmatch(rb"[A-Za-z0-9_-]{32,256}", token)
             and hmac.compare_digest(verifier_hash, _digest(token).encode("ascii")))
    return token.decode("ascii")


def _read_prepared_verifier(core, context, plan, plan_sha, ready_sha, *, expected_device_id, role):
    """Validate the plan, READY and verifier without opening recipient.dpapi."""
    receipt = context.receipt
    _require(os.name == "nt" and role in ("source", "successor") and context.role == role
             and receipt["creation_attempt"] == 1)
    actor = receipt["source_thread_id"] if role == "source" else receipt["successor_thread_id"]
    _require(context.actor == actor and core.handoff._current_thread_id() == actor)
    if role == "source":
        _require(receipt["source_thread_id"] == _G8_G9_SOURCE
                 and receipt["successor_thread_id"] == _G8_G9_SUCCESSOR
                 and receipt["operation_id"] == _G8_G9_OPERATION)
    _require(type(plan) is dict)
    _require(plan["source_thread_id"] == receipt["source_thread_id"] and plan["successor_thread_id"] == receipt["successor_thread_id"]
             and plan["operation_id"] == receipt["operation_id"] and plan["project_id"] == receipt["project_id"]
             and plan["canonical_direction"] == receipt["canonical_direction"] and plan["scope"] == "issuer.rotate"
             and plan["host_id"] == "local" and type(plan["computer_name"]) is str
             and socket.gethostname().casefold() == plan["computer_name"].casefold()
             and type(expected_device_id) is str and plan["device_id"] == expected_device_id
             and plan["device_id_sha256"] == _digest(expected_device_id.encode("utf-8"))
             and type(plan["created_epoch"]) is int
             and plan["created_epoch"] == (context.created_epoch if role == "successor"
                                            else core._native_epoch(receipt["successor_thread_id"]))
             and plan["successor_title"] == receipt["successor_title"]
             and type(plan["credential_version"]) is int and plan["credential_version"] > 0
             and type(plan["cwd"]) is str and ntpath.isabs(plan["cwd"])
             and type(plan["receipt_name"]) is str
             and re.fullmatch(r"ISSUER-V[0-9]+-TARGET-VERIFIER-READY-[0-9]{8}\.json", plan["receipt_name"]))
    root = _prepared_root(core, receipt, plan["receipt_name"])
    parent = root.parent.parent / "IssuerRecipient"
    prepared_root = root
    reservation = _digest((json.dumps([receipt["source_thread_id"], plan["receipt_name"]], separators=(",", ":")) + "\n").encode())
    _require(_decode(_read(core, parent / (reservation + ".reservation.json"))) ==
             {"operation_id": receipt["operation_id"], "plan_sha256": plan_sha})
    ready_raw = _read(core, prepared_root / plan["receipt_name"])
    _require(hmac.compare_digest(_digest(ready_raw), ready_sha))
    ready = _decode(ready_raw)
    verifier_path = prepared_root / (plan["receipt_name"][:-5] + ".dpapi")
    verifier_blob = _read(core, verifier_path)
    expected = dict(state="verifier_ready", source_thread_id=receipt["source_thread_id"], successor_thread_id=receipt["successor_thread_id"],
                    project_id=receipt["project_id"], device_id=plan["device_id"], host_id="local",
                    computer_name=plan["computer_name"], cwd=plan["cwd"], operation_id=receipt["operation_id"],
                    canonical_direction=receipt["canonical_direction"], scope="issuer.rotate", created_epoch=plan["created_epoch"],
                    handoff_sha256=plan["handoff_sha256"],
                    native_creation_receipt_sha256=plan["creation_receipt_sha256"],
                    install_manifest_sha256=plan["install_manifest_sha256"],
                    verifier_dpapi_path=str(verifier_path), verifier_protection="windows_dpapi_current_user",
                    verifier_dpapi_sha256=_digest(verifier_blob))
    _require(type(ready) is dict and type(ready.get("observed_utc")) is str
             and wire._same(ready, dict(expected, observed_utc=ready["observed_utc"])))
    verifier_hash = _unprotect(core, verifier_blob)
    _require(re.fullmatch(rb"[0-9a-f]{64}", verifier_hash))
    return verifier_hash, plan


def read_prepared_hash(core, context, source, plan_bytes, plan_sha, ready_sha):
    """Build the G8 stage target from its local G9 verifier, never recipient.dpapi."""
    _require(type(source) is dict and type(context.receipt) is dict
             and context.role == "source" and context.actor == source["thread_id"]
             and core.handoff._current_thread_id() == source["thread_id"]
             and source["thread_id"] == _G8_G9_SOURCE
             and context.receipt.get("source_thread_id") == _G8_G9_SOURCE
             and context.receipt.get("successor_thread_id") == _G8_G9_SUCCESSOR
             and context.receipt.get("operation_id") == _G8_G9_OPERATION
             and type(context.receipt.get("creation_attempt")) is int
             and context.receipt["creation_attempt"] == 1
             and context.receipt.get("project_id") == source["native_project_id"]
             and context.receipt.get("canonical_direction") == source["direction_id"])
    plan = _validated_plan(plan_bytes, plan_sha, ready_sha)
    _require(plan["source_thread_id"] == _G8_G9_SOURCE
             and plan["successor_thread_id"] == _G8_G9_SUCCESSOR
             and plan["operation_id"] == _G8_G9_OPERATION
             and plan["project_id"] == source["native_project_id"]
             and plan["canonical_direction"] == source["direction_id"]
             and source["device_id"] == plan["device_id"])
    snapshot = json.loads(json.dumps(source, ensure_ascii=False, sort_keys=True))
    core._revalidate(context)
    if not core.creation.receipt_revision(
            context.receipt, core.routine_store.receipt_bytes(context),
            plan["creation_receipt_sha256"], plan["handoff_sha256"]):
        raise wire.RoutineError("G8→G9 creation receipt revision is not proven")
    verifier_hash, validated_plan = _read_prepared_verifier(
        core, context, plan, plan_sha, ready_sha, expected_device_id=source["device_id"],
        role="source")
    core._revalidate(context)
    if not core.creation.receipt_revision(
            context.receipt, core.routine_store.receipt_bytes(context),
            plan["creation_receipt_sha256"], plan["handoff_sha256"]):
        raise wire.RoutineError("G8→G9 creation receipt revision changed during verifier read")
    if (not wire._same(source, snapshot) or validated_plan != plan
            or context.role != "source" or context.actor != source["thread_id"]
            or core.handoff._current_thread_id() != source["thread_id"]):
        raise wire.RoutineError("G8→G9 source or plan changed during verifier read")
    verifier_hash_after, plan_after = _read_prepared_verifier(
        core, context, plan, plan_sha, ready_sha, expected_device_id=source["device_id"],
        role="source")
    core._revalidate(context)
    if (verifier_hash_after != verifier_hash or plan_after != plan
            or not wire._same(source, snapshot) or context.role != "source"
            or context.actor != source["thread_id"]
            or core.handoff._current_thread_id() != source["thread_id"]
            or not core.creation.receipt_revision(
                context.receipt, core.routine_store.receipt_bytes(context),
                plan["creation_receipt_sha256"], plan["handoff_sha256"])):
        raise wire.RoutineError("G8→G9 verifier or plan changed during read")
    return verifier_hash.decode("ascii")
