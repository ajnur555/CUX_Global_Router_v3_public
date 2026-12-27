"""Read the source's previously accepted G8 issuer key from its original protected slot."""
from __future__ import annotations

import copy
import hashlib
import json
import ntpath

import cux_routine_client_device_grants as wire
import cux_routine_client_device_grants_g9 as g9_reader
import cux_routine_evidence as evidence


_G8_G9_SOURCE = g9_reader._G8_G9_SOURCE
_G8_G9_SUCCESSOR = g9_reader._G8_G9_SUCCESSOR
_G8_G9_OPERATION = g9_reader._G8_G9_OPERATION


def _authorized_g8_g9_pair(source, migration):
    legacy = migration.get("legacy") if type(migration) is dict else None
    return (type(source) is dict and source.get("thread_id") == _G8_G9_SOURCE
            and type(legacy) is dict and legacy.get("operation_id") == _G8_G9_OPERATION
            and legacy.get("successor_thread_id") == _G8_G9_SUCCESSOR)


def _exact_source_slot(core, source, migration, source_slot):
    owner = {key: source[key] for key in wire._B}
    return (type(source_slot) is SourceSlot and source_slot._core is core
            and wire._same(source_slot._current, source)
            and wire._same(source_slot._migration, migration)
            and source_slot._identity.thread_id == _G8_G9_SOURCE
            and source_slot._identity.profile == "issuer"
            and source_slot.matches(owner, source["bindings"][0]))


def check_source(core, source, migration, *, identity=None, source_slot=None):
    """Verify the active issuer generation independently of the outgoing rotation."""
    if type(migration) is not dict or not {"assignment_evidence", "issuer"} <= migration.keys():
        raise wire.RoutineError("independent G8 migration and generation evidence required")
    proof = migration["assignment_evidence"]
    if identity is None:
        evidence.check_migrated_assignment(source, proof, core=core, wire=wire)
    else:
        evidence.check_r2_migration(identity, source, proof, core=core, wire=wire)
    projection_only = (_authorized_g8_g9_pair(source, migration)
                       and _exact_source_slot(core, source, migration, source_slot))
    issuer = migration["issuer"]
    fields = wire._B | {"source_thread_id", "operation_id", "rotation_id", "release_id", "handoff_sha256",
                        "state", "credential_version", "approval_ref", "token_id"}
    if not projection_only:
        fields.add("verifier_sha256")
    if identity is None:
        fields.update({"slot_operation_id", "slot_label"})
    wire._fields(issuer, fields)
    for key in ("source_thread_id", "operation_id", "rotation_id", "release_id"):
        wire._uuid(issuer[key])
    wire._digest(issuer["handoff_sha256"])
    if not projection_only:
        wire._digest(issuer["verifier_sha256"])
    binding = source["bindings"][0]
    limits = binding["restrictions"]
    if (any(not wire._same(issuer[k], source[k]) for k in wire._B)
            or len(source["bindings"]) != 1 or binding["profile"] != "issuer"
            or binding["scope"] != ["issuer.rotate"] or limits["deny"]
            or not wire._same(limits["conditions"], {"issuer_generation": True})
            or issuer["state"] != "active" or type(issuer["credential_version"]) is not int
            or issuer["credential_version"] != 8 or issuer["source_thread_id"] == source["thread_id"]
            or issuer["token_id"] != binding["token_id"] or issuer["approval_ref"] != limits["approval_ref"]):
        raise wire.RoutineError("active G8 generation does not match the migrated assignment")


def check_legacy(source, document, migration, *, source_slot=None):
    """Require the previous registry result for this pair in addition to the R2 readback."""
    old = migration["legacy"]
    projection_fields = wire._B | {"operation_id", "successor_thread_id", "source_token_id", "status", "stage_digest"}
    if (_authorized_g8_g9_pair(source, migration) and type(source_slot) is SourceSlot
            and _exact_source_slot(source_slot._core, source, migration, source_slot)):
        if document is None:
            status = migration.get("legacy_status")
            if status not in ("absent", "pending", "confirmed"):
                raise wire.RoutineError("G8→G9 operation outcome is incomplete")
            fields = projection_fields - {"stage_digest"} if (
                status == "absent" and type(old) is dict and "stage_digest" not in old
            ) else projection_fields
            wire._fields(old, fields)
            expected = {key: source[key] for key in wire._B}
            expected.update(operation_id=_G8_G9_OPERATION, successor_thread_id=_G8_G9_SUCCESSOR,
                            source_token_id=source["bindings"][0]["token_id"], status=status)
            if (not wire._same({key: old[key] for key in projection_fields - {"stage_digest"}}, expected)
                    or migration.get("stage_bytes") is not None):
                raise wire.RoutineError("G8→G9 projection does not match the authorized source")
            digest = old.get("stage_digest")
            if status == "absent":
                if digest is not None:
                    raise wire.RoutineError("absent G8→G9 projection contains a stage digest")
            else:
                wire._digest(digest)
            return {"status": status, "stage_digest": digest}

        wire._fields(old, projection_fields)
        status = migration.get("legacy_status")
        if status not in ("absent", "pending", "confirmed"):
            raise wire.RoutineError("G8→G9 operation outcome is incomplete")
        expected = {key: source[key] for key in wire._B}
        expected.update(operation_id=document["operation_id"], successor_thread_id=document["successor_thread_id"],
                        source_token_id=source["bindings"][0]["token_id"], status=status)
        if (not wire._same({key: old[key] for key in projection_fields - {"stage_digest"}}, expected)
                or document["operation_id"] != _G8_G9_OPERATION
                or document["successor_thread_id"] != _G8_G9_SUCCESSOR
                or migration.get("stage_bytes") is not None):
            raise wire.RoutineError("G8→G9 projection does not match the authorized source")
        digest = old["stage_digest"]
        if status == "absent":
            if digest is not None:
                raise wire.RoutineError("absent G8→G9 projection contains a stage digest")
        elif digest != wire.request_digest(wire.stage_bytes(document)):
            raise wire.RoutineError("G8→G9 stage digest does not match local protected data")
        return {"status": status, "stage_digest": digest}

    if _authorized_g8_g9_pair(source, migration) and document is None:
        raise wire.RoutineError("exact G8 source slot is required for the G8→G9 projection")

    wire._fields(old, wire._B | {"operation_id", "successor_thread_id", "source_token_id",
                                "status", "stage_digest", "new_token_hash"})
    status = migration["legacy_status"]
    stage = migration["stage_bytes"]
    expected = {key: source[key] for key in wire._B}
    expected.update(operation_id=document["operation_id"], successor_thread_id=document["successor_thread_id"],
                    source_token_id=source["bindings"][0]["token_id"], status=status,
                    stage_digest=None if stage is None else wire.request_digest(stage),
                    new_token_hash=None if stage is None else document["bindings"][0]["new_token_hash"])
    if (not wire._same(old, expected) or migration["issuer"]["operation_id"] == document["operation_id"]
            or migration["issuer"]["source_thread_id"] == document["successor_thread_id"]):
        raise wire.RoutineError("previous issuer operation result does not match the exact pair")


def _project_accepted_creation_receipt(receipt, expected_sha256, *, pair, release_id):
    """Project only a confirmed G7→G8 created/1 receipt back to its created form."""
    expected_fields = {"source_thread_id", "successor_thread_id", "operation_id", "project_id",
                       "canonical_direction", "handoff_sha256"}
    if type(receipt) is not dict or type(pair) is not dict or set(pair) != expected_fields:
        raise wire.RoutineError("accepted G8 creation receipt identity is invalid")
    wire._digest(expected_sha256)
    wire._digest(pair["handoff_sha256"])
    wire._uuid(pair["source_thread_id"])
    wire._uuid(pair["successor_thread_id"])
    wire._uuid(pair["operation_id"])
    wire._uuid(release_id)
    release = receipt.get("ownership_release")
    acceptance = receipt.get("successor_acceptance")
    if (receipt.get("state") != "created"
            or type(receipt.get("creation_attempt")) is not int or receipt["creation_attempt"] != 1
            or any(receipt.get(field) != value for field, value in pair.items())
            or receipt.get("succession_readback_confirmed") is not True
            or type(receipt.get("succession_readback_ref")) is not str
            or not receipt["succession_readback_ref"].strip()
            or type(release) is not dict or release.get("release_id") != release_id
            or release.get("source_thread_id") != pair["source_thread_id"]
            or release.get("successor_thread_id") != pair["successor_thread_id"]
            or release.get("project_id") != pair["project_id"]
            or release.get("checkpoint_sha256") != pair["handoff_sha256"]
            or type(acceptance) is not dict
            or acceptance.get("successor_thread_id") != pair["successor_thread_id"]
            or acceptance.get("project_id") != pair["project_id"]
            or acceptance.get("release_id") != release_id
            or acceptance.get("handoff_sha256") != pair["handoff_sha256"]
            or acceptance.get("handoff_hash_validated") is not True):
        raise wire.RoutineError("accepted G8 creation receipt is not the exact confirmed pair")
    projected = copy.deepcopy(receipt)
    projected.update(succession_readback_confirmed=False, succession_readback_ref=None,
                    ownership_release=None, successor_acceptance=None)
    raw = (json.dumps(projected, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise wire.RoutineError("accepted G8 creation receipt does not match its created/1 fingerprint")
    return raw


class SourceSlot:
    """Revalidate the original accepted G7→G8 receipt before reading its DPAPI item."""

    _purpose = "g8-source"

    def __init__(self, core, identity, direction, current_assignment, previous_source_id,
                 previous_operation_id, plan_bytes, plan_sha, ready_sha, *, migration):
        if (not isinstance(identity, core.AssignmentIdentity)
                or core.handoff._current_thread_id() != identity.thread_id
                or identity.profile != "issuer"):
            raise wire.RoutineError("actual accepted G8 source assignment required")
        self._previous_source_id = core._uuid(previous_source_id)
        self._previous_operation_id = core._uuid(previous_operation_id)
        current = core.grant_flow._assignment(current_assignment)
        if (current["thread_id"] != identity.thread_id
                or current["native_project_id"] != identity.native_project_id
                or current["direction_id"] != direction
                or current["device_id"] != identity.device_id
                or current["principal_user_id"] != identity.principal_user_id
                or len(current["bindings"]) != 1 or current["bindings"][0]["profile"] != "issuer"
                or current["bindings"][0]["token_id"] != identity.token_id):
            raise wire.RoutineError("full current R2 assignment does not match the G8 source")
        if (type(plan_bytes) is not bytes
                or plan_sha != "4d0ff71b98534ca599e954a1132b69a9e3aed52c49e77ac0f14bc56b5da11fff"
                or ready_sha != "0a9402ae2f6ec5416d46095ac2acbd6d8ab306fa69eccc0e523fe2e56e97981f"
                or self._previous_source_id != "<INTERNAL_ID>"
                or self._previous_operation_id != "e648785d-d4ca-54c5-8fbc-0db3eb5f90e7"
                or identity.thread_id != "<INTERNAL_ID>"):
            raise wire.RoutineError("original G8 plan and ready hashes are required")
        self._core = core
        self._identity = identity
        self._direction = direction
        self._current = copy.deepcopy(current)
        self._plan_bytes = bytes(plan_bytes)
        self._plan_sha = plan_sha
        self._ready_sha = ready_sha
        self._migration = copy.deepcopy(migration)
        self.read()

    def _check_assignment(self):
        if self._identity.thread_id != self._core.handoff._current_thread_id():
            raise wire.RoutineError("actual G8 source thread required")
        check_source(self._core, self._current, self._migration,
                     identity=self._identity, source_slot=self)
        issuer = self._migration["issuer"]
        if (issuer["source_thread_id"] != self._previous_source_id
                or issuer["operation_id"] != self._previous_operation_id
                or issuer["rotation_id"] != "23c419af-a184-4438-8559-35d8812a8ad2"
                or (self._identity.previous is not None
                    and (type(self._identity.previous) is not self._core.PreviousAssignment
                         or self._identity.previous.id != self._previous_operation_id
                         or self._identity.previous.predecessor_thread != self._previous_source_id
                         or self._identity.previous.source_host != self._identity.device_id))):
            raise wire.RoutineError("previous G7→G8 generation does not match the accepted pair")

    def _context(self):
        core = self._core
        predecessor = self._previous_source_id
        root = core.handoff._safe_root(core.handoff._test_root(None, predecessor, create=False), create=False)
        receipt_path = root / "CREATION-RECEIPT.json"
        core._guard_path(receipt_path)
        receipt = core.handoff._read_receipt(receipt_path)
        status = core.handoff.handle({
            "action": "bootstrap_status", "source_thread_id": predecessor,
            "successor_thread_id": self._identity.thread_id,
            "project_id": self._identity.native_project_id,
            "operation_id": self._previous_operation_id,
            "handoff_sha256": receipt.get("handoff_sha256"),
        })
        if (type(status) is not dict or status.get("status") != "created"
                or status.get("ownership_released") is not True
                or status.get("successor_accepted") is not True
                or status.get("release_id") != self._migration["issuer"]["release_id"]
                or receipt.get("state") != "created"
                or receipt.get("handoff_sha256") != self._migration["issuer"]["handoff_sha256"]
                or status.get("handoff_sha256") != receipt.get("handoff_sha256")
                or receipt.get("source_thread_id") != predecessor
                or receipt.get("successor_thread_id") != self._identity.thread_id
                or receipt.get("operation_id") != self._previous_operation_id
                or receipt.get("project_id") != self._identity.native_project_id
                or receipt.get("canonical_direction") != self._direction
                or type(receipt.get("creation_attempt")) is not int or receipt["creation_attempt"] != 1
                or receipt.get("succession_readback_confirmed") is not True
                or type(receipt.get("succession_readback_ref")) is not str
                or not receipt["succession_readback_ref"].strip()
                or type(receipt.get("ownership_release")) is not dict
                or receipt["ownership_release"].get("release_id") != status.get("release_id")
                or type(receipt.get("successor_acceptance")) is not dict
                or receipt["successor_acceptance"].get("release_id") != status.get("release_id")
                or receipt["successor_acceptance"].get("handoff_sha256") != receipt.get("handoff_sha256")):
            raise wire.RoutineError("previous accepted G7→G8 pair is not confirmed")
        try:
            core.creation.validate_created(receipt, predecessor, self._identity.thread_id)
        except ValueError:
            raise wire.RoutineError("previous accepted G7→G8 receipt is invalid") from None
        if hashlib.sha256(self._plan_bytes).hexdigest() != self._plan_sha:
            raise wire.RoutineError("original G8 plan hash is invalid")
        try:
            plan = g9_reader._decode(self._plan_bytes)
            pair = dict(source_thread_id=predecessor, successor_thread_id=self._identity.thread_id,
                        operation_id=self._previous_operation_id, project_id=self._identity.native_project_id,
                        canonical_direction=self._direction, handoff_sha256=plan["handoff_sha256"])
            projection = _project_accepted_creation_receipt(
                receipt, plan["creation_receipt_sha256"], pair=pair, release_id=status["release_id"])
        except (KeyError, TypeError):
            raise wire.RoutineError("original G8 plan does not bind the accepted creation receipt") from None
        return (core.LocalContext(root, "successor", self._identity.thread_id,
                                  receipt, core._native_epoch(self._identity.thread_id)), projection)

    def _authorizes_g9_read(self, core, context, plan, plan_sha, ready_sha):
        if type(self) is not SourceSlot:
            return False
        identity = self._identity
        if (core is not self._core or type(plan) is not dict
                or plan_sha != self._plan_sha or ready_sha != self._ready_sha
                or plan.get("source_thread_id") != self._previous_source_id
                or plan.get("successor_thread_id") != identity.thread_id
                or plan.get("operation_id") != self._previous_operation_id
                or plan.get("project_id") != identity.native_project_id
                or plan.get("canonical_direction") != self._direction
                or context.role != "successor" or context.actor != identity.thread_id
                or context.created_epoch != identity.created_epoch
                or type(context.receipt) is not dict
                or context.receipt.get("source_thread_id") != self._previous_source_id
                or context.receipt.get("successor_thread_id") != identity.thread_id
                or context.receipt.get("operation_id") != self._previous_operation_id
                or context.receipt.get("project_id") != identity.native_project_id
                or context.receipt.get("canonical_direction") != self._direction):
            return False
        latest_context, projection = self._context()
        return (latest_context == context
                and type(projection) is bytes
                and hashlib.sha256(projection).hexdigest() == plan.get("creation_receipt_sha256"))

    def read(self):
        if type(self) is not SourceSlot:
            raise wire.RoutineError("exact accepted G8 source slot required")
        self._check_assignment()
        context, _ = self._context()
        if context.created_epoch != self._identity.created_epoch:
            raise wire.RoutineError("accepted G8 native epoch changed")
        plan = g9_reader._validated_plan(
            self._plan_bytes, self._plan_sha, self._ready_sha)
        if not self._authorizes_g9_read(
                self._core, context, plan, self._plan_sha, self._ready_sha):
            raise wire.RoutineError("accepted G8 source slot no longer matches its creation receipt")
        token = g9_reader._read_prepared(
            self._core, context, plan, self._plan_sha, self._ready_sha,
            expected_device_id=self._identity.device_id)
        issuer = self._migration["issuer"]
        if "verifier_sha256" in issuer:
            if hashlib.sha256(token.encode("ascii")).hexdigest() != issuer["verifier_sha256"]:
                raise wire.RoutineError("accepted G8 verifier does not match the active generation")
        elif not _exact_source_slot(self._core, self._current, self._migration, self):
            raise wire.RoutineError("exact G8 source slot is required without a verifier")
        self._check_native_cwd()
        latest_context, _ = self._context()
        if latest_context != context:
            raise wire.RoutineError("previous accepted G7→G8 receipt changed")
        self._check_assignment()
        return token.encode("ascii")

    def _check_native_cwd(self):
        core = self._core
        root = core.handoff._codex_data_root()
        candidates = list(root.glob("sessions/*/*/*/rollout-*-" + self._identity.thread_id + ".jsonl"))
        candidates += list(root.glob("archived_sessions/rollout-*-" + self._identity.thread_id + ".jsonl"))
        paths = [core.handoff._confirmed_rollout_path(
            root, str(path.absolute()), self._identity.thread_id,
            archived=path.parent.name == "archived_sessions") for path in candidates]
        paths = [path for path in paths if path is not None]
        if len(paths) != 1:
            raise wire.RoutineError("accepted G8 native session is missing or ambiguous")
        try:
            with paths[0].open("rb") as stream:
                first = stream.readline(core.MAX_RECORD_BYTES + 1)
            payload = json.loads(first)["payload"]
            plan = g9_reader._decode(self._plan_bytes)
        except (OSError, ValueError, UnicodeError, KeyError, TypeError):
            raise wire.RoutineError("accepted G8 native session is unreadable") from None
        if (type(payload) is not dict or type(payload.get("cwd")) is not str
                or not ntpath.isabs(payload["cwd"]) or type(plan.get("cwd")) is not str
                or ntpath.normcase(ntpath.normpath(payload["cwd"]))
                != ntpath.normcase(ntpath.normpath(plan["cwd"]))):
            raise wire.RoutineError("accepted G8 native working directory changed")

    def matches(self, owner, binding):
        expected = {key: self._current[key] for key in wire._B}
        return (type(owner) is dict and wire._same(owner, expected)
                and binding["token_id"] == self._identity.token_id
                and binding["profile"] == "issuer")
