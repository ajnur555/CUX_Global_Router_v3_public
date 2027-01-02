"""High-level R2 operations. One explicit POST at most per invocation."""
from __future__ import annotations

import hashlib
import json
import sys
from copy import deepcopy

import cux_routine_client_device_grants_g9 as g9_reader
import cux_routine_client_device_grants_g8 as g8_reader
import cux_routine_client_device_grants as wire
from cux_routine_client_device_grants_storage import DeviceJournal, save_device_key_once


def _check(condition, reason="device-grant evidence mismatch"):
    if not condition:
        raise wire.RoutineError(reason)


def _owner(assignment):
    return {key: assignment[key] for key in wire._B}


def _identity(assignment):
    return {key: assignment[key] for key in wire._KEYS}


def _assignment(value):
    wire._fields(value, wire._B | {"grant_id", "bindings"})
    wire._identity(value, wire._B | {"grant_id"})
    wire._uuid(value["thread_id"])
    wire._native_project_id(value["native_project_id"])
    bindings = value["bindings"]
    _check(type(bindings) is list and bindings)
    for binding in bindings:
        wire._fields(binding, {"token_id", "profile", "scope", "restrictions"})
        wire._text(binding["token_id"])
        wire._bindings([binding], binding.keys(), "token_id", value)
    _check(len({b["token_id"] for b in bindings}) == len(bindings))
    return deepcopy(value)


def _read_keys(core, owner, slots, *, bindings=None, assignment=None):
    _check(type(slots) in (tuple, list) and slots)
    _check(core.handoff._current_thread_id() == owner["thread_id"])
    keys = []
    for index, slot in enumerate(slots):
        _check(isinstance(slot, core.ProtectedStorage) or type(slot) is g8_reader.SourceSlot)
        if slot._purpose == "device-grant":
            _check(slot._identity.binding == core._document_hash(owner)
                   and slot._identity.label.startswith("key:"))
        elif type(slot) is g8_reader.SourceSlot:
            _check(type(bindings) is list and index < len(bindings)
                   and slot.matches(owner, bindings[index]))
        else:
            _check(all(getattr(slot._identity, key, None) == value for key, value in owner.items()))
        legacy = (core.source_evidence.legacy_source_context(slot, assignment, core=core)
                  if assignment is not None and type(slot) is core.ProtectedStorage
                  and slot._purpose == "source" else None)
        raw = slot.read()
        _check(type(raw) is bytes and (wire._legacy_source_key_valid(raw.decode("ascii", errors="replace"), legacy)
               if legacy is not None else wire._KEY_FORMAT.fullmatch(raw.decode("ascii", errors="replace"))))
        keys.append(raw.decode("ascii"))
    _check(len(set(keys)) == len(keys))
    return keys


def _context(core, source, role):
    return core.created_context(source["thread_id"], source["native_project_id"],
                                source["direction_id"], role)


def _target(source, context):
    return dict(_owner(source), thread_id=context.receipt["successor_thread_id"])


def _named_context(core, named, source, context, native):
    _check(type(named) is core.NamedPreGrant)
    target = _target(source, context)
    _check(all(getattr(named, key) == value for key, value in target.items() if key != "thread_id"))
    _check(named.target_thread_id == target["thread_id"] and named.source_thread_id == source["thread_id"])
    named._checked_slot(context, native)


def _target_slots(core, source, context):
    owner = _target(source, context)
    return [core.ProtectedStorage.device_key(owner, context.receipt["operation_id"], b["token_id"])
            for b in source["bindings"]]


def _targets_from_hashes(source, hashes):
    _check(type(hashes) is list and len(hashes) == len(source["bindings"]))
    _check(all(type(value) is str for value in hashes))
    for value in hashes:
        wire._digest(value)
    _check(len(set(hashes)) == len(hashes))
    return [{"source_token_id": binding["token_id"], "new_token_hash": value}
            for binding, value in zip(source["bindings"], hashes)]


def _preflight_snapshot(core, source, slot, migration, context, receipt, journal):
    core._revalidate(context)
    _check(context.role == "source" and context.actor == source["thread_id"]
           and core.handoff._current_thread_id() == source["thread_id"]
           and wire._same(context.receipt, receipt)
           and "device_grant_rotation" not in context.receipt
           and journal.load("T") is None
           and g8_reader._exact_source_slot(core, source, migration, slot),
           "G8→G9 preflight context or unstaged journal changed")
    slot._check_assignment()


def _preflight_rotation_status(response, source, receipt):
    status = response.get("status") if type(response) is dict else None
    if status not in ("pending", "confirmed"):
        return None
    revoked = status == "confirmed"
    common = wire._R | {"stage_handoff_sha256", "stage_digest", "status", "event_id",
                        "old_credential_revoked", "bindings"}
    wire._fields(response, common if revoked else common | {"principal_user_id"})
    expected = {key: source[key] for key in wire._KEYS}
    expected.update(native_project_id=source["native_project_id"], grant_id=source["grant_id"],
                    source_thread_id=source["thread_id"],
                    successor_thread_id=receipt["successor_thread_id"],
                    operation_id=receipt["operation_id"], creation_attempt=1)
    if (not wire._same({key: response[key] for key in wire._R}, expected)
            or response["stage_handoff_sha256"] != receipt["handoff_sha256"]
            or response["old_credential_revoked"] is not revoked
            or (not revoked and response["principal_user_id"] != source["principal_user_id"])):
        raise wire.RoutineError("G8→G9 status identity or state mismatch")
    wire._digest(response["stage_digest"])
    wire._text(response["event_id"])
    bindings = response["bindings"]
    if type(bindings) is not list or len(bindings) != 1:
        raise wire.RoutineError("G8→G9 status binding mismatch")
    original = source["bindings"][0]
    if revoked:
        wire._fields(bindings[0], {"source_token_id", "token_id"})
        if (bindings[0]["source_token_id"] != original["token_id"]
                or bindings[0]["token_id"] == bindings[0]["source_token_id"]):
            raise wire.RoutineError("G8→G9 confirmed source binding mismatch")
        wire._text(bindings[0]["token_id"])
    else:
        wire._fields(bindings[0], {"source_token_id", "token_id", "profile", "scope", "restrictions"})
        if (bindings[0]["source_token_id"] != original["token_id"] or bindings[0]["token_id"] is not None
                or any(not wire._same(bindings[0][key], original[key])
                       for key in ("profile", "scope", "restrictions"))):
            raise wire.RoutineError("G8→G9 pending source binding mismatch")
    return status, response["stage_digest"]


def read_rotation_preflight(core, source, source_slot, migration):
    """Read exact G8→G9 status before any rotation document, target list or T exists."""
    original_source = source
    source = _assignment(source)
    if (type(source_slot) is not g8_reader.SourceSlot
            or source["thread_id"] != g9_reader._G8_G9_SOURCE
            or core.handoff._current_thread_id() != source["thread_id"]):
        raise wire.RoutineError("actual G8 source and exact local slot required")
    context = _context(core, source, "source")
    receipt = deepcopy(context.receipt)
    if (context.role != "source" or context.actor != source["thread_id"]
            or receipt.get("source_thread_id") != g9_reader._G8_G9_SOURCE
            or receipt.get("successor_thread_id") != g9_reader._G8_G9_SUCCESSOR
            or receipt.get("operation_id") != g9_reader._G8_G9_OPERATION
            or type(receipt.get("creation_attempt")) is not int or receipt["creation_attempt"] != 1
            or receipt.get("project_id") != source["native_project_id"]
            or receipt.get("canonical_direction") != source["direction_id"]
            or "device_grant_rotation" in receipt
            or not g8_reader._exact_source_slot(core, source, migration, source_slot)):
        raise wire.RoutineError("created/1 G8→G9 source context does not match the authorized pair")

    g8_reader.check_source(core, source, migration, identity=source_slot._identity, source_slot=source_slot)
    projection = g8_reader.check_legacy(source, None, migration, source_slot=source_slot)
    journal = DeviceJournal(core, _owner(source), receipt["operation_id"])
    if journal.load("T") is not None:
        raise wire.RoutineError("G8→G9 T already exists before the read-only status check")
    protected = source_slot.read()
    if (type(protected) is not bytes
            or not wire._KEY_FORMAT.fullmatch(protected.decode("ascii", errors="replace"))):
        raise wire.RoutineError("local G9 verifier is unavailable for the authenticated read")
    _preflight_snapshot(core, source, source_slot, migration, context, receipt, journal)

    transport = wire.DeviceGrantTransport()
    try:
        code, response = transport.request(
            "rotation", [protected.decode("ascii")], identity=_identity(source),
            operation_id=g9_reader._G8_G9_OPERATION)
    except wire.RoutineError:
        code, response = None, None
    _preflight_snapshot(core, source, source_slot, migration, context, receipt, journal)

    status = "unknown"
    compatibility = "unverified"
    if code == 404 and type(response) is dict and response.get("code") == "rotation_absent":
        allowed = {"code", "correlation_id"} if "correlation_id" in response else {"code"}
        wire._fields(response, allowed)
        if "correlation_id" in response and type(response["correlation_id"]) is not str:
            raise wire.RoutineError("invalid G8→G9 absence response")
        if projection["status"] != "absent" or projection["stage_digest"] is not None:
            raise wire.RoutineError("Panel and authenticated G8→G9 absence disagree")
        status = "absent"
    elif code == 200 and type(response) is dict:
        observed = _preflight_rotation_status(response, source, receipt)
        if observed is not None:
            status, digest = observed
            if projection["status"] != status or projection["stage_digest"] != digest:
                raise wire.RoutineError("Panel and authenticated G8→G9 status disagree")

    if status in ("absent", "pending"):
        try:
            code, current = transport.request("me", [protected.decode("ascii")], identity=_identity(source))
        except wire.RoutineError:
            code, current = None, None
        if code == 200 and type(current) is dict:
            expected = {key: source[key] for key in wire._B | {"grant_id"}}
            wire.check_me(current, expected, source["bindings"][0])
        else:
            status, compatibility = "unknown", "unverified"

    protected_after = source_slot.read()
    _check(protected_after == protected, "G9 protected target changed during the preflight read")
    _preflight_snapshot(core, source, source_slot, migration, context, receipt, journal)
    if not wire._same(_assignment(original_source), source):
        raise wire.RoutineError("G8→G9 source assignment changed during the read")
    if status == "absent":
        compatibility = "absence_confirmed"
    return {"status": status, "compatibility": compatibility}


def prepare_targets(core, source, *, named=None, native=None):
    """Prepare real successor credentials once. Only ordered public verifier hashes leave here."""
    source = _assignment(source)
    context = _context(core, source, "successor")
    _check(context.receipt["operation_id"] != g9_reader._G8_G9_OPERATION,
           "the exact G8→G9 pair must use its existing preparation")
    if named is not None:
        _named_context(core, named, source, context, native)
    _check(not g9_reader.is_prepared(core, context), "G9 requires its existing preparation")
    with core._before_write(context):
        targets = [{"source_token_id": binding["token_id"], "new_token_hash": slot.prepare_device_key()}
                   for binding, slot in zip(source["bindings"], _target_slots(core, source, context))]
        _check(len({item["new_token_hash"] for item in targets}) == len(targets))
        return targets




class _Operation:
    def _request(self, route, *, keys=None, identity=None, body=None):
        self._validate()
        args = {}
        if body is None:
            args["identity"] = identity or _identity(self.document)
            if route == "registration":
                args["request_id"] = self.document["request_id"]
            elif route == "rotation":
                args["operation_id"] = self.document["operation_id"]
        else:
            args["body"] = body
        if getattr(self, "_legacy_slot", None) is not None:
            _check(self.sender and route in ("me", "rotation", "rotate-stage")
                   and (keys is None or keys == self.keys), "historical source route mismatch")
            args.update(legacy_source=self._legacy_source, source_slot=self._legacy_slot,
                        assignment=self.source)
        code, result = self.transport.request(route, keys if keys is not None else self.keys, **args)
        self._validate()
        return code, result

    def _current(self, assignment):
        identity = {key: assignment[key] for key in wire._B | {"grant_id"}}
        _check(len(assignment["bindings"]) == len(self.keys))
        for key, binding in zip(self.keys, assignment["bindings"]):
            code, response = self._request("me", keys=[key], identity=_identity(assignment))
            _check(code == 200, "individual device-grant readback failed")
            wire.check_me(response, identity, binding)

    def _get(self, *, allow_absent=False):
        code, response = self._request(self.route)
        if (allow_absent and self.sender and code == 404 and type(response) is dict
                and response.get("code") == self.route + "_absent"
                and not (set(response) - {"code", "correlation_id"})
                and type(response.get("correlation_id", "")) is str):
            return None
        _check(code == 200 and type(response) is dict, "device-grant status not established")
        result = self._check_response(response)
        if result["status"] != "confirmed":
            self._remember(result)
        return result

    def _remember(self, result):
        status = result["status"]
        if status == "pending":
            _check(self.journal.load("confirmed") is None, "device-grant status regressed")
            self.journal.save("pending", wire._encode(result))
        elif not self.sender:
            self._current(self._confirmed_assignment(result))
            self._confirmed_readback(result)
            self._before_confirmed(result)
            self.journal.save("confirmed", wire._encode(result))

    def _before_confirmed(self, result):
        pass

    def _confirmed_readback(self, result):
        pass

    def _post(self, route, body, expected_code, status, previous=None):
        _check(self.journal.load("denied") is None, "device-grant rejection requires reconciliation")
        self.journal.save(route, body)
        code, response = self._request(route, body=body)
        if code is not None and 400 <= code < 500:
            self.journal.save("denied", wire._encode({"status": code}))
            raise wire.RoutineError("device-grant request refused")
        if code == expected_code and type(response) is dict:
            try:
                checked = self._check_response(response, status=status, previous=previous)
            except wire.RoutineError:
                if getattr(self, "_g9_evidence", None) is not None:
                    raise
                checked = None
        elif getattr(self, "_g9_evidence", None) is not None and code == expected_code:
            raise wire.RoutineError("G9 confirmation response is incomplete")
        else:
            checked = None
        result = self._get()
        if checked is not None:
            _check(wire._same(checked, result), "device-grant POST and independent GET disagree")
        _check(result["status"] == status or (self.sender and result["status"] == "confirmed"),
               "device-grant transition not confirmed")
        if result["status"] == "confirmed":
            self._remember(result)
        return result

    def readback(self):
        self._validate()
        self._load()
        result = self._get()
        if result["status"] == "confirmed":
            self._remember(result)
        return result

    def confirm_once(self):
        _check(not self.sender, "only the recipient can confirm")
        self._validate()
        self._load()
        pending = self._get()
        if pending["status"] == "confirmed":
            self._remember(pending)
            return pending
        if (self.route == "rotation"
                and self.document["operation_id"] == g9_reader._G8_G9_OPERATION
                and self.document["source_thread_id"] == g9_reader._G8_G9_SOURCE
                and self.document["successor_thread_id"] == g9_reader._G8_G9_SUCCESSOR):
            _check(self.journal.load("rotate-confirm") is None,
                   "G8→G9 confirm was already attempted; reconcile its outcome")
        return self._post(self.confirm_route, self._confirmation(pending), 200, "confirmed", pending)


class Registration(_Operation):
    route = "registration"
    confirm_route = "confirm"

    def __init__(self, core, document, *, credentials, issuer=None):
        self.core = core
        self.document = deepcopy(document)
        self.raw = wire.registration_bytes(self.document)
        self.sender = issuer is not None
        self.issuer = _assignment(issuer) if self.sender else None
        if self.sender:
            _check(len(self.issuer["bindings"]) == 1 and self.issuer["bindings"][0]["profile"] == "issuer")
        self.owner = _owner(self.issuer if self.sender else self.document)
        self.keys = _read_keys(core, self.owner, credentials)
        if not self.sender:
            wire.check_new_keys(self.raw, self.keys, rotation=False)
        self.journal = DeviceJournal(core, self.owner, self.document["request_id"])
        self.transport = wire.DeviceGrantTransport()

    def _validate(self):
        _check(self.core.handoff._current_thread_id() == self.owner["thread_id"])
        _check(wire.registration_bytes(self.document) == self.raw)

    def _load(self):
        self.journal.save("I", self.raw)

    def _check_response(self, response, *, status=None, previous=None):
        prior = self.journal.load("pending")
        if prior is not None and previous is None:
            previous = json.loads(prior, object_pairs_hook=wire._unique_fields)
        return wire.check_registration(response, self.raw, status=status or response.get("status"),
                                       previous=previous)

    def _confirmed_assignment(self, response):
        return {key: response[key] for key in wire._B | {"grant_id", "bindings"}}

    def _confirmation(self, pending):
        return wire.registration_confirmation(self.raw, pending)

    def register_once(self):
        _check(self.sender, "only the issuer can register")
        self._validate()
        self._load()
        result = self._get(allow_absent=True)
        if result is not None:
            return result
        _check(self.journal.load("pending") is None, "established registration disappeared")
        self._current(self.issuer)
        return self._post("register", self.raw, 201, "pending")


class Rotation(_Operation):
    route = "rotation"
    confirm_route = "rotate-confirm"

    def __init__(self, core, source, targets, credentials, *, role, readback_only=False,
                 named=None, native=None, g9=None, g8=None):
        self.core = core
        self.source = _assignment(source)
        self.context = _context(core, self.source, role)
        self.sender = role == "source"
        self.readback_only = readback_only
        self.g8 = g8
        _check(type(readback_only) is bool)
        _check(g8 is None or (role == "source" and g9 is not None and type(g8) is g8_reader.SourceSlot),
               "accepted G8 source evidence is required for this source flow")
        if named is not None:
            _named_context(core, named, self.source, self.context, native)
        receipt = self.context.receipt
        if self.sender and receipt["operation_id"] == g9_reader._G8_G9_OPERATION:
            _check(g8 is not None, "the authorized G8 pair requires the original source slot")
        if g8 is not None:
            _check(receipt["operation_id"] == g9_reader._G8_G9_OPERATION
                   and receipt["source_thread_id"] == g9_reader._G8_G9_SOURCE
                   and receipt["successor_thread_id"] == g9_reader._G8_G9_SUCCESSOR
                   and receipt["creation_attempt"] == 1
                   and wire._same(g8._current, self.source),
                   "accepted G8 evidence does not match the authorized pair and assignment")
        exact_pair = (receipt["operation_id"] == g9_reader._G8_G9_OPERATION
                      and receipt["source_thread_id"] == g9_reader._G8_G9_SOURCE
                      and receipt["successor_thread_id"] == g9_reader._G8_G9_SUCCESSOR)
        prepared_keys = None
        self._g9_evidence = None
        if exact_pair:
            _check(targets is None, "G8→G9 targets are collected inside the participant flow")
            _check(type(g9) is dict, "the exact G8→G9 preparation evidence is required")
            _check(receipt["creation_attempt"] == 1 and self.context.role == role
                   and self.context.actor == (receipt["source_thread_id"] if self.sender
                                              else receipt["successor_thread_id"])
                   and core.handoff._current_thread_id() == self.context.actor
                   and self.source["bindings"][0]["profile"] == "issuer",
                   "the exact created/1 actor and issuer are required")
            self._g9_evidence = deepcopy(g9)
            if self.sender:
                wire._fields(g9, {"migration", "plan_bytes", "plan_sha", "ready_sha"})
                migration = g9["migration"]
                _check(g8 is not None and type(g8) is g8_reader.SourceSlot
                       and wire._same(g8._migration, migration)
                       and migration.get("legacy_status") in ("absent", "pending", "confirmed")
                       and migration.get("stage_bytes") is None,
                       "G8→G9 source must have an exact, resolved preflight")
                g8._check_assignment()
                g8_reader.check_legacy(self.source, None, migration, source_slot=g8)
                target_hash = g9_reader.read_prepared_hash(
                    core, self.context, self.source, g9["plan_bytes"], g9["plan_sha"], g9["ready_sha"])
                targets = _targets_from_hashes(self.source, [target_hash])
            else:
                wire._fields(g9, {"plan_bytes", "plan_sha", "ready_sha", "source_projection"})
                _check(g8 is None and credentials is None,
                       "G9 reads only its own existing protected preparation")
                target_key = g9_reader.read_existing(
                    core, self.context, self.source, g9["plan_bytes"], g9["plan_sha"],
                    g9["ready_sha"], source_projection=g9["source_projection"])
                prepared_keys = [target_key]
                targets = _targets_from_hashes(
                    self.source, [hashlib.sha256(target_key.encode("ascii")).hexdigest()])
        else:
            _check(type(targets) is list, "device-grant targets are required")
        self.owner = _owner(self.source) if self.sender else _target(self.source, self.context)
        self.document = dict(_identity(self.source), native_project_id=receipt["project_id"],
                             grant_id=self.source["grant_id"], source_thread_id=receipt["source_thread_id"],
                             successor_thread_id=receipt["successor_thread_id"],
                             creation_attempt=receipt["creation_attempt"], operation_id=receipt["operation_id"],
                             handoff_sha256=receipt["handoff_sha256"], bindings=deepcopy(targets))
        self.raw = wire.stage_bytes(self.document)
        _check([b["source_token_id"] for b in targets] == [b["token_id"] for b in self.source["bindings"]])
        self.origin = DeviceJournal(core, _owner(self.source), receipt["operation_id"])
        self.journal = DeviceJournal(core, self.owner, receipt["operation_id"])
        self.migration = None
        self._g8_slot = None
        self._legacy_slot = None
        self._legacy_source = None
        if g9 is not None:
            self._g9_keys(g9, credentials, prepared_keys=prepared_keys)
        else:
            _check(not g9_reader.is_prepared(self.core, self.context), "G9 requires the original preparation")
            if not self.sender and credentials is None:
                credentials = _target_slots(core, self.source, self.context)
            if self.sender and type(credentials) in (tuple, list) and len(credentials) == 1:
                candidate = credentials[0]
                if type(candidate) is core.ProtectedStorage and candidate._purpose == "source":
                    legacy = core.source_evidence.legacy_source_context(candidate, self.source, core=core)
                    if legacy is not None:
                        self._legacy_slot, self._legacy_source = candidate, deepcopy(legacy)
            self.keys = _read_keys(core, self.owner, credentials,
                                   assignment=self.source if self.sender else None)
        self.transport = (core._HistoricalGrantTransport() if self._legacy_slot is not None
                          else wire.DeviceGrantTransport())
        _check(len(self.keys) == len(targets))
        if not self.sender:
            wire.check_new_keys(self.raw, self.keys, rotation=True)

    def _confirmed_readback(self, result):
        if self._g9_evidence is None:
            return
        _check(not self.sender and self.context.role == "successor"
               and self.document["operation_id"] == g9_reader._G8_G9_OPERATION
               and self.document["source_thread_id"] == g9_reader._G8_G9_SOURCE
               and self.document["successor_thread_id"] == g9_reader._G8_G9_SUCCESSOR
               and self.context.actor == g9_reader._G8_G9_SUCCESSOR
               and self.core.handoff._current_thread_id() == self.context.actor,
               "the exact G9 recipient is required to materialize its confirmed key")
        checked = wire.check_rotation(result, self.raw, self.source["bindings"],
                                      self.source["principal_user_id"], status="confirmed")
        _check(wire._same(checked, result))
        wire.check_new_keys(self.raw, self.keys, rotation=True)
        self._validate()
        slots = _target_slots(self.core, self.source, self.context)
        _check(len(slots) == 1 and len(self.keys) == 1)
        key = self.keys[0].encode("ascii")
        with self.core._before_write(self.context):
            save_device_key_once(slots[0], key, self.document["operation_id"])
            _check(_read_keys(self.core, self.owner, slots) == self.keys,
                   "confirmed G9 key does not match the ordinary protected slot")

    def _before_confirmed(self, result):
        proof = self._grant_stage_proof(self.document, self.raw)
        recorded = self.core._read_record(self.core.routine_store.grant_record_path(self.context, "stage"))
        _check(wire._same(recorded, proof), "device-grant stage proof is missing or changed")
        source = wire._encode(self.source)
        already_confirmed = self.journal.load("confirmed") is not None
        confirmed_path = self.core.routine_store.grant_record_path(self.context, "confirmed")
        published = self.core.routine_store.exists(confirmed_path)
        if published:
            expected = dict(proof, confirmed_sha256=self._confirmed_digest(result))
            _check(already_confirmed and wire._same(self.core._read_record(confirmed_path), expected),
                   "published confirmation or recipient journal is missing or changed")
        for name, value in (("T", self.raw), ("source", source)):
            existing = self.journal.load(name)
            _check(existing == value or (existing is None and not already_confirmed and not published),
                   "recipient device-grant evidence is missing or changed")
            if existing is None:
                self.journal.save(name, value)

    def _g9_keys(self, evidence, credentials, *, prepared_keys=None):
        _check(len(self.source["bindings"]) == 1 and self.source["bindings"][0]["profile"] == "issuer")
        if self.sender:
            exact_pair = self.context.receipt["operation_id"] == g9_reader._G8_G9_OPERATION
            wire._fields(evidence, {"migration", "plan_bytes", "plan_sha", "ready_sha"}
                         if exact_pair else {"migration"})
            self.migration = deepcopy(evidence["migration"])
            migration = self.migration
            migrated_g8 = (self.g8 is not None or (
                sys.platform.startswith("linux")
                and self.source["bindings"][0]["restrictions"]["conditions"] == {"issuer_generation": True}))
            if migrated_g8:
                extra = {"assignment_evidence", "issuer", "legacy"}
                _check(type(migration) is dict and extra <= migration.keys(),
                       "independent G8 migration and previous operation evidence required")
                excluded = extra | ({"stage_bytes", "new_token_hash"} if self.g8 is not None else set())
                migration = {key: value for key, value in migration.items() if key not in excluded}
            g9_reader.check_migration(
                self.context, self.source, self.document, migration,
                source_slot_validated=(self.g8 is not None and g8_reader._exact_source_slot(
                    self.core, self.source, self.migration, self.g8)))
            if migrated_g8:
                g8_reader.check_legacy(self.source, self.document, self.migration,
                                       source_slot=self.g8 if self.g8 is not None else None)
            if self.g8 is not None:
                _check(credentials is None and wire._same(self.g8._migration, self.migration))
                credentials = [self.g8]
            elif migrated_g8:
                _check(sys.platform.startswith("linux") and type(credentials) in (list, tuple)
                       and len(credentials) == 1 and type(credentials[0]) is self.core.ProtectedStorage,
                       "the migrated issuer requires its original protected slot")
                g8_reader.check_source(self.core, self.source, self.migration)
                issuer = self.migration["issuer"]
                expected = self.core.ProtectedStorage.device_key(
                    self.owner, issuer["slot_operation_id"], issuer["slot_label"])
                slot = credentials[0]
                _check(slot._purpose == "device-grant" and slot._identity == expected._identity
                       and slot._account == expected._account and slot._path == expected._path,
                       "migrated G8 slot differs from the original protected reference")
                self._g8_slot = slot
            self.keys = _read_keys(self.core, self.owner, credentials, bindings=self.source["bindings"])
            if self._g8_slot is not None:
                _check(hashlib.sha256(self.keys[0].encode("ascii")).hexdigest() == issuer["verifier_sha256"],
                       "migrated G8 slot does not match the previous verifier")
        else:
            exact_pair = self.context.receipt["operation_id"] == g9_reader._G8_G9_OPERATION
            fields = {"plan_bytes", "plan_sha", "ready_sha"}
            wire._fields(evidence, fields | {"source_projection"} if exact_pair else fields)
            _check(credentials is None)
            if prepared_keys is not None:
                self.keys = prepared_keys
            else:
                self.keys = [g9_reader.read_existing(self.core, self.context, self.source, **evidence)]

    def _validate(self):
        self.core._revalidate(self.context)
        _check(wire.stage_bytes(self.document) == self.raw)
        if self._legacy_slot is not None:
            _check(self.sender and self.core.source_evidence.legacy_source_context(
                self._legacy_slot, self.source, core=self.core) == self._legacy_source
                and _read_keys(self.core, self.owner, [self._legacy_slot], assignment=self.source) == self.keys,
                "historical source evidence changed")
        _check(self.core.creation.known_binding_digest(self.context.receipt, self.document["handoff_sha256"]),
               "device-grant stage revision is unproven")
        if self._g9_evidence is not None:
            if self.sender:
                current_hash = g9_reader.read_prepared_hash(
                    self.core, self.context, self.source, self._g9_evidence["plan_bytes"],
                    self._g9_evidence["plan_sha"], self._g9_evidence["ready_sha"])
                _check(current_hash == self.document["bindings"][0]["new_token_hash"],
                       "G8→G9 stage target no longer matches the local verifier")
            else:
                current_key = g9_reader.read_existing(
                    self.core, self.context, self.source, self._g9_evidence["plan_bytes"],
                    self._g9_evidence["plan_sha"], self._g9_evidence["ready_sha"],
                    source_projection=self._g9_evidence["source_projection"])
                _check(self.keys == [current_key], "G9 prepared key changed during rotation")
                wire.check_new_keys(self.raw, self.keys, rotation=True)
        if self.g8 is not None:
            _check(wire._same(self.g8._current, self.source)
                   and wire._same(self.g8._migration, self.migration)
                   and self.g8.matches(self.owner, self.source["bindings"][0])
                   and self.g8.read() == self.keys[0].encode("ascii"),
                   "accepted G8 source slot changed")
        if self._g8_slot is not None:
            g8_reader.check_source(self.core, self.source, self.migration)
            _check(self._g8_slot.read() == self.keys[0].encode("ascii")
                   and hashlib.sha256(self.keys[0].encode("ascii")).hexdigest()
                   == self.migration["issuer"]["verifier_sha256"],
                   "migrated G8 issuer slot changed")
        if self.g8 is not None or self._g8_slot is not None:
            g8_reader.check_legacy(self.source, self.document, self.migration,
                                   source_slot=self.g8 if self.g8 is not None else None)

    def _load(self, *, create=False):
        self._validate()
        if self.sender:
            saved = self.origin.load("T")
            if saved is None:
                _check("device_grant_rotation" not in self.context.receipt,
                       "recorded device-grant stage has lost its protected request")
                inherited = self.migration and self.migration.get("stage_bytes")
                _check(create or inherited, "protected device-grant stage is missing")
                saved = inherited or self.raw
                _check(self.core.creation.known_binding_digest(
                    self.context.receipt, wire._saved(saved, wire.stage_bytes)["handoff_sha256"]))
                with self.core._before_write(self.context):
                    self.origin.save("source", wire._encode(self.source))
                    self.origin.save("T", saved)
        else:
            stage = self.context.receipt.get("device_grant_rotation")
            _check(type(stage) is dict and stage.get("operation_id") == self.document["operation_id"]
                   and type(stage.get("stage_digest")) is str
                   and type(stage.get("stage_handoff_sha256")) is str,
                   "successor cannot prove the source stage")
            saved = wire.stage_bytes(dict(self.document, handoff_sha256=stage["stage_handoff_sha256"]))
            _check(wire.request_digest(saved) == stage["stage_digest"],
                   "successor request differs from the bound source stage")
        prior = wire._saved(saved, wire.stage_bytes)
        if self.sender and (self.g8 is not None or self._g8_slot is not None):
            inherited = self.migration.get("stage_bytes")
            _check(inherited is None or saved == inherited, "previous issuer stage differs from the saved T")
        if self.sender:
            _check(wire._same(prior, dict(self.document, handoff_sha256=prior["handoff_sha256"])))
            _check(self.origin.load("source") == wire._encode(self.source),
                   "protected device-grant source assignment is missing or changed")
        else:
            _check(wire._same(prior, dict(self.document, handoff_sha256=prior["handoff_sha256"])))
        self.document, self.raw = prior, saved
        self._validate()
        if self.sender:
            proof = self._grant_stage_proof(prior, saved)
            with self.core._before_write(self.context):
                self.core._write_record(
                    self.core.routine_store.grant_record_path(self.context, "stage"), proof, idempotent=True)
            self._bind_handoff()
        else:
            proof = self._grant_stage_proof(prior, saved)
            recorded = self.core._read_record(self.core.routine_store.grant_record_path(self.context, "stage"))
            _check(wire._same(recorded, proof),
                   "successor cannot independently verify the source assignment and exact staged request")
            _check(type(stage) is dict and stage.get("operation_id") == prior["operation_id"]
                   and stage.get("stage_digest") == wire.request_digest(saved)
                   and stage.get("stage_handoff_sha256") == prior["handoff_sha256"],
                   "successor cannot prove the source stage")

    def _bind_handoff(self, *, confirmed=False):
        """Bind the existing creation receipt to the exact staged request and verified revision."""
        receipt = self.context.receipt
        previous = receipt.get("device_grant_rotation")
        stage = {"operation_id": self.document["operation_id"],
                 "stage_digest": wire.request_digest(self.raw),
                 "stage_handoff_sha256": self.document["handoff_sha256"],
                 "readback_sha256": None}
        if previous is not None:
            _check(type(previous) is dict and wire._same(previous, dict(
                stage, readback_sha256=previous.get("readback_sha256"))))
            _check(previous["readback_sha256"] is None or self.core.creation.known_binding_digest(
                receipt, previous["readback_sha256"]))
            stage["readback_sha256"] = previous["readback_sha256"]
        if confirmed:
            stage["readback_sha256"] = receipt["handoff_sha256"]
        if wire._same(previous, stage):
            return
        with self.core._before_write(self.context):
            _check(wire._same(previous, receipt.get("device_grant_rotation")),
                   "device-grant stage changed while acquiring the handoff lock")
            try:
                updated = self.core.routine_store.bind_stage(
                    self.context, stage, self.core.creation.remember_device_grant_receipt)
            except ValueError as exc:
                raise self.core.RoutineError(str(exc)) from exc
            self.context = self.core.replace(self.context, receipt=updated)
        self._validate()

    def readback_ref(self):
        self._validate()
        _check(self.sender and self.journal.load("confirmed") is not None)
        return self.core.creation.device_grant_ref(self.context.receipt, wire.RoutineError)

    def _check_response(self, response, *, status=None, previous=None):
        status = status or response.get("status")
        if self.g8 is not None or self._g8_slot is not None:
            _check(self.migration["legacy_status"] != "confirmed" or status == "confirmed",
                   "confirmed issuer operation cannot regress to pending")
        if previous is None:
            pending = self.journal.load("pending")
            if pending is not None:
                previous = json.loads(pending, object_pairs_hook=wire._unique_fields)
        return wire.check_rotation(response, self.raw, self.source["bindings"],
                                   self.source["principal_user_id"], status=status,
                                   revoked_source=self.sender and status == "confirmed",
                                   previous=previous)

    def _confirmed_assignment(self, response):
        return dict(_target(self.source, self.context), grant_id=self.source["grant_id"],
                    bindings=[{k: v for k, v in b.items() if k != "source_token_id"}
                              for b in response["bindings"]])

    def _confirmation(self, pending):
        return wire.rotation_confirmation(self.raw, pending, self.source["bindings"],
                                          self.source["principal_user_id"])

    def _remember(self, result):
        super()._remember(result)
        if self.sender and result["status"] == "confirmed":
            confirmed = self.core._read_record(self.core.routine_store.grant_record_path(self.context, "confirmed"))
            expected = dict(self._grant_stage_proof(self.document, self.raw),
                            confirmed_sha256=self._confirmed_digest(result))
            _check(wire._same(confirmed, expected), "revoked source and successor readbacks disagree")
            self.journal.save("confirmed", wire._encode(result))
            self._bind_handoff(confirmed=True)
        elif not self.sender and result["status"] == "confirmed":
            confirmed = dict(self._grant_stage_proof(self.document, self.raw),
                             confirmed_sha256=self._confirmed_digest(result))
            with self.core._before_write(self.context):
                self.core._write_record(
                    self.core.routine_store.grant_record_path(self.context, "confirmed"),
                    confirmed, idempotent=True)

    def _grant_stage_proof(self, document, saved):
        return dict(
            device_id=self.source["device_id"],
            native_project_id=self.context.receipt["project_id"],
            operation_id=document["operation_id"],
            source_sha256=self.core._document_hash(self.source),
            source_thread_id=document["source_thread_id"],
            stage_digest=wire.request_digest(saved),
            stage_handoff_sha256=document["handoff_sha256"],
            stage_sha256=hashlib.sha256(saved).hexdigest(),
            successor_thread_id=document["successor_thread_id"],
        )

    @staticmethod
    def _confirmed_digest(result):
        projection = {key: value for key, value in result.items()
                      if key not in ("principal_user_id", "bindings")}
        projection["bindings"] = [{key: binding[key] for key in ("source_token_id", "token_id")}
                                  for binding in result["bindings"]]
        return hashlib.sha256(wire._encode(projection)).hexdigest()

    def stage_once(self):
        _check(self.sender and not self.readback_only, "only the active source can stage")
        self._load(create=True)
        result = self._get(allow_absent=True)
        if result is not None:
            if result["status"] == "confirmed":
                self._remember(result)
            return result
        _check(self.migration is None or self.migration["legacy_status"] == "absent",
               "previously migrated rotation cannot be staged again")
        if self.g8 is not None:
            _check(self.journal.load("rotate-stage") is None,
                   "G8→G9 stage was already attempted; reconcile its outcome")
        _check(self.journal.load("pending") is None and self.journal.load("confirmed") is None,
               "established rotation disappeared")
        self._current(self.source)
        return self._post("rotate-stage", self.raw, 201, "pending")


class SourceGrants:
    @classmethod
    def registration(cls, document, issuer, credential):
        return Registration(cls._core, document, issuer=issuer, credentials=[credential])

    @classmethod
    def device_grants(cls, source, targets=None, credentials=None, *, readback_only=False, g9=None, g8=None):
        return Rotation(cls._core, source, targets, credentials, role="source",
                        readback_only=readback_only, g9=g9, g8=g8)


class RecipientGrants:
    @classmethod
    def registration(cls, document, credentials):
        return Registration(cls._core, document, credentials=credentials)

    @classmethod
    def prepare_device_grants(cls, source):
        return prepare_targets(cls._core, source)

    @classmethod
    def device_grants(cls, source, targets=None, credentials=None, *, g9=None):
        return Rotation(cls._core, source, targets, credentials, role="successor", g9=g9)


class NamedTarget:
    def prepare_device_grants(self, source, *, native):
        return prepare_targets(self._core, source, named=self, native=native)


class NamedGrants:
    @classmethod
    def device_grants(cls, pregrant, source, targets, *, native):
        return Rotation(cls._core, source, targets, None, role="successor", named=pregrant, native=native)
