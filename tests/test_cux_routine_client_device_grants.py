"""Regression cases for the 0028 wire and operation identity primitives."""
import copy
import hashlib
import io
import json
import os
import ssl
import tempfile
from contextlib import ExitStack
from unittest.mock import patch
import sys
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_routine_client as core
import cux_routine_client_device_grants_g9 as g9
import cux_routine_client_device_grants as grants
import cux_routine_client_device_grants_origin as origin
import cux_routine_client_creation as creation


class DeviceGrantTests(unittest.TestCase):
    def test_unmarked_legacy_stage_requires_created_revision_evidence(self):
        source = str(uuid.uuid4())
        operation = str(uuid.uuid5(uuid.UUID(source), "a" * 64))
        receipt = {"source_thread_id": source, "operation_id": operation,
                   "handoff_sha256": "c" * 64, "checkpoint_revisions": ["a" * 64, "b" * 64],
                   "creation_attempts": [{"operation_id": operation}],
                   "successor_thread_id": str(uuid.uuid4()), "project_id": "project",
                   "canonical_direction": "direction"}
        self.assertFalse(creation.known_binding_digest(receipt, "a" * 64))
        self.assertFalse(creation.known_binding_digest(receipt, "b" * 64))
        self.assertTrue(creation.known_binding_digest(receipt, "c" * 64))
        receipt["routine_receipt_revisions"] = [{
            **creation._identity(receipt), "fingerprint": "d" * 64, "handoff_sha256": "b" * 64}]
        self.assertTrue(creation.known_binding_digest(receipt, "b" * 64))
        self.assertFalse(creation.known_binding_digest(receipt, "a" * 64))

    def test_unmarked_legacy_origin_requires_unique_first_attempt(self):
        source = str(uuid.uuid4())
        old, fresh = "a" * 64, "b" * 64
        operation = str(uuid.uuid5(uuid.UUID(source), old))
        receipt = {"source_thread_id": source, "operation_id": operation,
                   "handoff_sha256": fresh, "checkpoint_revisions": [old],
                   "creation_attempts": []}
        self.assertEqual(origin.operation_origin(receipt), 0)
        receipt["creation_attempts"] = [{"operation_id": operation}]
        self.assertEqual(origin.operation_origin(receipt), 0)
        receipt["checkpoint_revisions"].append(old)
        with self.assertRaises(ValueError):
            origin.operation_origin(receipt)
        receipt["checkpoint_revisions"] = [fresh]
        with self.assertRaises(ValueError):
            origin.operation_origin(receipt)

    def test_prepared_operation_retains_original_identity_after_refresh(self):
        source = str(uuid.uuid4())
        old, fresh = "a" * 64, "b" * 64
        operation = str(uuid.uuid5(uuid.UUID(source), old))
        receipt = {"source_thread_id": source, "operation_id": operation,
                   "handoff_sha256": fresh, "checkpoint_revisions": [old],
                   "creation_attempts": [],
                   "routine_operation_checkpoint": {"handoff_sha256": old, "revision_count": 0}}
        self.assertEqual(origin.operation_origin(receipt), 0)
        receipt["routine_operation_checkpoint"]["handoff_sha256"] = fresh
        with self.assertRaises(ValueError):
            origin.operation_origin(receipt)

    def test_prepared_to_created_preserves_first_origin_and_distinguishes_stage(self):
        source, successor = str(uuid.uuid4()), str(uuid.uuid4())
        initial, refreshed = "a" * 64, "b" * 64
        operation = str(uuid.uuid5(uuid.UUID(source), initial))
        receipt = dict(state="prepared", source_thread_id=source, operation_id=operation,
                       creation_attempt=0, creation_attempts=[], checkpoint_revisions=[],
                       handoff_sha256=initial)
        origin.remember_operation(receipt, core.RoutineError)
        receipt.update(checkpoint_revisions=[initial], handoff_sha256=refreshed)
        self.assertTrue(creation.matches_preflight(
            receipt, {"operation_id": operation, "handoff_sha256": initial}))
        creation.remember_creation(receipt)
        receipt.update(state="created", creation_attempt=1, successor_thread_id=successor,
                       creation_attempts=[dict(creation_attempt=1, operation_id=operation,
                                               result="created", successor_thread_id=successor)])
        creation.validate_created(receipt, source, successor)
        self.assertTrue(creation.known_binding_digest(receipt, refreshed))
        self.assertFalse(creation.known_binding_digest(receipt, initial))

    def test_created_operation_origin_survives_same_sha_and_rejects_ambiguous_legacy(self):
        source = str(uuid.uuid4())
        initial, refreshed = "a" * 64, "b" * 64
        operation = str(uuid.uuid5(uuid.UUID(source), initial))
        base = dict(state="created", source_thread_id=source, operation_id=operation,
                    handoff_sha256=initial, checkpoint_revisions=[], creation_attempt=1,
                    creation_attempts=[dict(creation_attempt=1, operation_id=operation,
                                            result="created", successor_thread_id=str(uuid.uuid4()))])
        origin.remember_creation(base)

        same = copy.deepcopy(base)
        origin.remember_operation(same, ValueError, refresh_digest=initial)
        same["checkpoint_revisions"].append(initial)
        same["handoff_sha256"] = initial
        self.assertEqual(origin.operation_origin(same), 0)

        reverted = copy.deepcopy(base)
        origin.remember_operation(reverted, ValueError, refresh_digest=refreshed)
        reverted["checkpoint_revisions"].append(initial)
        reverted["handoff_sha256"] = refreshed
        origin.remember_operation(reverted, ValueError, refresh_digest=initial)
        reverted["checkpoint_revisions"].append(refreshed)
        reverted["handoff_sha256"] = initial
        self.assertEqual(origin.operation_origin(reverted), 0)

        ambiguous = copy.deepcopy(base)
        ambiguous["checkpoint_revisions"] = [initial]
        ambiguous.pop("routine_operation_checkpoint", None)
        with self.assertRaises(ValueError):
            origin.remember_operation(ambiguous, ValueError, refresh_digest=initial)

    def test_registration_digest_and_ordered_successor_keys(self):
        keys = ["a" * 32, "b" * 32]
        pairs = sorted((hashlib.sha256(key.encode("ascii")).hexdigest(), key) for key in keys)
        identity = {"project_id": "project", "direction_id": "direction", "device_id": "device",
                    "native_project_id": "native", "thread_id": "thread", "principal_user_id": "user"}
        restrictions = {"project_id": "project", "device_id": "device", "native_project_id": "native",
                        "approval_ref": "approval", "deny": [], "not_before": None,
                        "expires_at": None, "conditions": {"flag": 1}}
        document = {**identity, "request_id": str(uuid.uuid4()), "approval_ref": "approval",
                    "bindings": [{"profile": "author", "scope": ["records.read"],
                                  "restrictions": restrictions, "verifier_hash": digest}
                                 for digest, _ in pairs]}
        raw = grants.registration_bytes(document)
        grants.check_new_keys(raw, [key for _, key in pairs], rotation=False)
        with self.assertRaises(grants.RoutineError):
            grants.check_new_keys(raw, [key for _, key in reversed(pairs)], rotation=False)
        response = {**identity, "request_id": document["request_id"], "grant_id": "grant",
                    "registration_digest": grants.request_digest(raw), "status": "pending", "event_id": "event",
                    "bindings": [{"token_id": str(i), "profile": item["profile"],
                                  "scope": item["scope"], "restrictions": copy.deepcopy(item["restrictions"])}
                                 for i, item in enumerate(document["bindings"])]}
        grants.check_registration(response, raw, status="pending")
        response["bindings"][0]["restrictions"]["conditions"]["flag"] = True
        with self.assertRaises(grants.RoutineError):
            grants.check_registration(response, raw, status="pending")

    def test_utc_boundary_spellings_preserve_request_bytes_and_digest(self):
        identity = {"project_id": "project", "direction_id": "direction", "device_id": "device",
                    "native_project_id": "native", "thread_id": "thread", "principal_user_id": "user"}
        cases = (("2030-01-01T00:00:00Z", "2031-01-01T00:00:00Z"),
                 ("2030-01-01T00:00:00+00:00", "2031-01-01T00:00:00+00:00"),
                 ("2030-01-01T00:00:00Z", "2031-01-01T00:00:00+00:00"),
                 ("2030-01-01T00:00:00+00:00", "2031-01-01T00:00:00Z"))
        for not_before, expires_at in cases:
            with self.subTest(not_before=not_before, expires_at=expires_at):
                restrictions = {"project_id": "project", "device_id": "device",
                                "native_project_id": "native", "approval_ref": "approval", "deny": [],
                                "not_before": not_before, "expires_at": expires_at, "conditions": {}}
                document = {**identity, "request_id": str(uuid.uuid4()), "approval_ref": "approval",
                            "bindings": [{"profile": "author", "scope": ["records.read"],
                                          "restrictions": restrictions, "verifier_hash": "a" * 64}]}
                raw = grants.registration_bytes(document)
                self.assertIn(not_before.encode("ascii"), raw)
                self.assertIn(expires_at.encode("ascii"), raw)
                digest = grants.request_digest(raw)
                self.assertEqual(digest, hashlib.sha256(raw).hexdigest())
                response = {**identity, "request_id": document["request_id"], "grant_id": "grant",
                            "registration_digest": digest, "status": "pending", "event_id": "event",
                            "bindings": [{"token_id": "token", "profile": "author",
                                          "scope": ["records.read"],
                                          "restrictions": copy.deepcopy(restrictions)}]}
                grants.check_registration(response, raw, status="pending")

                normalized = raw.replace(b"+00:00", b"Z", 1) if b"+00:00" in raw else raw.replace(
                    b"Z", b"+00:00", 1)
                self.assertNotEqual(raw, normalized)
                response["registration_digest"] = hashlib.sha256(normalized).hexdigest()
                with self.assertRaises(grants.RoutineError):
                    grants.check_registration(response, raw, status="pending")

    def test_utc_restrictions_reject_nonzero_offsets_and_invalid_ranges(self):
        identity = {"project_id": "project", "direction_id": "direction", "device_id": "device",
                    "native_project_id": "native", "thread_id": "thread", "principal_user_id": "user"}

        def document(not_before, expires_at):
            restrictions = {"project_id": "project", "device_id": "device",
                            "native_project_id": "native", "approval_ref": "approval", "deny": [],
                            "not_before": not_before, "expires_at": expires_at, "conditions": {}}
            return {**identity, "request_id": str(uuid.uuid4()), "approval_ref": "approval",
                    "bindings": [{"profile": "author", "scope": ["records.read"],
                                  "restrictions": restrictions, "verifier_hash": "a" * 64}]}

        invalid = (("2030-01-01T00:00:00+01:00", None),
                   ("2030-01-01T00:00:00-00:00", None),
                   ("2030-02-30T00:00:00Z", None),
                   ("2030-01-01T00:00:00Z", "2030-01-01T00:00:00+00:00"),
                   ("2030-01-02T00:00:00+00:00", "2030-01-01T00:00:00Z"))
        for not_before, expires_at in invalid:
            with self.subTest(not_before=not_before, expires_at=expires_at):
                with self.assertRaises(grants.RoutineError):
                    grants.registration_bytes(document(not_before, expires_at))


class DeviceGrantFlowTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.dict(os.environ, {"XDG_DATA_HOME": str(self.root / "xdg")}))
        self.actor = str(uuid.uuid4())
        self.successor = str(uuid.uuid4())
        self.native = str(uuid.uuid4())
        self.operation = str(uuid.uuid5(uuid.UUID(self.actor), "a" * 64))
        self.receipt = dict(state="created", schema_version=2, project_id=self.native,
                            canonical_direction="direction", project_connection="connected",
                            source_thread_id=self.actor, successor_thread_id=self.successor,
                            successor_title="Task v1.2", creation_attempt=1, operation_id=self.operation,
                            handoff_sha256="a" * 64, checkpoint_revisions=[],
                            ownership_release=None, successor_acceptance=None,
                            creation_attempts=[dict(creation_attempt=1, operation_id=self.operation,
                                                    successor_thread_id=self.successor, result="created")])
        creation.remember_creation(self.receipt)
        self.receipt_path = self.root / "CREATION-RECEIPT.json"
        core.handoff._atomic_json(self.receipt_path, self.receipt)
        stack.enter_context(patch.object(core.handoff, "_current_thread_id", side_effect=lambda: self.actor))
        stack.enter_context(patch.object(core, "created_context", side_effect=self.context))
        self.transport = stack.enter_context(patch.object(grants.DeviceGrantTransport, "request"))
        self.owner = dict(project_id="workspace", native_project_id=self.native, device_id="device",
                          direction_id="direction", principal_user_id="subject", thread_id=self.actor)
        restrictions = dict(project_id="workspace", native_project_id=self.native, device_id="device",
                            approval_ref="approval", deny=["archive"], conditions={"limit": 1},
                            not_before=None, expires_at=None)
        self.source = dict(self.owner, grant_id="grant", bindings=[
            dict(token_id="old-1", profile="author", scope=["read", "write"], restrictions=restrictions),
            dict(token_id="old-2", profile="reader", scope=["read"], restrictions=restrictions)])
        self.slots = [self.key(self.owner, str(uuid.uuid4()), b["token_id"]) for b in self.source["bindings"]]

    def context(self, source, project, direction, role):
        receipt = core.handoff._read_receipt(self.receipt_path)
        self.assertEqual((source, project, direction), (receipt["source_thread_id"], self.native, "direction"))
        self.assertEqual(self.actor, receipt[role + "_thread_id"])
        creation.validate_created(receipt, source, self.successor)
        return core.LocalContext(self.root, role, self.actor, receipt, 123)

    def key(self, owner, operation, label):
        slot = core.ProtectedStorage.device_key(owner, operation, label)
        slot.prepare_device_key()
        return slot

    def me(self, owner, binding):
        return 200, dict(owner, grant_id="grant", bindings=[binding], current=True, confirmed=True)

    def refresh(self):
        receipt = core.handoff._read_receipt(self.receipt_path)
        creation.remember_receipt(receipt, self.receipt_path)
        receipt["checkpoint_revisions"].append(receipt["handoff_sha256"])
        receipt["handoff_sha256"] = "b" * 64
        core.handoff._atomic_json(self.receipt_path, receipt)

    def test_loss_refresh_readback_and_handoff_gate(self):
        self.actor = self.successor
        targets = core.RecipientClient.prepare_device_grants(self.source)
        self.assertEqual(targets, core.RecipientClient.prepare_device_grants(self.source))
        self.actor = self.owner["thread_id"]
        sender = core.SourceClient.device_grants(self.source, targets, self.slots)
        pending = {key: sender.document[key] for key in grants._R}
        pending.update(stage_handoff_sha256="a" * 64, stage_digest=grants.request_digest(sender.raw),
                       principal_user_id="subject", status="pending", old_credential_revoked=False,
                       event_id="stage", bindings=[dict(b, source_token_id=b["token_id"], token_id=None)
                                                    for b in self.source["bindings"]])
        self.transport.side_effect = [(404, {"code": "rotation_absent"}),
                                      *(self.me(self.owner, b) for b in self.source["bindings"]),
                                      (None, None), (200, pending)]
        self.assertEqual(sender.stage_once(), pending)
        self.assertEqual(sender.origin.load("T"), sender.raw)
        self.assertEqual([call.args[0] for call in self.transport.call_args_list],
                         ["rotation", "me", "me", "rotate-stage", "rotation"])
        self.assertEqual(self.transport.call_args_list[3].kwargs["body"], sender.raw)
        self.refresh()
        self.transport.reset_mock()
        self.transport.side_effect = [(200, pending)]
        sender = core.SourceClient.device_grants(self.source, targets, self.slots)
        self.assertEqual(sender.stage_once(), pending)
        self.assertEqual(sender.document["handoff_sha256"], "a" * 64)
        self.assertEqual(sender.context.receipt["handoff_sha256"], "b" * 64)
        self.transport.assert_called_once()
        with self.assertRaises(core.RoutineError):
            sender.readback_ref()
        self.actor = self.successor
        recipient = core.RecipientClient.device_grants(self.source, targets)
        confirmed = dict(pending, status="confirmed", old_credential_revoked=True, event_id="confirm",
                         bindings=[dict(b, token_id="new-" + str(i)) for i, b in enumerate(pending["bindings"])])
        assignment = recipient._confirmed_assignment(confirmed)
        self.transport.reset_mock()
        self.transport.side_effect = [(200, pending), (None, None), (200, confirmed),
                                      *(self.me(dict(self.owner, thread_id=self.actor), b)
                                        for b in assignment["bindings"])]
        self.assertEqual(recipient.confirm_once(), confirmed)
        self.assertEqual([call.args[0] for call in self.transport.call_args_list],
                         ["rotation", "rotate-confirm", "rotation", "me", "me"])
        body = json.loads(self.transport.call_args_list[1].kwargs["body"])
        self.assertEqual(body["stage_handoff_sha256"], "a" * 64)
        self.assertEqual(body["stage_digest"], pending["stage_digest"])
        self.actor = self.owner["thread_id"]
        revoked = {k: v for k, v in confirmed.items() if k != "principal_user_id"}
        revoked["bindings"] = [{k: b[k] for k in ("source_token_id", "token_id")} for b in confirmed["bindings"]]
        self.transport.side_effect = [(200, revoked)]
        self.assertEqual(sender.readback(), revoked)
        ref = sender.readback_ref()
        self.assertTrue(ref.endswith("b" * 64))
        receipt = dict(sender.context.receipt, succession_readback_confirmed=True, succession_readback_ref=ref)
        creation.require_device_grant_handoff(receipt, {}, "release_ownership", core.RoutineError)
        creation.require_device_grant_handoff(receipt, {"operation_id": self.operation},
                                              "accept_ownership", core.RoutineError)
        with self.assertRaises(core.RoutineError):
            creation.require_device_grant_handoff(dict(receipt, handoff_sha256="c" * 64), {},
                                                  "release_ownership", core.RoutineError)
        with self.assertRaises(core.RoutineError):
            recipient.journal.save("confirmed", grants._encode(confirmed))

    def test_first_stage_preserves_g9_receipt_and_revalidates_precreated_context(self):
        appdata = self.root / "appdata"
        self.root = appdata / "<PROJECT>ProjectPanel" / "Handoffs" / self.owner["thread_id"]
        self.root.mkdir(parents=True)
        self.receipt_path = self.root / "CREATION-RECEIPT.json"
        core.handoff._atomic_json(self.receipt_path, self.receipt)
        self.actor = self.successor
        targets = core.RecipientClient.prepare_device_grants(self.source)
        precreated = core.created_context(self.owner["thread_id"], self.native, "direction", "successor")
        issuer = dict(self.source, bindings=[dict(self.source["bindings"][0], profile="issuer")])
        initial_fingerprint = hashlib.sha256(self.receipt_path.read_bytes()).hexdigest()
        plan = dict(source_thread_id=self.owner["thread_id"], successor_thread_id=self.successor,
                    project_id=self.native, operation_id=self.operation, handoff_sha256="a" * 64,
                    creation_receipt_sha256=initial_fingerprint, install_manifest_sha256="b" * 64,
                    canonical_direction="direction", scope="issuer.rotate", host_id="local",
                    computer_name=g9.socket.gethostname(), cwd=r"C:\CUX", created_epoch=123,
                    device_id="device", device_id_sha256=hashlib.sha256(b"device").hexdigest(),
                    receipt_name="ISSUER-V1-TARGET-VERIFIER-READY-20261225.json",
                    credential_version=1, successor_title="Task v1.2")
        plan_bytes = json.dumps(plan).encode()
        plan_sha = hashlib.sha256(plan_bytes).hexdigest()
        parent = appdata / "<PROJECT>ProjectPanel" / "IssuerRecipient"
        reservation = hashlib.sha256((json.dumps([self.owner["thread_id"], plan["receipt_name"]],
                                               separators=(",", ":")) + "\n").encode()).hexdigest()
        verifier_path = self.root / (plan["receipt_name"][:-5] + ".dpapi")
        token, verifier_blob, recipient_blob = b"A" * 32, b"verifier", b"recipient"
        ready = dict(state="verifier_ready", source_thread_id=self.owner["thread_id"],
                     successor_thread_id=self.successor, project_id=self.native, device_id="device",
                     host_id="local", computer_name=plan["computer_name"], cwd=plan["cwd"],
                     operation_id=self.operation, canonical_direction="direction", scope="issuer.rotate",
                     created_epoch=123, handoff_sha256="a" * 64,
                     native_creation_receipt_sha256=initial_fingerprint,
                     install_manifest_sha256=plan["install_manifest_sha256"],
                     verifier_dpapi_path=str(verifier_path), verifier_protection="windows_dpapi_current_user",
                     verifier_dpapi_sha256=hashlib.sha256(verifier_blob).hexdigest(), observed_utc="2026-12-25T00:00:00Z")
        ready_raw = json.dumps(ready).encode()
        ready_sha = hashlib.sha256(ready_raw).hexdigest()
        files = {parent / (reservation + ".reservation.json"): json.dumps(
                     {"operation_id": self.operation, "plan_sha256": plan_sha}).encode(),
                 self.root / plan["receipt_name"]: ready_raw, verifier_path: verifier_blob,
                 parent / self.operation / "recipient.dpapi": recipient_blob}

        def unprotect(data, *, protect, error, entropy=b""):
            self.assertFalse(protect)
            if data == recipient_blob:
                self.assertEqual(entropy, g9.custody_entropy(plan_sha, plan))
                return token
            self.assertEqual((data, entropy), (verifier_blob, b""))
            return hashlib.sha256(token).hexdigest().encode("ascii")

        with patch.object(g9, "os", type("WindowsOS", (), {"name": "nt"})), \
             patch.object(core.windows_dpapi, "local_appdata", return_value=str(appdata)), \
             patch.object(core.windows_dpapi, "dpapi", side_effect=unprotect), \
             patch.object(g9, "_read", side_effect=lambda core, path: files[path]):
            self.assertEqual(g9.read_existing(core, precreated, issuer, plan_bytes, plan_sha, ready_sha), token.decode())
            with self.assertRaises(core.RoutineError):
                g9.read_existing(core, precreated, issuer, plan_bytes, "0" * 64, ready_sha)
            with self.assertRaises(core.RoutineError):
                g9.read_existing(core, precreated, dict(issuer, thread_id=str(uuid.uuid4())),
                                 plan_bytes, plan_sha, ready_sha)
            self.actor = self.owner["thread_id"]
            sender = core.SourceClient.device_grants(self.source, targets, self.slots)
            sender._bind_handoff()
            self.actor = self.successor
            self.assertEqual(g9.read_existing(core, precreated, issuer, plan_bytes, plan_sha, ready_sha), token.decode())
            with self.assertRaises(core.RoutineError):
                g9.read_existing(core, precreated, issuer, plan_bytes, plan_sha, "0" * 64)

        receipt = core.handoff._read_receipt(self.receipt_path)
        self.assertNotIn("routine_receipt_revisions", receipt)
        self.assertTrue(creation.receipt_revision(receipt, self.receipt_path,
                                                  initial_fingerprint, "a" * 64))
        self.actor = self.successor
        core._revalidate(precreated)
        self.assertEqual(precreated.receipt["device_grant_rotation"], receipt["device_grant_rotation"])

    def test_issuer_and_recipient_recover_independently(self):
        issuer = dict(self.source, bindings=[dict(self.source["bindings"][0], profile="issuer")])
        self.actor = self.successor
        owner = dict(self.owner, thread_id=self.actor)
        request_id = str(uuid.uuid4())
        slot = self.key(owner, request_id, "author")
        binding = dict(self.source["bindings"][0], token_id="reserved")
        target = {k: v for k, v in binding.items() if k != "token_id"}
        document = dict(owner, request_id=request_id, approval_ref="approval",
                        bindings=[dict(target, verifier_hash=slot.prepare_device_key())])
        pending = dict(owner, request_id=request_id, grant_id="grant", bindings=[binding],
                       registration_digest=grants.request_digest(grants.registration_bytes(document)),
                       status="pending", event_id="registered")
        self.actor = self.owner["thread_id"]
        sender = core.SourceClient.registration(document, issuer, self.slots[0])
        self.transport.side_effect = [(404, {"code": "registration_absent"}),
                                      self.me(self.owner, issuer["bindings"][0]), (None, None), (200, pending)]
        self.assertEqual(sender.register_once(), pending)
        self.actor = self.successor
        recipient = core.RecipientClient.registration(document, [slot])
        confirmed = dict(pending, status="confirmed", event_id="accepted")
        self.transport.side_effect = [(200, pending), (None, None), (200, confirmed), self.me(owner, binding)]
        self.assertEqual(recipient.confirm_once(), confirmed)
        self.transport.reset_mock()
        self.transport.side_effect = [(200, confirmed), self.me(owner, binding)]
        self.assertEqual(recipient.confirm_once(), confirmed)
        self.assertEqual([c.args[0] for c in self.transport.call_args_list], ["registration", "me"])

    def test_absence_requires_exact_proof_and_rejects_changed_intent(self):
        targets = [{"source_token_id": b["token_id"], "new_token_hash": str(i) * 64}
                   for i, b in enumerate(self.source["bindings"])]
        sender = core.SourceClient.device_grants(self.source, targets, self.slots)
        self.transport.side_effect = [(401, {"code": "proof_required"})]
        with self.assertRaises(core.RoutineError):
            sender.stage_once()
        self.transport.assert_called_once()
        targets[0]["new_token_hash"] = "f" * 64
        with self.assertRaises(core.RoutineError):
            core.SourceClient.device_grants(self.source, targets, self.slots).stage_once()
        self.transport.assert_called_once()

    def test_original_issuer_preparation_prevents_a_second_key(self):
        self.actor = self.successor
        source = dict(self.source, bindings=[dict(self.source["bindings"][0], profile="issuer")])
        (self.root / "ISSUER-V1-TARGET-VERIFIER-READY-20260101.json").touch()
        with patch.object(core.ProtectedStorage, "prepare_device_key") as prepare:
            with self.assertRaises(core.RoutineError):
                core.RecipientClient.prepare_device_grants(source)
            prepare.assert_not_called()
        self.transport.assert_not_called()


class DeviceGrantTransportTests(unittest.TestCase):
    def test_fixed_origin_without_proxy_or_redirect(self):
        identity = dict(project_id="project", direction_id="direction", device_id="device")
        with patch.dict(os.environ, {"https_proxy": "http://invalid.local:8080"}):
            transport = grants.DeviceGrantTransport()
        tls = next(h for h in transport._opener.handlers if isinstance(h, grants.HTTPSHandler))
        self.assertTrue(tls._context.check_hostname)
        self.assertEqual(tls._context.verify_mode, ssl.CERT_REQUIRED)
        self.assertFalse(any(isinstance(h, grants.ProxyHandler) and h.proxies
                             for h in transport._opener.handlers))
        for error in (grants.HTTPError("https://invalid.local", 302, "redirect", {}, io.BytesIO(b"")),
                      grants.URLError(ssl.SSLCertVerificationError("untrusted"))):
            with self.subTest(error=type(error)), patch.object(transport._opener, "open", side_effect=error) as send:
                with self.assertRaises(core.RoutineError):
                    transport.request("me", ["a" * 43], identity=identity)
                request = send.call_args.args[0]
                self.assertEqual(request.full_url,
                    "https://dev.<PRIVATE_DOMAIN>/api/project/device-grants/me?project_id=project&direction_id=direction&device_id=device")
                self.assertEqual(json.loads(request.get_header("X-panel-grant-keys")), ["a" * 43])
                send.assert_called_once()

    def test_g9_original_entropy_includes_newline_and_exact_owner(self):
        plan = dict(operation_id=str(uuid.uuid4()), successor_thread_id=str(uuid.uuid4()), device_id="device")
        pin = "f" * 64
        original = json.dumps(["issuer.rotate", pin, plan["operation_id"], plan["successor_thread_id"],
                               plan["device_id"]], separators=(",", ":"), ensure_ascii=True) + "\n"
        self.assertEqual(g9.custody_entropy(pin, plan), hashlib.sha256(original.encode()).digest())
        self.assertNotEqual(g9.custody_entropy(pin, dict(plan, device_id="other")),
                            g9.custody_entropy(pin, plan))


if __name__ == "__main__":
    unittest.main()
