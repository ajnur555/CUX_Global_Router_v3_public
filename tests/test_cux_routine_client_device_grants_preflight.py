"""Read-only G8→G9 preflight contracts for the exact authorized pair."""
import copy
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_artifacts as artifacts
import cux_routine_client as core
import cux_routine_client_device_grants as wire
import cux_routine_client_device_grants_flow as flow
import cux_routine_client_device_grants_g8 as g8
import cux_routine_client_device_grants_g9 as g9
import test_cux_routine_client_device_grants as projects


SOURCE = "11111111-1111-4111-8111-111111111111"
TARGET = "22222222-2222-4222-8222-222222222222"
OPERATION = g9._G8_G9_OPERATION


def assignment():
    native = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    owner = dict(project_id="workspace", native_project_id=native, device_id="device-a",
                 direction_id="direction-a", principal_user_id="subject-a", thread_id=SOURCE)
    restrictions = dict(project_id=owner["project_id"], native_project_id=native,
                        device_id=owner["device_id"], approval_ref="approval-a", deny=[],
                        not_before=None, expires_at=None, conditions={"issuer_generation": True})
    binding = dict(token_id="issuer-a", profile="issuer", scope=["issuer.rotate"],
                   restrictions=restrictions)
    return dict(owner, grant_id="grant-a", bindings=[binding])


def migration_for(source, status="absent", digest=None):
    issuer = {key: source[key] for key in wire._B}
    issuer.update(source_thread_id="33333333-3333-4333-8333-333333333333",
                  operation_id="e648785d-d4ca-54c5-8fbc-0db3eb5f90e7",
                  rotation_id="23c419af-a184-4438-8559-35d8812a8ad2",
                  release_id="11111111-1111-4111-8111-111111111111",
                  handoff_sha256="a" * 64, state="active", credential_version=8,
                  approval_ref="approval-a", token_id="issuer-a")
    legacy = {key: source[key] for key in wire._B}
    legacy.update(operation_id=OPERATION, successor_thread_id=TARGET,
                  source_token_id="issuer-a", status=status)
    if status != "absent" or digest is not None:
        legacy["stage_digest"] = digest
    migrated = dict(source["bindings"][0], token_name="issuer-v8", created_epoch=None,
                    api_only=True, courier_continuity=False, issuer_authority=True,
                    issuer_workspace_id="workspace")
    previous = {key: source[key] for key in wire._B}
    previous["bindings"] = [migrated]
    current = {key: source[key] for key in wire._B}
    current.update(grant_id=source["grant_id"], status="confirmed", bindings=[migrated],
                   bindings_digest="f" * 64)
    event = dict(event_id="1" * 32, grant_id=source["grant_id"], kind="migrate",
                 operation_id="55555555-5555-4555-8555-555555555555",
                 request_digest=current["bindings_digest"],
                 payload={"thread_id": source["thread_id"], "bindings": [migrated]})
    issuer.update(slot_operation_id=issuer["operation_id"], slot_label="g8-source")
    return dict(assignment_evidence=dict(previous=previous, event=event, current=current),
                issuer=issuer, legacy=legacy, legacy_status=status)


def slot_for(source, migration, client):
    slot = object.__new__(g8.SourceSlot)
    slot._core = client
    slot._identity = SimpleNamespace(thread_id=SOURCE, profile="issuer", token_id="issuer-a")
    slot._current = copy.deepcopy(source)
    slot._migration = copy.deepcopy(migration)
    return slot


def rotation_response(source, receipt, status, digest):
    response = {key: source[key] for key in wire._KEYS}
    response.update(native_project_id=source["native_project_id"], grant_id=source["grant_id"],
                    source_thread_id=SOURCE, successor_thread_id=TARGET, operation_id=OPERATION,
                    creation_attempt=1, stage_handoff_sha256=receipt["handoff_sha256"],
                    stage_digest=digest, status=status, event_id="event-a",
                    old_credential_revoked=status == "confirmed")
    if status == "pending":
        response["principal_user_id"] = source["principal_user_id"]
        binding = source["bindings"][0]
        response["bindings"] = [dict(source_token_id=binding["token_id"], token_id=None,
                                     profile=binding["profile"], scope=binding["scope"],
                                     restrictions=binding["restrictions"])]
    else:
        response["bindings"] = [dict(source_token_id=source["bindings"][0]["token_id"],
                                     token_id="next-issuer")]
    return response


class ExactPairTestCase(unittest.TestCase):
    def setUp(self):
        super().setUp()
        for module in (g8, g9):
            for name, value in (("_G8_G9_SOURCE", SOURCE), ("_G8_G9_SUCCESSOR", TARGET)):
                self.enterContext(patch.object(module, name, value))

class G8ProjectionTests(ExactPairTestCase):
    def test_exact_slot_allows_nonsecret_projection_without_server_verifier(self):
        source = assignment()
        migration = migration_for(source)
        client = SimpleNamespace(grant_flow=SimpleNamespace(_assignment=flow._assignment))
        slot = slot_for(source, migration, client)
        g8.check_source(client, source, migration, source_slot=slot)
        self.assertEqual(g8.check_legacy(source, None, migration, source_slot=slot),
                         {"status": "absent", "stage_digest": None})

    def test_exact_slot_allows_independent_migration_event_id(self):
        source = assignment()
        migration = migration_for(source)
        migration["assignment_evidence"]["event"]["operation_id"] = "22222222-2222-4222-8222-222222222222"
        client = SimpleNamespace(grant_flow=SimpleNamespace(_assignment=flow._assignment))
        slot = slot_for(source, migration, client)
        g8.check_source(client, source, migration, source_slot=slot)

    def test_migration_event_uuid_grant_digest_and_payload_are_still_checked(self):
        source = assignment()
        changes = (
            (("operation_id",), "not-a-uuid"),
            (("grant_id",), "other-grant"),
            (("request_digest",), "b" * 64),
            (("payload", "thread_id"), TARGET),
        )
        for path, value in changes:
            with self.subTest(path=path):
                migration = migration_for(source)
                event = migration["assignment_evidence"]["event"]
                target = event
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                client = SimpleNamespace(grant_flow=SimpleNamespace(_assignment=flow._assignment),
                                         RoutineError=wire.RoutineError)
                slot = slot_for(source, migration, client)
                with self.assertRaises(wire.RoutineError):
                    g8.check_source(client, source, migration, source_slot=slot)

    def test_projection_only_does_not_apply_without_exact_source_slot(self):
        source = assignment()
        migration = migration_for(source)
        with patch.object(g8.evidence, "check_migrated_assignment"):
            with self.assertRaises(wire.RoutineError):
                g8.check_source(SimpleNamespace(), source, migration)
        with self.assertRaises(wire.RoutineError):
            g8.check_legacy(source, None, migration)

    def test_projection_rejects_hashes_stage_bytes_and_changed_pair(self):
        source = assignment()
        migration = migration_for(source)
        client = SimpleNamespace()
        slot = slot_for(source, migration, client)
        migration["legacy"]["new_token_hash"] = "b" * 64
        with self.assertRaises(wire.RoutineError):
            g8.check_legacy(source, None, migration, source_slot=slot)
        migration = migration_for(source)
        migration["legacy"]["stage_digest"] = "z" * 64
        slot._migration = copy.deepcopy(migration)
        with self.assertRaises(wire.RoutineError):
            g8.check_legacy(source, None, migration, source_slot=slot)
        migration = migration_for(source)
        migration["legacy"]["successor_thread_id"] = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        slot._migration = copy.deepcopy(migration)
        with self.assertRaises(wire.RoutineError):
            g8.check_legacy(source, None, migration, source_slot=slot)


class ReadOnlyPreflightTests(ExactPairTestCase):
    def setUp(self):
        super().setUp()
        self.source = assignment()
        self.migration = migration_for(self.source)
        self.migration["issuer"].pop("slot_operation_id")
        self.migration["issuer"].pop("slot_label")
        self.receipt = dict(state="created", source_thread_id=SOURCE, successor_thread_id=TARGET,
                            operation_id=OPERATION, project_id=self.source["native_project_id"],
                            canonical_direction=self.source["direction_id"], creation_attempt=1,
                            handoff_sha256="c" * 64)
        self.context = core.LocalContext(Path("C:/local/Handoffs/source"), "source", SOURCE,
                                         copy.deepcopy(self.receipt), 123)
        self.handoff = SimpleNamespace(_current_thread_id=Mock(return_value=SOURCE),
                                       _atomic_json=Mock())
        self.client = SimpleNamespace(handoff=self.handoff,
                                      created_context=Mock(return_value=self.context),
                                      _revalidate=Mock(), grant_flow=flow,
                                      AssignmentIdentity=core.AssignmentIdentity,
                                      PreviousAssignment=core.PreviousAssignment,
                                      RoutineError=core.RoutineError)
        self.slot = slot_for(self.source, self.migration, self.client)
        self.slot._identity = core.AssignmentIdentity(
            **{key: self.source[key] for key in wire._B}, token_id="issuer-a", profile="issuer",
            created_epoch=123, api_only=True, courier_continuity=False,
            previous_known=True, previous=None)
        self.slot._previous_source_id = self.migration["issuer"]["source_thread_id"]
        self.slot._previous_operation_id = self.migration["issuer"]["operation_id"]
        self.journal = SimpleNamespace(load=Mock(return_value=None), save=Mock())
        self.transport = SimpleNamespace(request=Mock())
        self.token = "A" * 32

    def me_response(self):
        return dict({key: self.source[key] for key in wire._B}, grant_id=self.source["grant_id"],
                    bindings=[self.source["bindings"][0]], current=True, confirmed=True)

    def run_preflight(self, side_effect):
        self.transport.request.side_effect = side_effect
        with patch.object(g8.SourceSlot, "read", return_value=self.token.encode("ascii")), \
             patch.object(flow, "DeviceJournal", return_value=self.journal), \
             patch.object(wire, "DeviceGrantTransport", return_value=self.transport):
            return flow.read_rotation_preflight(self.client, self.source, self.slot, self.migration)

    def test_authenticated_absence_checks_me_and_stays_read_only(self):
        self.assertNotEqual(self.migration["assignment_evidence"]["event"]["operation_id"],
                            self.migration["issuer"]["operation_id"])
        result = self.run_preflight([(404, {"code": "rotation_absent"}), (200, self.me_response())])
        self.assertEqual(result, {"status": "absent", "compatibility": "absence_confirmed"})
        self.assertEqual([call.args[0] for call in self.transport.request.call_args_list], ["rotation", "me"])
        self.assertEqual(self.transport.request.call_args_list[0].kwargs["operation_id"], OPERATION)
        self.journal.save.assert_not_called()
        self.assertGreaterEqual(self.journal.load.call_count, 3)
        self.handoff._atomic_json.assert_not_called()

    def test_pending_is_only_observed_and_never_compatible(self):
        digest = "d" * 64
        self.migration = migration_for(self.source, "pending", digest)
        self.migration["issuer"].pop("slot_operation_id")
        self.migration["issuer"].pop("slot_label")
        self.slot._migration = copy.deepcopy(self.migration)
        response = rotation_response(self.source, self.receipt, "pending", digest)
        result = self.run_preflight([(200, response), (200, self.me_response())])
        self.assertEqual(result, {"status": "pending", "compatibility": "unverified"})
        self.journal.save.assert_not_called()

    def test_confirmed_uses_revoked_source_shape_without_me(self):
        digest = "e" * 64
        self.migration = migration_for(self.source, "confirmed", digest)
        self.migration["issuer"].pop("slot_operation_id")
        self.migration["issuer"].pop("slot_label")
        self.slot._migration = copy.deepcopy(self.migration)
        response = rotation_response(self.source, self.receipt, "confirmed", digest)
        result = self.run_preflight([(200, response)])
        self.assertEqual(result, {"status": "confirmed", "compatibility": "unverified"})
        self.transport.request.assert_called_once()
        self.journal.save.assert_not_called()

    def test_pending_and_confirmed_require_legacy_stage_digest_before_get(self):
        for status in ("pending", "confirmed"):
            with self.subTest(status=status):
                self.migration = migration_for(self.source, status, "d" * 64)
                self.migration["legacy"].pop("stage_digest")
                self.migration["issuer"].pop("slot_operation_id")
                self.migration["issuer"].pop("slot_label")
                self.slot._migration = copy.deepcopy(self.migration)
                with self.assertRaises(wire.RoutineError):
                    self.run_preflight([])
                self.transport.request.assert_not_called()
                self.journal.save.assert_not_called()

    def test_confirmed_rejects_reused_token_id(self):
        digest = "e" * 64
        self.migration = migration_for(self.source, "confirmed", digest)
        self.migration["issuer"].pop("slot_operation_id")
        self.migration["issuer"].pop("slot_label")
        self.slot._migration = copy.deepcopy(self.migration)
        response = rotation_response(self.source, self.receipt, "confirmed", digest)
        response["bindings"][0]["token_id"] = response["bindings"][0]["source_token_id"]
        with self.assertRaises(wire.RoutineError):
            self.run_preflight([(200, response)])
        self.journal.save.assert_not_called()
        self.handoff._atomic_json.assert_not_called()

    def test_changed_authenticated_pair_is_rejected(self):
        response = rotation_response(self.source, self.receipt, "pending", "d" * 64)
        response["successor_thread_id"] = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        self.migration = migration_for(self.source, "pending", "d" * 64)
        self.migration["issuer"].pop("slot_operation_id")
        self.migration["issuer"].pop("slot_label")
        self.slot._migration = copy.deepcopy(self.migration)
        with self.assertRaises(wire.RoutineError):
            self.run_preflight([(200, response)])
        self.journal.save.assert_not_called()

    def test_unknown_status_and_transport_failure_do_not_confirm_absence(self):
        for result in ([(None, None)], [(503, {"code": "unavailable"})]):
            with self.subTest(result=result):
                self.transport.request.reset_mock()
                outcome = self.run_preflight(result)
                self.assertEqual(outcome, {"status": "unknown", "compatibility": "unverified"})
                self.assertEqual(self.transport.request.call_count, 1)
                self.journal.save.assert_not_called()

    def test_wrong_actor_missing_slot_and_existing_t_are_rejected_before_get(self):
        self.handoff._current_thread_id.return_value = TARGET
        with self.assertRaises(wire.RoutineError):
            self.run_preflight([])
        self.handoff._current_thread_id.return_value = SOURCE
        with self.assertRaises(wire.RoutineError):
            flow.read_rotation_preflight(self.client, self.source, object(), self.migration)
        self.journal.load.return_value = b"existing-T"
        with patch.object(g8.SourceSlot, "read", return_value=self.token.encode("ascii")), \
             patch.object(flow, "DeviceJournal", return_value=self.journal), \
             patch.object(wire, "DeviceGrantTransport", return_value=self.transport):
            with self.assertRaises(wire.RoutineError):
                flow.read_rotation_preflight(self.client, self.source, self.slot, self.migration)
        self.transport.request.assert_not_called()

    def test_incomplete_assignment_evidence_is_rejected_before_get(self):
        self.migration["assignment_evidence"]["current"].pop("bindings_digest")
        self.slot._migration = copy.deepcopy(self.migration)
        with self.assertRaises(wire.RoutineError):
            self.run_preflight([])
        self.transport.request.assert_not_called()

    def test_previous_rotation_mismatch_is_rejected_before_get(self):
        self.migration["issuer"]["operation_id"] = "66666666-6666-4666-8666-666666666666"
        self.slot._migration = copy.deepcopy(self.migration)
        with self.assertRaises(wire.RoutineError):
            self.slot._check_assignment()
        self.transport.request.assert_not_called()
        self.journal.save.assert_not_called()
        self.handoff._atomic_json.assert_not_called()

    def test_identity_projection_rejects_non_identity_slot_fields(self):
        self.migration["issuer"]["slot_label"] = "g8-source"
        self.slot._migration = copy.deepcopy(self.migration)
        with self.assertRaises(wire.RoutineError):
            self.run_preflight([])
        self.transport.request.assert_not_called()

    def test_receipt_change_during_read_rejects_without_write(self):
        calls = []
        def mutate(context):
            calls.append(None)
            if len(calls) == 2:
                context.receipt["device_grant_rotation"] = {"operation_id": OPERATION}
        self.client._revalidate.side_effect = mutate
        with self.assertRaises(wire.RoutineError):
            self.run_preflight([(404, {"code": "rotation_absent"})])
        self.journal.save.assert_not_called()
        self.handoff._atomic_json.assert_not_called()

    def test_source_assignment_change_during_me_read_is_rejected(self):
        current = self.me_response()
        def mutate(route, *args, **kwargs):
            if route == "rotation":
                return 404, {"code": "rotation_absent"}
            self.source["direction_id"] = "changed-direction"
            return 200, current
        with self.assertRaises(wire.RoutineError):
            self.run_preflight(mutate)
        self.journal.save.assert_not_called()
        self.handoff._atomic_json.assert_not_called()


class G9LocalReadyTests(ExactPairTestCase):
    def bound_target(self, source):
        base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.dict(os.environ, CODEX_HOME=str(base / "codex"), CODEX_THREAD_ID=TARGET))
        projects.begin_pair(base, source["native_project_id"], SOURCE, TARGET, source["device_id"])
        receipt = dict(source_thread_id=SOURCE, successor_thread_id=TARGET,
                       project_id=source["native_project_id"], operation_id=OPERATION,
                       canonical_direction=source["direction_id"], creation_attempt=1,
                       successor_title="G9 target", project_connection="connected")
        raw = projects.checkpoint_bytes(receipt)
        receipt["handoff_sha256"] = hashlib.sha256(raw).hexdigest()
        core.creation.remember_creation(receipt)
        with patch.dict(os.environ, CODEX_THREAD_ID=SOURCE):
            projects.save_receipt(SOURCE, receipt, content=raw)
        root = projects.attest_journal(SOURCE, OPERATION)
        context = core.LocalContext(root, "successor", TARGET, receipt, 123)
        return context, hashlib.sha256(core.routine_store.receipt_bytes(context)).hexdigest()

    def test_confirm_lost_response_pending_does_not_repeat_and_confirmed_reads_back(self):
        rotation = object.__new__(flow.Rotation)
        rotation.sender = False
        rotation.document = dict(operation_id=OPERATION, source_thread_id=SOURCE,
                                 successor_thread_id=TARGET)
        records = {}
        rotation.journal = SimpleNamespace(load=Mock(side_effect=records.get),
                                           save=Mock(side_effect=records.__setitem__))
        rotation._validate = Mock()
        rotation._load = Mock()
        rotation._check_response = Mock(side_effect=lambda response, **kwargs: response)
        rotation._remember = Mock()
        rotation._confirmation = Mock(return_value=b"confirmation")
        pending, confirmed = {"status": "pending"}, {"status": "confirmed"}
        rotation._request = Mock(side_effect=[(200, pending), (None, None), (200, pending),
                                              (200, pending), (200, confirmed)])
        with self.assertRaises(wire.RoutineError):
            rotation.confirm_once()
        with self.assertRaises(wire.RoutineError):
            rotation.confirm_once()
        self.assertEqual(rotation.confirm_once(), confirmed)
        self.assertEqual([call.args[0] for call in rotation._request.call_args_list],
                         ["rotation", "rotate-confirm", "rotation", "rotation", "rotation"])
        self.assertEqual(records["rotate-confirm"], b"confirmation")
        self.assertEqual(rotation._remember.call_args.args[0], confirmed)

    def test_confirmed_get_is_not_published_by_status_read(self):
        operation = object.__new__(flow.Rotation)
        operation.sender = False
        operation.document = dict(operation_id=OPERATION, source_thread_id=SOURCE,
                                  successor_thread_id=TARGET)
        operation._validate = Mock()
        operation._request = Mock(return_value=(200, {"status": "confirmed"}))
        operation._check_response = Mock(return_value={"status": "confirmed"})
        operation._remember = Mock()
        self.assertEqual(operation._get(), {"status": "confirmed"})
        operation._remember.assert_not_called()

    def test_confirmed_post_and_get_must_match_before_record(self):
        for get_result, should_publish in (({"status": "confirmed"}, True),
                                           ({"status": "confirmed", "event_id": "other"}, False)):
            with self.subTest(get_result=get_result):
                operation = object.__new__(flow.Rotation)
                operation.sender = False
                operation.document = dict(operation_id=OPERATION, source_thread_id=SOURCE,
                                          successor_thread_id=TARGET)
                operation._g9_evidence = {"exact": True}
                operation.journal = SimpleNamespace(load=Mock(return_value=None), save=Mock())
                operation._validate = Mock()
                operation._request = Mock(side_effect=[(200, {"status": "confirmed"}),
                                                       (200, {"status": "confirmed"})])
                operation._check_response = Mock(side_effect=[{"status": "confirmed"}, get_result])
                operation._remember = Mock()
                if should_publish:
                    self.assertEqual(operation._post("rotate-confirm", b"confirmation", 200,
                                                     "confirmed"), get_result)
                    operation._remember.assert_called_once_with(get_result)
                else:
                    with self.assertRaises(wire.RoutineError):
                        operation._post("rotate-confirm", b"confirmation", 200, "confirmed")
                    operation._remember.assert_not_called()

    def test_confirm_other_rotation_and_registration_keep_existing_behavior(self):
        for cls in (flow.Rotation, flow.Registration):
            with self.subTest(operation=cls.__name__):
                operation = object.__new__(cls)
                operation.sender = False
                operation.document = dict(operation_id="other", source_thread_id=SOURCE,
                                          successor_thread_id=TARGET)
                operation.journal = SimpleNamespace(load=Mock(return_value=b"previous attempt"))
                operation._validate = Mock()
                operation._load = Mock()
                operation._get = Mock(return_value={"status": "pending"})
                operation._confirmation = Mock(return_value=b"confirmation")
                operation._post = Mock(return_value={"status": "confirmed"})
                self.assertEqual(operation.confirm_once(), {"status": "confirmed"})
                operation._post.assert_called_once()
                operation.journal.load.assert_not_called()

    def test_source_rotation_collects_target_from_local_verifier(self):
        source = assignment()
        migration = migration_for(source)
        migration.update(source=copy.deepcopy(source), operation_id=OPERATION,
                         successor_thread_id=TARGET, creation_attempt=1, stage_digest=None)
        receipt = dict(source_thread_id=SOURCE, successor_thread_id=TARGET,
                       project_id=source["native_project_id"], operation_id=OPERATION,
                       canonical_direction=source["direction_id"], creation_attempt=1,
                       handoff_sha256="a" * 64)
        context = core.LocalContext(Path("C:/local/Handoffs/source"), "source", SOURCE, receipt, 123)
        client = SimpleNamespace(ProtectedStorage=core.ProtectedStorage,
                                 created_context=Mock(return_value=context), _revalidate=Mock(),
                                 handoff=SimpleNamespace(_current_thread_id=Mock(return_value=SOURCE)),
                                 creation=SimpleNamespace(known_binding_digest=Mock(return_value=True)))
        slot = object.__new__(g8.SourceSlot)
        slot._core = client
        slot._identity = SimpleNamespace(thread_id=SOURCE, profile="issuer")
        slot._current = copy.deepcopy(source)
        slot._migration = copy.deepcopy(migration)
        slot.matches = Mock(return_value=True)
        slot._check_assignment = Mock()
        slot.read = Mock(return_value=b"A" * 32)
        evidence = dict(migration=migration, plan_bytes=b"plan", plan_sha="b" * 64,
                        ready_sha="c" * 64)
        target_hash = hashlib.sha256(b"B" * 32).hexdigest()
        with patch.object(g9, "read_prepared_hash", return_value=target_hash) as read_hash, \
             patch.object(flow, "DeviceJournal"), patch.object(wire, "DeviceGrantTransport"):
            rotation = flow.Rotation(client, source, None, None, role="source", g9=evidence, g8=slot)
            self.assertEqual(rotation.document["bindings"], [dict(
                source_token_id=source["bindings"][0]["token_id"], new_token_hash=target_hash)])
            rotation._validate()
            self.assertEqual(read_hash.call_count, 2)
            with self.assertRaises(wire.RoutineError):
                flow.Rotation(client, source, rotation.document["bindings"], None,
                              role="source", g9=evidence, g8=slot)
            rotation.journal.load.side_effect = lambda name: b"previous attempt" if name == "rotate-stage" else None
            with patch.object(rotation, "_load"), patch.object(rotation, "_get", return_value=None), \
                 patch.object(rotation, "_post") as post:
                with self.assertRaises(wire.RoutineError):
                    rotation.stage_once()
                post.assert_not_called()

    def test_successor_rotation_requires_confirmed_exact_source_and_target(self):
        source = assignment()
        context, fingerprint = self.bound_target(source)
        client = SimpleNamespace(created_context=Mock(return_value=context), _revalidate=Mock(),
                                 handoff=core.handoff, routine_store=core.routine_store,
                                 creation=SimpleNamespace(receipt_revision=Mock(wraps=core.creation.receipt_revision)))
        token = "A" * 32
        projection = dict(source=copy.deepcopy(source), operation_id=OPERATION,
                          successor_thread_id=TARGET, creation_attempt=1, confirmed=True)
        evidence = dict(plan_bytes=b"plan", plan_sha="b" * 64, ready_sha="c" * 64,
                        source_projection=projection)
        plan = dict(creation_receipt_sha256=fingerprint, handoff_sha256=context.receipt["handoff_sha256"])
        journal = SimpleNamespace(load=Mock(return_value=None), save=Mock())
        with patch.object(flow, "DeviceJournal", return_value=journal), \
             patch.object(wire, "DeviceGrantTransport"), \
             patch.object(g9, "_validated_plan", return_value=plan), \
             patch.object(g9, "_read_prepared", return_value=token) as read_slot, \
             patch.object(g9, "_read_prepared_verifier", return_value=(
                 hashlib.sha256(token.encode()).hexdigest().encode(), plan)):
            rotation = flow.Rotation(client, source, None, None, role="successor", g9=evidence)
            self.assertEqual(rotation.keys, [token])
            client.creation.receipt_revision.assert_called()
            read_slot.assert_called()
            for change in ("missing", "grant", "binding", "target_binding", "target_key"):
                with self.subTest(change=change):
                    actual_source = copy.deepcopy(source)
                    actual_targets = None
                    actual_evidence = copy.deepcopy(evidence)
                    if change == "missing":
                        del actual_evidence["source_projection"]
                    elif change == "grant":
                        actual_source["grant_id"] = "different-grant"
                    elif change == "binding":
                        actual_source["bindings"][0]["restrictions"]["approval_ref"] = "other"
                    elif change == "target_binding":
                        actual_targets = [dict(source_token_id="other", new_token_hash="f" * 64)]
                    else:
                        actual_targets = [dict(source_token_id="issuer-a", new_token_hash="f" * 64)]
                    with self.assertRaises(wire.RoutineError):
                        flow.Rotation(client, actual_source, actual_targets, None,
                                      role="successor", g9=actual_evidence)
            journal.save.assert_not_called()

    def test_confirmed_key_is_read_back_before_recipient_record_is_saved(self):
        source = assignment()
        receipt = dict(source_thread_id=SOURCE, successor_thread_id=TARGET,
                       project_id=source["native_project_id"], operation_id=OPERATION,
                       canonical_direction=source["direction_id"], creation_attempt=1,
                       handoff_sha256="a" * 64)
        context = core.LocalContext(Path("C:/local/Handoffs/source"), "successor", TARGET,
                                    receipt, 123)
        events = []

        def before_write(_):
            from contextlib import contextmanager
            @contextmanager
            def locked():
                events.append("lock")
                yield
                events.append("unlock")
            return locked()

        client = SimpleNamespace(handoff=SimpleNamespace(_current_thread_id=Mock(return_value=TARGET)),
                                 _before_write=before_write,
                                 routine_store=SimpleNamespace(
                                     grant_record_path=lambda _, event: Path(event),
                                     exists=Mock(return_value=False)),
                                 _document_hash=core._document_hash, _write_record=Mock())
        rotation = object.__new__(flow.Rotation)
        rotation.sender = False
        rotation.context = context
        rotation.document = dict(operation_id=OPERATION, source_thread_id=SOURCE,
                                 successor_thread_id=TARGET, handoff_sha256=receipt["handoff_sha256"], bindings=[])
        rotation.source = source
        rotation.owner = dict(source, thread_id=TARGET)
        rotation.raw = b"stage"
        rotation.keys = ["A" * 32]
        rotation.core = client
        rotation._g9_evidence = {"exact": True}
        rotation._validate = Mock(side_effect=lambda: events.append("validate"))
        rotation._current = Mock(side_effect=lambda _: events.append("me"))
        records = {}
        def save_record(name, value):
            records[name] = value
            events.append(name)
        rotation.journal = SimpleNamespace(load=Mock(side_effect=lambda name: records.get(name)),
                                           save=Mock(side_effect=save_record))
        client._read_record = Mock(return_value=dict(
            device_id=source["device_id"], native_project_id=receipt["project_id"],
            operation_id=OPERATION, source_sha256=core._document_hash(source),
            source_thread_id=SOURCE, stage_digest=wire.request_digest(rotation.raw),
            stage_handoff_sha256=receipt["handoff_sha256"],
            stage_sha256=hashlib.sha256(rotation.raw).hexdigest(), successor_thread_id=TARGET))
        result = rotation_response(source, receipt, "confirmed", "e" * 64)
        result["bindings"] = [dict(source["bindings"][0], source_token_id="issuer-a",
                                   token_id="next-issuer")]
        slot = object()

        def store(*args):
            events.append("store")

        def readback(*args, **kwargs):
            events.append("readback")
            return rotation.keys

        with patch.object(flow, "_target_slots", return_value=[slot]), \
             patch.object(flow, "save_device_key_once", side_effect=store), \
             patch.object(flow, "_read_keys", side_effect=readback), \
             patch.object(wire, "check_rotation", return_value=result), \
             patch.object(wire, "check_new_keys"):
            flow.Rotation._remember(rotation, result)

        self.assertEqual(events, ["me", "validate", "lock", "store", "readback", "unlock", "T", "source", "confirmed",
                                  "lock", "unlock"])
        self.assertEqual(records["T"], rotation.raw)
        self.assertEqual(records["source"], wire._encode(source))
        expected_assignment = dict(flow._target(source, context), grant_id=source["grant_id"],
                                   bindings=[dict(source["bindings"][0], token_id="next-issuer")])
        rotation._current.assert_called_once_with(expected_assignment)

    def test_g9_write_or_lock_conflict_does_not_publish_confirmed(self):
        source = assignment()
        receipt = dict(source_thread_id=SOURCE, successor_thread_id=TARGET,
                       project_id=source["native_project_id"], operation_id=OPERATION,
                       canonical_direction=source["direction_id"], creation_attempt=1,
                       handoff_sha256="a" * 64)
        context = core.LocalContext(Path("C:/local/Handoffs/source"), "successor", TARGET,
                                    receipt, 123)
        for failure in ("concurrent write lock", "different protected key", "readback mismatch"):
            with self.subTest(failure=failure):
                client = SimpleNamespace(handoff=SimpleNamespace(_current_thread_id=Mock(return_value=TARGET)))
                if failure == "concurrent write lock":
                    client._before_write = Mock(side_effect=wire.RoutineError("locked"))
                else:
                    from contextlib import nullcontext
                    client._before_write = Mock(return_value=nullcontext())
                rotation = object.__new__(flow.Rotation)
                rotation.sender = False
                rotation.context = context
                rotation.document = dict(operation_id=OPERATION, source_thread_id=SOURCE,
                                         successor_thread_id=TARGET, bindings=[])
                rotation.source = source
                rotation.owner = dict(source, thread_id=TARGET)
                rotation.raw = b"stage"
                rotation.keys = ["A" * 32]
                rotation.core = client
                rotation._g9_evidence = {"exact": True}
                rotation._validate = Mock()
                rotation._current = Mock()
                rotation.journal = SimpleNamespace(load=Mock(return_value=None), save=Mock())
                result = rotation_response(source, receipt, "confirmed", "e" * 64)
                result["bindings"] = [dict(source["bindings"][0], source_token_id="issuer-a",
                                           token_id="next-issuer")]
                with patch.object(flow, "_target_slots", return_value=[object()]), \
                     patch.object(flow, "save_device_key_once",
                                  side_effect=wire.RoutineError(failure) if failure == "different protected key" else None) as store, \
                     patch.object(flow, "_read_keys", return_value=["B" * 32]) as readback, \
                     patch.object(wire, "check_rotation", return_value=result), \
                     patch.object(wire, "check_new_keys"):
                    with self.assertRaises(wire.RoutineError):
                        flow.Rotation._remember(rotation, result)
                if failure == "readback mismatch":
                    store.assert_called_once()
                    readback.assert_called_once()
                else:
                    readback.assert_not_called()
                rotation.journal.save.assert_not_called()

    def test_exact_plan_ready_and_protected_target_are_read_locally(self):
        source = assignment()
        local_dir = tempfile.TemporaryDirectory()
        self.addCleanup(local_dir.cleanup)
        local = local_dir.name
        handoff_kind, = [key for key, parts in artifacts._PRIVATE_ARTIFACT_ROOTS.items()
                         if parts and parts[-1].casefold() == "handoffs"]
        handoff_root = Path(local).joinpath(*artifacts._PRIVATE_ARTIFACT_ROOTS[handoff_kind])
        root = handoff_root.parent
        context, fingerprint = self.bound_target(source)
        receipt = context.receipt
        prepared_root = handoff_root / SOURCE
        prepared_root.mkdir(parents=True)
        plan = dict(source_thread_id=SOURCE, successor_thread_id=TARGET,
                    project_id=source["native_project_id"], operation_id=OPERATION,
                    handoff_sha256=receipt["handoff_sha256"], creation_receipt_sha256=fingerprint,
                    install_manifest_sha256="c" * 64, canonical_direction=source["direction_id"],
                    scope="issuer.rotate", host_id="local", computer_name="HOST", cwd=r"C:\CUX",
                    created_epoch=123, device_id=source["device_id"],
                    device_id_sha256=hashlib.sha256(source["device_id"].encode()).hexdigest(),
                    receipt_name="ISSUER-V8-TARGET-VERIFIER-READY-20261227.json",
                    credential_version=8, successor_title=receipt["successor_title"])
        plan_bytes = json.dumps(plan).encode("utf-8")
        plan_sha = hashlib.sha256(plan_bytes).hexdigest()
        ready_name = plan["receipt_name"]
        verifier_path = prepared_root / (ready_name[:-5] + ".dpapi")
        verifier_blob, recipient_blob, token = b"verifier", b"recipient", b"A" * 32
        ready = dict(state="verifier_ready", source_thread_id=SOURCE, successor_thread_id=TARGET,
                     project_id=source["native_project_id"], device_id=source["device_id"],
                     host_id="local", computer_name="HOST", cwd=plan["cwd"], operation_id=OPERATION,
                     canonical_direction=source["direction_id"], scope="issuer.rotate", created_epoch=123,
                     handoff_sha256=receipt["handoff_sha256"],
                     native_creation_receipt_sha256=plan["creation_receipt_sha256"],
                     install_manifest_sha256=plan["install_manifest_sha256"],
                     verifier_dpapi_path=str(verifier_path), verifier_protection="windows_dpapi_current_user",
                     verifier_dpapi_sha256=hashlib.sha256(verifier_blob).hexdigest(),
                     observed_utc="2026-12-27T00:00:00Z")
        ready_bytes = json.dumps(ready).encode("utf-8")
        ready_sha = hashlib.sha256(ready_bytes).hexdigest()
        (prepared_root / ready_name).write_bytes(ready_bytes)
        parent = root / "IssuerRecipient"
        reservation = hashlib.sha256((json.dumps([SOURCE, ready_name], separators=(",", ":")) + "\n").encode()).hexdigest()
        recipient_path = parent / OPERATION / "recipient.dpapi"
        files = {
            parent / (reservation + ".reservation.json"): json.dumps(
                {"operation_id": OPERATION, "plan_sha256": plan_sha}).encode("utf-8"),
            prepared_root / ready_name: ready_bytes,
            verifier_path: verifier_blob,
            recipient_path: recipient_blob,
        }
        client = SimpleNamespace(windows_dpapi=SimpleNamespace(local_appdata=lambda **_: local),
                                 RoutineError=wire.RoutineError,
                                 created_context=Mock(return_value=context), _revalidate=Mock(),
                                 _guard_path=core._guard_path,
                                 handoff=core.handoff, routine_store=core.routine_store, _uuid=core._uuid,
                                 _native_epoch=Mock(return_value=123), creation=core.creation)
        reads = []

        def read(_, path):
            reads.append(path)
            return files[path]

        def unprotect(_, data, entropy=b""):
            if data == recipient_blob:
                self.assertEqual(entropy, g9.custody_entropy(plan_sha, plan))
                return token
            self.assertEqual((data, entropy), (verifier_blob, b""))
            return hashlib.sha256(token).hexdigest().encode("ascii")

        with patch.object(g9, "os", SimpleNamespace(name="nt", path=os.path)), \
             patch.object(g9.socket, "gethostname", return_value="HOST"), \
             patch.object(g9, "_read", side_effect=read), \
             patch.object(g9, "_unprotect", side_effect=unprotect), \
             patch.object(flow, "DeviceJournal"), patch.object(wire, "DeviceGrantTransport"):
            validated = g9._validated_plan(plan_bytes, plan_sha, ready_sha)
            self.assertEqual(g9._read_prepared(client, context, validated, plan_sha, ready_sha,
                                               expected_device_id=source["device_id"]), token.decode("ascii"))
            with self.assertRaises(wire.RoutineError):
                g9._read_prepared(client, context, validated, plan_sha, "0" * 64,
                                  expected_device_id=source["device_id"])
            reads.clear()
            source_context = core.LocalContext(context.root, "source", SOURCE, receipt, 456)
            os.environ["CODEX_THREAD_ID"] = SOURCE
            source_hash = g9.read_prepared_hash(
                client, source_context, source, plan_bytes, plan_sha, ready_sha)
            self.assertEqual(source_hash, hashlib.sha256(token).hexdigest())
            self.assertNotIn(recipient_path, reads)
            projection = dict(source=copy.deepcopy(source), operation_id=OPERATION,
                              successor_thread_id=TARGET, creation_attempt=1, confirmed=True)
            evidence = dict(plan_bytes=plan_bytes, plan_sha=plan_sha, ready_sha=ready_sha,
                            source_projection=projection)
            os.environ["CODEX_THREAD_ID"] = TARGET
            rotation = flow.Rotation(client, source, None, None, role="successor", g9=evidence)
            self.assertEqual(rotation.keys, [token.decode("ascii")])
            self.assertEqual(rotation.document["bindings"], [dict(
                source_token_id=source["bindings"][0]["token_id"],
                new_token_hash=hashlib.sha256(token).hexdigest())])
            with self.assertRaises(wire.RoutineError):
                flow.Rotation(client, source, rotation.document["bindings"], None,
                              role="successor", g9=evidence)
            evidence["ready_sha"] = "0" * 64
            with self.assertRaises(wire.RoutineError):
                flow.Rotation(client, source, None, None, role="successor", g9=evidence)
        self.assertIn(prepared_root / ready_name, reads)
        self.assertIn(verifier_path, reads)
        self.assertIn(recipient_path, reads)


if __name__ == "__main__":
    unittest.main()
