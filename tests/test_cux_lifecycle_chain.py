"""Regression coverage for continuous local assignment succession."""
import hashlib
import json
import sys
import unittest
import uuid
from contextlib import ExitStack
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import test_cux_primary as primary_tests
import test_cux_routine_client as routine_tests
import cux_own_project as own
import cux_routine_client as core


PROFILES = ("reader", "author", "designer", "security", "coordinator")


def uid():
    return str(uuid.uuid4())


def context_for(item):
    result = routine_tests.OrdinaryRolesTests.grant_context(item)
    if item.issuer_grant_id is None:
        result.pop("issuer_grant_id")
        result["native_binding"].pop("issuer_grant_id")
    if item.previous:
        prev = item.previous
        result["scopes"] = list(core._NAMED_SCOPES[item.profile])
        result["routing"].update(thread_id=item.thread_id, ready=False, api_only=True,
                                 courier_continuity=False)
        result["access_succession"] = dict(
            operation_id=prev.id, project_id=item.project_id,
            native_project_id=item.native_project_id, direction_id=item.direction_id,
            profile=item.profile, source_thread_id=prev.predecessor_thread,
            successor_thread_id=item.thread_id, device_id=item.device_id,
            current=True, confirmed=True, courier_continuity=False)
    return result


@patch.object(core, "_ORIGIN", "https://project.example.invalid")
@unittest.skipUnless(sys.platform.startswith("linux"), "run on isolated Linux DEV")
class LifecycleChainTests(unittest.TestCase):
    def assert_working(self, item, kind, **options):
        client = own.OwnProjectClient(item, item.direction_id, kind=kind, **options)
        self.assertEqual(client.request("GET", "/api/project"), {"ok": True})

    def assert_r4_context_drift_refused(self, contexts, verifier, check):
        for field in ("scopes", "ready"):
            invalid = deepcopy(contexts[verifier])
            if field == "scopes":
                invalid["scopes"].append(invalid["scopes"][0])
            else:
                invalid["routing"]["ready"] = True
            with self.subTest(field=field), patch.dict(contexts, {verifier: invalid}):
                with self.assertRaisesRegex(core.RoutineError, "permissions or routing mismatch"):
                    check()

    def test_primary_two_routine_rotations_all_profiles(self):
        self.run_primary_two_routine_rotations("registered_direction")

    def test_approved_name_two_routine_rotations_all_profiles(self):
        self.run_primary_two_routine_rotations("approved_name")

    def test_native_two_routine_rotations_all_profiles(self):
        self.run_primary_two_routine_rotations(None)

    def run_primary_two_routine_rotations(self, mode):
        for profile in PROFILES:
            with self.subTest(profile=profile), ExitStack() as stack:
                fixture = primary_tests.PrimaryTests()
                fixture.setUp()
                stack.callback(fixture.doCleanups)
                verifier = fixture.prepare(profile, mode)
                fixture.confirm_and_reopen(verifier)
                item = fixture.item
                actor = [item.thread_id]
                contexts = {verifier: fixture.context}
                roots, active = {}, [None]
                stack.enter_context(patch.object(core.handoff, "_current_thread_id", side_effect=lambda: actor[0]))
                stack.enter_context(patch.object(core.handoff, "_test_root",
                    side_effect=lambda _, source, **kw: roots[source]))
                stack.enter_context(patch.object(core.handoff, "_safe_root", side_effect=lambda root, **kw: root))
                stack.enter_context(patch.object(core.handoff, "_read_receipt",
                    side_effect=lambda path: json.loads(path.read_text(encoding="utf-8"))))
                stack.enter_context(patch.object(core.handoff, "handle",
                    return_value=dict(ownership_released=True, successor_accepted=True)))
                stack.enter_context(patch.object(core, "created_context",
                    side_effect=lambda source, native, direction, role: replace(
                        active[0], role=role, actor=source if role == "source"
                        else active[0].receipt["successor_thread_id"])))
                stack.enter_context(patch.object(core, "prepared_source",
                    side_effect=lambda *args: {k: active[0].receipt[k]
                                               for k in ("operation_id", "handoff_sha256")}))
                expected, is_confirmed, actions = [None], [False], []
                def request(transport, action, *args, **kwargs):
                    actions.append(action)
                    if action == "context":
                        digest = hashlib.sha256(transport._secret.encode("ascii")).hexdigest()
                        return 200, contexts[digest]
                    if action == "stage":
                        is_confirmed[0] = False
                        return 200, dict(expected[0], state="pending", old_credential_revoked=False)
                    if action == "read" and not is_confirmed[0]:
                        return 200, dict(expected[0], state="pending", old_credential_revoked=False)
                    if action == "confirm" or action == "read":
                        is_confirmed[0] = True
                        return 200, dict(expected[0], state="confirmed", old_credential_revoked=True)
                    raise AssertionError(action)

                stack.enter_context(patch.object(core._Transport, "_request", request))
                stack.enter_context(patch.object(own._OwnTransport, "route",
                                                 return_value=(200, {"ok": True}, True)))
                self.assert_working(item, "primary")
                previous_source = previous_operation = previous_verifier = None
                check_r4_failures = mode == "approved_name" and profile == "reader"
                check_courier_failure = mode is None and profile == "reader"
                for generation in range(2):
                    successor = uid()
                    digest = str(generation + 1) * 64
                    operation = str(uuid.uuid5(uuid.UUID(item.thread_id), digest))
                    root = fixture.root / ("handoff-" + item.thread_id)
                    root.mkdir()
                    roots[item.thread_id] = root
                    receipt = dict(schema_version=2, state="created", creation_attempt=1,
                        operation_id=operation, handoff_sha256=digest, source_thread_id=item.thread_id,
                        successor_thread_id=successor, successor_title="Task v1." + str(generation + 2),
                        project_id=item.native_project_id, canonical_direction=item.direction_id,
                        project_connection="connected", ownership_release=None, successor_acceptance=None,
                        creation_attempts=[dict(result="created", creation_attempt=1,
                            operation_id=operation, successor_thread_id=successor)])
                    (root / "CREATION-RECEIPT.json").write_text(json.dumps(receipt), encoding="utf-8")
                    active[0] = core.LocalContext(root, "source", item.thread_id, receipt, item.created_epoch + 1)
                    options = dict(source_kind="primary") if generation == 0 else dict(
                        source_kind="routine", previous_source_id=previous_source,
                        previous_operation_id=previous_operation)
                    def source_client():
                        return core.SourceClient(item.thread_id, item.native_project_id, item.direction_id,
                                                 item, **options)
                    source = source_client()
                    if check_r4_failures and generation == 1:
                        self.assert_r4_context_drift_refused(contexts, previous_verifier, source_client)
                    actor[0] = successor
                    target = replace(item, thread_id=successor, created_epoch=active[0].created_epoch,
                        issuer_grant_id=None, token_id=None,
                        previous=core.PreviousAssignment(operation, item.thread_id, item.device_id, item.token_id)
                            if item.api_only else None)
                    successor_ctx = replace(active[0], role="successor", actor=successor)
                    marker = root / ("routine-" + operation + "-successor-r4.json")
                    if check_r4_failures and generation == 0:
                        for previous in (None, replace(target.previous, predecessor_token_id="invalid"),
                                         replace(target.previous, id=uid()),
                                         replace(target.previous, predecessor_thread=uid()),
                                         replace(target.previous, source_host="different-device")):
                            store = core.RecipientStore(successor_ctx, replace(target, previous=previous))
                            with self.assertRaisesRegex(core.RoutineError, "predecessor does not match"):
                                store.prepare_verifier()
                            self.assertFalse(marker.exists())
                            self.assertFalse(store._storage.exists())
                    fingerprint = core.RecipientStore(successor_ctx, target).prepare_verifier()
                    binding = dict(operation_id=operation, creation_attempt=1, handoff_sha256=digest,
                        project_id=target.project_id, native_project_id=target.native_project_id,
                        direction_id=target.direction_id, subject_id=target.principal_user_id,
                        device_id=target.device_id, predecessor_thread_id=item.thread_id,
                        successor_thread_id=successor, successor_title=receipt["successor_title"],
                        created_epoch=target.created_epoch, project_token_hash=fingerprint, profile=profile,
                        api_only=target.api_only, courier_continuity=target.courier_continuity)
                    expected[0] = binding
                    actor[0] = item.thread_id
                    if check_r4_failures and generation == 1:
                        before = actions.count("stage")
                        self.assert_r4_context_drift_refused(contexts, previous_verifier,
                                                             lambda: source.stage_once(binding))
                        self.assertEqual(actions.count("stage"), before)
                    self.assertEqual(source.stage_once(binding)["state"], "pending")
                    target_complete = replace(target, token_id=uuid.uuid4().hex)
                    contexts[fingerprint] = context_for(target_complete)
                    actor[0] = successor
                    before = actions.count("confirm")
                    if check_r4_failures and generation == 0:
                        for candidate, predecessor_id in (
                                (replace(target, previous=None), item.token_id),
                                (replace(target, previous=replace(target.previous, id=uid())), item.token_id),
                                (target, uuid.uuid4().hex), (target, "")):
                            rejected = core.RecipientClient(item.thread_id, item.native_project_id,
                                item.direction_id, candidate, binding, predecessor_token_id=predecessor_id)
                            error = "pre-stage marker mismatch|predecessor token id mismatch"
                            with self.assertRaisesRegex(core.RoutineError, error):
                                rejected.confirm_once()
                            self.assertEqual(actions.count("confirm"), before)
                            self.assertFalse((root / ("routine-" + operation + "-successor.json")).exists())
                    if check_courier_failure and generation == 0:
                        rejected = core.RecipientClient(item.thread_id, item.native_project_id,
                            item.direction_id, target, binding)
                        with self.assertRaisesRegex(core.RoutineError, "predecessor token id mismatch"):
                            rejected.confirm_once()
                        self.assertEqual(actions.count("confirm"), before)
                    recipient = core.RecipientClient(item.thread_id, item.native_project_id,
                                                     item.direction_id, target, binding,
                                                     predecessor_token_id=None if check_r4_failures else item.token_id)
                    confirmed = recipient.confirm_once()
                    self.assertEqual(confirmed["state"], "confirmed")
                    self.assertEqual(confirmed["identity"]["token_id"], target_complete.token_id)
                    self.assertEqual(recipient.readback()["identity"]["token_id"], target_complete.token_id)
                    for mutation in ("missing", "changed", "reused", "operation"):
                        invalid = deepcopy(contexts[fingerprint])
                        if mutation == "missing":
                            del invalid["native_binding"]["token_id"]
                        elif mutation == "changed":
                            invalid["native_binding"]["token_id"] = uuid.uuid4().hex
                        elif mutation == "reused":
                            invalid["native_binding"]["token_id"] = item.token_id
                        elif target.api_only:
                            invalid["access_succession"]["operation_id"] = uid()
                        else:
                            invalid["native_binding"]["direction_id"] = uuid.uuid4().hex
                        with self.subTest(mutation=mutation), self.assertRaises(core.RoutineError):
                            core.source_evidence.pin_recipient(successor_ctx, binding, target_complete,
                                invalid, item.token_id, core=core)
                    with self.assertRaises(core.RoutineError):
                        core.ProtectedStorage(target, "source")
                    with self.assertRaises(core.RoutineError):
                        recipient.confirm_once()
                    self.assertEqual(actions.count("confirm"), before + 1)
                    pin = root / ("routine-" + operation + "-successor-token-pin.json")
                    marker_bytes, pin_bytes = marker.read_bytes(), pin.read_bytes()
                    pin.unlink()
                    with self.assertRaises(core.RoutineError):
                        self.assert_working(target_complete, "routine", predecessor=item.thread_id, operation=operation)
                    marker.unlink()
                    with self.assertRaises(core.RoutineError):
                        recipient.readback()
                    marker.write_bytes(marker_bytes)
                    pin.write_bytes(pin_bytes)
                    client = own.OwnProjectClient(target_complete, item.direction_id, kind="routine",
                                                  predecessor=item.thread_id, operation=operation)
                    if check_r4_failures and generation == 0:
                        self.assert_r4_context_drift_refused(contexts, fingerprint,
                            lambda: client.request("GET", "/api/project"))
                    self.assertEqual(client.request("GET", "/api/project"), {"ok": True})
                    previous_source, previous_operation, previous_verifier = item.thread_id, operation, fingerprint
                    item = target_complete

    def test_named_becomes_source_all_profiles(self):
        for profile in PROFILES:
            with self.subTest(profile=profile), ExitStack() as stack:
                fixture = routine_tests.NamedRecipientTests()
                fixture.setUp()
                stack.callback(fixture.doCleanups)
                stack.enter_context(patch.object(core, "sys", SimpleNamespace(platform="win32", modules=sys.modules)))
                fixture.set_profile(profile)
                pre = fixture.prepare()
                fixture.client().bind_pregrant()
                fixture.net.side_effect = fixture.frames
                proof = fixture.client().confirm_once()
                self.assertTrue(proof["current"])
                stack.enter_context(patch.object(core.handoff, "_test_root", return_value=fixture.ctx.root))
                stack.enter_context(patch.object(core.handoff, "_safe_root", side_effect=lambda root, **kw: root))
                stack.enter_context(patch.object(core.handoff, "_read_receipt",
                    side_effect=lambda path: json.loads(path.read_text(encoding="utf-8"))))
                stack.enter_context(patch.object(core.handoff, "handle",
                    return_value=dict(ownership_released=True, successor_accepted=True)))
                stack.enter_context(patch.object(core, "prepared_source", return_value=dict(operation_id=uid())))
                fixture.net.side_effect = None
                fixture.net.return_value = (200, fixture.own)
                source = core.SourceClient(fixture.item.thread_id, fixture.item.native_project_id,
                    fixture.item.direction_id, fixture.item, source_kind="named",
                    previous_source_id=pre.source_thread_id, previous_operation_id=pre.operation_id)
                self.assertIsNotNone(source)
                stack.enter_context(patch.object(own._OwnTransport, "route",
                                                 return_value=(200, {"ok": True}, True)))
                self.assert_working(fixture.item, "named", predecessor=pre.source_thread_id,
                                    operation=pre.operation_id)

    def test_v7_reader_and_author_survive_two_rotations(self):
        fixture = routine_tests.OrdinaryRolesTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        with ExitStack() as stack:
            stack.enter_context(patch.object(core, "sys", SimpleNamespace(platform="win32", modules=sys.modules)))
            stack.enter_context(patch.object(core.handoff, "_safe_root", side_effect=lambda root, **kw: root))
            stack.enter_context(patch.object(core, "prepared_source", side_effect=lambda *args: {
                key: fixture.ctx.receipt[key] for key in ("operation_id", "handoff_sha256")}))
            roots = {fixture.ctx.actor: fixture.ctx.root}
            digests = {fixture.ctx.actor: fixture.ctx.receipt["handoff_sha256"]}
            stack.enter_context(patch.object(core.handoff, "_test_root",
                side_effect=lambda _, source, **kw: roots[source]))
            stack.enter_context(patch.object(core.handoff, "handle", side_effect=lambda request:
                dict(ownership_released=True, successor_accepted=True,
                     handoff_sha256=digests[request["source_thread_id"]])))
            stack.enter_context(patch.object(own._OwnTransport, "route",
                                             return_value=(200, {"ok": True}, True)))
            for generation in range(2):
                recipient = fixture.stage()
                fixture.net.side_effect = fixture.confirmations()
                self.assertEqual(recipient.confirm_once()["receipt_sha256"], "e" * 64)
                projects = {role: fixture.project(role) for role in fixture.roles}
                items = [replace(getattr(fixture.pair, role), thread_id=fixture.dst.actor,
                    created_epoch=fixture.dst.created_epoch, native_project_id=fixture.native,
                    token_id=fixture.members[role]["successor_token_id"], issuer_grant_id=None,
                    previous=core.PreviousAssignment(fixture.operation, fixture.ctx.actor,
                        fixture.pair.reader.device_id, fixture.members[role]["source_token_id"]))
                    for role in fixture.roles]
                pair = core.OrdinaryRoles(*items)
                fixture.actor.return_value = pair.reader.thread_id
                for role in fixture.roles:
                    item = getattr(pair, role)
                    fixture.net.side_effect = [(200, projects[role])] * 3
                    self.assert_working(item, "v7", roles=pair)
                if generation == 0:
                    old = fixture.dst
                    source = pair.reader.thread_id
                    successor = uid()
                    digest = "f" * 64
                    operation = str(uuid.uuid5(uuid.UUID(source), digest))
                    root = old.root / "next-handoff"
                    root.mkdir()
                    roots[source] = root
                    receipt = dict(old.receipt, source_thread_id=source, successor_thread_id=successor,
                        operation_id=operation, handoff_sha256=digest, successor_title="Task v1.3")
                    receipt["creation_attempts"] = [dict(result="created", creation_attempt=1,
                        operation_id=operation, successor_thread_id=successor)]
                    digests[source] = digest
                    fixture.ctx = core.LocalContext(root, "source", source, receipt, pair.reader.created_epoch + 1)
                    fixture.dst = replace(fixture.ctx, role="successor", actor=successor)
                    fixture.pair, fixture.operation = pair, operation
                    fixture.members = {role: dict(source_token_id=getattr(pair, role).token_id,
                        successor_token_id=uuid.uuid4().hex, origin=pair.origin(role),
                        scopes=list(core._ROLE_SCOPES[role])) for role in fixture.roles}
                    fixture.actor.return_value = source
                    fixture.net.side_effect = [(200, projects[r]) for r in fixture.roles]
                    next_source = core.RoleSetSource(pair, fixture.native)
                    fixture.prepare()
                    fixture.net.side_effect = ([(200, projects[r]) for r in fixture.roles] +
                        [(200, fixture.status("reader", 1)), (200, fixture.status("author"))] + fixture.reads())
                    self.assertEqual(next_source.stage_once()["state"], "pending")
                    fixture.actor.return_value = successor
                    next_recipient = core.RoleSetRecipient(pair, fixture.native)
                    fixture.net.side_effect = fixture.confirmations()
                    self.assertEqual(next_recipient.confirm_once()["receipt_sha256"], "e" * 64)
                    final_projects = {role: fixture.project(role) for role in fixture.roles}
                    final_pair = core.OrdinaryRoles(*[
                        replace(getattr(pair, role), thread_id=successor,
                            created_epoch=fixture.dst.created_epoch, token_id=fixture.members[role]["successor_token_id"],
                            previous=core.PreviousAssignment(operation, source, pair.reader.device_id,
                                                            getattr(pair, role).token_id))
                        for role in fixture.roles])
                    for role in fixture.roles:
                        fixture.net.side_effect = [(200, final_projects[role])] * 3
                        self.assert_working(getattr(final_pair, role), "v7", roles=final_pair)
                    break

if __name__ == "__main__":
    unittest.main()
