"""Interruption and refresh matrix for one CUX operation."""
import copy
import json
import os
import secrets
import sys
import time
import unittest
import uuid
from contextlib import ExitStack
from dataclasses import replace
from unittest.mock import Mock, patch

import test_cux_handoff as handoff_tests
import test_cux_routine_client as routine_tests
import test_cux_routine_client_device_grants as projects
import test_cux_routine_client_storage as storage_tests
import cux_routine_client as routine
import cux_routine_client_device_grants_origin as origin
import cux_creation_recovery as recovery

SOURCE = handoff_tests.SOURCE
SUCCESSOR = handoff_tests.SUCCESSOR
PROJECT = "55555555-5555-4555-8555-555555555555"
DIRECTION = "main -> project"


class ResumeTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.stack = stack
        fixture = handoff_tests.HandoffTests()
        stack.enter_context(patch.object(handoff_tests, "PROJECT", PROJECT))
        fixture.setUp()
        stack.callback(fixture.doCleanups)
        stack.callback(fixture.tearDown)
        base = fixture.base.resolve()
        stack.enter_context(patch.dict(os.environ, CODEX_THREAD_ID=SOURCE,
                                       CODEX_HOME=str(base / "codex"), XDG_DATA_HOME=str(base / "xdg"),
                                       XDG_STATE_HOME=str(base / "state")))
        projects.machine_root(stack, base)
        ctx = projects.begin_pair(base, PROJECT, SOURCE, SUCCESSOR)
        storage_tests.attest_primary(routine, SOURCE)
        projects.machine.confirm_transition()
        stack.enter_context(patch.dict(handoff_tests.NATIVE_IDENTITY, project_id=PROJECT, cwd=str(ctx.project_root)))
        self.root = ctx.project_root / ".cux" / projects.store._unit(SOURCE)
        self.path = self.root / projects.store.RECEIPT
        stack.enter_context(patch.object(routine, "_native_epoch", return_value=123))
        self.config = dict(project_connection="connected", canonical_direction=DIRECTION,
                           project_readback_confirmed=True, project_readback_ref="source-readback")

    def call(self, request):
        actor = SUCCESSOR if request["action"] in {"accept_ownership", "bootstrap_status"} else SOURCE
        with patch.dict(os.environ, CODEX_THREAD_ID=actor):
            return routine.handoff.handle(request)

    def prepare(self):
        return self.call(handoff_tests.prepare_request(**self.config))["receipt"]

    def refresh(self, status):
        request = handoff_tests.prepare_request(action="refresh_checkpoint", status=status, **self.config)
        return self.call(request)["receipt"]

    def create(self, attempt, *, direct_second=False, new_journal=True):
        begin = handoff_tests.drained_transition("mark_pending_creation",
            successor_access_preflight=handoff_tests.successor_access_preflight(self.config["canonical_direction"]))
        pending = self.call(begin)["receipt"]
        fields = dict(successor_thread_id=SUCCESSOR, successor_id_kind="thread_id",
                      project_id=PROJECT, tool_ref="created-readback")
        if attempt == 2:
            self.unknown(pending)
            with patch.object(routine.handoff, "_scan_local_creation_evidence",
                              return_value=handoff_tests.local_evidence()):
                result = self.call(handoff_tests.transition("reconcile_creation", native_list=handoff_tests.native_list([])))
            self.assertEqual(result["status"], "creation_unknown")
            retry = result["receipt"]
            proof = retry["creation_reconciliations"][-1]
            self.assertEqual(proof["result"], "no_successor_found")
            proof["record_no_creation_ref"] = proof["reconciliation_id"]
            retry["creation_attempts"][-1]["result"] = "no_successor_found"
            retry.update(state="prepared", superseded_operation_ids=[retry["operation_id"]])
            retry.pop("prepared_at_epoch_ms", None)
            projects.save_receipt(SOURCE, retry)
            self.assertTrue(routine.handoff._release_create_lock(SOURCE, retry["operation_id"], None))
            with patch.object(routine.handoff, "_scan_local_creation_evidence",
                              return_value=handoff_tests.local_evidence()):
                pending = self.call(begin)["receipt"]
            op = pending["operation_id"]
            started = pending["creation_attempts"][-1]["started_at_epoch_ms"]
            candidate = handoff_tests.native_thread(
                SUCCESSOR, started + 1_000, title=pending["successor_title"], project_id=PROJECT)
            self.native = handoff_tests.native_list([candidate])
            self.local = handoff_tests.local_evidence([(SUCCESSOR, op)])
            if direct_second:
                fields.update(operation_id=op)
            else:
                self.unknown(pending)
                with patch.object(routine.handoff, "_scan_local_creation_evidence", return_value=self.local):
                    result = self.call(handoff_tests.transition("reconcile_creation", native_list=self.native))
                self.assertEqual(result["status"], "record_created_ready", result.get("reason"))
                self.assertEqual(result["successor_thread_id"], SUCCESSOR)
                self.assertIn("reconciliation_ref", result)
                fields.update(operation_id=op, reconciliation_ref=result["reconciliation_ref"],
                              tool_ref=self.native["tool_ref"])
        created = self.call(handoff_tests.transition("record_created", **fields))["receipt"]
        if new_journal:
            projects.attest_journal(SOURCE, created["operation_id"])
        return created

    def unknown(self, receipt):
        result = self.call(handoff_tests.transition("mark_creation_unknown", operation_id=receipt["operation_id"]))
        unknown = result["receipt"]
        unknown["creation_attempts"][-1]["unknown_at_epoch_ms"] = time.time_ns() // 1_000_000 - 20_000
        projects.save_receipt(SOURCE, unknown)

    def context(self, role):
        os.environ["CODEX_THREAD_ID"] = SOURCE if role == "source" else SUCCESSOR
        return routine.created_context(SOURCE, PROJECT, self.config["canonical_direction"], role)

    def release(self):
        receipt = json.loads(projects.store.read_pair(SOURCE)[projects.store.RECEIPT])
        return self.call(handoff_tests.drained_transition("release_ownership",
            checkpoint_sha256=receipt["handoff_sha256"], successor_thread_id=SUCCESSOR, project_id=PROJECT))

    def complete(self, attempt, operation):
        if attempt == 2:
            with patch.object(routine.handoff, "_scan_local_creation_evidence", return_value=self.local):
                post = self.call(handoff_tests.transition("record_post_dedup",
                    native_list=handoff_tests.fresh_native_list(self.native), archived_orphans=[]))
            self.assertEqual(post["status"], "post_dedup_recorded")
        self.call(handoff_tests.transition("mark_project_connected",
            successor_thread_id=SUCCESSOR, project_id=PROJECT, project_readback_confirmed=True,
            canonical_direction=self.config["canonical_direction"], tool_ref="successor-readback"))
        result = self.release()
        self.assertTrue(result["ownership_released"])
        receipt = json.loads(projects.store.read_pair(SOURCE)[projects.store.RECEIPT])
        accepted = self.call(handoff_tests.transition("accept_ownership", operation_id=operation,
            successor_thread_id=SUCCESSOR, project_id=PROJECT, release_id=result["release_id"],
            handoff_sha256=receipt["handoff_sha256"]))
        self.assertTrue(accepted["ownership_accepted"])

    def exercise_routine(self, attempt, pause):
        self.prepare()
        base, expected = routine_tests.local_context(self.root)
        expected.update(native_project_id=PROJECT, predecessor_thread_id=SOURCE,
                        successor_thread_id=SUCCESSOR, direction_id=DIRECTION)
        identity = routine_tests.identity_for(base, expected)
        self.stack.enter_context(patch.object(routine, "_project_check"))
        transport = Mock()
        self.stack.enter_context(patch.object(routine, "_Transport", return_value=transport))
        secret = secrets.token_urlsafe(32).encode("ascii")
        if routine.sys.platform.startswith("linux"):
            source_path = storage_tests.create_linux_source(routine, identity, secret)
        else:
            self.stack.enter_context(patch.object(routine.source_evidence, "read_legacy_windows",
                                                  return_value=secret))
            source_path = self.root / "source.dpapi"
        args = (SOURCE, PROJECT, DIRECTION, identity, source_path)
        source = routine.SourceClient(*args)
        if pause == "prepared":
            self.refresh("Before creation")
        created = self.create(attempt)
        if pause == "created":
            self.refresh("Before staging")
        ctx = self.context("successor")
        recipient = routine_tests.identity_for(ctx, expected, successor=True)
        storage_tests.attest_slot(routine, recipient, "recipient", operation=ctx.receipt["operation_id"],
                                  path=routine._recipient_path(ctx.actor, ctx.receipt["operation_id"]))
        verifier = routine.RecipientStore(ctx, recipient).prepare_verifier()
        if pause == "verifier":
            self.refresh("After preparation")
            ctx = self.context("successor")
            self.assertEqual(routine.RecipientStore(ctx, recipient).prepare_verifier(), verifier)
        ctx = self.context("source")
        expected.update({key: ctx.receipt[key] for key in ("operation_id", "creation_attempt",
                         "handoff_sha256", "successor_title")}, project_token_hash=verifier)
        if pause == "created":
            source = routine.SourceClient(*args)
            with self.assertRaises(routine.RoutineError):
                source.stage_once(dict(expected, handoff_sha256=created["handoff_sha256"]))
        pending = routine_tests.proof(expected, "pending")
        confirmed = routine_tests.proof(expected, "confirmed")
        transport._request.return_value = (200, pending)
        self.assertEqual(source.stage_once(expected), pending)
        if pause == "pending":
            self.refresh("After staging")
        source = routine.SourceClient(*args, readback_only=True)
        self.assertEqual(source.readback(), pending)
        with self.assertRaises(routine.RoutineError):
            source.stage_once(expected)
        self.context("successor")
        recipient_args = (SOURCE, PROJECT, DIRECTION, recipient, expected)
        client = routine.RecipientClient(*recipient_args)
        transport._request.side_effect = [(200, pending), (200, confirmed)]
        self.assertEqual(client.confirm_once(), confirmed)
        if pause == "confirmed":
            self.refresh("After confirmation")
            self.context("successor")
        transport._request.side_effect = None
        transport._request.return_value = (200, confirmed)
        client = routine.RecipientClient(*recipient_args)
        self.assertEqual(client.readback(), confirmed)
        transport._request.return_value = (200, pending)
        with self.assertRaises(routine.RoutineError):
            client.confirm_once()
        actions = [call.args[0] for call in transport._request.call_args_list]
        self.assertEqual(actions.count("stage"), 1)
        self.assertEqual(actions.count("confirm"), 1)
        self.complete(attempt, created["operation_id"])

    def test_routine_interruptions(self):
        for attempt in (1, 2):
            for pause in ("none", "prepared", "created", "verifier", "pending", "confirmed"):
                with self.subTest(attempt=attempt, pause=pause):
                    case = ResumeTests()
                    case.setUp()
                    try:
                        case.exercise_routine(attempt, pause)
                    finally:
                        case.doCleanups()

    def test_second_attempt_direct_success_keeps_negative_proof_and_requires_post_dedup(self):
        self.prepare()
        created = self.create(2, direct_second=True)
        self.assertTrue(created["creation_attempts"][-1]["direct_confirmed"])
        self.assertEqual(created["creation_reconciliations"][-1]["result"], "no_successor_found")
        self.assertIsNone(created["creation_attempts"][-1].get("reconciliation_ref"))
        self.assertEqual(self.context("source").receipt, created)
        with self.assertRaisesRegex(routine.handoff.HandoffError, "post-dedup"):
            self.release()
        operation = created["operation_id"]
        started = created["creation_attempts"][-1]["started_at_epoch_ms"]
        candidate = handoff_tests.native_thread(
            SUCCESSOR, started + 1_000, title=created["successor_title"], project_id=PROJECT)
        self.native = handoff_tests.native_list([candidate])
        self.local = handoff_tests.local_evidence([(SUCCESSOR, operation)])
        self.complete(2, operation)

    def exercise_named(self, attempt, pause):
        actual_create = routine.created_context
        actual_actor = routine.handoff._current_thread_id
        named = routine_tests.NamedRecipientTests()
        with patch.dict(os.environ):
            named.setUp()
        self.stack.callback(named.doCleanups)
        named.created.side_effect = actual_create
        named.actor.side_effect = actual_actor
        self.config["canonical_direction"] = named.item.direction_id
        self.prepare()
        if pause == "prepared":
            self.refresh("Before creation")
        created = self.create(attempt)
        if pause == "created":
            self.refresh("Before preparation")
        named.ctx = self.context("successor")
        named.creation = self.path
        named.item = replace(named.item, native_project_id=PROJECT, thread_id=SUCCESSOR)
        named.own = routine_tests.OrdinaryRolesTests.grant_context(named.item)
        named.native.update(thread_id=SUCCESSOR, project_id=PROJECT, title=created["successor_title"])
        named.old.update(thread_id=SOURCE, native_project_id=PROJECT)
        named.issued.update(thread_id=SUCCESSOR, queued_thread_id=SOURCE, native_project_id=PROJECT,
                            staged_attestation_id=uuid.UUID(created["operation_id"]).hex)
        named.staged.update(operation_id=created["operation_id"], source_thread_id=SOURCE,
                            successor_thread_id=SUCCESSOR, native_project_id=PROJECT,
                            successor_title=created["successor_title"],
                            handoff_sha256=named.ctx.receipt["handoff_sha256"])
        pre = named.prepare()
        if pause == "verifier":
            self.refresh("After preparation")
            self.assertEqual(pre.prepare_verifier(native=named.native), named.staged["project_token_hash"])
        if pause == "missing":
            receipt = self.refresh("After preparation")
            receipt.pop("routine_creation_checkpoint")
            receipt.pop("routine_receipt_revisions")
            projects.save_receipt(SOURCE, receipt)
            with self.assertRaises(routine.RoutineError):
                named.client()
            named.net.assert_not_called()
            return
        named.client().bind_pregrant()
        if pause == "bound":
            self.refresh("After binding")
        for field in ("creation_receipt_sha256", "handoff_sha256", "source_thread_id",
                      "successor_thread_id", "direction_id", "native_project_id"):
            with self.subTest(field=field), self.assertRaises(routine.RoutineError):
                named.client(staged=dict(named.staged, **{field: "f" * 64}))
        with self.assertRaises(routine.RoutineError):
            named.client(scopes=named.scopes[:-1])
        named.net.assert_not_called()
        named.net.side_effect = [(None, None), (200, named.own)]
        with self.assertRaises(routine.RoutineError):
            named.client().confirm_once()
        if pause == "intent":
            self.refresh("After unknown confirmation")
        with self.assertRaises(routine.RoutineError):
            named.client().confirm_once()
        self.assertTrue(named.client().readback()["current"])
        self.assertEqual([call.args[1] for call in named.net.call_args_list], ["named-confirm", "context"])
        self.complete(attempt, created["operation_id"])

    def test_named_interruptions(self):
        for attempt in (1, 2):
            for pause in ("none", "prepared", "created", "verifier", "bound", "intent", "missing"):
                with self.subTest(attempt=attempt, pause=pause):
                    case = ResumeTests()
                    case.setUp()
                    try:
                        case.exercise_named(attempt, pause)
                    finally:
                        case.doCleanups()

    def test_legacy_refresh_before_creation(self):
        for attempt in (1, 2):
            with self.subTest(attempt=attempt):
                case = ResumeTests()
                case.setUp()
                try:
                    initial = case.prepare()["handoff_sha256"]
                    prepared = case.refresh("Before creation")
                    old = case.create(attempt)
                    old.pop("routine_creation_checkpoint")
                    projects.save_receipt(SOURCE, old)
                    self.assertEqual(old["creation_attempts"][0]["operation_id"], prepared["operation_id"])
                    for role in ("source", "successor"):
                        self.assertEqual(case.context(role).receipt, old)
                    self.assertFalse(routine.creation.known_binding_digest(old, initial))
                    refreshed = case.refresh("After creation")
                    self.assertEqual(case.context("source").receipt, refreshed)
                    self.assertEqual(refreshed["operation_id"], old["operation_id"])
                    self.assertTrue(routine.creation.known_binding_digest(refreshed, prepared["handoff_sha256"]))
                    for history in ([initial, "0" * 64], [prepared["handoff_sha256"]] * 2):
                        invalid = dict(refreshed, checkpoint_revisions=history)
                        projects.save_receipt(SOURCE, invalid)
                        with self.assertRaises(routine.RoutineError):
                            case.context("source")
                    refreshed["creation_attempts"][0]["operation_id"] = str(uuid.uuid4())
                    projects.save_receipt(SOURCE, refreshed)
                    with self.assertRaises(routine.RoutineError):
                        case.context("source")
                finally:
                    case.doCleanups()

    @unittest.skipUnless(sys.platform == "linux", "native Linux legacy root")
    def test_attested_journal_migrates_separately_and_never_revives_old_intent(self):
        import cux_linux_fs as fs
        self.prepare()
        operation = self.create(1, new_journal=False)["operation_id"]
        ctx = self.context("source")
        pair = projects.store.read_pair(SOURCE)
        name = f"routine-{operation}-source.json"
        folder = fs.root("handoffs", create=True) / SOURCE
        folder.mkdir(mode=0o700)
        old = folder / name
        _, expected = routine_tests.local_context(self.root)
        expected.update(operation_id=operation, predecessor_thread_id=SOURCE, successor_thread_id=SUCCESSOR,
                        native_project_id=PROJECT, successor_title=ctx.receipt["successor_title"],
                        handoff_sha256=ctx.receipt["handoff_sha256"], direction_id=DIRECTION)
        intent = dict(role="source", actor=SOURCE, binding=expected)
        with os.fdopen(fs.create_file(old), "wb") as stream:
            stream.write(json.dumps(intent).encode())
        with self.assertRaises(routine.RoutineError):
            routine.Journal(ctx).status()
        projects.attest_journal(SOURCE, operation, legacy={name: old})
        self.assertEqual(routine.Journal(ctx).status()["binding"], expected)
        routine.Journal(ctx).record_readback(200, routine_tests.proof(expected, "pending"))
        self.assertEqual(projects.store.read_pair(SOURCE), pair)
        self.assertEqual((ctx.root / name).read_bytes(), old.read_bytes())
        self.assertEqual(list(folder.iterdir()), [old])
        (ctx.root / name).unlink()
        with self.assertRaises(routine.RoutineError):
            routine.Journal(ctx).status()

    def test_legacy_first_origin_and_invalid_history(self):
        self.prepare()
        self.create(1)
        original = self.refresh("After creation")
        old = copy.deepcopy(original)
        old.pop("routine_creation_checkpoint")
        old.pop("routine_receipt_revisions")
        projects.save_receipt(SOURCE, old)
        self.assertEqual(self.context("source").receipt, old)
        for invalid in (None, {}, [False], ["A" * 64], ["0" * 64], ["a" * 64] * 41):
            with self.subTest(history=invalid):
                projects.save_receipt(SOURCE, dict(old, checkpoint_revisions=invalid))
                with self.assertRaises(routine.RoutineError):
                    self.context("source")
        projects.save_receipt(SOURCE, original)
        with self.assertRaises(routine.RoutineError):
            routine.created_context(SOURCE, PROJECT, DIRECTION, "successor")
        for field in ("project_id", "canonical_direction", "successor_title", "successor_thread_id",
                      "source_thread_id", "operation_id"):
            projects.save_receipt(SOURCE, dict(original, **{field: handoff_tests.OTHER}))
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.context("source")
        projects.save_receipt(SOURCE, original)
        (self.root / "HANDOFF.md").write_bytes(b"changed")
        with self.assertRaises(routine.handoff.HandoffError):
            self.context("source")

    def test_legacy_origin_uses_first_repeated_digest_and_rejects_invalid_cases(self):
        first, middle = "a" * 64, "b" * 64
        operation = str(uuid.uuid5(uuid.UUID(SOURCE), first))
        receipt = dict(source_thread_id=SOURCE, operation_id=operation,
                       creation_attempts=[{"operation_id": operation}],
                       checkpoint_revisions=[first, middle], handoff_sha256=first)
        history = routine.creation._history(receipt)
        self.assertEqual(history, [first, middle, first])
        self.assertEqual(origin._origin(receipt, history), 0)
        self.assertEqual(origin.operation_origin(receipt), 0)

        missing = copy.deepcopy(receipt)
        missing_operation = str(uuid.uuid5(uuid.UUID(SOURCE), "c" * 64))
        missing["operation_id"] = missing_operation
        missing["creation_attempts"][0]["operation_id"] = missing_operation
        with self.assertRaises(ValueError):
            origin._origin(missing, routine.creation._history(missing))
        with self.assertRaises(ValueError):
            origin.operation_origin(missing)

        invalid_creation_marker = dict(receipt, routine_creation_checkpoint=None)
        with self.assertRaises(ValueError):
            origin._origin(invalid_creation_marker, history)
        invalid_operation_marker = dict(receipt, routine_operation_checkpoint=None)
        with self.assertRaises(ValueError):
            origin.operation_origin(invalid_operation_marker)

        original_uuid5 = uuid.uuid5

        def colliding_uuid5(namespace, digest):
            if digest in (first, middle):
                return uuid.UUID(operation)
            return original_uuid5(namespace, digest)
        distinct_digests = dict(receipt, checkpoint_revisions=[first], handoff_sha256=middle)
        with patch.object(origin.uuid, "uuid5", side_effect=colliding_uuid5):
            with self.assertRaises(ValueError):
                origin._origin(distinct_digests, routine.creation._history(distinct_digests))
            with self.assertRaises(ValueError):
                origin.operation_origin(distinct_digests)

    def test_legacy_prepared_source_accepts_missing_creation_attempts_only(self):
        receipt = self.prepare()
        receipt.pop("creation_attempts")
        projects.save_receipt(SOURCE, receipt)
        expected = {"operation_id": receipt["operation_id"],
                    "handoff_sha256": receipt["handoff_sha256"]}
        self.assertEqual(routine.prepared_source(SOURCE, PROJECT, DIRECTION), expected)

        invalid_receipts = []
        for attempts in (None, [{"operation_id": receipt["operation_id"]}]):
            invalid = copy.deepcopy(receipt)
            invalid["creation_attempts"] = attempts
            invalid_receipts.append(invalid)
        for field, value in (("creation_attempt", False), ("creation_attempt", None),
                             ("creation_attempt", 1), ("state", "created")):
            invalid = copy.deepcopy(receipt)
            invalid[field] = value
            invalid_receipts.append(invalid)
        for invalid in invalid_receipts:
            with self.subTest(creation_attempts=invalid.get("creation_attempts"),
                              creation_attempt=invalid.get("creation_attempt"), state=invalid.get("state")):
                projects.save_receipt(SOURCE, invalid)
                with self.assertRaises(routine.RoutineError):
                    routine.prepared_source(SOURCE, PROJECT, DIRECTION)

    def test_reset_refresh_b_then_c_keeps_new_operation_origin_and_fresh_inventory(self):
        first_digest, second_digest, current_digest = "a" * 64, "b" * 64, "c" * 64
        first_operation = str(uuid.uuid5(uuid.UUID(SOURCE), first_digest))
        reconciliation_id = str(uuid.uuid4())
        receipt = dict(state="prepared", source_thread_id=SOURCE, operation_id=first_operation,
                       handoff_sha256=first_digest, checkpoint_revisions=[], prepared_at_epoch_ms=900,
                       creation_attempt=0, creation_attempts=[], superseded_operation_ids=[first_operation],
                       aborted_timeout_attempts=[dict(operation_id=first_operation,
                           started_at_epoch_ms=1_000, failed_at_epoch_ms=1_500,
                           result="creation_error", completion_kind="rpc_timeout")],
                       creation_reconciliations=[dict(operation_id=first_operation,
                           reconciliation_id=reconciliation_id, record_no_creation_ref=reconciliation_id,
                           result="no_successor_found", observed_at_epoch_ms=2_000)])

        routine.creation.remember_operation(receipt, ValueError, refresh_digest=second_digest)
        receipt["checkpoint_revisions"].append(first_digest)
        receipt["handoff_sha256"] = second_digest
        routine.creation.remember_operation(receipt, ValueError, refresh_digest=current_digest)
        receipt["checkpoint_revisions"].append(second_digest)
        receipt["handoff_sha256"] = current_digest

        native = dict(observed_at_epoch_ms=5_000, complete=True,
                      active_complete=True, archived_complete=True)
        self.assertEqual(receipt["operation_id"], str(uuid.uuid5(uuid.UUID(SOURCE), second_digest)))
        self.assertEqual(recovery.require_fresh_inventory(
            receipt, native, now_ms=10_000, freshness_ms=10_000), 900)
        with self.assertRaises(ValueError):
            recovery.require_fresh_inventory(receipt, dict(native, archived_complete=False),
                                             now_ms=10_000, freshness_ms=10_000)
        invalid = copy.deepcopy(receipt)
        invalid["routine_operation_checkpoint"]["handoff_sha256"] = current_digest
        with self.assertRaises(ValueError):
            recovery.require_fresh_inventory(invalid, native, now_ms=10_000, freshness_ms=10_000)

    def test_second_attempt_substitutions(self):
        self.prepare()
        self.refresh("Before attempt one")
        self.create(2)
        original = self.refresh("After reconciliation")
        self.context("source")
        for target, key, bad in (
                ("last", "reconciliation_ref", str(uuid.uuid4())),
                ("last", "operation_id", str(uuid.uuid4())),
                ("proof", "creation_attempt", 1),
                ("proof", "canonical_successor_thread_id", handoff_tests.OTHER),
                ("native", "candidate_thread_ids", [SUCCESSOR, handoff_tests.OTHER]),
                ("local", "candidate_thread_ids", [handoff_tests.OTHER]),
                ("local", "ambiguous_thread_ids", [SUCCESSOR]),
                ("native", "complete", False), ("local", "complete", 1),
                ("marker", "revision_count", 0), ("marker", "handoff_sha256", "a" * 64),
                ("revision", "operation_id", str(uuid.uuid4()))):
            receipt = copy.deepcopy(original)
            proof = receipt["creation_reconciliations"][-1]
            entries = dict(last=receipt["creation_attempts"][-1], proof=proof, native=proof["native"],
                           local=proof["local"], marker=receipt["routine_creation_checkpoint"],
                           revision=receipt["routine_receipt_revisions"][0])
            entries[target][key] = bad
            projects.save_receipt(SOURCE, receipt)
            with self.subTest(target=target, key=key), self.assertRaises(routine.RoutineError):
                self.context("source")
