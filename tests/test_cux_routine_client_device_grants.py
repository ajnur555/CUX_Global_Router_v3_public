"""Regression cases for the 0028 wire and operation identity primitives."""
import copy
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import importlib
import inspect
import io
import json
import os
import ssl
import tempfile
from contextlib import ExitStack
from unittest.mock import Mock, patch
import sys
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_routine_client as core
import cux_routine_client_device_grants_g9 as g9
import cux_routine_client_device_grants_g8 as g8
import cux_routine_client_device_grants as grants
import cux_routine_client_device_grants_origin as origin
import cux_routine_client_device_grants_storage as grant_storage
import cux_routine_client_creation as creation
import cux_routine_evidence as routine_evidence
import cux_artifacts as artifacts
import cux_artifacts_binding as binding
import cux_artifacts_migration as migration
import cux_handoff_machine as machine
import cux_handoff_store as store
import cux_handoff_runtime as runtime


def machine_root(stack, base):
    root = base / "machine"
    root.mkdir(mode=0o700, exist_ok=True)
    stack.enter_context(patch.object(machine, "_setting", return_value=str(root)))
    stack.enter_context(patch.object(machine, "_legacy_paths", return_value=(base / "old" / "create-thread.lock",)))


def bind_actor(base, project_id, actor, source, device="device"):
    """Bind the existing isolated session input, including a returning successor."""
    project = base / "project"
    project.mkdir(exist_ok=True)
    sessions = Path(os.environ["CODEX_HOME"]) / "sessions"
    if not list(sessions.glob(f"*/*/*/rollout-*-{actor}.jsonl")):
        now = datetime.now(timezone.utc)
        directory = sessions / now.strftime("%Y/%m/%d")
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"rollout-{now.strftime('%Y-%m-%dT%H-%M-%S')}-{actor}.jsonl"
        payload = dict(id=actor, session_id=actor, timestamp=now.isoformat().replace("+00:00", "Z"),
                       cwd=str(project), runtime_workspace_roots=[str(project)])
        path.write_text(json.dumps(dict(type="session_meta", payload=payload)) + "\n", encoding="utf-8")
    with patch.dict(os.environ, CODEX_THREAD_ID=actor):
        thread = dict(id=actor, hostId="local", cwd=str(project))
        ctx = binding.bind(dict(
            thread=thread, project=dict(projectId=project_id, hostId="local", path=str(project),
                                        rootPaths=[str(project)], catalog_complete=True),
            membership=dict(thread, projectId=project_id, history_complete=True),
            native_ref="isolated-test", connection="connected" if device else "not_connected", device_id=device,
            device_ref="isolated-device" if device else None, owners=[], registration_operator=None))
        for unit in ("handoffs/" + source, "tasks/routine-" + source):
            binding.assign_owner(dict(object=unit, host_id=ctx.host_id, exclusive=True,
                                      basis="isolated test", evidence_ref="isolated test"))
        return ctx


def begin_pair(base, project_id, source, successor, device="device"):
    bind_actor(base, project_id, successor, source, device)
    ctx = bind_actor(base, project_id, source, source, device)
    with patch.dict(os.environ, CODEX_THREAD_ID=source):
        migration.attest_unit(ctx, store._unit(source), dict(
            kind="new", evidence_ref="isolated-test", revision="new", members=dict.fromkeys(store.MEMBERS)))
    return ctx


def attest_journal(source, operation, *, legacy=None):
    with patch.dict(os.environ, CODEX_THREAD_ID=source):
        ctx = binding.resolve_project_context()
        unit = core.routine_store.journal_unit(source, operation)
        members = core.routine_store.members(operation)
        for name, path in (legacy or {}).items():
            members[name] = dict(paths=[str(path)], sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        migration.attest_unit(ctx, unit, dict(kind="legacy" if legacy else "new", members=members,
                                              evidence_ref="isolated-test", revision="initial"))
        return ctx.project_root / ".cux" / unit


def save_receipt(source, receipt, *, content=None):
    pair = store.read_pair(source, allow_new=True)
    target = dict(pair) if pair else dict.fromkeys(store.MEMBERS)
    if content is not None:
        target[store.HANDOFF] = content
    target[store.RECEIPT] = runtime._encoded(receipt)
    store.write_pair(source, target, expected=pair)


def checkpoint_bytes(receipt):
    return ("\n\n".join(("# CUX handoff checkpoint", "Source thread: " + receipt["source_thread_id"],
                          "Project: " + receipt["project_id"], "Successor title: " + receipt["successor_title"],
                          "Project connection: connected", "Canonical project direction: " +
                          receipt["canonical_direction"])) + "\n\n").encode()


def bind_context(case, base, actor, receipt, device="device"):
    source, successor = receipt["source_thread_id"], receipt["successor_thread_id"]
    env = patch.dict(os.environ, CODEX_THREAD_ID=actor, CODEX_HOME=str(base / "codex"),
                     XDG_STATE_HOME=str(base / "state"))
    env.start()
    case.addCleanup(env.stop)
    begin_pair(base, receipt["project_id"], source, successor, device)
    raw = checkpoint_bytes(receipt)
    receipt["handoff_sha256"] = hashlib.sha256(raw).hexdigest()
    operation = str(uuid.uuid5(uuid.UUID(source), receipt["handoff_sha256"]))
    receipt["operation_id"] = receipt["creation_attempts"][0]["operation_id"] = operation
    with patch.dict(os.environ, CODEX_THREAD_ID=source):
        save_receipt(source, receipt, content=raw)
    return attest_journal(source, operation)


def update_event(path, data):
    ctx = binding.resolve_project_context()
    unit = path.parent.relative_to(ctx.project_root / ".cux").as_posix()
    revision = migration.read_unit(ctx, unit)
    migration.write_unit(ctx, unit, {**revision, path.name: json.dumps(data).encode()}, expected=revision)


class G8ReceiptProjectionTests(unittest.TestCase):
    @staticmethod
    def _accepted_creation():
        source, successor = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
        operation = "e648785d-d4ca-54c5-8fbc-0db3eb5f90e7"
        release_id = "44444444-4444-4444-8444-444444444444"
        project, direction, handoff = "native-project", "direction-a", "a" * 64
        pair = dict(source_thread_id=source, successor_thread_id=successor,
                    operation_id=operation, project_id=project,
                    canonical_direction=direction, handoff_sha256=handoff)
        created = dict(pair, state="created", creation_attempt=1,
                       succession_readback_confirmed=False, succession_readback_ref=None,
                       ownership_release=None, successor_acceptance=None,
                       successor_title="G8 successor", created_epoch=1798107205,
                       checkpoint_revisions=[handoff])
        raw_created = (json.dumps(created, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
        fingerprint = hashlib.sha256(raw_created).hexdigest()
        accepted = copy.deepcopy(created)
        accepted.update(
            succession_readback_confirmed=True,
            succession_readback_ref="verified succession readback",
            ownership_release=dict(source_thread_id=source, successor_thread_id=successor,
                                   project_id=project, release_id=release_id,
                                   checkpoint_sha256=handoff),
            successor_acceptance=dict(successor_thread_id=successor, project_id=project,
                                      release_id=release_id, handoff_sha256=handoff,
                                      handoff_hash_validated=True))
        return pair, release_id, accepted, fingerprint, raw_created

    def test_only_exact_accepted_created_receipt_projects_to_its_fingerprint(self):
        pair, release_id, accepted, fingerprint, raw_created = self._accepted_creation()
        accepted_before = copy.deepcopy(accepted)
        projected = g8._project_accepted_creation_receipt(
            accepted, fingerprint, pair=pair, release_id=release_id)
        self.assertEqual(projected, raw_created)
        self.assertEqual(accepted, accepted_before)
        with self.assertRaises(grants.RoutineError):
            g8._project_accepted_creation_receipt(
                accepted, "f" * 64, pair=pair, release_id=release_id)

        changes = (
            ("unrelated field", lambda receipt: receipt.update(unrelated_receipt_field="changed")),
            ("successor title", lambda receipt: receipt.update(successor_title="other")),
            ("created epoch", lambda receipt: receipt.update(created_epoch=1798107206)),
            ("source", lambda receipt: receipt.update(source_thread_id="55555555-5555-4555-8555-555555555555")),
            ("successor", lambda receipt: receipt.update(successor_thread_id="55555555-5555-4555-8555-555555555555")),
            ("operation", lambda receipt: receipt.update(operation_id="55555555-5555-4555-8555-555555555555")),
            ("project", lambda receipt: receipt.update(project_id="other-project")),
            ("direction", lambda receipt: receipt.update(canonical_direction="other-direction")),
            ("handoff", lambda receipt: receipt.update(handoff_sha256="b" * 64)),
            ("state", lambda receipt: receipt.update(state="archived")),
            ("attempt", lambda receipt: receipt.update(creation_attempt=True)),
            ("confirmation", lambda receipt: receipt.update(succession_readback_confirmed=False)),
            ("readback", lambda receipt: receipt.update(succession_readback_ref="")),
            ("release", lambda receipt: receipt["ownership_release"].update(release_id="55555555-5555-4555-8555-555555555555")),
            ("acceptance", lambda receipt: receipt["successor_acceptance"].update(handoff_sha256="b" * 64)),
        )
        for field, change in changes:
            with self.subTest(field=field):
                candidate = copy.deepcopy(accepted)
                change(candidate)
                with self.assertRaises(grants.RoutineError):
                    g8._project_accepted_creation_receipt(
                        candidate, fingerprint, pair=pair, release_id=release_id)

    def _accepted_slot(self):
        pair, release_id, receipt, fingerprint, _ = self._accepted_creation()
        source, successor, operation = (pair[key] for key in (
            "source_thread_id", "successor_thread_id", "operation_id"))
        project, direction, epoch = pair["project_id"], pair["canonical_direction"], receipt["created_epoch"]
        projection = g8._project_accepted_creation_receipt(
            receipt, fingerprint, pair=pair, release_id=release_id)
        context = core.LocalContext(Path("."), "successor", successor, receipt, epoch)
        identity = SimpleNamespace(thread_id=successor, native_project_id=project,
                                   device_id="device-a", token_id="token-a", created_epoch=epoch)
        plan = dict(source_thread_id=source, successor_thread_id=successor,
                    project_id=project, operation_id=operation,
                    handoff_sha256=pair["handoff_sha256"],
                    creation_receipt_sha256=hashlib.sha256(projection).hexdigest(),
                    install_manifest_sha256="b" * 64, canonical_direction=direction,
                    scope="issuer.rotate", host_id="local", computer_name=g9.socket.gethostname(),
                    cwd=r"C:\CUX", created_epoch=epoch, device_id="device-a",
                    device_id_sha256=hashlib.sha256(b"device-a").hexdigest(),
                    receipt_name="ISSUER-V1-TARGET-VERIFIER-READY-20261225.json",
                    credential_version=1, successor_title=receipt["successor_title"])
        plan_bytes = json.dumps(plan, sort_keys=True).encode("utf-8")
        plan_sha, ready_sha = hashlib.sha256(plan_bytes).hexdigest(), "b" * 64
        core_client = SimpleNamespace(_revalidate=Mock())
        slot = object.__new__(g8.SourceSlot)
        slot._core = core_client
        slot._identity = identity
        slot._direction = direction
        slot._previous_source_id = source
        slot._previous_operation_id = operation
        slot._plan_bytes = plan_bytes
        slot._plan_sha = plan_sha
        slot._ready_sha = ready_sha
        slot._context = lambda: (context, projection)
        return slot, core_client, context, plan, plan_sha, ready_sha, projection

    def test_source_slot_admission_rejects_pair_plan_ready_context_and_type_changes(self):
        slot, core_client, context, plan, plan_sha, ready_sha, projection = self._accepted_slot()
        self.assertTrue(slot._authorizes_g9_read(core_client, context, plan, plan_sha, ready_sha))

        changed_pairs = (
            ("source", "source_thread_id", "other-source"),
            ("successor", "successor_thread_id", "other-successor"),
            ("operation", "operation_id", "other-operation"),
            ("project", "project_id", "other-project"),
            ("direction", "canonical_direction", "other-direction"),
        )
        for label, field, value in changed_pairs:
            with self.subTest(pair=label):
                candidate = dict(plan, **{field: value})
                self.assertFalse(slot._authorizes_g9_read(
                    core_client, context, candidate, plan_sha, ready_sha))
        self.assertFalse(slot._authorizes_g9_read(core_client, context, plan, "f" * 64, ready_sha))
        self.assertFalse(slot._authorizes_g9_read(core_client, context, plan, plan_sha, "c" * 64))
        self.assertFalse(slot._authorizes_g9_read(object(), context, plan, plan_sha, ready_sha))

        wrong_actor = core.LocalContext(context.root, "successor", "other-successor",
                                        context.receipt, context.created_epoch)
        self.assertFalse(slot._authorizes_g9_read(core_client, wrong_actor, plan, plan_sha, ready_sha))
        class ReceiptSubclass(dict):
            pass
        wrong_receipt_type = core.LocalContext(context.root, "successor", context.actor,
                                               ReceiptSubclass(context.receipt), context.created_epoch)
        self.assertFalse(slot._authorizes_g9_read(
            core_client, wrong_receipt_type, plan, plan_sha, ready_sha))
        slot._context = lambda: (wrong_actor, projection)
        self.assertFalse(slot._authorizes_g9_read(core_client, context, plan, plan_sha, ready_sha))

        class DerivedSourceSlot(g8.SourceSlot):
            pass
        derived = object.__new__(DerivedSourceSlot)
        self.assertFalse(derived._authorizes_g9_read(
            core_client, context, plan, plan_sha, ready_sha))

    def test_exact_source_slot_checks_admission_before_shared_g9_read(self):
        slot, core_client, context, plan, plan_sha, ready_sha, _ = self._accepted_slot()
        token = "A" * 32
        slot._migration = {"issuer": {"verifier_sha256": hashlib.sha256(token.encode("ascii")).hexdigest()}}
        slot._check_assignment = lambda: None
        slot._check_native_cwd = lambda: None
        with patch.object(g9, "_read_prepared", return_value=token) as read_prepared:
            self.assertEqual(slot.read(), token.encode("ascii"))
        read_prepared.assert_called_once_with(
            core_client, context, plan, plan_sha, ready_sha, expected_device_id="device-a")
        core_client._revalidate.assert_not_called()

        slot, core_client, context, _, plan_sha, ready_sha, _ = self._accepted_slot()
        slot._migration = {"issuer": {"verifier_sha256": hashlib.sha256(token.encode("ascii")).hexdigest()}}
        slot._check_assignment = lambda: None
        invalid_plan = dict(plan, operation_id="other-operation")
        slot._plan_bytes = json.dumps(invalid_plan, sort_keys=True).encode("utf-8")
        slot._plan_sha = hashlib.sha256(slot._plan_bytes).hexdigest()
        with patch.object(g9, "_read_prepared") as read_prepared:
            with self.assertRaises(grants.RoutineError):
                slot.read()
        read_prepared.assert_not_called()
        core_client._revalidate.assert_not_called()

        slot, core_client, context, plan, plan_sha, ready_sha, projection = self._accepted_slot()
        slot._migration = {"issuer": {"verifier_sha256": hashlib.sha256(token.encode("ascii")).hexdigest()}}
        slot._check_assignment = lambda: None
        slot._check_native_cwd = lambda: None
        wrong_context = core.LocalContext(context.root, "successor", "different-actor",
                                          context.receipt, context.created_epoch)
        context_calls = iter(((context, projection), (context, projection),
                              (wrong_context, projection)))
        slot._context = lambda: next(context_calls)
        with patch.object(g9, "_read_prepared", return_value=token) as read_prepared:
            with self.assertRaises(grants.RoutineError):
                slot.read()
        read_prepared.assert_called_once()
        core_client._revalidate.assert_not_called()

        slot, _, _, _, _, _, _ = self._accepted_slot()
        slot._check_assignment = lambda: None
        slot._ready_sha = "invalid-ready-digest"
        with patch.object(g9, "_read_prepared") as read_prepared:
            with self.assertRaises(grants.RoutineError):
                slot.read()
        read_prepared.assert_not_called()

    def test_linux_migrated_g8_source_and_legacy_evidence_reject_substitution(self):
        owner = dict(project_id="workspace", direction_id="direction", device_id="device",
                     native_project_id=str(uuid.uuid4()), thread_id=str(uuid.uuid4()),
                     principal_user_id="subject", grant_id="grant")
        binding = dict(token_id="old-token", profile="issuer", scope=["issuer.rotate"],
                       restrictions=dict(project_id=owner["project_id"], device_id=owner["device_id"],
                                         native_project_id=owner["native_project_id"],
                                         approval_ref="approval", deny=[], not_before=None,
                                         expires_at=None, conditions={"issuer_generation": True}))
        source = dict(owner, bindings=[binding])
        migrated_binding = dict(binding, token_name="issuer-v8", created_epoch=None,
                                api_only=True, courier_continuity=False,
                                issuer_authority=True, issuer_workspace_id="workspace")
        base = {key: owner[key] for key in grants._B}
        previous_source_id = str(uuid.uuid4())
        previous_operation = str(uuid.uuid4())
        current = dict(owner, status="confirmed", bindings=[migrated_binding],
                       bindings_digest="a" * 64)
        previous = dict(base, bindings=[migrated_binding])
        event = dict(event_id="1" * 32, grant_id=owner["grant_id"], kind="migrate",
                     operation_id=previous_operation, request_digest=current["bindings_digest"],
                     payload={"thread_id": owner["thread_id"], "bindings":[migrated_binding]})
        source_operation, successor = str(uuid.uuid4()), str(uuid.uuid4())
        issuer = dict(base, source_thread_id=previous_source_id, operation_id=previous_operation,
                      rotation_id="23c419af-a184-4438-8559-35d8812a8ad2",
                      release_id=str(uuid.uuid4()), handoff_sha256="b" * 64,
                      state="active", credential_version=8, approval_ref="approval",
                      token_id="old-token", verifier_sha256="c" * 64,
                      slot_operation_id=previous_operation, slot_label="g8-source")
        legacy = dict(base, operation_id=source_operation, successor_thread_id=successor,
                      source_token_id="old-token", status="absent", stage_digest=None,
                      new_token_hash=None)
        migration = dict(assignment_evidence=dict(previous=previous, event=event, current=current),
                         issuer=issuer, legacy=legacy, legacy_status="absent", stage_bytes=None)
        document = dict(operation_id=source_operation, successor_thread_id=successor,
                        bindings=[{"new_token_hash":"d" * 64}])

        g8.check_source(core, source, migration)
        g8.check_legacy(source, document, migration)
        substituted = copy.deepcopy(migration)
        substituted["issuer"]["token_id"] = "other-token"
        with self.assertRaises(grants.RoutineError):
            g8.check_source(core, source, substituted)
        substituted = copy.deepcopy(migration)
        substituted["legacy"]["source_token_id"] = "other-token"
        with self.assertRaises(grants.RoutineError):
            g8.check_legacy(source, document, substituted)

    def test_public_g9_requires_source_and_has_no_g8_escape_parameter(self):
        self.assertNotIn("accepted_g8_source_slot", inspect.signature(g9.read_existing).parameters)
        with self.assertRaises(grants.RoutineError):
            g9.read_existing(object(), object(), None, b"{}", "a" * 64, "b" * 64)

    def test_g8_and_g9_import_in_both_orders_without_reverse_dependency(self):
        g8_name = "cux_routine_client_device_grants_g8"
        g9_name = "cux_routine_client_device_grants_g9"
        for order in ((g9_name, g8_name), (g8_name, g9_name)):
            previous = {name: sys.modules.get(name) for name in (g8_name, g9_name)}
            present = {name for name in (g8_name, g9_name) if name in sys.modules}
            try:
                for name in (g8_name, g9_name):
                    sys.modules.pop(name, None)
                importlib.import_module(order[0])
                importlib.import_module(order[1])
                self.assertIs(sys.modules[g8_name].g9_reader, sys.modules[g9_name])
            finally:
                for name in (g8_name, g9_name):
                    sys.modules.pop(name, None)
                for name in present:
                    sys.modules[name] = previous[name]


class DeviceGrantTests(unittest.TestCase):
    def test_native_project_id_accepts_complete_local_or_canonical_uuid_only(self):
        local = "local-" + "a" * 32
        native_uuid = "11111111-1111-4111-8111-aaaaaaaaaaaa"
        for value in (local, native_uuid):
            with self.subTest(value=value):
                self.assertEqual(grants._native_project_id(value), value)
                grants._identity({"native_project_id": value}, {"native_project_id"})
        invalid = ("local-" + "a" * 31, local + "a", "local-" + "a" * 31 + "g",
                   "local-" + "A" * 32, " " + local, local + "x", local + "\n",
                   "local", native_uuid.upper())
        for value in invalid:
            with self.subTest(invalid=value), self.assertRaises(grants.RoutineError):
                grants._identity({"native_project_id": value}, {"native_project_id"})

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
        self.assertEqual(origin.operation_origin(receipt), 0)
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
        ambiguous["handoff_sha256"] = refreshed
        ambiguous.pop("routine_operation_checkpoint", None)
        original_uuid5 = uuid.uuid5

        def colliding_uuid5(namespace, digest):
            if digest in (initial, refreshed):
                return uuid.UUID(operation)
            return original_uuid5(namespace, digest)
        with patch.object(origin.uuid, "uuid5", side_effect=colliding_uuid5):
            with self.assertRaises(ValueError):
                origin.remember_operation(ambiguous, ValueError, refresh_digest=initial)

    def test_registration_digest_and_ordered_successor_keys(self):
        keys = ["a" * 32, "b" * 32]
        pairs = sorted((hashlib.sha256(key.encode("ascii")).hexdigest(), key) for key in keys)
        identity = {"project_id": "project", "direction_id": "direction", "device_id": "device",
                    "native_project_id": str(uuid.uuid4()), "thread_id": "thread", "principal_user_id": "user"}
        restrictions = {"project_id": "project", "device_id": "device",
                        "native_project_id": identity["native_project_id"],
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
                    "native_project_id": str(uuid.uuid4()), "thread_id": "thread", "principal_user_id": "user"}
        cases = (("2030-01-01T00:00:00Z", "2031-01-01T00:00:00Z"),
                 ("2030-01-01T00:00:00+00:00", "2031-01-01T00:00:00+00:00"),
                 ("2030-01-01T00:00:00Z", "2031-01-01T00:00:00+00:00"),
                 ("2030-01-01T00:00:00+00:00", "2031-01-01T00:00:00Z"))
        for not_before, expires_at in cases:
            with self.subTest(not_before=not_before, expires_at=expires_at):
                restrictions = {"project_id": "project", "device_id": "device",
                                "native_project_id": identity["native_project_id"], "approval_ref": "approval", "deny": [],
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
                    "native_project_id": str(uuid.uuid4()), "thread_id": "thread", "principal_user_id": "user"}

        def document(not_before, expires_at):
            restrictions = {"project_id": "project", "device_id": "device",
                            "native_project_id": identity["native_project_id"], "approval_ref": "approval", "deny": [],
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
    @property
    def actor(self):
        return os.environ["CODEX_THREAD_ID"]

    @actor.setter
    def actor(self, value):
        os.environ["CODEX_THREAD_ID"] = value

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.dict(os.environ, XDG_DATA_HOME=str(self.root / "xdg"),
                                       XDG_STATE_HOME=str(self.root / "state"), CODEX_HOME=str(self.root / "codex")))
        self.actor = str(uuid.uuid4())
        self.successor = str(uuid.uuid4())
        self.native = str(uuid.uuid4())
        ctx = begin_pair(self.root, self.native, self.actor, self.successor)
        self.content = checkpoint_bytes(dict(source_thread_id=self.actor, project_id=self.native,
                                              successor_title="Task v1.2", canonical_direction="direction"))
        self.digest = hashlib.sha256(self.content).hexdigest()
        self.refreshed = hashlib.sha256(self.content + b"refresh").hexdigest()
        self.operation = str(uuid.uuid5(uuid.UUID(self.actor), self.digest))
        self.receipt = dict(state="created", schema_version=2, project_id=self.native,
                            canonical_direction="direction", project_connection="connected",
                            source_thread_id=self.actor, successor_thread_id=self.successor,
                            successor_title="Task v1.2", creation_attempt=1, operation_id=self.operation,
                            handoff_sha256=self.digest, checkpoint_revisions=[],
                            ownership_release=None, successor_acceptance=None,
                            creation_attempts=[dict(creation_attempt=1, operation_id=self.operation,
                                                    successor_thread_id=self.successor, result="created")])
        creation.remember_creation(self.receipt)
        self.receipt_path = ctx.project_root / ".cux" / store._unit(self.actor) / store.RECEIPT
        save_receipt(self.actor, self.receipt, content=self.content)
        self.journal_root = attest_journal(self.actor, self.operation)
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
        receipt = json.loads(store.read_pair(self.owner["thread_id"])[store.RECEIPT])
        self.assertEqual((source, project, direction), (receipt["source_thread_id"], self.native, "direction"))
        self.assertEqual(self.actor, receipt[role + "_thread_id"])
        creation.validate_created(receipt, source, self.successor)
        return core.LocalContext(self.journal_root, role, self.actor, receipt, 123)

    def key(self, owner, operation, label):
        slot = core.ProtectedStorage.device_key(owner, operation, label)
        slot.prepare_device_key()
        return slot

    def me(self, owner, binding):
        return 200, dict(owner, grant_id="grant", bindings=[binding], current=True, confirmed=True)

    def refresh(self):
        receipt = json.loads(store.read_pair(self.owner["thread_id"])[store.RECEIPT])
        creation.remember_receipt(receipt, self.receipt_path)
        receipt["checkpoint_revisions"].append(receipt["handoff_sha256"])
        receipt["handoff_sha256"] = self.refreshed
        save_receipt(self.actor, receipt, content=self.content + b"refresh")

    def test_loss_refresh_readback_and_handoff_gate(self):
        self.actor = self.successor
        targets = core.RecipientClient.prepare_device_grants(self.source)
        self.assertEqual(targets, core.RecipientClient.prepare_device_grants(self.source))
        self.actor = self.owner["thread_id"]
        sender = core.SourceClient.device_grants(self.source, targets, self.slots)
        pending = {key: sender.document[key] for key in grants._R}
        pending.update(stage_handoff_sha256=self.digest, stage_digest=grants.request_digest(sender.raw),
                       principal_user_id="subject", status="pending", old_credential_revoked=False,
                       event_id="stage", bindings=[dict(b, source_token_id=b["token_id"], token_id=None)
                                                    for b in self.source["bindings"]])
        self.transport.side_effect = [(404, {"code": "rotation_absent"}),
                                      *(self.me(self.owner, b) for b in self.source["bindings"]),
                                      (None, None), (200, pending)]
        self.assertEqual(sender.stage_once(), pending)
        self.assertEqual(sender.origin.load("T"), sender.raw)
        self.assertEqual(sender.origin.load("source"), grants._encode(self.source))
        stage_proof = core._read_record(core.routine_store.grant_record_path(sender.context, "stage"))
        self.assertEqual(stage_proof, sender._grant_stage_proof(sender.document, sender.raw))
        self.assertEqual([call.args[0] for call in self.transport.call_args_list],
                         ["rotation", "me", "me", "rotate-stage", "rotation"])
        self.assertEqual(self.transport.call_args_list[3].kwargs["body"], sender.raw)
        self.refresh()
        self.transport.reset_mock()
        self.transport.side_effect = [(200, pending)]
        sender = core.SourceClient.device_grants(self.source, targets, self.slots)
        self.assertEqual(sender.stage_once(), pending)
        self.assertEqual(sender.document["handoff_sha256"], self.digest)
        self.assertEqual(sender.context.receipt["handoff_sha256"], self.refreshed)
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
        self.assertEqual(body["stage_handoff_sha256"], self.digest)
        self.assertEqual(body["stage_digest"], pending["stage_digest"])
        self.actor = self.owner["thread_id"]
        revoked = {k: v for k, v in confirmed.items() if k != "principal_user_id"}
        revoked["bindings"] = [{k: b[k] for k in ("source_token_id", "token_id")} for b in confirmed["bindings"]]
        self.transport.side_effect = [(200, revoked)]
        self.assertEqual(sender.readback(), revoked)
        ref = sender.readback_ref()
        self.assertTrue(ref.endswith(self.refreshed))
        receipt = dict(sender.context.receipt, succession_readback_confirmed=True, succession_readback_ref=ref)
        creation.require_device_grant_handoff(receipt, {}, "release_ownership", core.RoutineError)
        creation.require_device_grant_handoff(receipt, {"operation_id": self.operation},
                                              "accept_ownership", core.RoutineError)
        with self.assertRaises(core.RoutineError):
            creation.require_device_grant_handoff(dict(receipt, handoff_sha256="c" * 64), {},
                                                  "release_ownership", core.RoutineError)
        with self.assertRaises(core.RoutineError):
            recipient.journal.save("confirmed", grants._encode(confirmed))

        self.actor = self.successor
        recipient.context = core.created_context(
            self.owner["thread_id"], self.native, "direction", "successor")
        recipient._load()
        self.transport.reset_mock()
        self.transport.side_effect = [
            (200, confirmed),
            *(self.me(dict(self.owner, thread_id=self.actor), binding) for binding in assignment["bindings"]),
        ]
        self.assertEqual(recipient.readback(), confirmed)
        self.assertEqual([call.args[0] for call in self.transport.call_args_list], ["rotation", "me", "me"])

        stage_path = core.routine_store.grant_record_path(recipient.context, "stage")
        stage_bytes = stage_path.read_bytes()
        stage_proof = json.loads(stage_bytes)
        self.transport.reset_mock()
        stage_path.unlink()
        try:
            with self.assertRaises(core.RoutineError):
                recipient.readback()
            self.transport.assert_not_called()
        finally:
            stage_path.write_bytes(stage_bytes)
        update_event(stage_path, dict(stage_proof, stage_digest="0" * 64))
        try:
            with self.assertRaises(core.RoutineError):
                recipient.readback()
            self.transport.assert_not_called()
        finally:
            update_event(stage_path, stage_proof)

    def test_first_stage_preserves_g9_receipt_and_revalidates_precreated_context(self):
        appdata = self.root / "appdata"
        handoff_kind, = [key for key, parts in artifacts._PRIVATE_ARTIFACT_ROOTS.items()
                         if parts and parts[-1].casefold() == "handoffs"]
        handoff_root = appdata.joinpath(*artifacts._PRIVATE_ARTIFACT_ROOTS[handoff_kind])
        prepared_root = handoff_root / self.owner["thread_id"]
        prepared_root.mkdir(parents=True)
        self.actor = self.successor
        targets = core.RecipientClient.prepare_device_grants(self.source)
        precreated = core.created_context(self.owner["thread_id"], self.native, "direction", "successor")
        issuer = dict(self.source, bindings=[dict(self.source["bindings"][0], profile="issuer")])
        initial_fingerprint = hashlib.sha256(self.receipt_path.read_bytes()).hexdigest()
        plan = dict(source_thread_id=self.owner["thread_id"], successor_thread_id=self.successor,
                    project_id=self.native, operation_id=self.operation, handoff_sha256=self.digest,
                    creation_receipt_sha256=initial_fingerprint, install_manifest_sha256="b" * 64,
                    canonical_direction="direction", scope="issuer.rotate", host_id="local",
                    computer_name=g9.socket.gethostname(), cwd=r"C:\CUX", created_epoch=123,
                    device_id="device", device_id_sha256=hashlib.sha256(b"device").hexdigest(),
                    receipt_name="ISSUER-V1-TARGET-VERIFIER-READY-20261225.json",
                    credential_version=1, successor_title="Task v1.2")
        plan_bytes = json.dumps(plan).encode()
        plan_sha = hashlib.sha256(plan_bytes).hexdigest()
        parent = handoff_root.parent / "IssuerRecipient"
        reservation = hashlib.sha256((json.dumps([self.owner["thread_id"], plan["receipt_name"]],
                                               separators=(",", ":")) + "\n").encode()).hexdigest()
        verifier_path = prepared_root / (plan["receipt_name"][:-5] + ".dpapi")
        token, verifier_blob, recipient_blob = b"A" * 32, b"verifier", b"recipient"
        ready = dict(state="verifier_ready", source_thread_id=self.owner["thread_id"],
                     successor_thread_id=self.successor, project_id=self.native, device_id="device",
                     host_id="local", computer_name=plan["computer_name"], cwd=plan["cwd"],
                     operation_id=self.operation, canonical_direction="direction", scope="issuer.rotate",
                     created_epoch=123, handoff_sha256=self.digest,
                     native_creation_receipt_sha256=initial_fingerprint,
                     install_manifest_sha256=plan["install_manifest_sha256"],
                     verifier_dpapi_path=str(verifier_path), verifier_protection="windows_dpapi_current_user",
                     verifier_dpapi_sha256=hashlib.sha256(verifier_blob).hexdigest(), observed_utc="2026-12-25T00:00:00Z")
        ready_raw = json.dumps(ready).encode()
        ready_sha = hashlib.sha256(ready_raw).hexdigest()
        files = {parent / (reservation + ".reservation.json"): json.dumps(
                     {"operation_id": self.operation, "plan_sha256": plan_sha}).encode(),
                 prepared_root / plan["receipt_name"]: ready_raw, verifier_path: verifier_blob,
                 parent / self.operation / "recipient.dpapi": recipient_blob}

        def unprotect(data, *, protect, error, entropy=b""):
            self.assertFalse(protect)
            if data == recipient_blob:
                self.assertEqual(entropy, g9.custody_entropy(plan_sha, plan))
                return token
            self.assertEqual((data, entropy), (verifier_blob, b""))
            return hashlib.sha256(token).hexdigest().encode("ascii")

        with patch.object(g9, "os", type("WindowsOS", (), {"name": "nt", "path": os.path})), \
             patch.object(core.windows_dpapi, "local_appdata", return_value=str(appdata)), \
             patch.object(core.windows_dpapi, "dpapi", side_effect=unprotect), \
             patch.object(g9, "_read", side_effect=lambda core, path: files[path]):
            self.actor = self.owner["thread_id"]
            sender = core.SourceClient.device_grants(self.source, targets, self.slots)
            (prepared_root / plan["receipt_name"]).write_bytes(ready_raw)
            with self.assertRaisesRegex(core.RoutineError, "G9 requires the original preparation"):
                core.SourceClient.device_grants(self.source, targets, self.slots)
            self.actor = self.successor
            verifier, checked_plan = g9._read_prepared_verifier(
                core, precreated, plan, plan_sha, ready_sha, expected_device_id="device", role="successor")
            self.assertEqual(verifier, hashlib.sha256(token).hexdigest().encode("ascii"))
            self.assertEqual(checked_plan, plan)
            with patch.object(core, "_revalidate", wraps=core._revalidate) as revalidate:
                self.assertEqual(g9.read_existing(core, precreated, issuer, plan_bytes, plan_sha, ready_sha), token.decode())
            self.assertEqual(revalidate.call_count, 2)
            with self.assertRaises(core.RoutineError):
                g9.read_existing(core, precreated, issuer, plan_bytes, "0" * 64, ready_sha)
            with self.assertRaises(core.RoutineError):
                g9.read_existing(core, precreated, dict(issuer, thread_id=str(uuid.uuid4())),
                                 plan_bytes, plan_sha, ready_sha)
            with self.assertRaises(core.RoutineError):
                g9.read_existing(core, precreated, None, plan_bytes, plan_sha, ready_sha)
            with patch.object(creation, "receipt_revision", return_value=False):
                with self.assertRaises(core.RoutineError):
                    g9.read_existing(core, precreated, issuer, plan_bytes, plan_sha, ready_sha)
            self.actor = self.owner["thread_id"]
            sender._bind_handoff()
            self.actor = self.successor
            self.assertEqual(g9.read_existing(core, precreated, issuer, plan_bytes, plan_sha, ready_sha), token.decode())
            with self.assertRaises(core.RoutineError):
                g9.read_existing(core, precreated, issuer, plan_bytes, plan_sha, "0" * 64)

        receipt = json.loads(store.read_pair(self.owner["thread_id"])[store.RECEIPT])
        self.assertNotIn("routine_receipt_revisions", receipt)
        self.assertTrue(creation.receipt_revision(receipt, self.receipt_path.read_bytes(),
                                                  initial_fingerprint, self.digest))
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
        handoff_kind, = [key for key, parts in artifacts._PRIVATE_ARTIFACT_ROOTS.items()
                         if parts and parts[-1].casefold() == "handoffs"]
        prepared = self.root.joinpath(*artifacts._PRIVATE_ARTIFACT_ROOTS[handoff_kind], self.owner["thread_id"])
        prepared.mkdir(parents=True)
        ready_path = prepared / "ISSUER-V1-TARGET-VERIFIER-READY-20260101.json"
        ready_path.write_text(json.dumps(dict(source_thread_id=self.owner["thread_id"],
                                              operation_id=str(uuid.uuid4()))), encoding="utf-8")
        with patch.object(g9, "os", SimpleNamespace(name="nt")), \
                patch.object(core.windows_dpapi, "local_appdata", return_value=str(self.root)), \
                patch.object(g9, "_read", side_effect=lambda core, path: path.read_bytes()), \
                patch.object(core.ProtectedStorage, "prepare_device_key") as prepare:
            context = core.created_context(self.owner["thread_id"], self.native, "direction", "successor")
            self.assertFalse(g9.is_prepared(core, context))
            ready_path.write_text(json.dumps(dict(source_thread_id=self.owner["thread_id"],
                                                  operation_id=self.operation)), encoding="utf-8")
            with self.assertRaisesRegex(core.RoutineError, "G9 requires its existing preparation"):
                core.RecipientClient.prepare_device_grants(source)
            prepare.assert_not_called()
        self.transport.assert_not_called()

    def test_save_device_key_once_is_idempotent_and_rejects_a_conflicting_key(self):
        operation = str(uuid.uuid4())
        slot = core.ProtectedStorage.device_key(self.owner, operation, "issuer-source")
        first = b"A" * 43
        other = b"B" * 43

        grant_storage.save_device_key_once(slot, first, operation)
        self.assertEqual(slot.read(), first)
        grant_storage.save_device_key_once(slot, first, operation)
        self.assertEqual(slot.read(), first)
        with self.assertRaises(core.RoutineError):
            grant_storage.save_device_key_once(slot, other, operation)
        self.assertEqual(slot.read(), first)


class RoutineClientTwoGenerationIssuerTests(unittest.TestCase):
    """Standard 0028 issuer transitions across a real local CUX release/accept."""

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.xdg = self.root / "xdg"
        self.codex_home = self.root / "codex"
        stack.enter_context(patch.dict(os.environ, {
            "XDG_DATA_HOME": str(self.xdg),
            "XDG_STATE_HOME": str(self.root / "state"),
            "CODEX_HOME": str(self.codex_home),
        }))
        stack.enter_context(patch.object(
            core.handoff, "_successor_profile",
            side_effect=lambda source_id, thinking=None, **kwargs: {
                "successor_model": "gpt-6.3-astra",
                "successor_thinking": thinking or "xhigh",
            },
        ))
        self.transport = stack.enter_context(patch.object(grants.DeviceGrantTransport, "request"))
        self.project_id = str(uuid.uuid4())
        self.direction_id = "issuer.rotate"
        self.device = "device-issuer"
        machine_root(stack, self.root)

    def _handle(self, actor, request):
        with patch.dict(os.environ, {"CODEX_THREAD_ID": actor}):
            return core.handoff.handle(request)

    def _receipt(self, source_id):
        with patch.dict(os.environ, CODEX_THREAD_ID=source_id):
            return json.loads(store.read_pair(source_id)[store.RECEIPT])

    def _create_pair(self, source_id, successor_id, source_title):
        begin_pair(self.root, self.project_id, source_id, successor_id, self.device)
        with patch.dict(os.environ, CODEX_THREAD_ID=source_id):
            machine.confirm_transition()
        request = {
            "action": "prepare",
            "source_thread_id": source_id,
            "project_id": self.project_id,
            "source_title": source_title,
            "goal": "Exercise the standard issuer succession path.",
            "status": "Isolated Linux client test setup.",
            "active_dev_assignments": [],
            "evidence_hashes": ["a" * 64],
            "next_action": "Continue with the next issuer generation.",
            "user_constraints": ["Use only local test storage and transport inputs."],
            "non_goals": ["No publication, installation, or project access."],
            "exact_checkout": "isolated <DEV_SERVER> test checkout",
            "changed_files": ["tests/test_cux_routine_client_device_grants.py"],
            "dirty_state": "Isolated test data only.",
            "clean_checkpoint": True,
            "cleanup_confirmed": True,
            "active_subagents": 0,
            "pending_operations": [],
            "admission_closed": True,
            "main_current_context_reviewed": True,
            "work_inventory_complete": True,
            "drain_evidence_ref": "test-input:empty-started-work-inventory",
            "drain_status": "complete",
            "open_started_work": [],
            "completed_work": ["No active operation before pair creation."],
            "unstarted_backlog": ["No additional work in this isolated test."],
            "project_connection": "connected",
            "canonical_direction": self.direction_id,
            "project_readback_confirmed": True,
            "project_readback_ref": "test-input:initial-project-readback",
        }
        prepared = self._handle(source_id, request)
        self.assertEqual(prepared["status"], "prepared")

        pending = self._handle(source_id, {
            "action": "mark_pending_creation",
            "source_thread_id": source_id,
            "clean_checkpoint": True,
            "cleanup_confirmed": True,
            "active_subagents": 0,
            "pending_operations": [],
            "admission_closed": True,
            "main_current_context_reviewed": True,
            "work_inventory_complete": True,
            "drain_evidence_ref": "test-input:empty-started-work-inventory",
            "drain_status": "complete",
            "active_dev_assignments": [],
            "open_started_work": [],
            "completed_work": ["No active operation before pair creation."],
            "unstarted_backlog": ["No additional work in this isolated test."],
            "native_identity": {
                "host_id": "local",
                "project_id": self.project_id,
                "cwd": str(self.root / "project"),
            },
            "successor_access_preflight": {
                "project_id": self.project_id,
                "canonical_direction": self.direction_id,
                "access_mode": "existing_credential",
                "access_evidence_ref": "test-input:existing-credential-readback",
                "continuation_evidence_ref": "test-input:continuation-readback",
            },
        })
        self.assertEqual(pending["status"], "pending_creation")

        created = self._handle(source_id, {
            "action": "record_created",
            "source_thread_id": source_id,
            "successor_thread_id": successor_id,
            "successor_id_kind": "thread_id",
            "project_id": self.project_id,
            "tool_ref": "test-input:native-created-thread-readback",
        })
        self.assertEqual(created["status"], "created")
        self.assertEqual(created["receipt"]["successor_thread_id"], successor_id)
        attest_journal(source_id, created["receipt"]["operation_id"])
        return created["receipt"]

    def _assignment(self, thread_id, token_id):
        owner = dict(project_id="workspace", native_project_id=self.project_id,
                     device_id="device-issuer", direction_id=self.direction_id,
                     principal_user_id="issuer-subject", thread_id=thread_id)
        restrictions = dict(project_id=owner["project_id"], native_project_id=self.project_id,
                            device_id=owner["device_id"], approval_ref="issuer-approval",
                            deny=[], not_before=None, expires_at=None,
                            conditions={"issuer_generation": True})
        binding = dict(token_id=token_id, profile="issuer", scope=["issuer.rotate"],
                       restrictions=restrictions)
        return dict(owner, grant_id="issuer-grant", bindings=[binding])

    @staticmethod
    def _owner(assignment):
        return {key: assignment[key] for key in grants._B}

    @staticmethod
    def _me(assignment, binding):
        return 200, dict(RoutineClientTwoGenerationIssuerTests._owner(assignment),
                         grant_id=assignment["grant_id"], bindings=[binding],
                         current=True, confirmed=True)

    @staticmethod
    def _pending(sender):
        pending = {key: sender.document[key] for key in grants._R}
        pending.update(
            stage_handoff_sha256=sender.document["handoff_sha256"],
            stage_digest=grants.request_digest(sender.raw),
            principal_user_id=sender.source["principal_user_id"],
            status="pending",
            old_credential_revoked=False,
            event_id="stage",
            bindings=[dict(binding, source_token_id=binding["token_id"], token_id=None)
                      for binding in sender.source["bindings"]],
        )
        return pending

    def _rotate(self, source, targets, credentials, source_id, successor_id, new_token_id,
                *, already_confirmed=False):
        with patch.dict(os.environ, {"CODEX_THREAD_ID": source_id}):
            sender = core.SourceClient.device_grants(
                source, targets, credentials, g8=None, g9=None)
        self.assertIsNone(sender.g8)
        self.assertIsNone(sender._g9_evidence)
        pending = self._pending(sender)
        self.transport.reset_mock()
        self.transport.side_effect = [
            (404, {"code": "rotation_absent"}),
            self._me(source, source["bindings"][0]),
            (201, pending),
            (200, pending),
        ]
        with patch.dict(os.environ, {"CODEX_THREAD_ID": source_id}):
            self.assertEqual(sender.stage_once(), pending)

        confirmed = dict(
            pending,
            status="confirmed",
            old_credential_revoked=True,
            event_id="confirm",
            bindings=[dict(pending["bindings"][0], token_id=new_token_id)],
        )
        with patch.dict(os.environ, {"CODEX_THREAD_ID": successor_id}):
            recipient = core.RecipientClient.device_grants(source, targets)
            self.transport.reset_mock()
            confirmation_responses = [
                (200, pending),
                (200, confirmed),
                (200, confirmed),
            ]
            self.transport.side_effect = ([(200, confirmed)] if already_confirmed else confirmation_responses) + [
                self._me(dict(source, thread_id=successor_id),
                         {key: value for key, value in confirmed["bindings"][0].items()
                          if key != "source_token_id"})]
            self.assertEqual(recipient.confirm_once(), confirmed)
        self.assertIsNone(recipient.g8)
        self.assertIsNone(recipient._g9_evidence)

        revoked = dict(confirmed)
        revoked.pop("principal_user_id")
        revoked["bindings"] = [
            {key: binding[key] for key in ("source_token_id", "token_id")}
            for binding in confirmed["bindings"]
        ]
        with patch.dict(os.environ, {"CODEX_THREAD_ID": source_id}):
            self.transport.reset_mock()
            self.transport.side_effect = [(200, revoked)]
            self.assertEqual(sender.readback(), revoked)
            readback_ref = sender.readback_ref()
        return sender, recipient, confirmed, readback_ref

    def _release_accept(self, source_id, successor_id, readback_ref):
        with patch.dict(os.environ, {"CODEX_THREAD_ID": source_id}):
            connected = core.handoff.handle({
                "action": "mark_project_connected",
                "source_thread_id": source_id,
                "successor_thread_id": successor_id,
                "project_id": self.project_id,
                "canonical_direction": self.direction_id,
                "project_readback_confirmed": True,
                "tool_ref": readback_ref,
            })
            self.assertEqual(connected["status"], "connected")
            receipt = self._receipt(source_id)
            release = core.handoff.handle({
                "action": "release_ownership",
                "source_thread_id": source_id,
                "successor_thread_id": successor_id,
                "project_id": self.project_id,
                "checkpoint_sha256": receipt["handoff_sha256"],
                "clean_checkpoint": True,
                "cleanup_confirmed": True,
                "active_subagents": 0,
                "pending_operations": [],
                **receipt["drain_snapshot"],
            })
            self.assertTrue(release["ownership_released"])
        receipt = self._receipt(source_id)
        with patch.dict(os.environ, {"CODEX_THREAD_ID": successor_id}):
            accepted = core.handoff.handle({
                "action": "accept_ownership",
                "source_thread_id": source_id,
                "successor_thread_id": successor_id,
                "project_id": self.project_id,
                "operation_id": receipt["operation_id"],
                "release_id": release["release_id"],
                "handoff_sha256": receipt["handoff_sha256"],
            })
        self.assertTrue(accepted["ownership_accepted"])
        return accepted, receipt

    def test_issuer_continues_through_two_standard_generations_after_real_accept(self):
        source_id, successor_id, final_id = (str(uuid.uuid4()) for _ in range(3))
        first_receipt = self._create_pair(source_id, successor_id, "Issuer flow v1.8")
        first_operation = first_receipt["operation_id"]
        first_source = self._assignment(source_id, "issuer-v18")

        with patch.dict(os.environ, {"CODEX_THREAD_ID": source_id}):
            source_owner = self._owner(first_source)
            source_slot = core.ProtectedStorage.device_key(
                source_owner, str(uuid.uuid4()), first_source["bindings"][0]["token_id"])
            source_slot.prepare_device_key()
        with patch.dict(os.environ, {"CODEX_THREAD_ID": successor_id}):
            first_targets = core.RecipientClient.prepare_device_grants(first_source)
        first_sender, first_recipient, first_confirmed, first_ref = self._rotate(
            first_source, first_targets, [source_slot], source_id, successor_id, "issuer-v19")
        self.assertEqual(first_sender.document["operation_id"], first_operation)
        with patch.dict(os.environ, {"CODEX_THREAD_ID": source_id}):
            first_stage_proof = core._read_record(
                core.routine_store.grant_record_path(first_sender.context, "stage"))
            first_confirmed_proof = core._read_record(
                core.routine_store.grant_record_path(first_sender.context, "confirmed"))
            self.assertEqual(first_stage_proof,
                             first_sender._grant_stage_proof(first_sender.document, first_sender.raw))
            self.assertEqual(first_confirmed_proof, dict(
                first_stage_proof, confirmed_sha256=first_sender._confirmed_digest(first_confirmed)))
        with patch.dict(os.environ, {"CODEX_THREAD_ID": successor_id}):
            first_recipient.context = core.replace(first_recipient.context, receipt=first_sender.context.receipt)
            first_recipient._before_confirmed(first_confirmed)
            original_load = first_recipient.journal.load
            with patch.object(first_recipient.journal, "load", side_effect=lambda name:
                              None if name in ("confirmed", "T", "source") else original_load(name)), \
                 patch.object(first_recipient.journal, "save") as save:
                with self.assertRaises(core.RoutineError):
                    first_recipient._before_confirmed(first_confirmed)
                save.assert_not_called()
        first_accepted, _ = self._release_accept(source_id, successor_id, first_ref)
        self.assertTrue(first_accepted["ownership_accepted"])

        with patch.dict(os.environ, {"CODEX_THREAD_ID": successor_id}):
            first_stage = grants._saved(first_recipient.journal.load("T"), grants.stage_bytes)
        first_source_binding_id = first_stage["bindings"][0]["source_token_id"]
        self.assertEqual(first_source_binding_id, first_confirmed["bindings"][0]["source_token_id"])
        second_source = dict(
            first_source,
            thread_id=successor_id,
            bindings=[{key: value for key, value in first_confirmed["bindings"][0].items()
                       if key != "source_token_id"}],
        )
        with patch.dict(os.environ, {"CODEX_THREAD_ID": successor_id}):
            second_source_owner = self._owner(second_source)
            inherited_slot = core.ProtectedStorage.device_key(
                second_source_owner, first_operation, first_source_binding_id)
            inherited_key = inherited_slot.read()
        self.assertEqual(inherited_slot._identity.label, "key:" + first_source_binding_id)
        self.assertEqual(inherited_slot._identity.account(first_operation), inherited_slot._account)

        identity = core.AssignmentIdentity(
            project_id=second_source["project_id"],
            native_project_id=second_source["native_project_id"],
            thread_id=second_source["thread_id"],
            device_id=second_source["device_id"],
            direction_id=second_source["direction_id"],
            principal_user_id=second_source["principal_user_id"],
            token_id=second_source["bindings"][0]["token_id"],
            profile="issuer",
            created_epoch=1,
            api_only=True,
            courier_continuity=False,
            previous_known=True,
            previous=core.PreviousAssignment(
                first_operation, source_id, first_source["device_id"], first_source_binding_id),
            issuer_grant_id=second_source["grant_id"],
        )
        first_binding = second_source["bindings"][0]
        with patch.dict(os.environ, {"CODEX_THREAD_ID": successor_id}):
            routine_evidence.check_r2_device_journal(
                identity, second_source, first_binding, inherited_slot,
                inherited_key.decode("ascii"), first_operation, core=core, wire=grants)
            original_load = core.grant_flow.DeviceJournal.load
            for name in ("T", "source"):
                for replacement in (None, b"changed"):
                    with self.subTest(record=name, replacement=replacement), patch.object(
                            core.grant_flow.DeviceJournal, "load", autospec=True,
                            side_effect=lambda journal, key: replacement if key == name else original_load(journal, key)):
                        with self.assertRaises(core.RoutineError):
                            routine_evidence.check_r2_device_journal(
                                identity, second_source, first_binding, inherited_slot,
                                inherited_key.decode("ascii"), first_operation, core=core, wire=grants)
            original_read = core._read_record
            for event in ("stage", "confirmed"):
                for replacement in (None, {"changed": True}):
                    with self.subTest(proof=event, replacement=replacement), patch.object(
                            core, "_read_record", side_effect=lambda path: replacement
                            if path.name.endswith(f"-grant-{event}.json") else original_read(path)):
                        with self.assertRaises(core.RoutineError):
                            routine_evidence.check_r2_device_journal(
                                identity, second_source, first_binding, inherited_slot,
                                inherited_key.decode("ascii"), first_operation, core=core, wire=grants)
            self.transport.reset_mock()
            self.transport.side_effect = [self._me(second_source, first_binding)]
            routine_evidence.check_r2_current(
                identity, second_source, first_binding, inherited_key.decode("ascii"), wire=grants)
            self.assertEqual([call.args[0] for call in self.transport.call_args_list], ["me"])

        self._create_pair(successor_id, final_id, "Issuer flow v1.9")
        with patch.dict(os.environ, {"CODEX_THREAD_ID": final_id}):
            second_targets = core.RecipientClient.prepare_device_grants(second_source)
        self.assertEqual(second_targets[0]["source_token_id"], second_source["bindings"][0]["token_id"])
        second_sender, _, second_confirmed, second_ref = self._rotate(
            second_source, second_targets, [inherited_slot], successor_id, final_id, "issuer-v110",
            already_confirmed=True)
        self.assertEqual(second_sender.keys, [inherited_key.decode("ascii")])
        self.assertEqual(second_sender.document["bindings"][0]["source_token_id"], "issuer-v19")
        self.assertEqual(second_confirmed["bindings"][0]["source_token_id"], "issuer-v19")
        with patch.dict(os.environ, {"CODEX_THREAD_ID": successor_id}):
            second_stage_proof = core._read_record(
                core.routine_store.grant_record_path(second_sender.context, "stage"))
            second_confirmed_proof = core._read_record(
                core.routine_store.grant_record_path(second_sender.context, "confirmed"))
            self.assertEqual(second_stage_proof,
                             second_sender._grant_stage_proof(second_sender.document, second_sender.raw))
            self.assertEqual(second_confirmed_proof, dict(
                second_stage_proof, confirmed_sha256=second_sender._confirmed_digest(second_confirmed)))
        second_accepted, _ = self._release_accept(successor_id, final_id, second_ref)
        self.assertTrue(second_accepted["ownership_accepted"])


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
                path, separator, params = request.selector.partition("?")
                self.assertEqual(request.type, "https")
                self.assertEqual(path, "/api/project/device-grants/me")
                self.assertEqual(separator, "?")
                self.assertEqual(params, "project_id=project&direction_id=direction&device_id=device")
                self.assertEqual(request.full_url, core._ORIGIN + request.selector)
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
