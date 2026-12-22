"""Local credential and source-evidence tests; no live service or credential."""
import hashlib
import json
import os
import stat
import sys
import tempfile
import types
import unittest
import uuid
from contextlib import ExitStack
from dataclasses import asdict, replace
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_routine_client as routine
import cux_routine_evidence as evidence
import cux_own_project as own
import cux_project_cli as cli


def identity(profile="author"):
    return routine.AssignmentIdentity(uuid.uuid4().hex, str(uuid.uuid4()), str(uuid.uuid4()),
        "device", uuid.uuid4().hex, uuid.uuid4().hex, uuid.uuid4().hex, profile,
        123, True, False, True, None, uuid.uuid4().hex)


class WindowsLegacyBindingTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.item = identity()
        self.root = Path(tempfile.gettempdir()) / "cux-binding-test"
        self.target = self.root / "source.dpapi"
        self.binding = self.root / "CUX" / "RoutineCredentials" / self.item.thread_id / "legacy-author-binding.dpapi"
        self.record = dict(version=1, identity=asdict(self.item), path=str(self.target),
                           sha256=hashlib.sha256(b"protected-source").hexdigest())
        self.actor = self.stack.enter_context(patch.object(routine.handoff, "_current_thread_id",
                                                           return_value=self.item.thread_id))
        self.stack.enter_context(patch.object(routine.windows_dpapi, "local_appdata", return_value=str(self.root)))
        self.guard = self.stack.enter_context(patch.object(routine, "_guard_path"))
        self.reader = self.stack.enter_context(patch.object(routine.windows_dpapi, "read_file",
                                                            side_effect=self._read))
        self.decrypt = self.stack.enter_context(patch.object(routine, "_dpapi", side_effect=self._decrypt))

    def _read(self, path, *, limit, error):
        return b"protected-binding" if path == self.binding else b"protected-source"

    def _decrypt(self, data, *, protect):
        return json.dumps(self.record).encode() if data == b"protected-binding" else b"source-secret"

    def read(self, path=None):
        return evidence.read_legacy_windows(self.item, path, core=routine)

    def test_valid_binding_and_changed_protected_bytes(self):
        self.assertEqual(self.read(), b"source-secret")
        self.assertEqual([call.args[0] for call in self.reader.call_args_list], [self.binding, self.target])
        self.record["sha256"] = "0" * 64
        self.decrypt.reset_mock()
        with self.assertRaises(routine.RoutineError):
            self.read()
        self.assertEqual(self.decrypt.call_count, 1)

    def test_missing_mismatched_and_redirected_binding_fail_before_target_read(self):
        cases = ("missing", "identity", "path", "actor", "binding_link", "target_link")
        for case in cases:
            with self.subTest(case=case):
                self.reader.reset_mock()
                self.guard.reset_mock(side_effect=True)
                self.record["identity"] = asdict(self.item)
                self.actor.return_value = self.item.thread_id
                self.reader.side_effect = self._read
                requested = None
                if case == "missing":
                    self.reader.side_effect = routine.RoutineError("missing binding")
                elif case == "identity":
                    self.record["identity"]["token_id"] = "other"
                elif case == "path":
                    requested = self.root / "foreign.dpapi"
                elif case == "actor":
                    self.actor.return_value = str(uuid.uuid4())
                elif case == "binding_link":
                    self.guard.side_effect = routine.RoutineError("redirected binding")
                else:
                    self.guard.side_effect = [None, routine.RoutineError("redirected target")]
                with self.assertRaises(routine.RoutineError):
                    self.read(requested)
                self.assertNotIn(self.target, [call.args[0] for call in self.reader.call_args_list])

    def test_all_legacy_clients_refuse_before_target_or_network(self):
        # Exercise the shared Windows source guard without changing the host platform.
        fake_sys = types.SimpleNamespace(platform="win32", modules=sys.modules)
        fake_os = types.SimpleNamespace(name="nt", environ=os.environ, path=os.path)
        self.stack.enter_context(patch.object(routine, "sys", fake_sys))
        self.stack.enter_context(patch.object(routine, "os", fake_os))
        self.stack.enter_context(patch.object(routine, "prepared_source", return_value={}))
        transport = self.stack.enter_context(patch.object(routine, "_Transport"))
        own_transport = self.stack.enter_context(patch.object(own, "_OwnTransport"))
        self.reader.side_effect = routine.RoutineError("missing binding")
        with self.assertRaises(routine.RoutineError):
            routine.SourceClient(self.item.thread_id, self.item.native_project_id,
                                 self.item.direction_id, self.item, self.target)
        reader = replace(self.item, profile="reader", created_epoch=1700000000)
        author = replace(reader, profile="author", token_id=uuid.uuid4().hex,
                         issuer_grant_id=uuid.uuid4().hex)
        pair = routine.OrdinaryRoles(reader, author, reader.token_id)
        for item in (reader, author):
            with self.subTest(role=item.profile), self.assertRaises(own.OwnProjectError):
                own.OwnProjectClient(item, item.direction_id, kind="v7", roles=pair)
        with self.assertRaises(routine.RoutineError):
            routine.RoleSetSource(pair, reader.native_project_id)
        self.assertNotIn(self.target, [call.args[0] for call in self.reader.call_args_list])
        transport.assert_not_called()
        own_transport.assert_not_called()

    def test_cli_rejects_path_override(self):
        doc = {"action": "get", "path": "/api/project", "binding": {
            "identity": asdict(self.item), "direction": self.item.direction_id,
            "kind": "legacy", "legacy_path": str(self.target)}}
        with patch.object(own, "OwnProjectClient") as client, self.assertRaises(ValueError):
            cli.execute(doc)
        client.assert_not_called()

    def test_valid_binding_reaches_each_client(self):
        fake_sys = types.SimpleNamespace(platform="win32", modules=sys.modules)
        fake_os = types.SimpleNamespace(name="nt", environ=os.environ, path=os.path)
        self.stack.enter_context(patch.object(routine, "sys", fake_sys))
        self.stack.enter_context(patch.object(routine, "os", fake_os))
        self.stack.enter_context(patch.object(routine, "prepared_source", return_value={}))
        self.stack.enter_context(patch.object(routine, "_Transport"))
        self.stack.enter_context(patch.object(routine, "_project_check"))
        self.stack.enter_context(patch.object(own, "_OwnTransport"))
        self.stack.enter_context(patch.object(own.OwnProjectClient, "_verify"))
        self.decrypt.side_effect = lambda data, *, protect: (
            json.dumps(self.record).encode() if data == b"protected-binding" else b"x" * 43)
        routine.SourceClient(self.item.thread_id, self.item.native_project_id,
                             self.item.direction_id, self.item)
        reader = replace(self.item, profile="reader", created_epoch=1700000000)
        author = replace(reader, profile="author", token_id=uuid.uuid4().hex,
                         issuer_grant_id=uuid.uuid4().hex)
        pair = routine.OrdinaryRoles(reader, author, reader.token_id)
        records = {item.profile: dict(version=1, identity=asdict(item),
                   path=str(self.root / (item.profile + ".dpapi")),
                   sha256=hashlib.sha256(b"protected-source").hexdigest()) for item in (reader, author)}
        self.reader.side_effect = lambda path, *, limit, error: (
            path.name.encode() if path.name.startswith("legacy-") else b"protected-source")
        def decrypt(data, *, protect):
            if data.startswith(b"legacy-"):
                return json.dumps(records[data.decode().split("-")[1]]).encode()
            return b"x" * 43
        self.decrypt.side_effect = decrypt
        routine.RoleSetSource(pair, reader.native_project_id)
        for item in (reader, author):
            own.OwnProjectClient(item, item.direction_id, kind="v7", roles=pair)

    def test_v7_each_substituted_role_is_refused_before_its_slot_and_network(self):
        self.stack.enter_context(patch.object(routine, "sys", types.SimpleNamespace(
            platform="win32", modules=sys.modules)))
        self.stack.enter_context(patch.object(routine, "os", types.SimpleNamespace(
            name="nt", environ=os.environ, path=os.path)))
        self.stack.enter_context(patch.object(routine, "prepared_source", return_value={}))
        self.stack.enter_context(patch.object(routine, "_Transport"))
        network = self.stack.enter_context(patch.object(routine, "_project_check"))
        reader = replace(self.item, profile="reader", created_epoch=1700000000)
        author = replace(reader, profile="author", token_id=uuid.uuid4().hex,
                         issuer_grant_id=uuid.uuid4().hex)
        pair = routine.OrdinaryRoles(reader, author, reader.token_id)
        records = {item.profile: dict(version=1, identity=asdict(item),
                   path=str(self.root / (item.profile + ".dpapi")),
                   sha256=hashlib.sha256(b"protected-source").hexdigest()) for item in (reader, author)}
        self.reader.side_effect = lambda path, *, limit, error: (
            path.name.encode() if path.name.startswith("legacy-") else b"protected-source")
        self.decrypt.side_effect = lambda data, *, protect: (
            json.dumps(records[data.decode().split("-")[1]]).encode()
            if data.startswith(b"legacy-") else b"x" * 43)
        for item in (reader, author):
            with self.subTest(role=item.profile):
                self.reader.reset_mock()
                records[item.profile]["identity"]["token_id"] = "foreign"
                with self.assertRaises(routine.RoutineError):
                    routine.RoleSetSource(pair, item.native_project_id)
                self.assertNotIn(self.root / (item.profile + ".dpapi"),
                                 [call.args[0] for call in self.reader.call_args_list])
                network.assert_not_called()
                records[item.profile]["identity"] = asdict(item)


@unittest.skipUnless(sys.platform.startswith("linux"), "native Linux filesystem semantics required")
class LinuxCredentialTests(unittest.TestCase):
    def test_primary_pregrant_needs_no_issued_assignment(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, XDG_DATA_HOME=directory):
            binding = routine.PrimaryPreGrantBinding("project", str(uuid.uuid4()), str(uuid.uuid4()),
                                                     "device", "designer")
            path = evidence.primary_pregrant_path(binding, routine)
            slot = routine.ProtectedStorage(binding, "primary-pregrant", path=path)
            slot.create(b"z" * 43)
            self.assertEqual(slot.read(), b"z" * 43)
            slot.remove_pregrant(b"z" * 43)
            self.assertFalse(slot.exists())

    def test_primary_slots_all_profiles_and_confirmed_proof(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, XDG_DATA_HOME=directory):
            for profile in ("author", "reader", "coordinator", "security", "designer"):
                item = identity(profile)
                slot_path, proof_path = evidence.primary_paths(item, routine)
                slot = routine.ProtectedStorage(item, "primary", path=slot_path)
                secret = (profile[0] * 43).encode("ascii")
                slot.create(secret)
                self.assertEqual(slot.read(), secret)
                self.assertEqual(stat.S_IMODE(slot_path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(slot_path.parent.stat().st_mode), 0o700)
                proof = dict(version=1, kind="primary", identity=asdict(item),
                    project_token_hash=hashlib.sha256(secret).hexdigest(),
                    issuer_receipt_sha256="a" * 64, confirmed=True)
                routine.linux_credentials.create(proof_path, json.dumps(proof).encode())
                with patch.object(routine.handoff, "_current_thread_id", return_value=item.thread_id):
                    found, verifier = evidence.accepted_primary(item, routine)
                    self.assertEqual(found.read(), secret)
                    self.assertEqual(verifier, proof["project_token_hash"])
                    with self.assertRaises(routine.RoutineError):
                        evidence.accepted_primary(replace(item, device_id="another"), routine)
                os.chmod(slot_path, 0o644)
                with self.assertRaises(routine.RoutineError):
                    slot.read()
                os.chmod(slot_path, 0o600)

    def test_symlink_and_wrong_owner_or_mode_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, XDG_DATA_HOME=directory):
            item = identity()
            path, _ = evidence.primary_paths(item, routine)
            slot = routine.ProtectedStorage(item, "primary", path=path)
            slot.create(b"x" * 43)
            path.unlink()
            path.symlink_to(Path(directory) / "missing")
            with self.assertRaises(routine.RoutineError):
                slot.read()
            path.unlink()
            path.parent.chmod(0o755)
            with self.assertRaises(routine.RoutineError):
                slot.create(b"x" * 43)
            path.parent.chmod(0o700)

    def test_two_successive_confirmed_routine_sources(self):
        from test_cux_routine_client import local_context, identity_for, proof
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, XDG_DATA_HOME=directory):
            root, current, previous, prior = Path(directory), [None], None, None
            receipts = {}
            (root / "CREATION-RECEIPT.json").write_text("{}")
            with patch.object(routine.handoff, "_current_thread_id", side_effect=lambda: current[0]), \
                 patch.object(routine.handoff, "_test_root", return_value=root), \
                 patch.object(routine.handoff, "_safe_root", return_value=root), \
                 patch.object(routine.handoff, "_read_receipt", side_effect=lambda _: receipts[current[0]]), \
                 patch.object(routine.handoff, "handle", return_value={"ownership_released": True,
                                                                      "successor_accepted": True}), \
                 patch.object(routine, "prepared_source", return_value={"operation_id": "next"}), \
                 patch.object(routine, "_Transport"), patch.object(routine, "_project_check"):
                for turn in range(2):
                    ctx, binding = local_context(directory, "successor")
                    if previous is not None:
                        operation = str(uuid.uuid5(uuid.UUID(previous), ctx.receipt["handoff_sha256"]))
                        ctx.receipt.update(source_thread_id=previous, operation_id=operation,
                                           project_id=prior["native_project_id"])
                        binding.update(predecessor_thread_id=previous, operation_id=operation)
                        for field in ("project_id", "native_project_id", "direction_id", "subject_id",
                                      "device_id", "profile", "api_only", "courier_continuity"):
                            binding[field] = prior[field]
                    item = identity_for(ctx, binding, successor=True)
                    current[0] = item.thread_id
                    operation = ctx.receipt["operation_id"]
                    secret = (b"x" if turn == 0 else b"y") * 43
                    binding["project_token_hash"] = hashlib.sha256(secret).hexdigest()
                    path = routine._recipient_path(item.thread_id, operation)
                    routine.ProtectedStorage(item, "recipient", operation=operation, path=path).create(secret)
                    record = root / ("routine-" + operation + "-successor.json")
                    record.write_text(json.dumps({"role": "successor", "actor": item.thread_id,
                                                  "binding": binding}))
                    record.with_name(record.stem + "-result.json").write_text(json.dumps(
                        {"status": "verified", "receipt": proof(binding, "confirmed")}))
                    receipts[item.thread_id] = ctx.receipt
                    source_identity = replace(item, token_id="confirmed-token", previous_known=True,
                        previous=routine.PreviousAssignment("id", ctx.receipt["source_thread_id"],
                                                            "host", "old-token"))
                    routine.SourceClient(item.thread_id, item.native_project_id, "direction", source_identity,
                        previous_source_id=ctx.receipt["source_thread_id"], previous_operation_id=operation)
                    previous, prior = item.thread_id, binding


class NamedEvidenceTests(unittest.TestCase):
    def test_release_updates_receipt_without_invalidating_confirmed_named_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            item, source, op = identity(), str(uuid.uuid4()), str(uuid.uuid4())
            scope = list(routine._NAMED_SCOPES[item.profile])
            intent = dict(operation_id=op, thread_id=item.thread_id, grant_id=item.issuer_grant_id,
                request_id=uuid.uuid4().hex, issuer_receipt_sha256="1" * 64,
                creation_receipt_sha256="2" * 64, staged_sha256="3" * 64,
                previous_sha256="4" * 64, scope_sha256=routine._document_hash(scope))
            proof = dict(intent, confirmed=True, current=True, profile=item.profile,
                         api_only=True, courier_continuity=False, scopes=scope)
            (root / f"APP4-{op}-verified.json").write_text(json.dumps(proof))
            (root / f"APP4-{op}-bound.json").write_text(json.dumps(dict(intent,
                assignment_sha256=routine._document_hash(asdict(item)))))
            receipt = dict(source_thread_id=source, operation_id=op, canonical_direction="direction",
                project_id=item.native_project_id, successor_thread_id=item.thread_id,
                project_connection="connected", handoff_sha256="a" * 64,
                ownership_release={"id": "released"}, successor_acceptance={"id": "accepted"})
            (root / "CREATION-RECEIPT.json").write_text(json.dumps(receipt))
            with patch.object(routine.handoff, "_current_thread_id", return_value=item.thread_id), \
                 patch.object(routine.handoff, "_test_root", return_value=root), \
                 patch.object(routine.handoff, "_safe_root", return_value=root), \
                 patch.object(routine.handoff, "_read_receipt", return_value=receipt), \
                 patch.object(routine.handoff, "handle", return_value={"ownership_released": True,
                                                                      "successor_accepted": True}), \
                 patch.object(routine, "_recipient_path", return_value=root / "slot"):
                _, result = evidence.accepted_named(item, "direction", source, op, routine)
                self.assertEqual(result, proof)
                with self.assertRaises(routine.RoutineError):
                    evidence.accepted_named(replace(item, token_id=uuid.uuid4().hex),
                                            "direction", source, op, routine)
