"""Owner-bound legacy materialization and native protected-store readback."""
import json
import os
import shutil
import sys
import tempfile
import unittest
import uuid
from contextlib import ExitStack
from copy import deepcopy
from dataclasses import asdict, replace
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_routine_client as core
import cux_routine_evidence as evidence
from test_cux_routine_client_device_grants import bind_actor


def identity():
    return core.AssignmentIdentity("workspace", str(uuid.uuid4()), str(uuid.uuid4()), "device",
        "direction", "principal", "token", "author", 123, True, False, True, None, "issuer")


@unittest.skipUnless(sys.platform.startswith("linux"), "real Linux credential adapter required")
class LinuxLegacyBindingTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.tmp = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.stack.enter_context(patch.dict(os.environ, {"XDG_DATA_HOME": str(self.tmp)}))
        self.item = replace(identity(), native_project_id="local-" + "d" * 32)
        previous_cwd = Path.cwd()
        self.addCleanup(os.chdir, previous_cwd)
        self.stack.enter_context(patch.dict(os.environ, CODEX_HOME=str(self.tmp / "codex"),
                                            CODEX_THREAD_ID=self.item.thread_id))
        ctx = bind_actor(self.tmp, self.item.native_project_id, self.item.thread_id, self.item.thread_id,
                         self.item.device_id)
        os.chdir(ctx.project_root)
        self.item = replace(self.item, native_project_id=ctx.project_id,
                            thread_id=ctx.thread_id, device_id=ctx.device_id)
        self.operation = str(uuid.uuid4())
        self.digest = "a" * 64
        self.account = core._storage_account(self.item, "source")
        self.target = core.linux_credentials.root() / self.item.thread_id / "historical.json"
        core.linux_credentials.prepare(self.target)
        self.secret = "a" * 43
        core.linux_credentials.create(self.target, json.dumps(
            {"account": self.account, "secret": self.secret}).encode())
        self.slot = core.ProtectedStorage(self.item, "source")
        owner = {key: getattr(self.item, key) for key in core.grant_flow.wire._B}
        binding = dict(token_id=self.item.token_id, profile="author", scope=["read"], restrictions=dict(
            project_id=self.item.project_id, device_id=self.item.device_id,
            native_project_id=self.item.native_project_id, approval_ref="approval", deny=[],
            not_before=None, expires_at=None, conditions={}))
        self.assignment = {"assignment": dict(owner, grant_id="grant", bindings=[binding]),
                           "current": True, "confirmed": True}
        self.owner = dict(thread_id=self.item.thread_id, device_id=self.item.device_id,
                          profile=self.item.profile, path=str(self.target), confirmed=True)
        self.receipt = dict(checkpoint_revisions=[], creation_attempts=[], creation_reconciliations=[],
                            orphan_duplicates=[], succession_readback_confirmed=False)
        self.stack.enter_context(patch.object(core.handoff, "_current_thread_id", return_value=self.item.thread_id))
        self.stack.enter_context(patch.object(core.handoff, "_create_lock_path", return_value=self.tmp / "create.lock"))
        self.stack.enter_context(patch.object(core.handoff, "_open_create_lock_file", return_value=None))
        self.stack.enter_context(patch.object(core, "prepared_source", return_value={
            "operation_id": self.operation, "handoff_sha256": self.digest}))
        self.stack.enter_context(patch.object(core.creation, "load_checkpoint", return_value=(self.tmp, self.receipt)))
        reply = dict(owner, grant_id="grant", bindings=[binding], current=True, confirmed=True)
        self.request = self.stack.enter_context(patch.object(core.grant_flow.wire.DeviceGrantTransport,
                                                            "request", return_value=(200, reply)))

    def materialize(self, **overrides):
        args = dict(expected_operation=self.operation, expected_sha256=self.digest,
                    expected_revision=0, core=core)
        args.update(overrides)
        return evidence.materialize_legacy_binding(self.item, self.assignment, asdict(self.item),
                                                  self.owner, str(self.target), **args)

    def test_materialize_read_again_and_repeat_after_get(self):
        self.assertEqual(self.materialize(), {"status": "ready"})
        self.assertEqual(core.ProtectedStorage(self.item, "source").read(), self.secret.encode())
        before = core.linux_credentials.read(self.slot._path)
        self.assertEqual(self.materialize(), {"status": "ready"})
        self.assertEqual(self.request.call_count, 2)
        self.assertEqual(core.linux_credentials.read(self.slot._path), before)
        core.linux_credentials.remove(self.slot._path)
        with self.assertRaises(core.RoutineError):
            core.ProtectedStorage(self.item, "source").read()

    def test_conflict_and_bad_independent_data_stop_before_get(self):
        core.linux_credentials.create(self.slot._path, b"broken")
        with self.assertRaises(core.RoutineError):
            self.materialize()
        self.request.assert_not_called()
        core.linux_credentials.remove(self.slot._path)
        self.assignment["current"] = False
        with self.assertRaises(core.RoutineError):
            self.materialize()
        self.request.assert_not_called()

    def test_revision_and_changed_file_stop_publication(self):
        with self.assertRaises(core.RoutineError):
            self.materialize(expected_revision=1)
        self.request.assert_not_called()
        def mutate(*args, **kwargs):
            core.linux_credentials.remove(self.target)
            core.linux_credentials.create(self.target, b"changed")
            return self.request.return_value
        self.request.side_effect = mutate
        with self.assertRaises(core.RoutineError):
            self.materialize()
        self.assertFalse(core.linux_credentials.exists(self.slot._path))

    def test_existing_source_format_is_preserved(self):
        core.linux_credentials.create(self.slot._path, json.dumps(
            {"account": self.account, "secret": self.secret}).encode())
        self.assertEqual(self.slot.read(), self.secret.encode())
        with self.assertRaises(core.RoutineError):
            self.materialize()
        self.request.assert_not_called()

    def test_strict_source_rejects_replacement_with_old_format(self):
        self.assertEqual(self.materialize(), {"status": "ready"})
        strict = core.ProtectedStorage(self.item, "source", require_legacy_binding=True)
        self.assertEqual(strict.read(), self.secret.encode())
        core.linux_credentials.remove(self.slot._path)
        core.linux_credentials.create(self.slot._path, json.dumps(
            {"account": self.account, "secret": self.secret}).encode())
        self.assertEqual(self.slot.read(), self.secret.encode())
        with self.assertRaises(core.RoutineError):
            strict.read()
        with self.assertRaises(core.RoutineError):
            self.materialize()

    def reconciled(self):
        old = "b" * 64
        record = dict(operation_id=self.operation, old_direction="old", new_direction=self.item.direction_id,
                      expected_revision_count=1, old_handoff_sha256=old, new_handoff_sha256=self.digest,
                      evidence_ref="confirmed", evidence_sha256="c" * 64,
                      assignment_sha256=core._document_hash(self.assignment))
        self.receipt.update(source_thread_id=self.item.thread_id, project_id=self.item.native_project_id,
                            operation_id=self.operation, canonical_direction=self.item.direction_id,
                            handoff_sha256=self.digest, checkpoint_revisions=[old], direction_reconciliations=[record])
        return record

    def test_reconciled_assignment_and_duplicate(self):
        self.reconciled()
        self.assertEqual(self.materialize(expected_revision=1), {"status": "ready"})
        self.assertEqual(self.materialize(expected_revision=1), {"status": "ready"})
        self.assertEqual(self.request.call_count, 2)

    def test_reconciliation_inconsistencies_stop_before_file_read(self):
        original = deepcopy(self.reconciled())
        for field in original:
            with self.subTest(field=field):
                self.receipt["direction_reconciliations"] = [dict(original)]
                del self.receipt["direction_reconciliations"][0][field]
                with patch("cux_routine_evidence_legacy._target_bytes") as reader:
                    with self.assertRaises(core.RoutineError):
                        self.materialize(expected_revision=1)
                    reader.assert_not_called()
        for field in original:
            with self.subTest(changed=field):
                self.receipt["direction_reconciliations"] = [dict(original)]
                self.receipt["direction_reconciliations"][0][field] = None
                with patch("cux_routine_evidence_legacy._target_bytes") as reader:
                    with self.assertRaises(core.RoutineError):
                        self.materialize(expected_revision=1)
                    reader.assert_not_called()
        self.receipt["direction_reconciliations"] = [original]
        self.assignment["assignment"]["bindings"][0]["restrictions"]["approval_ref"] = "other"
        with patch("cux_routine_evidence_legacy._target_bytes") as reader:
            with self.assertRaises(core.RoutineError):
                self.materialize(expected_revision=1)
            reader.assert_not_called()
        self.request.assert_not_called()

    def test_valid_but_different_reconciliation_digests_are_rejected(self):
        original = deepcopy(self.reconciled())
        for field in ("old_handoff_sha256", "new_handoff_sha256", "assignment_sha256"):
            with self.subTest(field=field):
                self.receipt["direction_reconciliations"] = [dict(original, **{field: "d" * 64})]
                with patch("cux_routine_evidence_legacy._target_bytes") as reader:
                    with self.assertRaises(core.RoutineError):
                        self.materialize(expected_revision=1)
                    reader.assert_not_called()
        self.request.assert_not_called()

    def test_receipt_mismatch_and_incomplete_history_stop_before_file_read(self):
        original = deepcopy(self.receipt)
        self.reconciled()
        complete = deepcopy(self.receipt)
        for field in ("source_thread_id", "project_id", "operation_id", "canonical_direction", "handoff_sha256"):
            with self.subTest(field=field):
                self.receipt.clear()
                self.receipt.update(deepcopy(complete))
                self.receipt[field] = "other"
                with patch("cux_routine_evidence_legacy._target_bytes") as reader:
                    with self.assertRaises(core.RoutineError):
                        self.materialize(expected_revision=1)
                    reader.assert_not_called()
        self.receipt.clear()
        self.receipt.update(original, direction_reconciliations=None)
        with patch("cux_routine_evidence_legacy._target_bytes") as reader:
            with self.assertRaises(core.RoutineError):
                self.materialize()
            reader.assert_not_called()
        self.request.assert_not_called()

    def test_reconciliation_change_during_get_stops_publication(self):
        self.reconciled()
        def mutate(*args, **kwargs):
            self.receipt["direction_reconciliations"][-1]["assignment_sha256"] = "d" * 64
            return self.request.return_value
        self.request.side_effect = mutate
        with self.assertRaises(core.RoutineError):
            self.materialize(expected_revision=1)
        self.assertFalse(core.linux_credentials.exists(self.slot._path))

    def test_confirmed_previous_assignment(self):
        previous = core.PreviousAssignment("approval", str(uuid.uuid4()), "host", "predecessor")
        self.item = replace(self.item, previous=previous)
        self.account = core._storage_account(self.item, "source")
        core.linux_credentials.remove(self.target)
        core.linux_credentials.create(self.target, json.dumps(
            {"account": self.account, "secret": self.secret}).encode())
        self.slot = core.ProtectedStorage(self.item, "source")
        self.reconciled()
        self.assertEqual(self.materialize(expected_revision=1), {"status": "ready"})

    def test_duplicate_assignment_and_conflicting_previous_are_rejected(self):
        binding = self.assignment["assignment"]["bindings"][0]
        self.assignment["assignment"]["bindings"].append(deepcopy(binding))
        with patch("cux_routine_evidence_legacy._target_bytes") as reader:
            with self.assertRaises(core.RoutineError):
                self.materialize()
            reader.assert_not_called()
        self.assignment["assignment"]["bindings"].pop()
        self.item = replace(self.item, previous=core.PreviousAssignment(
            "different-approval", str(uuid.uuid4()), "host", "predecessor"))
        with patch("cux_routine_evidence_legacy._target_bytes") as reader:
            with self.assertRaises(core.RoutineError):
                self.materialize()
            reader.assert_not_called()
        self.request.assert_not_called()

    def test_each_independent_identity_field_is_required_before_source_read(self):
        for field in asdict(self.item):
            with self.subTest(field=field):
                supplied = asdict(self.item)
                supplied[field] = {"id": "other"} if field == "previous" else None
                with patch("cux_routine_evidence_legacy._target_bytes") as reader:
                    with self.assertRaises(core.RoutineError):
                        evidence.materialize_legacy_binding(
                            self.item, self.assignment, supplied, self.owner, str(self.target),
                            expected_operation=self.operation, expected_sha256=self.digest,
                            expected_revision=0, core=core)
                    reader.assert_not_called()
        self.request.assert_not_called()

    def test_response_mismatch_and_unknown_result_do_not_publish(self):
        good = self.request.return_value[1]
        for key in ("project_id", "native_project_id", "thread_id", "device_id", "direction_id",
                    "principal_user_id", "grant_id", "bindings", "current", "confirmed"):
            with self.subTest(field=key):
                response = dict(good)
                response[key] = None
                self.request.return_value = (200, response)
                with self.assertRaises(core.RoutineError):
                    self.materialize()
                self.assertFalse(core.linux_credentials.exists(self.slot._path))
        self.request.return_value = (None, None)
        with self.assertRaises(core.RoutineError):
            self.materialize()
        self.assertFalse(core.linux_credentials.exists(self.slot._path))

    def test_competing_binding_is_not_overwritten(self):
        def compete(*args, **kwargs):
            core.linux_credentials.create(self.slot._path, b"other")
            return self.request.return_value
        self.request.side_effect = compete
        with self.assertRaises(core.RoutineError):
            self.materialize()
        self.assertEqual(core.linux_credentials.read(self.slot._path), b"other")


@unittest.skipUnless(os.name == "nt", "real Windows CurrentUser DPAPI required")
class WindowsLegacyBindingTests(unittest.TestCase):
    def test_real_current_user_binding_and_changed_file(self):
        item = identity()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "historical.dpapi"
            target.write_bytes(core._dpapi(b"a" * 43, protect=True))
            operation, digest = str(uuid.uuid4()), "a" * 64
            owner = {key: getattr(item, key) for key in core.grant_flow.wire._B}
            row = dict(token_id=item.token_id, profile="author", scope=["read"], restrictions=dict(
                project_id=item.project_id, device_id=item.device_id, native_project_id=item.native_project_id,
                approval_ref="approval", deny=[], not_before=None, expires_at=None, conditions={}))
            assignment = {"assignment": dict(owner, grant_id="grant", bindings=[row]),
                          "current": True, "confirmed": True}
            proof = dict(thread_id=item.thread_id, device_id=item.device_id, profile=item.profile,
                         path=str(target), confirmed=True)
            receipt = dict(checkpoint_revisions=[], creation_attempts=[], creation_reconciliations=[],
                           orphan_duplicates=[], succession_readback_confirmed=False)
            response = dict(owner, grant_id="grant", bindings=[row], current=True, confirmed=True)
            with ExitStack() as stack:
                project_path = str(root / "project")
                long_project_path = ("\\\\?\\UNC\\" + project_path[2:] if project_path.startswith("\\\\")
                                     else "\\\\?\\" + project_path)

                def cleanup_project():
                    shutil.rmtree(long_project_path)
                    with self.assertRaises(FileNotFoundError):
                        os.stat(long_project_path)

                stack.callback(cleanup_project)
                stack.enter_context(patch.object(core.handoff, "_current_thread_id", return_value=item.thread_id))
                stack.enter_context(patch.dict(os.environ, CODEX_HOME=str(root / "codex"), CODEX_THREAD_ID=item.thread_id))
                previous_cwd = Path.cwd()
                stack.callback(os.chdir, previous_cwd)
                ctx = bind_actor(root, item.native_project_id, item.thread_id, item.thread_id, item.device_id)
                os.chdir(ctx.project_root)
                binding = core.project_storage.credential_path(
                    item.thread_id, "legacy-author-binding.dpapi", identity=item, error=core.RoutineError)
                unit = f"credentials/{ctx.device_id}/{ctx.thread_id}/{binding.name}"
                core.project_storage.attest_unit(ctx, unit, dict(
                    kind="new", evidence_ref="isolated-test", revision="initial", members={".": None}))
                stack.enter_context(patch.object(core.handoff, "_create_lock_path", return_value=root / "create.lock"))
                stack.enter_context(patch.object(core.handoff, "_open_create_lock_file", return_value=None))
                stack.enter_context(patch.object(core, "prepared_source", return_value={
                    "operation_id": operation, "handoff_sha256": digest}))
                stack.enter_context(patch.object(core.creation, "load_checkpoint", return_value=(root, receipt)))
                request = stack.enter_context(patch.object(core.grant_flow.wire.DeviceGrantTransport,
                                                           "request", return_value=(200, response)))
                kwargs = dict(expected_operation=operation, expected_sha256=digest, expected_revision=0, core=core)
                for index, bad in enumerate((str(root / "historical.txt"), r"\\server\share\historical.dpapi",
                            r"\\?\C:\historical.dpapi", r"C:\historical.dpapi:stream",
                            r"C:\NUL.dpapi", str(root))):
                    with self.subTest(path_case=index), patch("cux_routine_evidence_legacy._target_bytes") as reader:
                        invalid_proof = dict(proof, path=bad)
                        with self.assertRaises(core.RoutineError) as failure:
                            evidence.materialize_legacy_binding(item, assignment, asdict(item), invalid_proof, bad, **kwargs)
                        self.assertNotIn(bad, str(failure.exception))
                        reader.assert_not_called()
                request.assert_not_called()
                bad_dir = root / "directory.dpapi"
                bad_dir.mkdir()
                with patch.object(core.windows_dpapi, "read_file") as reader:
                    with self.assertRaises(core.RoutineError):
                        evidence.materialize_legacy_binding(item, assignment, asdict(item),
                            dict(proof, path=str(bad_dir)), str(bad_dir), **kwargs)
                    reader.assert_not_called()
                request.assert_not_called()
                self.assertEqual(evidence.materialize_legacy_binding(
                    item, assignment, asdict(item), proof, str(target), **kwargs), {"status": "ready"})
                original = binding.read_bytes()
                self.assertEqual(core.ProtectedStorage(item, "source").read(), b"a" * 43)
                self.assertEqual(core.ProtectedStorage(item, "source", require_legacy_binding=True).read(), b"a" * 43)
                proof["device_id"] = "other"
                with self.assertRaises(core.RoutineError):
                    evidence.materialize_legacy_binding(item, assignment, asdict(item), proof, str(target), **kwargs)
                self.assertEqual(binding.read_bytes(), original)
                target.write_bytes(core._dpapi(b"b" * 43, protect=True))
                with self.assertRaises(core.RoutineError):
                    core.ProtectedStorage(item, "source").read()


if __name__ == "__main__":
    unittest.main()
