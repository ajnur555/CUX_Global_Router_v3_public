"""N+2 source continuation through the real Linux protected credential files."""
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch


_TESTS = Path(__file__).resolve().parent
_PRIVATE = _TESTS.parent
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_PRIVATE / "cux-v3" / "tools"))

import cux_routine_client as core
import cux_routine_evidence as evidence
import cux_routine_client_device_grants as grants


def _helper_class():
    # Keep the existing two-generation client helpers as the only rotation implementation.
    from test_cux_routine_client_device_grants import RoutineClientTwoGenerationIssuerTests

    return RoutineClientTwoGenerationIssuerTests


class _N2Context:
    def __init__(self, root):
        self.root = Path(root)
        self.stack = ExitStack()
        self._assertions = unittest.TestCase()
        self.xdg = self.root / "xdg"
        self.codex_home = self.root / "codex"
        self.stack.enter_context(patch.dict(os.environ, {
            "XDG_DATA_HOME": str(self.xdg),
            "XDG_STATE_HOME": str(self.root / "state"),
            "CODEX_HOME": str(self.codex_home),
        }))
        self.stack.enter_context(patch.object(
            core.handoff, "_successor_profile",
            side_effect=lambda source_id, thinking=None, **kwargs: {
                "successor_model": "gpt-6.3-astra",
                "successor_thinking": thinking or "xhigh",
            },
        ))
        self._before_pending = None

    def __getattr__(self, name):
        if name.startswith("assert") or name == "fail":
            return getattr(self._assertions, name)
        raise AttributeError(name)

    def doCleanups(self):
        self.stack.close()

    def _handle(self, actor, request):
        payload = request
        if request.get("action") == "mark_pending_creation" and self._before_pending is not None:
            before_pending, self._before_pending = self._before_pending, None
            before_pending()
            payload = dict(request)
            access = dict(payload["successor_access_preflight"])
            access["canonical_direction"] = self.direction_id
            payload["successor_access_preflight"] = access
        return _helper_class()._handle(self, actor, payload)

    def _receipt(self, source_id):
        return _helper_class()._receipt(self, source_id)

    def _write_native_session_input(self, thread_id):
        return _helper_class()._write_native_session_input(self, thread_id)

    def _create_pair(self, source_id, successor_id, source_title):
        return _helper_class()._create_pair(self, source_id, successor_id, source_title)

    def _pending(self, sender):
        return _helper_class()._pending(sender)

    def _rotate(self, source, targets, credentials, source_id, successor_id, new_token_id):
        return _helper_class()._rotate(self, source, targets, credentials,
                                       source_id, successor_id, new_token_id)

    def _release_accept(self, source_id, successor_id, readback_ref):
        return _helper_class()._release_accept(self, source_id, successor_id, readback_ref)

    @staticmethod
    def _owner(assignment):
        return _helper_class()._owner(assignment)

    @staticmethod
    def _me(assignment, binding):
        return _helper_class()._me(assignment, binding)


def _assignment_wire(*, api_project_id, native_project_id, source_id, device_id,
                     direction_id, principal_user_id, grant_id, token_id):
    owner = {
        "project_id": api_project_id,
        "native_project_id": native_project_id,
        "thread_id": source_id,
        "device_id": device_id,
        "direction_id": direction_id,
        "principal_user_id": principal_user_id,
    }
    binding = {
        "token_id": token_id,
        "profile": "author",
        "scope": sorted(core._NAMED_SCOPES["author"]),
        "restrictions": {
            "project_id": api_project_id,
            "native_project_id": native_project_id,
            "device_id": device_id,
            "approval_ref": "test-approval",
            "deny": [],
            "not_before": None,
            "expires_at": None,
            "conditions": {"issuer_generation": True},
        },
    }
    return dict(owner, grant_id=grant_id, bindings=[binding])


def _first_process(root):
    context = _N2Context(root)
    try:
        source_id, successor_id = str(uuid.uuid4()), str(uuid.uuid4())
        native_project_id = str(uuid.uuid4())
        api_project_id = "test-api-" + str(uuid.uuid4())
        old_direction, direction_id = "issuer.legacy", "issuer.rotate"
        device_id, principal_user_id = "test-device", "test-principal"
        grant_id, token_id = "grant-" + str(uuid.uuid4()), "token-" + str(uuid.uuid4())
        context.project_id, context.direction_id = native_project_id, old_direction
        result = {}

        def reconcile_and_materialize():
            receipt = context._receipt(source_id)
            context.assertEqual(receipt["state"], "prepared")
            context.assertEqual(receipt["creation_attempt"], 0)
            context.assertEqual(receipt["checkpoint_revisions"], [])
            operation_id, old_sha256 = receipt["operation_id"], receipt["handoff_sha256"]
            assignment_wire = _assignment_wire(
                api_project_id=api_project_id,
                native_project_id=native_project_id,
                source_id=source_id,
                device_id=device_id,
                direction_id=direction_id,
                principal_user_id=principal_user_id,
                grant_id=grant_id,
                token_id=token_id,
            )
            binding = assignment_wire["bindings"][0]
            previous_owner = {
                "api_project_id": api_project_id,
                "native_project_id": native_project_id,
                "thread_id": source_id,
                "device_id": device_id,
                "principal_user_id": principal_user_id,
                "direction_id": old_direction,
                "host_id": "local",
                "cwd": "F:\\GPT",
                "bindings": [{key: binding[key] for key in ("profile", "scope", "restrictions")}],
            }
            native_context = {
                "thread_id": source_id,
                "host_id": "local",
                "cwd": "F:\\GPT",
                "api_project_id": api_project_id,
                "native_project_id": native_project_id,
                "observed_at_epoch_ms": int(time.time() * 1000),
            }
            reconciled = context._handle(source_id, {
                "action": "reconcile_prepared_direction",
                "source_thread_id": source_id,
                "operation_id": operation_id,
                "handoff_sha256": old_sha256,
                "expected_direction": old_direction,
                "expected_revision_count": len(receipt["checkpoint_revisions"]) + 1,
                "evidence_ref": "test-input:current-assignment-readback",
                "assignment": {"assignment": assignment_wire, "current": True, "confirmed": True},
                "previous_owner": previous_owner,
                "native_context": native_context,
            })
            receipt = context._receipt(source_id)
            context.assertEqual(reconciled["status"], "prepared")
            context.assertTrue(reconciled["direction_reconciled"])
            context.assertEqual(receipt["canonical_direction"], direction_id)
            context.assertEqual(receipt["state"], "prepared")
            context.assertEqual(receipt["creation_attempt"], 0)
            context.direction_id = direction_id

            identity_values = {
                "project_id": api_project_id,
                "native_project_id": native_project_id,
                "thread_id": source_id,
                "device_id": device_id,
                "direction_id": direction_id,
                "principal_user_id": principal_user_id,
                "token_id": token_id,
                "profile": "author",
                "created_epoch": 1,
                "api_only": True,
                "courier_continuity": False,
                "previous_known": True,
                "previous": None,
                "issuer_grant_id": grant_id,
            }
            identity = core.AssignmentIdentity(**identity_values)
            independent_identity = dict(identity_values)
            assignment = {"assignment": assignment_wire, "current": True, "confirmed": True}
            target = core.linux_credentials.root() / source_id / "historical.json"
            slot = core.ProtectedStorage(identity, "source")
            account = core._storage_account(identity, "source")
            secret = secrets.token_urlsafe(32)
            protected = json.dumps({"account": account, "secret": secret},
                                   sort_keys=True, separators=(",", ":")).encode("utf-8")
            core.linux_credentials.prepare(target)
            core.linux_credentials.create(target, protected)

            def materialize_boundary(operation, keys, *, identity):
                context.assertEqual(operation, "me")
                context.assertEqual(identity["project_id"], api_project_id)
                context.assertEqual(identity["device_id"], device_id)
                context.assertEqual(identity["direction_id"], direction_id)
                context.assertEqual(len(keys), 1)
                presented = keys[0].encode("ascii") if isinstance(keys[0], str) else keys[0]
                presented_sha256 = hashlib.sha256(presented).hexdigest()
                context.assertEqual(presented_sha256, hashlib.sha256(secret.encode("ascii")).hexdigest(),
                                    "materialization presented a different source key")
                return context._me(assignment_wire, binding)

            with patch.dict(os.environ, {"CODEX_THREAD_ID": source_id}):
                with patch.object(grants.DeviceGrantTransport, "request",
                                  side_effect=materialize_boundary) as boundary:
                    ready = evidence.materialize_legacy_binding(
                        identity, assignment, independent_identity,
                        {"thread_id": source_id, "device_id": device_id, "profile": "author",
                         "path": str(target), "confirmed": True},
                        str(target), expected_operation=operation_id,
                        expected_sha256=receipt["handoff_sha256"],
                        expected_revision=len(receipt["checkpoint_revisions"]), core=core)
            context.assertEqual(ready, {"status": "ready"})
            context.assertEqual(boundary.call_count, 1)
            result.update(
                operation_id=operation_id,
                direction_id=direction_id,
                assignment_wire=assignment_wire,
                identity=independent_identity,
                source_path=str(target),
                binding_path=str(slot._path),
                replacement_path=str(target.with_name("replacement.json")),
                binding_replacement_path=str(slot._path.with_name("legacy-source-format.json")),
                materialized_key_sha256=hashlib.sha256(secret.encode("ascii")).hexdigest(),
                account=account,
            )
            replacement = json.dumps({"account": account, "secret": secret},
                                     sort_keys=True, separators=(", ", ": ")).encode("utf-8")
            context.assertNotEqual(hashlib.sha256(protected).digest(),
                                   hashlib.sha256(replacement).digest())
            replacement_path = Path(result["replacement_path"])
            core.linux_credentials.prepare(replacement_path)
            core.linux_credentials.create(replacement_path, replacement)
            binding_replacement_path = Path(result["binding_replacement_path"])
            legacy_source_format = json.dumps({"account": account, "secret": secret},
                                              sort_keys=True, separators=(",", ":")).encode("utf-8")
            core.linux_credentials.prepare(binding_replacement_path)
            core.linux_credentials.create(binding_replacement_path, legacy_source_format)
            after_b = context._receipt(source_id)
            context.assertEqual(after_b["state"], "prepared")
            context.assertEqual(after_b["creation_attempt"], 0)
            context.assertEqual(len(after_b["checkpoint_revisions"]), 1)

        context._before_pending = reconcile_and_materialize
        receipt = context._create_pair(source_id, successor_id, "Legacy continuation source")
        created = context._receipt(source_id)
        context.assertEqual(created["state"], "created")
        context.assertEqual(created["operation_id"], result["operation_id"])
        context.assertEqual(created["canonical_direction"], result["direction_id"])
        manifest = {
            "source_thread_id": source_id,
            "successor_thread_id": successor_id,
            "project_id": native_project_id,
            "direction_id": result["direction_id"],
            "operation_id": result["operation_id"],
            "source": result["assignment_wire"],
            "identity": result["identity"],
            "source_path": result["source_path"],
            "binding_path": result["binding_path"],
            "replacement_path": result["replacement_path"],
            "binding_replacement_path": result["binding_replacement_path"],
            "materialized_key_sha256": result["materialized_key_sha256"],
        }
        (context.root / "metadata.json").write_text(
            json.dumps(manifest, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    finally:
        context.doCleanups()


def _key_digest(value):
    data = value.encode("ascii") if isinstance(value, str) else value
    return hashlib.sha256(data).hexdigest()


def _capture_request_digests(context, calls):
    for call in calls:
        args = call.args
        if not args or args[0] != "me" or len(args) < 2:
            continue
        keys = args[1]
        if type(keys) is list and len(keys) == 1:
            context._source_boundary_digests.append(_key_digest(keys[0]))


def _second_process(root, case):
    context = _N2Context(root)
    try:
        manifest = json.loads((context.root / "metadata.json").read_text(encoding="utf-8"))
        source_id = manifest["source_thread_id"]
        successor_id = manifest["successor_thread_id"]
        source = manifest["source"]
        context.project_id = manifest["project_id"]
        context.direction_id = manifest["direction_id"]
        identity = core.AssignmentIdentity(**manifest["identity"])
        slot = core.ProtectedStorage(identity, "source", require_legacy_binding=True)
        context._source_boundary_digests = []
        boundary_patch = patch.object(grants.DeviceGrantTransport, "request")
        transport = boundary_patch.start()
        context.stack.callback(boundary_patch.stop)
        context.transport = transport

        if case != "positive":
            targets = None
            with patch.dict(os.environ, {"CODEX_THREAD_ID": successor_id}):
                targets = core.RecipientClient.prepare_device_grants(source)
            try:
                context._rotate(source, targets, [slot], source_id, successor_id,
                                "token-" + str(uuid.uuid4()))
            except core.RoutineError:
                pass
            else:
                context.fail("invalid B or replaced source file reached the device-grant request boundary")
            transport.assert_not_called()
            return

        reset_mock = transport.reset_mock

        reset_count = 0

        def preserve_request_digests(*args, **kwargs):
            nonlocal reset_count
            reset_count += 1
            if reset_count == 2:
                _capture_request_digests(context, transport.call_args_list)
            return reset_mock(*args, **kwargs)

        transport.reset_mock = preserve_request_digests
        with patch.dict(os.environ, {"CODEX_THREAD_ID": successor_id}):
            targets = core.RecipientClient.prepare_device_grants(source)
        sender, recipient, confirmed, readback_ref = context._rotate(
            source, targets, [slot], source_id, successor_id, "token-" + str(uuid.uuid4()))
        context.assertTrue(sender.keys)
        context.assertEqual(_key_digest(sender.keys[0]), manifest["materialized_key_sha256"])
        context.assertTrue(context._source_boundary_digests)
        context.assertEqual(context._source_boundary_digests[0], manifest["materialized_key_sha256"],
                            "N+2 did not present the materialized source key at the external boundary")
        context.assertEqual(confirmed["status"], "confirmed")
        context.assertTrue(confirmed["old_credential_revoked"])
        context.assertIsNotNone(sender.journal.load("confirmed"))
        revoked = dict(confirmed)
        revoked.pop("principal_user_id")
        revoked["bindings"] = [
            {key: binding[key] for key in ("source_token_id", "token_id")}
            for binding in confirmed["bindings"]
        ]
        context.assertEqual(sender.journal.load("confirmed"), grants._encode(revoked))
        context.assertEqual(recipient.journal.load("confirmed"), grants._encode(confirmed))

        stage_bytes = sender.origin.load("T")
        context.assertIsNotNone(stage_bytes)
        stage = grants._saved(stage_bytes, grants.stage_bytes)
        context.assertEqual(stage["operation_id"], manifest["operation_id"])
        context.assertEqual(stage["successor_thread_id"], successor_id)
        stage_digest = grants.request_digest(stage_bytes)
        stage_binding = stage["bindings"][0]

        accepted, released_receipt = context._release_accept(source_id, successor_id, readback_ref)
        context.assertTrue(accepted["ownership_accepted"])
        context.assertEqual(released_receipt["operation_id"], manifest["operation_id"])
        context.assertEqual(released_receipt["successor_thread_id"], successor_id)
        context.assertTrue(released_receipt.get("ownership_release"))
        receipt = context._receipt(source_id)
        context.assertEqual(receipt["operation_id"], manifest["operation_id"])
        context.assertEqual(receipt["successor_thread_id"], successor_id)
        context.assertEqual(receipt["canonical_direction"], manifest["direction_id"])
        context.assertEqual(receipt["device_grant_rotation"]["operation_id"], manifest["operation_id"])
        context.assertEqual(receipt["device_grant_rotation"]["stage_digest"], stage_digest)
        context.assertEqual(receipt["device_grant_rotation"]["stage_handoff_sha256"],
                            stage["handoff_sha256"])
        context.assertEqual(receipt["device_grant_rotation"]["readback_sha256"], receipt["handoff_sha256"])
        context.assertTrue(core.creation.known_binding_digest(
            receipt, receipt["device_grant_rotation"]["stage_handoff_sha256"]))
        context.assertEqual(receipt["succession_readback_ref"], readback_ref)
        context.assertEqual(core.creation.device_grant_ref(receipt, core.RoutineError), readback_ref)
        revisions = receipt["routine_device_grant_receipt_revisions"]
        context.assertEqual(len(revisions), 1)
        context.assertEqual(revisions[0]["stage_digest"], stage_digest)
        context.assertEqual(revisions[0]["stage_handoff_sha256"], stage["handoff_sha256"])
        context.assertTrue(receipt.get("ownership_release"))
        context.assertTrue(receipt.get("successor_acceptance"))
        context.assertEqual(receipt["ownership_release"], released_receipt["ownership_release"])

        confirmed_binding = confirmed["bindings"][0]
        successor_source = dict(
            source,
            thread_id=successor_id,
            bindings=[{key: value for key, value in confirmed_binding.items()
                       if key != "source_token_id"}],
        )
        accepted_owner = context._owner(successor_source)
        source_token_id = confirmed_binding["source_token_id"]
        context.assertEqual(stage_binding["source_token_id"], source_token_id)
        with patch.dict(os.environ, {"CODEX_THREAD_ID": successor_id}):
            accepted_slot = core.ProtectedStorage.device_key(
                accepted_owner, manifest["operation_id"], source_token_id)
            accepted_key = accepted_slot.read()
            context.assertEqual(_key_digest(accepted_key), stage_binding["new_token_hash"])
            successor_status = core.handoff.handle({
                "action": "bootstrap_status",
                "source_thread_id": source_id,
                "successor_thread_id": successor_id,
                "project_id": manifest["project_id"],
                "operation_id": manifest["operation_id"],
                "handoff_sha256": receipt["handoff_sha256"],
            })
        context.assertTrue(accepted_key)
        context.assertEqual(accepted_slot._identity.label, "key:" + source_token_id)
        with patch.dict(os.environ, {"CODEX_THREAD_ID": source_id}):
            source_status = core.handoff.handle({
                "action": "status",
                "source_thread_id": source_id,
            })
        context.assertEqual(source_status["status"], receipt["state"])
        for status in (source_status, successor_status):
            context.assertTrue(status["ownership_released"])
            context.assertTrue(status["successor_accepted"])
    finally:
        context.doCleanups()


def worker_main(case, root):
    if case == "first":
        _first_process(root)
    else:
        _second_process(root, case)
    return 0


@unittest.skipUnless(sys.platform.startswith("linux"), "real Linux credential adapter required")
class LegacyContinuationProcessTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))

    def _process(self, case):
        completed = subprocess.run(
            [sys.executable, "-I", "-B", str(__file__), "--worker", case, str(self.root)],
            cwd=str(_TESTS), capture_output=True, text=True, check=False, timeout=60)
        self.assertEqual(completed.returncode, 0, completed.stderr or completed.stdout)

    def _first_then(self, case):
        self._process("first")
        manifest = json.loads((self.root / "metadata.json").read_text(encoding="utf-8"))
        if case == "missing_binding":
            Path(manifest["binding_path"]).unlink()
        elif case == "corrupt_binding":
            Path(manifest["binding_path"]).write_bytes(b"not a legacy binding")
        elif case == "replaced_source":
            os.replace(manifest["replacement_path"], manifest["source_path"])
        elif case == "legacy_format_replacement":
            os.replace(manifest["binding_replacement_path"], manifest["binding_path"])
        self._process(case)

    def test_prepared_direction_and_legacy_binding_continue_after_process_exit(self):
        self._first_then("positive")

    def test_missing_legacy_binding_stops_before_device_grant_request(self):
        self._first_then("missing_binding")

    def test_corrupt_legacy_binding_stops_before_device_grant_request(self):
        self._first_then("corrupt_binding")

    def test_replaced_legacy_source_file_stops_before_device_grant_request(self):
        self._first_then("replaced_source")

    def test_legacy_format_replacement_of_binding_stops_before_device_grant_request(self):
        self._first_then("legacy_format_replacement")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--worker":
        raise SystemExit(worker_main(sys.argv[2], sys.argv[3]))
    unittest.main()
