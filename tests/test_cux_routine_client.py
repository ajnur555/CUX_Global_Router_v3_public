"""Unit coverage of local Routine primitives; no live client is installed here."""
import sys
import hashlib
import json
import tempfile
import threading
import unittest
import uuid
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_routine_client as routine
import test_cux_routine_client_device_grants as projects
import test_cux_routine_client_storage as storage_tests
def local_context(directory, role="source", *, case=None, previous=None, title="Task v1.2", direction="direction", native_project_id=None):
    source, successor, project = str(uuid.uuid4()), str(uuid.uuid4()), native_project_id or str(uuid.uuid4())
    if previous:
        source, project = previous["successor_thread_id"], previous["native_project_id"]
    digest = "a" * 64
    operation = str(uuid.uuid5(uuid.UUID(source), digest))
    receipt = {"schema_version": 2, "state": "created", "creation_attempt": 1,
               "operation_id": operation, "handoff_sha256": digest,
               "source_thread_id": source, "successor_thread_id": successor,
               "successor_title": title, "project_id": project,
               "canonical_direction": direction, "project_connection": "connected",
               "ownership_release": None, "successor_acceptance": None,
               "creation_attempts": [{"result": "created", "creation_attempt": 1,
                                      "operation_id": operation, "successor_thread_id": successor}]}
    actor = source if role == "source" else successor
    if case:
        env = patch.dict(routine.os.environ, XDG_DATA_HOME=str(Path(directory) / "xdg-data"))
        env.start()
        case.addCleanup(env.stop)
        root = projects.bind_context(case, Path(directory).resolve(), actor, receipt)
        storage_tests.attest_primary(routine, actor)
    else:
        root = Path(directory)
    ctx = routine.LocalContext(root, role, actor, receipt, 123)
    expected = {key: receipt[key] for key in ("operation_id", "handoff_sha256", "creation_attempt",
                "successor_thread_id", "successor_title")}
    expected.update(native_project_id=project, predecessor_thread_id=source, created_epoch=123,
                    project_id="workspace", direction_id="direction-id", subject_id="principal",
                    device_id="device", profile="author", project_token_hash="b" * 64,
                    api_only=True, courier_continuity=False)
    return ctx, expected
def proof(expected, state):
    return dict(expected, state=state, old_credential_revoked=(state == "confirmed"))

def identity_for(ctx, expected, *, successor=False):
    return routine.AssignmentIdentity(expected["project_id"], expected["native_project_id"],
        expected["successor_thread_id"] if successor else expected["predecessor_thread_id"],
        expected["device_id"], expected["direction_id"], expected["subject_id"],
        "independent-token", expected["profile"],
        ctx.created_epoch if successor else ctx.created_epoch - 1, expected["api_only"],
        expected["courier_continuity"], True, None)

class RoutineTests(unittest.TestCase):
    def test_two_accepted_recipient_credentials_become_own_sources_on_both_stores(self):
        platform = sys.platform
        if platform not in ("win32", "darwin") and not platform.startswith("linux"):
            self.skipTest("native Routine storage platform required")
        with self.subTest(platform=platform):
            with tempfile.TemporaryDirectory() as directory:
                entries, protected = {}, {}

                def keychain(account, *, value=None):
                    if value is not None:
                        entries[account] = value
                        return None
                    return entries.get(account)

                def dpapi(value, *, protect):
                    if protect:
                        cipher = ("cipher-%d" % len(protected)).encode()
                        protected[cipher] = value
                        return cipher
                    return protected[value]

                status = {"ownership_released": True, "successor_accepted": True}
                current = [None]
                previous_binding = None
                with ExitStack() as patches:
                    if platform == "darwin":
                        patches.enter_context(storage_tests.patch_keychain(routine, keychain))
                    if platform == "win32":
                        patches.enter_context(patch.object(routine, "_dpapi", side_effect=dpapi))
                    patches.enter_context(patch.object(routine.handoff, "_current_thread_id",
                                                       side_effect=lambda: current[0]))
                    patches.enter_context(patch.object(routine.handoff, "handle", side_effect=lambda _: dict(status)))
                    patches.enter_context(patch.object(routine, "prepared_source", return_value={"operation_id": "next"}))
                    transport = patches.enter_context(patch.object(routine, "_Transport"))
                    patches.enter_context(patch.object(routine, "_project_check"))
                    for turn in range(2):
                        ctx, binding = local_context(directory, "successor", case=self, previous=previous_binding, native_project_id="local-" + "a" * 32)
                        if previous_binding:
                            for field in ("project_id", "native_project_id", "direction_id", "subject_id",
                                          "device_id", "profile", "api_only", "courier_continuity"):
                                binding[field] = previous_binding[field]
                        identity = identity_for(ctx, binding, successor=True)
                        current[0] = identity.thread_id
                        operation = ctx.receipt["operation_id"]
                        secret = ("x" if turn == 0 else "y") * 43
                        binding["project_token_hash"] = hashlib.sha256(secret.encode()).hexdigest()
                        path = None if platform == "darwin" else routine._recipient_path(identity.thread_id, operation)
                        storage_tests.attest_slot(routine, identity, "recipient", operation=operation, path=path)
                        store = routine.ProtectedStorage(identity, "recipient", operation=operation, path=path)
                        store.create(secret.encode())
                        journal = ctx.root / ("routine-" + operation + "-successor.json")
                        routine._write_record(journal, dict(role="successor", actor=identity.thread_id, binding=binding))
                        event = journal.with_name(journal.stem + "-result.json")
                        routine._write_record(event, dict(status="verified", receipt=proof(binding, "confirmed")))
                        source_identity = replace(identity, token_id="confirmed-token", previous_known=True,
                            previous=routine.PreviousAssignment("id", ctx.receipt["source_thread_id"],
                                                                "host", "old-token"))
                        kwargs = dict(previous_source_id=ctx.receipt["source_thread_id"],
                                      previous_operation_id=operation)
                        routine.SourceClient(identity.thread_id, identity.native_project_id, "direction",
                                             source_identity, **kwargs)
                        self.assertEqual(transport.call_args.args[1], secret)
                        status["successor_accepted"] = False
                        with self.assertRaises(routine.RoutineError):
                            routine.SourceClient(identity.thread_id, identity.native_project_id, "direction",
                                                 source_identity, **kwargs)
                        status["successor_accepted"] = True
                        projects.update_event(event, dict(status="verified", receipt=proof(binding, "pending")))
                        with self.assertRaises(routine.RoutineError):
                            routine.SourceClient(identity.thread_id, identity.native_project_id, "direction",
                                                 source_identity, **kwargs)
                        projects.update_event(event, dict(status="verified", receipt=proof(binding, "confirmed")))
                        with self.assertRaises(routine.RoutineError):
                            routine.SourceClient(identity.thread_id, identity.native_project_id, "direction",
                                                 replace(source_identity, device_id="other"), **kwargs)
                        with self.assertRaises(routine.RoutineError):
                            routine.SourceClient(identity.thread_id, identity.native_project_id, "direction",
                                                 source_identity, previous_source_id=ctx.receipt["source_thread_id"],
                                                 previous_operation_id=str(uuid.uuid4()))
                        previous_binding = binding

    @unittest.skipUnless(sys.platform == "win32", "native Windows DPAPI")
    def test_protected_storage_dpapi_binding_and_no_plaintext(self):
        with tempfile.TemporaryDirectory() as directory:
            ctx, expected = local_context(directory, "successor", case=self)
            identity = identity_for(ctx, expected, successor=True)
            path = routine._recipient_path(identity.thread_id, ctx.receipt["operation_id"])
            saved = []
            def encrypt(value, *, protect):
                if protect:
                    saved.append(value)
                return b"ciphertext" if protect else saved[0]
            with patch.object(routine, "_dpapi", side_effect=encrypt):
                store = storage_tests.attest_slot(routine, identity, "recipient",
                    operation=ctx.receipt["operation_id"], path=path)
                store.create(b"x" * 43)
                self.assertEqual(store.read(), b"x" * 43)
                self.assertNotIn(b"x" * 43, path.read_bytes())
                for field in ("device_id", "direction_id", "thread_id", "profile", "project_id", "native_project_id"):
                    value = "reader" if field == "profile" else "local-" + "a" * 32 if field == "native_project_id" else "other"
                    changed = replace(identity, **{field: value})
                    with self.subTest(field=field), self.assertRaises(routine.RoutineError):
                        other = routine.ProtectedStorage(changed, "recipient", operation=ctx.receipt["operation_id"], path=path)
                        other.read()
                with self.assertRaises(routine.RoutineError):
                    store.create(b"y" * 43)
                self.assertEqual(store.read(), b"x" * 43)

    @unittest.skipUnless(sys.platform == "darwin", "native macOS Keychain")
    def test_keychain_exact_account_and_failure_are_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            ctx, expected = local_context(directory, "successor", case=self)
            identity = identity_for(ctx, expected, successor=True)
            entries = {}
            def keychain(account, *, value=None):
                if value is not None:
                    if account in entries:
                        raise routine.RoutineError("duplicate")
                    entries[account] = value
                    return None
                return entries.get(account)
            with storage_tests.patch_keychain(routine, keychain):
                store = storage_tests.attest_slot(routine, identity, "recipient",
                    operation=ctx.receipt["operation_id"])
                self.assertIsNone(store.read())
                store.create(b"z" * 43)
                self.assertEqual(store.read(), b"z" * 43)
                for field in ("device_id", "direction_id", "thread_id", "profile", "project_id"):
                    changed = replace(identity, **{field: "reader" if field == "profile" else "other"})
                    other = routine.ProtectedStorage(changed, "recipient", operation=ctx.receipt["operation_id"])
                    with self.subTest(field=field):
                        self.assertIsNone(other.read())
                with self.assertRaises(routine.RoutineError):
                    store.create(b"z" * 43)
                source = routine.ProtectedStorage(identity, "source")
                storage_tests.attest_slot(routine, identity, "source")
                self.assertIsNone(source.read())
                with self.assertRaises(routine.RoutineError):
                    source.create(b"z" * 43)
            self.assertNotIn("z" * 43, repr(list(entries.keys())))

    def test_source_restart_uses_exact_existing_intent_for_readback_only(self):
        with tempfile.TemporaryDirectory() as directory:
            ctx, expected = local_context(directory, case=self)
            identity = identity_for(ctx, expected)
            storage = Mock()
            storage.read.return_value = b"simulated-secret"
            transport = Mock()
            transport._request.return_value = (200, proof(expected, "pending"))
            with patch.object(routine, "created_context", return_value=ctx), \
                 patch.object(routine, "ProtectedStorage", return_value=storage), \
                 patch.object(routine, "_Transport", return_value=transport), \
                 patch.object(routine, "_project_check"), patch.object(routine, "_revalidate"), \
                 patch.object(routine.handoff, "_current_thread_id", return_value=ctx.actor):
                with self.assertRaises(routine.RoutineError):
                    routine.SourceClient(ctx.actor, expected["native_project_id"], "direction", identity,
                                         readback_only=True)
                routine.Journal(ctx).claim(expected)
                with self.assertRaises(routine.RoutineError):
                    routine.SourceClient(ctx.actor, expected["native_project_id"], "direction",
                                         replace(identity, device_id="other"), readback_only=True)
                client = routine.SourceClient(ctx.actor, expected["native_project_id"], "direction", identity,
                                              readback_only=True)
                with self.assertRaises(routine.RoutineError):
                    client.stage_once(expected)
                self.assertEqual(client.readback(), proof(expected, "pending"))
                self.assertEqual([call.args[0] for call in transport._request.call_args_list], ["read"])
                self.assertNotIn("simulated-secret", json.dumps(routine.Journal(ctx).status()))

    def test_transport_is_pinned_and_rejects_unknown_route(self):
        transport = routine._Transport("project", "simulated-key")
        response = Mock()
        response.status = 200
        response.read.return_value = b'{}'
        transport._opener = MagicMock()
        transport._opener.open.return_value.__enter__ = Mock(return_value=response)
        transport._opener.open.return_value.__exit__ = Mock(return_value=False)
        self.assertEqual(transport._request("context"), (200, {}))
        request = transport._opener.open.call_args.args[0]
        self.assertEqual((request.type, request.selector, request.full_url), ("https", "/api/project", routine._ORIGIN + "/api/project"))
        with self.assertRaises(routine.RoutineError):
            transport._request("https://other.invalid")
        with self.assertRaises(routine.RoutineError):
            transport._request("read", "../../other")
    def test_source_preflight_and_unknown_stage_never_repeat(self):
        with tempfile.TemporaryDirectory() as directory:
            ctx, expected = local_context(directory, case=self)
            identity = identity_for(ctx, expected)
            protected = Path(directory) / "own.dpapi"
            secret = routine.secrets.token_urlsafe(32).encode("ascii")
            if sys.platform.startswith("linux"):
                protected = storage_tests.create_linux_source(routine, identity, secret)
            else: protected.write_bytes(b"simulated-protected")
            prepared = {key: ctx.receipt[key] for key in ("operation_id", "handoff_sha256")}
            transport = Mock()
            transport._request.return_value = (None, None)
            with patch.object(routine, "prepared_source", return_value=prepared), \
                 patch.object(routine, "created_context", return_value=ctx), \
                 patch.object(routine.source_evidence, "read_legacy_windows", return_value=secret), \
                 patch.object(routine, "_Transport", return_value=transport), \
                 patch.object(routine, "_project_check"), \
                 patch.object(routine, "_revalidate"), \
                 patch.object(routine.handoff, "_current_thread_id", return_value=ctx.actor):
                client = routine.SourceClient(ctx.actor, expected["native_project_id"], "direction", identity, protected)
                with self.assertRaises(routine.RoutineError):
                    client.stage_once(expected)
                with self.assertRaises(routine.RoutineError):
                    client.stage_once(expected)
                self.assertEqual(transport._request.call_count, 1)
                status = routine.Journal(ctx).status()
                self.assertEqual(status["result"], {"status": "unavailable"})
                self.assertNotIn(secret.decode("ascii"), json.dumps(status))
    def test_source_rejects_missing_file_and_wrong_current_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            ctx, expected = local_context(directory, case=self)
            identity = identity_for(ctx, expected)
            with patch.object(routine, "prepared_source", return_value={}), \
                 patch.object(routine, "_dpapi") as decrypt:
                with self.assertRaises(routine.RoutineError):
                    routine.SourceClient(ctx.actor, expected["native_project_id"], "direction", identity,
                                         Path(directory) / "missing.dpapi")
                with self.assertRaises(routine.RoutineError):
                    routine.SourceClient(ctx.actor, expected["native_project_id"], "direction",
                                         replace(identity, thread_id="other"), Path(directory) / "missing.dpapi")
                decrypt.assert_not_called()

    def test_recipient_verifier_pending_confirm_and_own_context(self):
        with tempfile.TemporaryDirectory() as directory:
            ctx, expected = local_context(directory, role="successor", case=self)
            secret = "x" * 43
            expected["project_token_hash"] = hashlib.sha256(secret.encode()).hexdigest()
            identity = identity_for(ctx, expected, successor=True)
            transport = Mock()
            transport._request.side_effect = [(200, proof(expected, "pending")),
                                               (200, proof(expected, "confirmed"))]
            store = Mock()
            store._own_secret.return_value = secret
            with patch.object(routine, "created_context", return_value=ctx), \
                 patch.object(routine, "RecipientStore", return_value=store), \
                 patch.object(routine, "_Transport", return_value=transport), \
                 patch.object(routine, "_project_check") as context_check, \
                 patch.object(routine, "_revalidate"), \
                 patch.object(routine.handoff, "_current_thread_id", return_value=ctx.actor):
                client = routine.RecipientClient(ctx.receipt["source_thread_id"], expected["native_project_id"],
                                                 "direction", identity, expected)
                self.assertEqual(client.confirm_once()["state"], "confirmed")
                context_check.assert_called_once_with(transport, identity)
                self.assertEqual([call.args[0] for call in transport._request.call_args_list], ["read", "confirm"])
                with self.assertRaises(routine.RoutineError):
                    routine.RecipientClient(ctx.receipt["source_thread_id"], expected["native_project_id"],
                                            "direction", replace(identity, principal_user_id="other"), expected)

    def test_recipient_epoch_mismatch_rejected_before_storage_or_transport(self):
        with tempfile.TemporaryDirectory() as directory:
            ctx, expected = local_context(directory, role="successor", case=self)
            identity = identity_for(ctx, expected, successor=True)
            secret = "x" * 43
            expected["project_token_hash"] = hashlib.sha256(secret.encode()).hexdigest()
            invalid_epochs = (ctx.created_epoch + 1, float(ctx.created_epoch), str(ctx.created_epoch), True)
            with patch.object(routine, "_revalidate"), \
                 patch.object(routine.handoff, "_current_thread_id", return_value=ctx.actor), \
                 patch.object(routine, "_recipient_path", return_value=ctx.root / "recipient.dpapi") as path, \
                 patch.object(routine, "ProtectedStorage") as protected:
                for epoch in invalid_epochs:
                    with self.subTest(epoch=epoch), self.assertRaises(routine.RoutineError):
                        routine.RecipientStore(ctx, replace(identity, created_epoch=epoch))
                path.assert_not_called()
                protected.assert_not_called()

            store = Mock()
            store._own_secret.return_value = secret
            with patch.object(routine, "created_context", return_value=ctx), \
                 patch.object(routine, "RecipientStore", return_value=store) as recipient, \
                 patch.object(routine, "_Transport") as transport:
                for epoch in invalid_epochs:
                    with self.subTest(epoch=epoch), self.assertRaises(routine.RoutineError):
                        routine.RecipientClient(ctx.receipt["source_thread_id"], expected["native_project_id"],
                                                "direction", replace(identity, created_epoch=epoch), expected)
                recipient.assert_not_called()
                store._own_secret.assert_not_called()
                transport.assert_not_called()

    def test_changed_independent_successor_epoch_never_confirms(self):
        with tempfile.TemporaryDirectory() as directory:
            ctx, expected = local_context(directory, role="successor", case=self)
            secret = "x" * 43
            expected["project_token_hash"] = hashlib.sha256(secret.encode()).hexdigest()
            identity = identity_for(ctx, expected, successor=True)
            store = Mock()
            store._own_secret.return_value = secret
            transport = Mock()
            transport._request.side_effect = [(200, proof(expected, "pending")),
                                              (200, proof(expected, "confirmed"))]
            with patch.object(routine, "created_context", return_value=ctx), \
                 patch.object(routine, "RecipientStore", return_value=store), \
                 patch.object(routine, "_Transport", return_value=transport), \
                 patch.object(routine, "_revalidate"), \
                 patch.object(routine.handoff, "_current_thread_id", return_value=ctx.actor):
                client = routine.RecipientClient(ctx.receipt["source_thread_id"], expected["native_project_id"],
                                                "direction", identity, expected)
                for epoch in (ctx.created_epoch + 1, float(ctx.created_epoch)):
                    with self.subTest(epoch=epoch), patch.object(client, "_identity", replace(identity, created_epoch=epoch)):
                        with self.assertRaises(routine.RoutineError):
                            client.confirm_once()
                # Even the initial pending read is forbidden, so no POST confirm can follow.
                transport._request.assert_not_called()

    def test_denied_pending_read_does_not_confirm(self):
        with tempfile.TemporaryDirectory() as directory:
            ctx, expected = local_context(directory, role="successor", case=self)
            secret = "x" * 43
            expected["project_token_hash"] = hashlib.sha256(secret.encode()).hexdigest()
            transport = Mock()
            transport._request.return_value = (403, None)
            store = Mock()
            store._own_secret.return_value = secret
            with patch.object(routine, "created_context", return_value=ctx), \
                 patch.object(routine, "RecipientStore", return_value=store), \
                 patch.object(routine, "_Transport", return_value=transport), \
                 patch.object(routine, "_revalidate"):
                client = routine.RecipientClient(ctx.receipt["source_thread_id"], expected["native_project_id"],
                    "direction", identity_for(ctx, expected, successor=True), expected)
                with self.assertRaises(routine.RoutineError):
                    client.confirm_once()
                self.assertEqual(transport._request.call_count, 1)
                self.assertEqual(transport._request.call_args.args[0], "read")
    def test_project_context_compares_independent_registration(self):
        prior = routine.PreviousAssignment("receipt", "old-thread", "old-host", "old-token")
        identity = routine.AssignmentIdentity("workspace", "native", "thread", "host", "direction",
                                             "principal", "token", "author", 123, True, False, True, prior)
        binding = dict(native_project_id="native", thread_id="thread", device_id="host",
                       direction_id="direction", token_id="token", created_epoch=123,
                       api_only=True, courier_continuity=False, current=1, confirmed=1)
        receipt = dict(version=1, id="receipt", project_id="workspace", native_project_id="native",
                       direction_id="direction", principal_user_id="principal", profile="author",
                       predecessor_thread="old-thread", source_host="old-host", predecessor_token_id="old-token",
                       successor_thread="thread", target_host="host", successor_token_id="token",
                       created_epoch=123, state="confirmed", principal_preserved=True, history_rewritten=False,
                       old_credential_revoked=True, api_only=True, courier_continuity=False)
        response = dict(project_id="workspace", author_thread="thread", profile="author", native_binding=binding,
                        routing=dict(host_id="host", thread_id="thread", api_only=True, courier_continuity=False),
                        access_succession=receipt)
        routine.compare_project_context(response, identity)
        for key in receipt:
            bad = dict(response, access_succession=dict(receipt))
            del bad["access_succession"][key]
            with self.subTest(missing_receipt=key), self.assertRaises(routine.RoutineError):
                routine.compare_project_context(bad, identity)
        for key in ("id", "project_id", "native_project_id", "direction_id", "principal_user_id", "profile",
                    "predecessor_thread", "source_host", "predecessor_token_id", "successor_thread", "target_host",
                    "successor_token_id", "created_epoch", "state", "principal_preserved", "history_rewritten",
                    "old_credential_revoked", "api_only", "courier_continuity", "version"):
            bad = dict(response, access_succession=dict(receipt, **{key: None}))
            with self.subTest(mismatch_receipt=key), self.assertRaises(routine.RoutineError):
                routine.compare_project_context(bad, identity)
        for field in ("project_id", "native_project_id", "thread_id", "device_id", "direction_id",
                      "principal_user_id", "token_id", "profile", "created_epoch"):
            with self.subTest(mismatch_identity=field), self.assertRaises(routine.RoutineError):
                routine.compare_project_context(response, replace(identity, **{field: 124 if field == "created_epoch" else "other"}))
        for key in binding:
            bad = dict(response, native_binding=dict(binding))
            del bad["native_binding"][key]
            with self.subTest(missing_binding=key), self.assertRaises(routine.RoutineError):
                routine.compare_project_context(bad, identity)
        for key in response["routing"]:
            bad = dict(response, routing=dict(response["routing"]))
            del bad["routing"][key]
            with self.subTest(missing_routing=key), self.assertRaises(routine.RoutineError):
                routine.compare_project_context(bad, identity)

    def test_project_context_requires_known_previous_and_ordinary_profile(self):
        identity = routine.AssignmentIdentity("workspace", "native", "thread", "host", "direction",
                                             "principal", "token", "reader", 123, True, False, True, None)
        binding = dict(native_project_id="native", thread_id="thread", device_id="host",
                       direction_id="direction", token_id="token", created_epoch=123,
                       api_only=True, courier_continuity=False, current=1, confirmed=1)
        response = dict(project_id="workspace", author_thread="thread", profile="reader", native_binding=binding,
                        routing=dict(host_id="host", thread_id="thread", api_only=True, courier_continuity=False),
                        access_succession=None)
        routine.compare_project_context(response, identity)
        missing = dict(response)
        del missing["access_succession"]
        for candidate, facts in ((missing, identity), (response, replace(identity, previous_known=False)),
                                 (response, replace(identity, profile="designer")),
                                 (response, replace(identity, principal_user_id="")),
                                 (response, replace(identity, previous=routine.PreviousAssignment("id", "t", "h", "k"))),
                                 (dict(response, issuer_grant_id="special"), identity)):
            with self.subTest(facts=facts), self.assertRaises(routine.RoutineError):
                routine.compare_project_context(candidate, facts)
        with self.assertRaises(routine.AuthorityUnavailable):
            routine.source_authority()

    def test_project_context_requires_independent_matching_ordinary_grant(self):
        identity = routine.AssignmentIdentity("workspace", "native", "thread", "host", "direction",
                                             "principal", "token", "author", 123, True, False, True, None,
                                             issuer_grant_id="grant")
        binding = dict(native_project_id="native", thread_id="thread", device_id="host",
                       direction_id="direction", token_id="token", created_epoch=123,
                       api_only=True, courier_continuity=False, current=1, confirmed=1,
                       issuer_grant_id="grant")
        response = dict(project_id="workspace", author_thread="thread", profile="author", native_binding=binding,
                        routing=dict(host_id="host"), issuer_grant_id="grant")
        routine.compare_project_context(response, identity)
        cases = [
            (response, replace(identity, issuer_grant_id=None)),
            (response, replace(identity, issuer_grant_id="other")),
            (response, replace(identity, issuer_grant_id="")),
            (response, replace(identity, previous_known=False)),
            (response, replace(identity, profile="designer")),
            (response, replace(identity, previous=routine.PreviousAssignment("id", "t", "h", "k"))),
            (dict(response, issuer_grant_id="other"), identity),
            (dict(response, issuer_grant_id=None), identity),
            (dict(response, native_binding=dict(binding, issuer_grant_id="other")), identity),
            (dict(response, native_binding=dict(binding, direction_id="other")), identity),
            (dict(response, profile="reader"), identity),
            (dict(response, access_succession=None), identity),
            (dict(response, scopes=[]), identity),
            (dict(response, routing=dict(host_id="host", api_only=True)), identity),
        ]
        missing_top = dict(response)
        del missing_top["issuer_grant_id"]
        missing_binding = dict(binding)
        del missing_binding["issuer_grant_id"]
        cases.extend(((missing_top, identity), (dict(response, native_binding=missing_binding), identity)))
        for candidate, facts in cases:
            with self.subTest(candidate=candidate, facts=facts), self.assertRaises(routine.RoutineError):
                routine.compare_project_context(candidate, facts)
        with self.assertRaises(routine.AuthorityUnavailable):
            routine.source_authority()

    def test_receipt_requires_all_fields_exactly_and_revocation(self):
        expected = {key: key for key in routine.BINDING}
        expected.update(creation_attempt=1, api_only=True, courier_continuity=False)
        receipt = dict(expected, state="pending", old_credential_revoked=False)
        self.assertIs(routine.checked_receipt(receipt, expected, "pending"), receipt)
        for key in routine.BINDING:
            bad = dict(receipt)
            bad.pop(key)
            with self.subTest(key=key), self.assertRaises(routine.RoutineError):
                routine.checked_receipt(bad, expected, "pending")
        for key, value in (("creation_attempt", True), ("api_only", 1),
                           ("old_credential_revoked", True)):
            bad = dict(receipt, **{key: value})
            with self.subTest(key=key), self.assertRaises(routine.RoutineError):
                routine.checked_receipt(bad, expected, "pending")

    def test_concurrent_intent_claim_has_one_winner_and_no_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            ctx, expected = local_context(directory, case=self)
            results = []
            barrier = threading.Barrier(8)

            def claim():
                barrier.wait()
                try:
                    routine.Journal(ctx).claim(expected)
                    results.append("created")
                except routine.RoutineError:
                    results.append("blocked")

            with patch.object(routine.handoff, "_current_thread_id", return_value=ctx.actor), \
                    patch.object(routine, "_revalidate"):
                threads = [threading.Thread(target=claim) for _ in range(8)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join()
                with self.assertRaises(routine.RoutineError):
                    routine.Journal(ctx).claim(expected)
            self.assertEqual(results.count("created"), 1)
            self.assertEqual(results.count("blocked"), 7)
            content = next(ctx.root.glob("routine-*.json")).read_text(encoding="utf-8")
            self.assertNotIn("secret", content)

    def test_release_and_acceptance_markers_block_existing_context(self):
        with tempfile.TemporaryDirectory() as directory:
            ctx, expected = local_context(directory, case=self)
            with ExitStack() as stack:
                stack.enter_context(patch.object(routine.handoff, "_current_thread_id", return_value=ctx.actor))
                stack.enter_context(patch.object(routine, "_native_epoch", return_value=ctx.created_epoch))
                journal = routine.Journal(ctx)
                for marker in ("ownership_release", "successor_acceptance"):
                    ctx.receipt[marker] = {"marker": "recorded"}
                    projects.save_receipt(ctx.actor, ctx.receipt)
                    with self.subTest(marker=marker), self.assertRaises(routine.RoutineError):
                        journal.claim(expected)
                    ctx.receipt[marker] = None
                projects.save_receipt(ctx.actor, ctx.receipt)
                self.assertFalse(list(ctx.root.glob("routine-*.json")))
                with patch.object(routine.handoff, "_current_thread_id", return_value=ctx.receipt["successor_thread_id"]):
                    with self.assertRaises(routine.RoutineError):
                        journal.claim(expected)

    def test_successor_bootstrap_release_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            ctx, _ = local_context(directory, "successor", case=self)
            status = {"status": "created", "ownership_released": True, "successor_accepted": False,
                      "handoff_sha256": ctx.receipt["handoff_sha256"]}
            with ExitStack() as stack:
                stack.enter_context(patch.object(routine.handoff, "_current_thread_id", return_value=ctx.actor))
                stack.enter_context(patch.object(routine.handoff, "handle", return_value=status))
                with self.assertRaises(routine.RoutineError):
                    routine.created_context(ctx.receipt["source_thread_id"], ctx.receipt["project_id"],
                                            ctx.receipt["canonical_direction"], "successor")

    def test_unknown_write_and_403_readback_survive_restart(self):
        for response_status in (None, 403):
            with self.subTest(response_status=response_status), tempfile.TemporaryDirectory() as directory:
                ctx, expected = local_context(directory, case=self)
                with patch.object(routine.handoff, "_current_thread_id", return_value=ctx.actor), \
                        patch.object(routine, "_revalidate"):
                    routine.Journal(ctx).claim(expected)
                    self.assertEqual(routine.Journal(ctx).status()["result"]["status"], "unknown")
                    with self.assertRaises(routine.RoutineError):
                        routine.Journal(ctx).record_result(response_status)
                    with self.assertRaises(routine.RoutineError):
                        routine.Journal(ctx).record_readback(403, proof(expected, "pending"))
                    restarted = routine.Journal(ctx)
                    self.assertEqual(restarted.status()["result"]["status"], "unavailable")
                    self.assertEqual(restarted.status()["readback-unavailable"]["status"], "unavailable")
                    with self.assertRaises(routine.RoutineError):
                        restarted.claim(expected)
                    with self.assertRaises(routine.RoutineError):
                        restarted.record_result(201, proof(expected, "pending"))
                    other = dict(expected, subject_id="unrelated")
                    with self.assertRaises(routine.RoutineError):
                        restarted.record_readback(200, proof(other, "pending"))
                    self.assertEqual(restarted.record_readback(200, proof(expected, "pending")),
                                     proof(expected, "pending"))
                    self.assertEqual(routine.Journal(ctx).status()["readback-pending"]["receipt"],
                                     proof(expected, "pending"))

    def test_successor_requires_pending_then_independent_confirmed_readback(self):
        with tempfile.TemporaryDirectory() as directory:
            ctx, expected = local_context(directory, "successor", case=self)
            with patch.object(routine.handoff, "_current_thread_id", return_value=ctx.actor), \
                    patch.object(routine, "_revalidate"):
                journal = routine.Journal(ctx)
                with self.assertRaises(routine.RoutineError):
                    journal.claim(expected)
                with self.assertRaises(routine.RoutineError):
                    journal.claim(expected, pending=proof(dict(expected, device_id="other"), "pending"))
                journal.claim(expected, pending=proof(expected, "pending"))
                confirmed = proof(expected, "confirmed")
                journal.record_result(200, confirmed)
                self.assertNotIn("readback-confirmed", routine.Journal(ctx).status())
                with self.assertRaises(routine.RoutineError):
                    journal.record_readback(200, proof(expected, "pending"))
                journal.record_readback(200, confirmed)
                routine.Journal(ctx).record_readback(200, confirmed)
                self.assertEqual(routine.Journal(ctx).status()["readback-confirmed"]["receipt"], confirmed)

    def test_role_path_and_unrelated_expected_binding_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            ctx, expected = local_context(directory, case=self)
            with patch.object(routine.handoff, "_current_thread_id", return_value=ctx.actor), \
                    patch.object(routine, "_revalidate"):
                bad = routine.LocalContext(ctx.root, "../other", ctx.actor, ctx.receipt, ctx.created_epoch)
                with self.assertRaises(routine.RoutineError):
                    routine.Journal(bad)
                with self.assertRaises(routine.RoutineError):
                    routine.Journal(ctx).claim(dict(expected, native_project_id="unrelated"))
                self.assertFalse(list(ctx.root.glob("routine-*.json")))

    def test_release_while_acquiring_handoff_lock_leaves_no_intent(self):
        with tempfile.TemporaryDirectory() as directory:
            ctx, expected = local_context(directory, case=self)
            with patch.object(routine.handoff, "_current_thread_id", return_value=ctx.actor), \
                    patch.object(routine, "_revalidate", side_effect=[None, None, routine.RoutineError("released")]):
                journal = routine.Journal(ctx)
                with self.assertRaises(routine.RoutineError):
                    journal.claim(expected)
                self.assertFalse(list(ctx.root.glob("routine-*.json")))

    def test_path_guard_rejects_replaced_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            child, target = root / "child", root / "target"
            child.mkdir()
            target.mkdir()
            self.assertFalse(routine._guard_path(child / "operation.dpapi", missing=True))
            child.rmdir()
            try:
                child.symlink_to(target, target_is_directory=True)
            except OSError:
                self.skipTest("symlink creation unavailable")
            with self.assertRaises(routine.RoutineError):
                routine._guard_path(child / "operation.dpapi", missing=True)

    def test_actor_mismatch_and_unavailable_authority_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            ctx = routine.LocalContext(Path(directory), "source", str(uuid.uuid4()),
                                       {"operation_id": str(uuid.uuid4()), "handoff_sha256": "b" * 64}, 1)
            with patch.object(routine.handoff, "_current_thread_id", return_value=str(uuid.uuid4())):
                with self.assertRaises(routine.RoutineError):
                    routine.Journal(ctx)
            self.assertFalse(list(Path(directory).iterdir()))
        with self.assertRaises(routine.AuthorityUnavailable):
            routine.source_authority()

    def test_prepared_source_rejects_another_actual_actor(self):
        source = str(uuid.uuid4())
        with patch.object(routine.handoff, "_current_thread_id", return_value=str(uuid.uuid4())):
            with self.assertRaises(routine.RoutineError):
                routine.prepared_source(source, "native-project", "direction")

class OrdinaryRolesTests(unittest.TestCase):
    def setUp(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("shared role transitions use native Linux XDG slots on DEV")
        stack = ExitStack()
        self.addCleanup(stack.close)
        directory = stack.enter_context(tempfile.TemporaryDirectory())
        ctx, base = local_context(directory, case=self, title="Задача v1.2")
        self.ctx = replace(ctx, created_epoch=1_780_000_000)
        self.dst = replace(self.ctx, role="successor", actor=ctx.receipt["successor_thread_id"])
        self.native = ctx.receipt["project_id"]
        self.operation = base["operation_id"]
        self.roles = ("reader", "author")
        source = replace(identity_for(self.ctx, base), native_project_id=self.native,
                         direction_id=ctx.receipt["canonical_direction"])
        reader, author = [replace(source, profile=name, token_id=uuid.uuid4().hex,
                                  issuer_grant_id=uuid.uuid4().hex) for name in self.roles]
        self.pair = routine.OrdinaryRoles(reader, author, reader.token_id)
        self.stores = {}
        self.paths = {}
        for role in self.roles:
            item = getattr(self.pair, role)
            slot = routine.ProtectedStorage(item, "source")
            self.paths[role] = slot._path
            data = json.dumps(dict(account=slot._account, secret=role[0] * 43),
                              sort_keys=True, separators=(",", ":")).encode()
            routine.linux_credentials.prepare(slot._path)
            routine.linux_credentials.create(slot._path, data)
        self.created = stack.enter_context(patch.object(routine, "created_context"))
        self.created.side_effect = lambda *args: self.ctx if args[-1] == "source" else self.dst
        stack.enter_context(patch.object(routine, "prepared_source",
            return_value={k: ctx.receipt[k] for k in ("operation_id", "handoff_sha256")}))
        self.request = routine._Transport._request
        self.net = stack.enter_context(patch.object(routine._Transport, "_request", autospec=True))
        self.own = {r: self.grant_context(getattr(self.pair, r)) for r in self.roles}
        self.members = {r: dict(source_token_id=getattr(self.pair, r).token_id,
            successor_token_id=uuid.uuid4().hex, origin=self.pair.origin(r), scopes=list(routine._ROLE_SCOPES[r]))
            for r in self.roles}

    @staticmethod
    def grant_context(item):
        binding = {key: getattr(item, key) for key in ("native_project_id", "thread_id", "device_id",
                   "direction_id", "token_id", "created_epoch", "api_only", "courier_continuity",
                   "issuer_grant_id")}
        binding.update(current=1, confirmed=1)
        return dict(project_id=item.project_id, author_thread=item.thread_id, profile=item.profile,
                    native_binding=binding, routing=dict(host_id=item.device_id),
                    issuer_grant_id=item.issuer_grant_id)

    def prepare(self):
        routine.os.environ["CODEX_THREAD_ID"] = self.dst.actor
        self.doc = routine.prepare_role_set(self.pair, self.native)
        routine.os.environ["CODEX_THREAD_ID"] = self.ctx.actor

    def status(self, role, sources=2, recipients=0):
        item = self.pair.reader
        raw = json.dumps(self.doc, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        return dict(operation_id=self.operation, handoff_sha256=self.doc["handoff_sha256"],
                    document_sha256=hashlib.sha256(raw).hexdigest(), profile=role,
                    source_thread=self.ctx.actor, successor_thread=self.dst.actor, native_project_id=self.native,
                    subject_id=item.principal_user_id, project_id=item.project_id,
                    direction_id=item.direction_id, device_id=item.device_id, members=self.members,
                    state="confirmed" if recipients == 2 else "pending",
                    confirmed_at="2026-12-22T00:00:00Z" if recipients == 2 else None,
                    source_votes=sorted(self.roles[:sources]), recipient_votes=sorted(self.roles[:recipients]))

    def project(self, role):
        item = getattr(self.pair, role)
        return dict(project_id=item.project_id, author_thread=self.dst.actor, profile=role,
                    native_binding=dict(native_project_id=self.native, thread_id=self.dst.actor,
                        device_id=item.device_id, direction_id=item.direction_id,
                        token_id=self.members[role]["successor_token_id"], created_epoch=self.dst.created_epoch,
                        api_only=True, courier_continuity=False, current=1, confirmed=1),
                    scopes=list(reversed(routine._ROLE_SCOPES[role])),
                    routing=dict(host_id=item.device_id, thread_id=self.dst.actor, ready=False,
                                 api_only=True, courier_continuity=False),
                    access_succession=dict(operation_id=self.operation, profile=role, members=self.members,
                        predecessor_thread=item.thread_id, subject_id=item.principal_user_id,
                        handoff_sha256=self.doc["handoff_sha256"], receipt_sha256="e" * 64))

    def reads(self, sources=2, recipients=0):
        return [(200, self.status(r, sources, recipients)) for r in self.roles]

    def source(self):
        routine.os.environ["CODEX_THREAD_ID"] = self.ctx.actor
        self.net.side_effect = [(200, self.own[r]) for r in self.roles]
        return routine.RoleSetSource(self.pair, self.native, self.paths)

    def stage(self):
        source = self.source()
        self.prepare()
        self.net.side_effect = ([(200, self.own[r]) for r in self.roles] +
            [(200, self.status("reader", 1)), (200, self.status("author"))] + self.reads())
        self.assertEqual(source.stage_once()["state"], "pending")
        routine.os.environ["CODEX_THREAD_ID"] = self.dst.actor
        return routine.RoleSetRecipient(self.pair, self.native)

    def confirmations(self):
        return (self.reads() + [(200, self.status("reader", 2, 1)), (200, self.status("author", 2, 2))]
                + self.reads(2, 2) + [(200, self.project(r)) for r in self.roles])

    def test_pair_readback_and_next_generation(self):
        recipient = self.stage()
        self.net.side_effect = self.confirmations()
        proof = recipient.confirm_once()
        self.assertEqual(proof["receipt_sha256"], "e" * 64)
        writes = [c for c in self.net.call_args_list if c.args[1] in ("roles-stage", "roles-confirm")]
        self.assertEqual([c.args[1] for c in writes], ["roles-stage"] * 2 + ["roles-confirm"] * 2)
        self.assertTrue(all(c.kwargs["body"] == self.doc for c in writes))
        self.assertEqual(len({t["project_token_hash"] for t in self.doc["targets"].values()}), 2)
        records = b"".join(p.read_bytes() for p in self.ctx.root.glob("roles-*.json"))
        self.assertTrue(all(c.args[0]._secret.encode() not in records for c in writes))
        items = [replace(getattr(self.pair, r), thread_id=self.dst.actor, created_epoch=self.dst.created_epoch,
                         native_project_id=self.native, token_id=self.members[r]["successor_token_id"],
                         issuer_grant_id=None, previous=routine.PreviousAssignment(
                             self.operation, self.ctx.actor, self.pair.reader.device_id,
                             self.members[r]["source_token_id"])) for r in self.roles]
        successor = routine.OrdinaryRoles(*items)
        with patch.object(routine.handoff, "handle", return_value=dict(ownership_released=True,
                    successor_accepted=True, handoff_sha256=self.doc["handoff_sha256"])) as bootstrap:
            self.net.side_effect = [(200, self.project(r)) for r in self.roles]
            routine.RoleSetSource(successor, self.native)
            bootstrap.return_value["successor_accepted"] = False
            with self.assertRaises(routine.RoutineError):
                routine.RoleSetSource(successor, self.native)

    def test_scope_and_common_receipt_must_match_before_verified(self):
        recipient = self.stage()
        replies = self.confirmations()
        replies[-1][1]["scopes"].append("other")
        self.net.side_effect = replies
        with self.assertRaises(routine.RoutineError):
            recipient.confirm_once()
        self.assertFalse(list(self.ctx.root.glob("*-verified.json")))
        for key in ("receipt_sha256", "predecessor_thread", "operation_id", "subject_id", "profile"):
            bad = self.project("author")
            bad["access_succession"][key] = "f" * 64
            self.net.side_effect = self.reads(2, 2) + [(200, self.project("reader")), (200, bad)]
            with self.subTest(key=key), self.assertRaises(routine.RoutineError):
                recipient.readback()
        self.assertFalse(list(self.ctx.root.glob("*-verified.json")))

    def test_unknown_vote_read_first_and_resume_only_unclaimed(self):
        recipient = self.stage()
        self.net.side_effect = self.reads() + [(None, None)]
        with self.assertRaises(routine.RoutineError):
            recipient.confirm_once()
        recipient = routine.RoleSetRecipient(self.pair, self.native)
        self.net.reset_mock()
        self.net.side_effect = self.reads()
        with self.assertRaises(routine.RoutineError):
            recipient.confirm_once()
        self.assertTrue(all(c.args[1] == "roles-read" for c in self.net.call_args_list))
        self.net.side_effect = self.reads(2, 1) + self.confirmations()[3:]
        self.assertEqual(recipient.confirm_once()["state"], "confirmed")
        self.assertEqual(sum(c.args[1] == "roles-confirm" for c in self.net.call_args_list), 1)

    def test_unknown_source_and_denied_read_never_resend(self):
        source = self.source()
        self.prepare()
        self.net.side_effect = [(200, self.own[r]) for r in self.roles] + [(None, None)]
        with self.assertRaises(routine.RoutineError):
            source.stage_once()
        self.net.reset_mock()
        for code in (401, 403, 409, None):
            self.net.side_effect = [(code, None)]
            with self.assertRaises(routine.RoutineError):
                routine.RoleSetSource(self.pair, self.native, self.paths, resume_operation=self.operation)
        self.assertTrue(all(c.args[1] == "roles-read" for c in self.net.call_args_list))

    def test_pair_mismatch_no_transport(self):
        reader, author = self.pair.reader, self.pair.author
        for change in (dict(token_id=reader.token_id), dict(profile="coordinator"), dict(previous_known=False),
                       dict(device_id="foreign"), dict(project_id="other"), dict(direction_id="other"),
                       dict(principal_user_id="other"), dict(issuer_grant_id=None), dict(created_epoch=True),
                       dict(api_only=False, courier_continuity=True)):
            with self.subTest(change=change), self.assertRaises(routine.RoutineError):
                routine.OrdinaryRoles(reader, replace(author, **change), reader.token_id)
        with self.assertRaises(routine.RoutineError):
            routine.OrdinaryRoles(reader, author, author.token_id)
        self.net.assert_not_called()

    def test_conflict_pending_and_wrong_members_block_confirm(self):
        recipient = self.stage()
        self.net.reset_mock()
        invalid = [self.status("reader", 1), dict(self.status("reader"), recipient_votes=["reader", "reader"]),
                   dict(self.status("reader"), document_sha256="0" * 64),
                   dict(self.status("reader"), members={"reader": self.members["reader"]}),
                   dict(self.status("reader"), members=dict(self.members, author=dict(
                       self.members["author"], origin=uuid.uuid4().hex))),
                   dict(self.status("reader"), members=dict(self.members, reader=dict(
                       self.members["reader"], scopes=["other"])))]
        for data in invalid:
            self.net.side_effect = [(200, data), (200, self.status("author"))]
            with self.assertRaises(routine.RoutineError):
                recipient.confirm_once()
        self.assertTrue(all(c.args[1] == "roles-read" for c in self.net.call_args_list))

    @unittest.skipUnless(sys.platform == "darwin", "native macOS Keychain")
    def test_keychain_slots_and_integrity(self):
        def keychain(account, *, value=None):
            if value is not None:
                self.stores[account] = value
            return self.stores.get(account)
        with storage_tests.patch_keychain(routine, keychain):
            self.prepare()
            self.assertEqual(len(self.stores), 2)
            routine.os.environ["CODEX_THREAD_ID"] = self.dst.actor
            self.assertEqual(self.doc, routine.prepare_role_set(self.pair, self.native))
            slots = list(self.stores)
            self.stores[slots[0]] = self.stores[slots[1]]
            with self.assertRaises(routine.RoutineError):
                routine.RoleSetRecipient(self.pair, self.native)

    def test_transport_paths_and_duplicate_fields(self):
        with patch.object(routine, "build_opener") as build:
            transport = routine._Transport(self.pair.reader.project_id, uuid.uuid4().hex)
            opener = build.return_value
            response = opener.open.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = b'{"a":1,"a":2}'
            for action, suffix, method in (("roles-stage", "", "POST"),
                                           ("roles-read", "/" + self.operation, "GET"),
                                           ("roles-confirm", "/" + self.operation + "/confirm", "POST")):
                self.assertEqual(self.request(transport, action, self.operation), (None, None))
                request = opener.open.call_args.args[0]
                self.assertEqual(request.full_url, routine._ORIGIN + "/api/project/role-set-successions" + suffix)
                self.assertEqual(request.get_method(), method)


class NamedRecipientTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        directory = stack.enter_context(tempfile.TemporaryDirectory())
        ctx, base = local_context(directory, "successor", case=self, direction=uuid.uuid4().hex)
        self.ctx = ctx
        self.created = stack.enter_context(patch.object(routine, "created_context", return_value=ctx))
        self.actor = stack.enter_context(patch.object(routine.handoff, "_current_thread_id", return_value=ctx.actor))
        self.request = routine._Transport._request
        self.net = stack.enter_context(patch.object(routine._Transport, "_request", autospec=True))
        self.creation = Path(directory) / "project" / ".cux" / projects.store._unit(ctx.receipt["source_thread_id"]) / projects.store.RECEIPT
        def uid():
            return uuid.uuid4().hex
        self.item = item = routine.AssignmentIdentity(uid(), ctx.receipt["project_id"], ctx.actor,
            "device", ctx.receipt["canonical_direction"], uid(), uid(), "coordinator", ctx.created_epoch, True, False, True, None, uid())
        storage_tests.attest_slot(routine, item, "recipient", operation=base["operation_id"],
                                  path=routine._recipient_path(ctx.actor, base["operation_id"]))
        self.own = OrdinaryRolesTests.grant_context(item)
        self.native = dict(thread_id=ctx.actor, project_id=item.native_project_id, host_id="local",
                           title=base["successor_title"], created_epoch=ctx.created_epoch)
        common = dict(native_project_id=item.native_project_id, host_id=item.device_id, profile="coordinator",
                      direction_id=item.direction_id, principal_user=item.principal_user_id)
        scope = dict(**common, project_id=item.project_id, api_only=True, courier_continuity=False)
        source = ctx.receipt["source_thread_id"]
        self.old = dict(**scope, thread_id=source, confirmed=True, token_id=uid(), succession_id=uid(),
                        namespace_receipt_sha256="b" * 64, created_epoch=100)
        human = dict(actor="human", at="2026-01-01T00:00:00Z", source="DEV", quote="DEV")
        self.staged = dict(**common, operation="issuer-staged-successor-v1", operation_id=base["operation_id"],
            workspace_id=item.project_id, source_thread_id=source, source_token_id=self.old["token_id"],
            successor_thread_id=ctx.actor, successor_title=base["successor_title"], created_epoch=ctx.created_epoch,
            creation_receipt_sha256=hashlib.sha256(self.creation.read_bytes()).hexdigest(),
            handoff_sha256=base["handoff_sha256"], human_request=human, project_token_hash="e" * 64)
        request_id = uid()
        self.issued = dict(**scope, version=1, mode="registered_direction",
            client_id=hashlib.sha256(("issuer-queue-v1:" + request_id).encode()).hexdigest()[:32],
            grant_id=item.issuer_grant_id, thread_id=ctx.actor, token_id=item.token_id,
            queued_thread_id=source, confirmation_required=True, human_request=human, created_at=human["at"],
            namespace_receipt_sha256="c" * 64, staged_attestation_id=uuid.UUID(base["operation_id"]).hex,
            source_succession_id=self.old["succession_id"], preserved_predecessor_token_id=self.old["token_id"])
        self.entry = dict(request_id=request_id, receipt=self.issued, created=True)
        self.scopes = list(routine._COORDINATOR_SCOPES)
        self.frames = [(200, dict(confirmed=True, grant_id=item.issuer_grant_id)), (200, self.own)]

    def client(self, **changes):
        args = dict(identity=self.item, native=self.native, previous=self.old, staged=self.staged,
                    entry=self.entry, issuer_receipt_sha256=routine._document_hash(self.issued),
                    scopes=self.scopes, canonical_direction=self.ctx.receipt["canonical_direction"])
        return routine.NamedRecipient(**dict(args, **changes))

    def set_profile(self, profile):
        self.item = replace(self.item, profile=profile)
        self.old["profile"] = self.staged["profile"] = self.issued["profile"] = profile
        self.own = OrdinaryRolesTests.grant_context(self.item)
        self.frames[-1] = (200, self.own)
        reader = ["records.read", "revisions.read", "attachments.read", "project_audit.read",
                  "workflow.read", "responsibility.read", "handoffs.read"]
        contributor = reader + ["own_records.write", "own_records.archive", "own_comments.write",
            "own_attachments.write", "own_workflow.write", "assigned_records.write", "handoffs.ready",
            "handoffs.send", "own_publication_request.register"]
        coordinator = ["records.read", "records.write", "records.archive", "records.restore",
            "responsibility.read", "handoffs.read", "revisions.read", "comments.write", "attachments.read",
            "attachments.write", "publication_evidence.write", "project_audit.read", "workflow.read",
            "workflow.write", "coverage.close", "responsibility.assign", "handoffs.accept", "handoffs.stage",
            "handoffs.disposition"]
        self.scopes = coordinator if profile == "coordinator" else reader if profile == "reader" else contributor

    def test_named_profiles_require_exact_server_scopes_and_matching_evidence(self):
        for profile in ("coordinator", "author", "designer", "security", "reader"):
            with self.subTest(profile=profile):
                self.set_profile(profile)
                client = self.client()
                self.assertEqual(client._intent["scope_sha256"], routine._document_hash(self.scopes))
                routine.compare_project_context(self.own, self.item)
                for bad_scopes in (self.scopes[:-1], self.scopes + ["foreign.permission"],
                                   self.scopes[:-1] + [self.scopes[0]], list(reversed(self.scopes))):
                    with self.assertRaises(routine.RoutineError):
                        self.client(scopes=bad_scopes)
                other = "security" if profile == "designer" else "designer"
                for change in (dict(previous=dict(self.old, profile=other)),
                               dict(staged=dict(self.staged, profile=other)),
                               dict(entry=dict(self.entry, receipt=dict(self.issued, profile=other))),
                               dict(identity=replace(self.item, profile=other))):
                    with self.assertRaises(routine.RoutineError):
                        self.client(**change)
                with self.assertRaises(routine.RoutineError):
                    routine.compare_project_context(dict(self.own, profile=other), self.item)
        with self.assertRaises(routine.RoutineError):
            self.client(identity=replace(self.item, profile="unknown"))
        self.net.assert_not_called()
    def test_named_designer_readback_after_pregrant(self):
        self.set_profile("designer")
        self.prepare()
        self.client().bind_pregrant()
        self.net.side_effect = self.frames
        proof = self.client().confirm_once()
        self.assertEqual(proof["profile"], "designer")
        self.assertEqual(proof["scopes"], self.scopes)
        self.net.side_effect = [(200, dict(self.own, profile="security"))]
        with self.assertRaises(routine.RoutineError):
            self.client().readback()
    def existing_item(self):
        storage_tests.attest_slot(routine, self.item, "recipient",
                                  operation=self.staged["operation_id"],
                                  path=routine._recipient_path(self.ctx.actor, self.staged["operation_id"]))
        self.staged["project_token_hash"] = routine.RecipientStore(self.ctx, self.item).prepare_verifier()
    def pregrant(self):
        self.staged["creation_receipt_sha256"] = hashlib.sha256(self.creation.read_bytes()).hexdigest()
        pre = routine.NamedPreGrant(self.staged["operation_id"], self.old["thread_id"], self.ctx.actor,
            self.item.project_id, self.item.native_project_id, self.item.direction_id,
            self.item.device_id, self.item.principal_user_id, self.ctx.created_epoch)
        final = routine._recipient_path(self.ctx.actor, pre.operation_id)
        temporary = None if sys.platform == "darwin" else final.with_suffix(".pregrant.dpapi")
        storage_tests.attest_slot(routine, pre, "named-pregrant", operation=pre.operation_id,
                                  path=temporary)
        storage_tests.attest_slot(routine, self.item, "named-bound", operation=pre.operation_id,
                                  path=final)
        return pre

    def prepare(self):
        pre = self.pregrant()
        self.staged["project_token_hash"] = pre.prepare_verifier(native=self.native)
        return pre

    def test_pregrant_dpapi_before_issuance_then_bind_restart_and_confirm(self):
        pre = self.prepare()
        self.assertNotIn("token_id", vars(pre))
        final = routine._recipient_path(self.ctx.actor, pre.operation_id)
        temporary = final.with_suffix(".pregrant.dpapi")
        self.assertTrue(temporary.is_file())
        self.assertFalse(final.exists())
        fingerprint = self.staged["project_token_hash"]
        with patch.object(routine.secrets, "token_urlsafe", side_effect=AssertionError):
            self.assertEqual(pre.prepare_verifier(native=self.native), fingerprint)
            with self.assertRaises(routine.RoutineError):
                self.client().confirm_once()
            self.assertIsNone(self.client().bind_pregrant())
            self.assertIsNone(self.client().bind_pregrant())
            self.net.assert_not_called()
            self.assertFalse(temporary.exists())
            self.assertTrue(final.is_file())
            with self.assertRaises(routine.RoutineError):
                pre.prepare_verifier(native=self.native)
            with self.assertRaises(routine.RoutineError):
                routine.RecipientStore(self.ctx, self.item).prepare_verifier()
        self.net.side_effect = [(None, None), self.frames[-1]]
        with self.assertRaises(routine.RoutineError):
            self.client().confirm_once()
        with self.assertRaises(routine.RoutineError):
            self.client().confirm_once()
        self.assertTrue(self.client().readback()["current"])
        self.assertEqual([c.args[1] for c in self.net.call_args_list], ["named-confirm", "context"])
        for path in self.ctx.root.glob("APP4-*.json"):
            self.assertNotIn(fingerprint, path.read_text())
            self.assertNotIn(self.item.token_id, path.read_text())

    def test_pregrant_identity_actor_and_local_context_are_pinned(self):
        pre = self.prepare()
        for name in vars(pre):
            value = getattr(pre, name)
            changed = (value + 1 if name == "created_epoch" else
                       str(uuid.uuid4()) if len(value) == 36 else uuid.uuid4().hex)
            with self.subTest(field=name), self.assertRaises(routine.RoutineError):
                replace(pre, **{name: changed}).prepare_verifier(native=self.native)
        with self.assertRaises(routine.RoutineError):
            pre.prepare_verifier(native=dict(self.native, host_id="remote"))
        with self.assertRaises(routine.RoutineError):
            replace(pre, created_epoch=True).prepare_verifier(native=self.native)
        self.actor.return_value = str(uuid.uuid4())
        with self.assertRaises(routine.RoutineError):
            pre.prepare_verifier(native=self.native)
        self.actor.return_value = self.ctx.actor
        self.creation.write_bytes(self.creation.read_bytes() + b" ")
        with self.assertRaises(routine.RoutineError):
            pre.prepare_verifier(native=self.native)
        self.net.assert_not_called()

    def test_pregrant_mismatch_does_not_consume_or_send(self):
        pre = self.prepare()
        for change in (dict(staged=dict(self.staged, project_token_hash="e" * 64)),
                       dict(issuer_receipt_sha256="a" * 64),
                       dict(identity=replace(self.item, token_id=self.old["token_id"])),
                       dict(identity=replace(self.item, device_id="other")),
                       dict(scopes=self.scopes[:-1])):
            with self.subTest(field=next(iter(change))), self.assertRaises(routine.RoutineError):
                self.client(**change).bind_pregrant()
        self.assertEqual(pre.prepare_verifier(native=self.native), self.staged["project_token_hash"])
        self.client().bind_pregrant()
        other = replace(self.item, token_id=uuid.uuid4().hex)
        issued = dict(self.issued, token_id=other.token_id)
        changed = self.client(identity=other, entry=dict(self.entry, receipt=issued),
                              issuer_receipt_sha256=routine._document_hash(issued))
        for action in (changed.bind_pregrant, changed.confirm_once, changed.readback):
            with self.assertRaises(routine.RoutineError):
                action()
        self.net.assert_not_called()

    @unittest.skipUnless(sys.platform == "darwin", "native macOS Keychain")
    def test_pregrant_keychain_cleanup_failure_requires_same_bind_before_http(self):
        items = {}
        fail = True
        def keychain(account, *, value=None, delete_matching=None):
            if value is not None:
                self.assertNotIn(account, items)
                items[account] = value
            elif delete_matching is not None:
                self.assertEqual(items[account], delete_matching)
                if not fail:
                    del items[account]
            else:
                return items.get(account)
        with storage_tests.patch_keychain(routine, keychain):
            pre = self.prepare()
            old_account, = items
            with self.assertRaises(routine.RoutineError):
                self.client().bind_pregrant()
            self.assertEqual(len(items), 2)
            self.assertEqual(len(set(items.values())), 1)
            for action in (self.client().confirm_once, self.client().readback,
                           lambda: pre.prepare_verifier(native=self.native)):
                with self.assertRaises(routine.RoutineError):
                    action()
            self.net.assert_not_called()
            fail = False
            self.client().bind_pregrant()
            self.assertEqual(len(items), 1)
            self.assertNotIn(old_account, items)
            self.net.side_effect = self.frames
            self.assertTrue(self.client().confirm_once()["confirmed"])

    def test_pregrant_corruption_or_foreign_destination_cannot_replace_item(self):
        pre = self.prepare()
        final = routine._recipient_path(self.ctx.actor, pre.operation_id)
        temp = final.with_suffix(".pregrant.dpapi")
        original = temp.read_bytes()
        final.write_bytes(b"foreign")
        with self.assertRaises(routine.RoutineError):
            self.client().bind_pregrant()
        self.assertEqual(final.read_bytes(), b"foreign")
        self.assertEqual(temp.read_bytes(), original)
        final.unlink()
        temp.write_bytes(b"unreadable")
        with self.assertRaises(routine.RoutineError):
            self.client().bind_pregrant()
        with self.assertRaises(routine.RoutineError):
            pre.prepare_verifier(native=self.native)
        self.assertFalse(final.exists())
        self.net.assert_not_called()

    def test_pregrant_interrupted_after_cleanup_reconciles_exact_grant(self):
        pre = self.prepare()
        write = routine._write_record
        def interrupt(path, data, **kwargs):
            if path.name.endswith("-bound.json"):
                raise routine.RoutineError("interrupted")
            return write(path, data, **kwargs)
        with patch.object(routine, "_write_record", side_effect=interrupt):
            with self.assertRaises(routine.RoutineError):
                self.client().bind_pregrant()
        path = routine._recipient_path(self.ctx.actor, pre.operation_id)
        self.assertTrue(path.is_file())
        self.assertFalse(path.with_suffix(".pregrant.dpapi").exists())
        with self.assertRaises(routine.RoutineError):
            self.client().confirm_once()
        with patch.object(routine.ProtectedStorage, "create", side_effect=AssertionError):
            self.client().bind_pregrant()
        self.net.assert_not_called()

    def test_confirm_and_readback_are_redacted_and_durable(self):
        self.existing_item()
        self.net.side_effect = self.frames + [self.frames[-1]]
        proof = self.client().confirm_once()
        self.assertEqual(self.client().readback(), proof)
        self.assertTrue(proof["confirmed"])
        self.assertEqual(proof["scopes"], self.scopes)
        self.assertEqual(len(set(proof["scopes"])), 19)
        self.assertEqual(proof["grant_id"], self.item.issuer_grant_id)
        with self.assertRaises(routine.RoutineError):
            self.client().confirm_once()
        self.assertEqual([call.args[1] for call in self.net.call_args_list],
                         ["named-confirm", "context", "context"])
        self.assertEqual(self.net.call_args_list[0].kwargs, {"body": {}})
        for path in self.ctx.root.glob("APP4-*.json"):
            self.assertNotIn(self.staged["project_token_hash"], path.read_text())
            self.assertNotIn("human_request", path.read_text())

    @unittest.skipUnless(sys.platform == "darwin", "native macOS Keychain")
    def test_existing_keychain_only_and_lost_post_restart(self):
        with storage_tests.patch_keychain(routine) as kc:
            storage_tests.attest_slot(routine, self.item, "recipient",
                                      operation=self.staged["operation_id"])
            kc.return_value = b"q" * 43
            self.staged["project_token_hash"] = hashlib.sha256(kc.return_value).hexdigest()
            self.net.side_effect = [(None, None), self.frames[-1]]
            with self.assertRaises(routine.RoutineError):
                self.client().confirm_once()
            with self.assertRaises(routine.RoutineError):
                self.client().confirm_once()
            self.assertTrue(self.client().readback()["current"])
            self.assertEqual([call.args[1] for call in self.net.call_args_list], ["named-confirm", "context"])
            self.assertTrue(kc.called and all(not call.kwargs for call in kc.call_args_list))

    def test_wrong_recipient_operation_pins_and_scope_cannot_send(self):
        self.existing_item()
        wrong = str(uuid.uuid4())
        for args in (dict(native=dict(self.native, thread_id=wrong)), dict(native=dict(self.native, host_id="other")),
                     dict(native=dict(self.native, title="other")), dict(issuer_receipt_sha256="f" * 64),
                     dict(previous=dict(self.old, confirmed=1)), dict(previous=dict(self.old, profile="reader")),
                     dict(previous=dict(self.old, token_id=uuid.uuid4().hex)),
                     dict(staged=dict(self.staged, operation_id=wrong)),
                     dict(staged=dict(self.staged, handoff_sha256="c" * 64)),
                     dict(staged=dict(self.staged, project_token_hash="f" * 64)),
                     dict(identity=replace(self.item, issuer_grant_id=uuid.uuid4().hex)),
                     dict(identity=replace(self.item, principal_user_id=uuid.uuid4().hex)),
                     dict(entry=dict(self.entry, created=1)), dict(scopes=self.scopes[:-1]),
                     dict(scopes=self.scopes[:-1] + [self.scopes[0]])):
            with self.subTest(field=next(iter(args))), self.assertRaises(routine.RoutineError):
                self.client(**args).confirm_once()
        self.net.assert_not_called()
        self.assertFalse(list(self.ctx.root.glob("APP4-*")))

    def test_even_pinned_wrong_issuer_result_fails_before_network(self):
        self.existing_item()
        for change in (dict(expected_predecessor_token_id=self.old["token_id"]),
                       dict(queued_thread_id=self.item.thread_id), dict(token_id=self.old["token_id"]),
                       dict(source_succession_id=uuid.uuid4().hex), dict(courier_continuity=True),
                       dict(staged_attestation_id=uuid.uuid4().hex), dict(confirmation_required=1),
                       dict(mode="existing_direction"), dict(api_only=False), dict(client_id=uuid.uuid4().hex)):
            issued = dict(self.issued, **change)
            with self.subTest(field=next(iter(change))), self.assertRaises(routine.RoutineError):
                self.client(entry=dict(self.entry, receipt=issued),
                            issuer_receipt_sha256=routine._document_hash(issued)).confirm_once()
        self.net.assert_not_called()

    def test_missing_storage_and_changed_local_facts_stop_before_send(self):
        with patch.object(routine.ProtectedStorage, "create") as create:
            with self.assertRaises(routine.RoutineError):
                self.client().confirm_once()
            create.assert_not_called()
        self.existing_item()
        client = self.client()
        self.actor.return_value = str(uuid.uuid4())
        with self.assertRaises(routine.RoutineError):
            client.confirm_once()
        self.actor.return_value = self.ctx.actor
        self.creation.write_bytes(self.creation.read_bytes() + b" ")
        with self.assertRaises(routine.RoutineError):
            client.confirm_once()
        self.net.assert_not_called()

    def test_wrong_confirm_is_terminal_even_after_restart(self):
        self.existing_item()
        self.net.return_value = 200, dict(confirmed=True, grant_id=uuid.uuid4().hex)
        for action in ("confirm_once", "readback", "confirm_once"):
            with self.assertRaises(routine.RoutineError):
                getattr(self.client(), action)()
        self.net.assert_called_once()
        self.assertFalse(list(self.ctx.root.glob("*-verified.json")))

    def test_readback_rejects_mixed_grant_or_scope(self):
        self.existing_item()
        with self.assertRaises(routine.RoutineError):
            self.client().readback()
        self.net.assert_not_called()
        self.net.side_effect = [self.frames[0], (403, None)]
        with self.assertRaises(routine.RoutineError):
            self.client().confirm_once()
        self.net.side_effect = None
        for changes in (dict(profile="author"), dict(issuer_grant_id=uuid.uuid4().hex), dict(scopes=self.scopes),
                        dict(routing=dict(host_id="other")), dict(access_succession=None),
                        *(dict(native_binding=dict(self.own["native_binding"], **{key: value}))
                          for key, value in (("current", 0), ("confirmed", True), ("created_epoch", 1),
                                            ("token_id", uuid.uuid4().hex), ("issuer_grant_id", uuid.uuid4().hex),
                                            ("courier_continuity", True), ("extra", True)))):
            self.net.return_value = 200, dict(self.own, **changes)
            with self.assertRaises(routine.RoutineError):
                self.client().readback()
        self.assertFalse(list(self.ctx.root.glob("*-verified.json")))

    def test_only_empty_confirm_at_fixed_endpoint(self):
        with patch.object(routine, "build_opener") as build:
            op = build.return_value
            op.open.side_effect = TimeoutError
            transport = routine._Transport(self.item.project_id, "fixture")
            for args in (dict(body={"mode": "other"}), dict(operation=str(uuid.uuid4()), body={}), {}):
                with self.assertRaises(routine.RoutineError):
                    self.request(transport, "named-confirm", **args)
            self.assertEqual(self.request(transport, "named-confirm", body={}), (None, None))
            op.open.assert_called_once()
            request = op.open.call_args.args[0]
            self.assertEqual(request.full_url, routine._ORIGIN + "/api/project/center/confirm")
            self.assertEqual((request.get_method(), request.data), ("POST", b"{}"))


if __name__ == "__main__":
    unittest.main()
