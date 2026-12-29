"""Primary issuer readback, local transfer and consumption by the next source."""
import hashlib
import json
import os
import sys
import tempfile
import unittest
import uuid
from copy import deepcopy
from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import test_cux_routine_client_device_grants as project_tests
from test_cux_routine_client_storage import patch_keychain
import cux_routine_client as routine
import cux_routine_evidence as evidence
import cux_primary as primary


class PrimaryAccountTests(unittest.TestCase):
    def test_namespace_primary_has_no_issuer_grant_in_own_binding(self):
        identity = routine.AssignmentIdentity(
            "project", "native", "thread", "device", "direction", "principal",
            "a" * 32, "author", 123, False, True, True, None, None,
        )
        account = routine._storage_account(identity, "primary")
        self.assertEqual(len(account), 64)
        self.assertNotEqual(account, routine._storage_account(replace(identity, device_id="other"), "primary"))
        with self.assertRaises(routine.RoutineError):
            routine._storage_account(identity, "named-bound", operation="00000000-0000-0000-0000-000000000001")
        with self.assertRaises(routine.RoutineError):
            routine._storage_account(replace(identity, issuer_grant_id="b" * 32), "primary")
        previous = routine.PreviousAssignment("id", "thread", "device", "token")
        with self.assertRaises(routine.RoutineError):
            routine._storage_account(replace(identity, previous=previous), "primary")
        api_identity = replace(identity, api_only=True, courier_continuity=False,
                               issuer_grant_id="b" * 32)
        self.assertEqual(len(routine._storage_account(api_identity, "primary")), 64)
        with self.assertRaises(routine.RoutineError):
            routine._storage_account(replace(api_identity, issuer_grant_id=None), "primary")


@unittest.skipUnless(sys.platform.startswith("linux"), "run on the isolated Linux DEV host")
class PrimaryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        previous_cwd = Path.cwd()
        self.addCleanup(os.chdir, previous_cwd)
        self.platform = SimpleNamespace(platform="linux", modules=sys.modules)
        self.actor = str(uuid.uuid4())
        self.native_project_id = str(uuid.uuid4())
        self.device_id = "device"
        self.epoch = 1740000000
        self.start(patch.dict(os.environ, XDG_DATA_HOME=directory.name, LOCALAPPDATA=directory.name,
                              CODEX_HOME=str(self.root / "codex"), CODEX_THREAD_ID=self.actor))
        self.bind_current_actor()
        self.start(patch.object(routine, "sys", self.platform))
        self.start(patch.object(routine, "_native_epoch", return_value=self.epoch))
        self.http = self.start(patch.object(routine._Transport, "_request"))

    def bind_current_actor(self):
        self.ctx = project_tests.bind_actor(
            self.root, self.native_project_id, self.actor, self.actor, self.device_id)
        os.chdir(self.ctx.project_root)
        self.project = dict(project_id=self.ctx.project_id, host_id="local",
                            cwd=str(Path.cwd()))
        self.native = dict(list_projects=self.project, read_thread=dict(
            self.project, thread_id=self.actor, title="Проверка", created_epoch=self.epoch))
        self.token_id = uuid.uuid4().hex
        unit = f"routine-primary/{self.ctx.device_id}/{self.ctx.thread_id}"
        routine.project_storage.attest_unit(self.ctx, unit, dict(
            kind="new", evidence_ref="isolated-test", revision="initial",
            members=routine.project_storage.primary_members(self.ctx, self.token_id)))

    def start(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def binding(self, profile="author", project_id="project"):
        return routine.PrimaryPreGrantBinding(project_id, self.project["project_id"],
                                              self.actor, self.ctx.device_id, profile)

    def prepare(self, profile="author", mode=None, *, approved_direction=True,
                workspace_id=None, include_native_id=True, include_courier_false=False):
        approved_name = "Проверяемая задача " + uuid.uuid4().hex[:8] if mode == "approved_name" else None
        if approved_name is not None:
            self.native["read_thread"]["title"] = " ".join(approved_name.split())
        binding = self.binding(profile, workspace_id or "project")
        verifier = primary.PrimaryPreGrant(binding).prepare_verifier(native=self.native)
        self.assertRegex(verifier, r"^[0-9a-f]{64}$")
        native = binding.native_project_id
        client, grant, principal, direction = (uuid.uuid4().hex for _ in range(4))
        token = self.token_id
        if mode == "approved_name":
            approval_id = uuid.uuid4().hex
            name = approved_name
            approved = dict(approval_id=approval_id, name=name, thread_id=self.actor,
                            native_project_id=native, host_id=binding.device_id,
                            direction_id=direction if approved_direction else None,
                            profile=profile, created_epoch=self.epoch,
                            human_request=dict(actor="human", source="owner", at="2026-01-01T04:05:06Z",
                                               quote="Первичная регистрация"))
            if workspace_id is not None:
                approved["workspace_id"] = workspace_id
            approval_record = dict(version=1, approval=approved,
                                   principal_user=principal if approved_direction else None,
                                   created_at="2026-01-01T04:05:06Z", previous_approval_id=None)
            direction_id = direction if approved_direction else hashlib.sha256(
                ("issuer-named-approval-v1:direction:" + approval_id).encode("ascii")).hexdigest()[:32]
            client = hashlib.sha256(
                ("issuer-named-approval-v1:grant:" + approval_id).encode("ascii")).hexdigest()[:32]
            identity = routine.AssignmentIdentity(binding.project_id, native, self.actor,
                binding.device_id, direction_id, principal, token, profile, self.epoch,
                True, False, True, None, grant)
            stamp = "2026-01-01T04:05:06Z"
            human = approved["human_request"]
            shared = dict(native_project_id=native, thread_id=self.actor, host_id=binding.device_id,
                          profile=profile, human_request=human)
            body = dict(shared, title=" ".join(name.split()), created_epoch=self.epoch,
                        project_token_hash=verifier, mode="approved_name", direction_id=direction_id)
            if approved_direction:
                body["principal_user"] = principal
            receipt = dict(shared, version=1, mode="approved_name", approval_id=approval_id,
                           client_id=client, grant_id=grant, token_id=token,
                           principal_user=principal,
                           direction_id=direction_id, confirmation_required=True, created_at=stamp,
                           namespace_receipt_sha256=hashlib.sha256(b"namespace receipt").hexdigest())
            if workspace_id is not None:
                receipt.update(project_id=workspace_id, api_only=True, courier_continuity=False)
            request = dict(mode="approved_name", name=name, project_token_hash=verifier)
            if include_native_id:
                request["native_project_id"] = native
            if include_courier_false:
                request["courier_transport"] = False
            endpoint = dict(native_project_id=native, thread_id=self.actor, device_id=binding.device_id,
                            token_id=token, direction_id=direction_id, created_epoch=self.epoch,
                            api_only=True, courier_continuity=False, current=1, confirmed=1,
                            issuer_grant_id=grant)
            self.context = dict(project_id=binding.project_id, author_thread=self.actor, profile=profile,
                                routing=dict(host_id=binding.device_id), native_binding=endpoint,
                                issuer_grant_id=grant)
            self.confirmation = dict(confirmed=True, grant_id=grant)
            canonical = json.dumps(body, sort_keys=True, ensure_ascii=False,
                                   separators=(",", ":")).encode()
            row = dict(client_id=client, request_hash=hashlib.sha256(canonical).hexdigest(),
                       issuer_thread=str(uuid.uuid4()), target_thread=self.actor,
                       native_project_id=native, host_id=binding.device_id,
                       direction_id=direction_id, project_token_id=token, profile=profile,
                       receipt=receipt, created_at=stamp)
            self.options = dict(native=self.native, issuer_request=request, entry=row,
                                issuer_receipt_sha256=routine._document_hash(receipt),
                                scopes=list(routine._NAMED_SCOPES[profile]),
                                approved_name_approval=approval_record)
            self.item = identity
            return verifier
        identity = routine.AssignmentIdentity(binding.project_id, native, self.actor, binding.device_id,
            direction, principal, token, profile, self.epoch, bool(mode), not mode, True, None, grant if mode else None)
        stamp = "2026-01-01T04:05:06Z"
        human = dict(actor="human", source="owner", at=stamp, quote="Первичная регистрация")
        shared = dict(native_project_id=native, thread_id=self.actor, host_id=identity.device_id,
                      profile=profile, human_request=human)
        body = dict(shared, title=self.native["read_thread"]["title"], created_epoch=self.epoch,
                    project_token_hash=verifier)
        receipt = dict(shared, version=1, grant_id=grant, direction_id=direction, token_id=token,
                       confirmation_required=True, created_at=stamp)
        endpoint = dict(native_project_id=native, thread_id=self.actor, device_id=identity.device_id,
                        token_id=token, direction_id=direction, created_epoch=self.epoch,
                        api_only=bool(mode), courier_continuity=not mode, current=1, confirmed=1)
        self.context = dict(project_id=identity.project_id, author_thread=self.actor, profile=profile,
                            routing=dict(host_id=identity.device_id), native_binding=endpoint)
        if mode:
            body.update(mode="existing_direction", direction_id=direction, principal_user=principal)
            receipt.update(mode=mode, principal_user=principal)
            self.context["issuer_grant_id"] = endpoint["issuer_grant_id"] = grant
            self.confirmation = dict(confirmed=True, grant_id=grant)
        else:
            self.confirmation = dict(endpoint=endpoint)
        if mode != "existing_direction":
            receipt["namespace_receipt_sha256"] = "d" * 64
        if mode == "registered_direction":
            request_id = uuid.uuid4().hex
            client = hashlib.sha256(("issuer-queue-v1:" + request_id).encode()).hexdigest()[:32]
            request = dict(body, request_id=request_id)
            del request["mode"]
            receipt["project_id"] = identity.project_id
        else:
            request = dict(body, client_id=client)
        receipt["client_id"] = client
        # The issuer excludes client_id, uses sorted compact JSON and preserves UTF-8.
        canonical = json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
        row = dict(client_id=client, request_hash=hashlib.sha256(canonical).hexdigest(),
                   issuer_thread=str(uuid.uuid4()), target_thread=self.actor,
                   native_project_id=native, host_id=identity.device_id, direction_id=direction,
                   project_token_id=token, profile=profile, receipt=receipt, created_at=stamp)
        self.options = dict(native=self.native, issuer_request=request, entry=row,
                            issuer_receipt_sha256=routine._document_hash(receipt),
                            scopes=list(routine._NAMED_SCOPES[profile]))
        self.item = identity
        return verifier

    def recipient(self):
        return primary.PrimaryRecipient(self.item, **self.options)

    def confirm_and_reopen(self, verifier):
        self.http.side_effect = [(200, self.confirmation), (200, self.context), (200, self.context)]
        proof = self.recipient().confirm_once()
        self.assertEqual(proof["identity"], asdict(self.item))
        self.assertEqual(proof["project_token_hash"], verifier)
        self.assertEqual(proof["issuer_receipt_sha256"], self.options["issuer_receipt_sha256"])
        path = evidence.primary_pregrant_path(self.binding(self.item.profile), routine)
        if path is not None:
            self.assertFalse(path.exists())
        with patch.object(routine, "prepared_source", return_value={"operation_id": str(uuid.uuid4())}):
            routine.SourceClient(self.actor, self.item.native_project_id, self.item.direction_id,
                                 self.item, source_kind="primary")
        self.assertEqual(self.http.call_args_list, [call("named-confirm", body={}), call("context"), call("context")])
        self.http.reset_mock()
        with self.assertRaises(routine.RoutineError):
            self.recipient().confirm_once()
        with self.assertRaises(routine.RoutineError):
            primary.PrimaryPreGrant(self.binding(self.item.profile)).prepare_verifier(native=self.native)
        with self.assertRaises(routine.RoutineError):
            evidence.accepted_primary(replace(self.item, device_id="other"), routine)
        self.http.assert_not_called()

    def test_primary_to_source_all_profiles_and_grant_forms(self):
        for profile in ("reader", "author", "designer", "security", "coordinator"):
            for mode in (None, "existing_direction", "registered_direction", "approved_name"):
                with self.subTest(profile=profile, mode=mode):
                    self.actor = str(uuid.uuid4())
                    os.environ["CODEX_THREAD_ID"] = self.actor
                    self.bind_current_actor()
                    verifier = (self.prepare(profile, mode, approved_direction=False,
                                             include_courier_false=True)
                                if mode == "approved_name" else self.prepare(profile, mode))
                    self.confirm_and_reopen(verifier)
                    final, proof = evidence.primary_paths(self.item, routine)
                    for path in (final, proof):
                        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_approved_name_preserves_exact_direction_and_principal(self):
        verifier = self.prepare("author", "approved_name", approved_direction=True,
                                include_native_id=False)
        approval = self.options["approved_name_approval"]["approval"]
        self.assertEqual(self.item.direction_id, approval["direction_id"])
        self.assertEqual(self.item.principal_user_id,
                         self.options["approved_name_approval"]["principal_user"])
        self.assertNotIn("principal_user", self.options["issuer_request"])
        self.assertNotIn("courier_transport", self.options["entry"]["receipt"])
        self.confirm_and_reopen(verifier)

    def test_approved_name_workspace_flags_and_new_direction_hash(self):
        workspace = "workspace-" + uuid.uuid4().hex
        verifier = self.prepare("author", "approved_name", approved_direction=False,
                                workspace_id=workspace, include_courier_false=True)
        approval = self.options["approved_name_approval"]["approval"]
        receipt = self.options["entry"]["receipt"]
        expected_direction = hashlib.sha256(
            ("issuer-named-approval-v1:direction:" + approval["approval_id"]).encode("ascii")
        ).hexdigest()[:32]
        self.assertEqual(self.item.direction_id, expected_direction)
        self.assertIsNone(self.options["approved_name_approval"]["principal_user"])
        self.assertEqual(receipt["project_id"], workspace)
        self.assertIs(receipt["api_only"], True)
        self.assertIs(receipt["courier_continuity"], False)
        self.assertEqual(self.item.project_id, workspace)
        self.confirm_and_reopen(verifier)

    def test_approved_name_rejects_mismatched_request_approval_and_receipt(self):
        self.prepare("security", "approved_name", approved_direction=True)
        bad_requests = (
            {"name": "Другая задача"},
            {"project_token_hash": "0" * 64},
            {"native_project_id": str(uuid.uuid4())},
            {"courier_transport": True},
            {"extra": "unsupported"},
        )
        for change in bad_requests:
            options = deepcopy(self.options)
            options["issuer_request"].update(change)
            with self.subTest(change=change), self.assertRaises(routine.RoutineError):
                primary.PrimaryRecipient(self.item, **options)
        for field, value in (("approval_id", uuid.uuid4().hex), ("name", "Другая задача"),
                             ("thread_id", str(uuid.uuid4())), ("native_project_id", str(uuid.uuid4())),
                             ("host_id", "other-device"), ("profile", "coordinator"),
                             ("created_epoch", self.epoch + 1), ("created_epoch", float(self.epoch)),
                             ("direction_id", uuid.uuid4().hex)):
            options = deepcopy(self.options)
            options["approved_name_approval"]["approval"][field] = value
            with self.subTest(approval_field=field), self.assertRaises(routine.RoutineError):
                primary.PrimaryRecipient(self.item, **options)
        options = deepcopy(self.options)
        options["approved_name_approval"]["principal_user"] = uuid.uuid4().hex
        with self.assertRaises(routine.RoutineError):
            primary.PrimaryRecipient(self.item, **options)
        options = deepcopy(self.options)
        options["entry"]["request_hash"] = "0" * 64
        with self.assertRaises(routine.RoutineError):
            primary.PrimaryRecipient(self.item, **options)
        for field, value in (("client_id", "0" * 32), ("approval_id", uuid.uuid4().hex),
                             ("direction_id", uuid.uuid4().hex),
                             ("principal_user", uuid.uuid4().hex),
                             ("expected_predecessor_token_id", uuid.uuid4().hex),
                             ("courier_transport", True), ("project_id", "different-project"),
                             ("api_only", False), ("courier_continuity", True)):
            options = deepcopy(self.options)
            options["entry"]["receipt"][field] = value
            options["issuer_receipt_sha256"] = routine._document_hash(options["entry"]["receipt"])
            with self.subTest(receipt_field=field), self.assertRaises(routine.RoutineError):
                primary.PrimaryRecipient(self.item, **options)
        options = deepcopy(self.options)
        options["approved_name_approval"]["previous_approval_id"] = uuid.uuid4().hex
        with self.assertRaises(routine.RoutineError):
            primary.PrimaryRecipient(self.item, **options)
        options = deepcopy(self.options)
        options["approved_name_approval"]["approval"]["predecessor_thread_id"] = str(uuid.uuid4())
        with self.assertRaises(routine.RoutineError):
            primary.PrimaryRecipient(self.item, **options)
        options = deepcopy(self.options)
        del options["approved_name_approval"]
        with self.assertRaises(routine.RoutineError):
            primary.PrimaryRecipient(self.item, **options)

    def test_local_pregrant_is_stable_and_bound_before_issuance(self):
        binding = self.binding()
        pre = primary.PrimaryPreGrant(binding)
        verifier = pre.prepare_verifier(native=self.native)
        self.assertEqual(pre.prepare_verifier(native=self.native), verifier)
        for field, value in (("device_id", "other"), ("profile", "reader"), ("project_id", "other")):
            with self.subTest(field=field), self.assertRaises(routine.RoutineError):
                primary.PrimaryPreGrant(replace(binding, **{field: value})).prepare_verifier(native=self.native)
        for field, value in (("host_id", "remote"), ("project_id", str(uuid.uuid4())),
                             ("thread_id", str(uuid.uuid4())), ("title", "Renamed"),
                             ("created_epoch", self.epoch + 1), ("cwd", str(self.root))):
            native = deepcopy(self.native)
            native["read_thread"][field] = value
            with self.subTest(field=field), self.assertRaises(routine.RoutineError):
                pre.prepare_verifier(native=native)
        with patch.dict(os.environ, CODEX_THREAD_ID=str(uuid.uuid4())), self.assertRaises(routine.RoutineError):
            pre.prepare_verifier(native=self.native)
        self.http.assert_not_called()

    def test_mismatched_request_receipt_and_scope_do_not_bind(self):
        verifier = self.prepare("security", "existing_direction")
        for field, value in (("request_hash", "0" * 64), ("target_thread", str(uuid.uuid4())),
                             ("project_token_id", uuid.uuid4().hex), ("profile", "coordinator")):
            options = deepcopy(self.options)
            options["entry"][field] = value
            with self.subTest(field=field), self.assertRaises(routine.RoutineError):
                primary.PrimaryRecipient(self.item, **options)
        for field, value in (("principal_user", uuid.uuid4().hex), ("confirmation_required", 1),
                             ("courier_transport", True), ("expected_predecessor_token_id", uuid.uuid4().hex)):
            options = deepcopy(self.options)
            receipt = options["entry"]["receipt"]
            receipt[field] = value
            options["issuer_receipt_sha256"] = routine._document_hash(receipt)
            with self.subTest(field=field), self.assertRaises(routine.RoutineError):
                primary.PrimaryRecipient(self.item, **options)
        for field, value in (("issuer_receipt_sha256", "0" * 64), ("scopes", ["records.read"])):
            with self.subTest(field=field), self.assertRaises(routine.RoutineError):
                primary.PrimaryRecipient(self.item, **dict(self.options, **{field: value}))
        request = dict(self.options["issuer_request"], project_token_hash="0" * 64)
        body = dict(request)
        del body["client_id"]
        row = dict(self.options["entry"], request_hash=routine._document_hash(body))
        with self.assertRaises(routine.RoutineError):
            primary.PrimaryRecipient(self.item, **dict(self.options, entry=row, issuer_request=request))
        self.assertEqual(primary.PrimaryPreGrant(self.binding("security")).prepare_verifier(native=self.native),
                         verifier)
        self.http.assert_not_called()

    def test_interrupted_transfer_resumes_only_the_exact_assignment(self):
        verifier = self.prepare()
        recipient = self.recipient()
        with patch.object(routine.ProtectedStorage, "remove_pregrant", side_effect=routine.RoutineError):
            with self.assertRaises(routine.RoutineError):
                recipient.bind_pregrant()
        with self.assertRaises(routine.RoutineError):
            primary.PrimaryRecipient(replace(self.item, principal_user_id=uuid.uuid4().hex),
                                     **self.options).bind_pregrant()
        self.confirm_and_reopen(verifier)

    def test_unknown_post_is_reconciled_by_get_only_even_after_restart(self):
        self.prepare(mode="registered_direction")
        stale = deepcopy(self.context)
        stale["native_binding"]["confirmed"] = 0
        self.http.side_effect = [(None, None), (200, stale), (200, self.context)]
        with self.assertRaises(routine.RoutineError):
            self.recipient().confirm_once()
        with self.assertRaises(routine.RoutineError):
            self.recipient().confirm_once()
        with self.assertRaises(routine.RoutineError):
            self.recipient().readback()
        with self.assertRaises(routine.RoutineError):
            evidence.accepted_primary(self.item, routine)
        self.assertTrue(self.recipient().readback()["confirmed"])
        self.assertEqual(self.http.call_args_list, [call("named-confirm", body={}), call("context"), call("context")])

    def test_mixed_confirmation_is_not_saved_or_replayed(self):
        self.prepare()
        self.http.return_value = (200, dict(confirmed=True, grant_id=self.options["entry"]["receipt"]["grant_id"]))
        with self.assertRaises(routine.RoutineError):
            self.recipient().confirm_once()
        with self.assertRaises(routine.RoutineError):
            self.recipient().readback()
        with self.assertRaises(routine.RoutineError):
            evidence.accepted_primary(self.item, routine)
        self.http.assert_called_once_with("named-confirm", body={})

    def test_wrong_namespace_get_and_runtime_change_prevent_acceptance(self):
        self.prepare()
        wrong = dict(self.context, issuer_grant_id=self.options["entry"]["receipt"]["grant_id"])
        self.http.side_effect = [(200, self.confirmation), (200, wrong)]
        with self.assertRaises(routine.RoutineError):
            self.recipient().confirm_once()
        recipient = self.recipient()
        with patch.dict(os.environ, CODEX_THREAD_ID=str(uuid.uuid4())), self.assertRaises(routine.RoutineError):
            recipient.readback()
        with self.assertRaises(routine.RoutineError):
            evidence.accepted_primary(self.item, routine)
        self.assertEqual(self.http.call_count, 2)

    def test_windows_primary_dpapi_path_and_reopen(self):
        self.platform.platform = "win32"
        records = {}

        def dpapi(data, *, protect):
            if protect:
                handle = uuid.uuid4().bytes
                records[handle] = data
                return handle
            return records[data]

        with patch.object(routine.project_storage, "sys", self.platform):
            unit = (f"credentials/{self.ctx.device_id}/{self.ctx.thread_id}/"
                    "primary-author-pregrant.dpapi")
            routine.project_storage.attest_unit(self.ctx, unit, dict(
                kind="new", evidence_ref="isolated-test", revision="initial", members={".": None}))
            with patch.object(routine, "_dpapi", side_effect=dpapi):
                verifier = self.prepare(mode="approved_name", approved_direction=False)
                unit = (f"credentials/{self.ctx.device_id}/{self.ctx.thread_id}/"
                        f"primary-{self.item.token_id}.dpapi")
                routine.project_storage.attest_unit(self.ctx, unit, dict(
                    kind="new", evidence_ref="isolated-test", revision="initial", members={".": None}))
                self.confirm_and_reopen(verifier)
                path, _ = evidence.primary_paths(self.item, routine)
                self.assertEqual(path.suffix, ".dpapi")
                self.assertIn(path.read_bytes(), records)

    def test_macos_device_change_stops_before_keychain_lookup(self):
        import cux_macos_fs as mac
        self.platform.platform = "darwin"
        entries = {}

        def keychain(account, *, value=None, delete_matching=None):
            if value is not None:
                self.assertNotIn(account, entries)
                entries[account] = value
            elif delete_matching is not None:
                self.assertEqual(entries.pop(account), delete_matching)
            else:
                return entries.get(account)

        lookup = Mock(side_effect=keychain)
        with patch_keychain(routine, source=lookup), \
                patch.object(routine.project_storage, "sys", self.platform), \
                patch.object(mac, "root", return_value=self.root), patch.object(mac, "_no_acl"):
            account = routine._storage_account(self.binding(), "primary-pregrant")
            unit = f"credentials/{self.ctx.device_id}/{self.ctx.thread_id}/{account}.keychain"
            routine.project_storage.attest_unit(self.ctx, unit, dict(
                kind="new", evidence_ref="isolated-test", revision="initial", members={".": None}))
            verifier = self.prepare(mode="approved_name", approved_direction=False)
            account = routine._storage_account(self.item, "primary")
            unit = f"credentials/{self.ctx.device_id}/{self.ctx.thread_id}/{account}.keychain"
            routine.project_storage.attest_unit(self.ctx, unit, dict(
                kind="new", evidence_ref="isolated-test", revision="initial", members={".": None}))
            lookup.reset_mock()
            changed = primary.PrimaryPreGrant(replace(self.binding(), device_id="other"))
            with self.assertRaises(routine.RoutineError):
                changed.prepare_verifier(native=self.native)
            lookup.assert_not_called()
            self.confirm_and_reopen(verifier)
            path, proof = evidence.primary_paths(self.item, routine)
            self.assertIsNone(path)
            self.assertEqual(proof.stat().st_mode & 0o777, 0o600)
            self.assertEqual(len(entries), 1)


if __name__ == "__main__":
    unittest.main()
