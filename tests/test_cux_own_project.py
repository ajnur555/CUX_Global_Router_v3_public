import hashlib
import http.client
import io
import json
import os
import sys
import tempfile
import unittest
import uuid
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch
from urllib.parse import parse_qsl, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_own_project as own
import cux_project_cli as cli
import cux_routine_client as core
import cux_routine_evidence as evidence
import test_cux_routine_client_device_grants as projects


THREAD = "00000000-0000-0000-0000-000000000001"
PROJECT = "00000000-0000-0000-0000-000000000002"
SECRET = "a" * 43


def identity(profile="author", grant=None, previous=None):
    return core.AssignmentIdentity(
        project_id="1" * 32, native_project_id=PROJECT, thread_id=THREAD,
        device_id="device", direction_id="2" * 32, principal_user_id="3" * 32,
        token_id=("4" if profile == "reader" else "5") * 32, profile=profile,
        created_epoch=1700000000, api_only=grant is not None or previous is not None,
        courier_continuity=grant is None and previous is None, previous_known=True,
        previous=previous, issuer_grant_id=grant)


def context(item):
    keys = ("native_project_id", "thread_id", "device_id", "direction_id", "token_id",
            "created_epoch", "api_only", "courier_continuity")
    binding = {key: getattr(item, key) for key in keys}
    binding.update(current=1, confirmed=1)
    result = dict(project_id=item.project_id, author_thread=item.thread_id,
                  profile=item.profile, native_binding=binding, routing=dict(host_id=item.device_id))
    if item.issuer_grant_id:
        binding["issuer_grant_id"] = result["issuer_grant_id"] = item.issuer_grant_id
    return result


class OwnProjectTests(unittest.TestCase):
    @patch.object(core, "_ORIGIN", "https://example.invalid")
    def test_primary_named_routine_legacy_profiles(self):
        for profile in ("reader", "author", "coordinator", "designer", "security"):
            for kind in ("primary", "named", "routine", "legacy"):
                with self.subTest(profile=profile, kind=kind):
                    item = identity(profile)
                    store = Mock()
                    store.read.return_value = SECRET.encode()
                    proof = hashlib.sha256(SECRET.encode()).hexdigest() if kind != "legacy" else None
                    with patch.object(core.handoff, "_current_thread_id", return_value=THREAD), \
                         patch.object(own.evidence, "resolve_source", return_value=(store, proof, proof)) as resolve, \
                         patch.object(own._OwnTransport, "_request", return_value=(200, context(item))), \
                         patch.object(own._OwnTransport, "route", return_value=(200, {"ok": True}, True)) as route:
                        client = own.OwnProjectClient(item, item.direction_id, kind=kind)
                        self.assertEqual(client.request("GET", "/api/project"), {"ok": True})
                        self.assertEqual(resolve.call_args.kwargs["kind"], kind)
                        self.assertEqual(resolve.call_count, 3)
                        route.assert_called_once_with("GET", "/api/project", profile, None, project_id=None)

    def test_named_grant_context_has_no_extra_required_fields(self):
        for profile in ("reader", "author", "coordinator", "designer", "security"):
            item = identity(profile, grant="6" * 32)
            core.compare_project_context(context(item), item)
            wrong = context(item)
            wrong["native_binding"]["device_id"] = "other"
            with self.assertRaises(core.RoutineError):
                core.compare_project_context(wrong, item)

    @patch.object(core, "_ORIGIN", "https://example.invalid")
    def test_v7_explicit_role_and_prior_slot(self):
        previous = core.PreviousAssignment("00000000-0000-0000-0000-000000000003",
                                           "00000000-0000-0000-0000-000000000004",
                                           "device", "7" * 32)
        reader = identity("reader", previous=previous)
        author = identity("author", previous=core.PreviousAssignment(
            previous.id, previous.predecessor_thread, "device", "8" * 32))
        pair = core.OrdinaryRoles(reader, author)
        doc = {"targets": {role: {"project_token_hash": hashlib.sha256(SECRET.encode()).hexdigest()}
                           for role in ("reader", "author")}}
        for item in (reader, author):
            with self.subTest(role=item.profile):
                storage = Mock()
                storage.read.return_value = SECRET.encode()
                with patch.object(core.handoff, "_current_thread_id", return_value=THREAD), \
                     patch.object(core, "_accepted_roles", return_value=({"proof": {}, "receipt_sha256": "9" * 64}, doc)), \
                     patch.object(core, "_role_path", return_value=Path("slot")) as path, \
                     patch.object(core, "ProtectedStorage", return_value=storage) as slot, \
                     patch.object(core, "_role_project", return_value="9" * 64):
                    own.OwnProjectClient(item, item.direction_id, kind="v7", roles=pair)
                    path.assert_called_once_with(THREAD, previous.id, item.profile)
                    slot.assert_called_once_with(item, "recipient", operation=previous.id, path=Path("slot"))
        with patch.object(core.handoff, "_current_thread_id", return_value=THREAD):
            with self.assertRaises(own.OwnProjectError):
                own.OwnProjectClient(identity("security"), "2" * 32, kind="v7", roles=pair)

    def test_refusal_and_unknown_write_are_never_retried(self):
        client = object.__new__(own.OwnProjectClient)
        client._r2_assignment = None
        client._write_uncertain = False
        client._identity = identity()
        client._transport = Mock()
        with patch.object(client, "_verify"):
            client._transport.route.return_value = (None, None, False)
            with self.assertRaises(own.WriteUncertain):
                client.request("POST", "/api/records", {"title": "test"})
            client._transport.route.assert_called_once()
            with self.assertRaises(own.WriteUncertain):
                client.request("POST", "/api/records", {"title": "test"})
            client._transport.route.assert_called_once()
            client._transport.route.reset_mock()
            with self.assertRaises(own.OwnProjectError):
                client.request("POST", "https://example.invalid", {})
            client._transport.route.assert_not_called()
            client._identity = identity("reader")
            with self.assertRaises(own.OwnProjectError):
                client.request("POST", "/api/records", {})
            client._transport.route.assert_not_called()

    @patch.object(core, "_ORIGIN", "https://example.invalid")
    def test_incomplete_chunked_write_is_uncertain_and_cli_reports_it(self):
        transport = own._OwnTransport("project", SECRET)
        response = Mock(status=200)
        response.read.side_effect = http.client.IncompleteRead(b"partial")
        opener = MagicMock()
        opener.open.return_value.__enter__ = Mock(return_value=response)
        opener.open.return_value.__exit__ = Mock(return_value=False)
        transport._opener = opener
        client = object.__new__(own.OwnProjectClient)
        client._r2_assignment = None
        client._write_uncertain = False
        client._identity = identity()
        client._transport = transport
        with patch.object(client, "_verify"):
            with self.assertRaises(own.WriteUncertain):
                client.request("POST", "/api/records", {"title": "test"})
            self.assertTrue(client._write_uncertain)
            with self.assertRaises(own.WriteUncertain):
                client.request("POST", "/api/records", {"title": "test"})
        self.assertEqual(opener.open.call_count, 1)

        client._write_uncertain = False
        document = {"action": "post", "path": "/api/records", "body": {"title": "test"},
                    "binding": {"identity": {}, "direction": "direction", "kind": "legacy"}}
        with patch.object(client, "_verify"), patch.object(cli, "_identity", return_value=identity()), \
             patch.object(own, "OwnProjectClient", return_value=client), \
             patch.object(sys, "argv", ["cux_project_cli.py"]), \
             patch.object(sys, "stdin", io.StringIO(json.dumps(document))), \
             patch.object(sys, "stdout", new_callable=io.StringIO) as output:
            self.assertEqual(cli.main(), 3)
            self.assertIn("write outcome unknown", output.getvalue())
        self.assertEqual(opener.open.call_count, 2)

    @patch.object(core, "_ORIGIN", "https://example.invalid")
    def test_transport_does_not_return_echo_or_follow_redirects(self):
        transport = own._OwnTransport("project", SECRET)
        response = Mock(status=200)
        response.read.return_value = json.dumps({"nested": [SECRET]}).encode()
        opener = MagicMock()
        opener.open.return_value.__enter__ = Mock(return_value=response)
        opener.open.return_value.__exit__ = Mock(return_value=False)
        transport._opener = opener
        self.assertEqual(transport.route("GET", "/api/project", "author"), (200, None, False))
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, core._ORIGIN + "/api/project")
        with self.assertRaises(own.OwnProjectError):
            transport.route("POST", "/api/records", "author", {"text": SECRET})
        self.assertEqual(opener.open.call_count, 1)

    def test_wrong_actor_context_and_cli_extra_fields_refused(self):
        with patch.object(core.handoff, "_current_thread_id", return_value="other"):
            with self.assertRaises(own.OwnProjectError):
                own.OwnProjectClient(identity(), "2" * 32, kind="primary")
        with self.assertRaises(ValueError):
            cli.execute({"action": "get", "path": "/api/project", "binding": {}, "headers": {}})

    @patch.object(core, "_ORIGIN", "https://example.invalid")
    def test_exact_intake_search_transport_and_refusals(self):
        transport = own._OwnTransport("project", SECRET)
        response = Mock(status=200)
        response.read.return_value = b'{"ok":true}'
        opener = MagicMock()
        opener.open.return_value.__enter__ = Mock(return_value=response)
        opener.open.return_value.__exit__ = Mock(return_value=False)
        transport._opener = opener
        client = object.__new__(own.OwnProjectClient)
        client._r2_assignment = None
        client._write_uncertain = False
        client._identity = identity("reader")
        client._transport = transport
        q = "  Тема & q=другая #1 + %2F  "
        path = "/api/project/intake"
        with patch.object(client, "_verify") as verify:
            self.assertEqual(client.request("GET", path, q=q), {"ok": True})
            request = opener.open.call_args.args[0]
            url = urlsplit(request.full_url)
            self.assertEqual((url.scheme, url.netloc, url.path, url.fragment),
                             ("https", "example.invalid", path, ""))
            self.assertEqual(parse_qsl(url.query, strict_parsing=True), [("q", q)])
            self.assertEqual(request.get_method(), "GET")
            self.assertIsNone(request.data)
            verify.reset_mock()
            opener.reset_mock()
            for method, target, value in (("GET", path, None), ("GET", path, ""),
                                          ("GET", path, "\ud800"), ("GET", path, "x\ny"),
                                          ("POST", path, q), ("GET", "/api/project", q),
                                          ("GET", path + "?q=x", q), ("GET", path + "#x", q)):
                with self.subTest(method=method, target=target, value=repr(value)):
                    with self.assertRaises(own.OwnProjectError):
                        client.request(method, target, q=value)
                    with self.assertRaises(own.OwnProjectError):
                        transport.route(method, target, "reader", q=value)
            with self.assertRaises(own.OwnProjectError):
                client.request("GET", path)
            verify.assert_not_called()
            with self.assertRaises(own.OwnProjectError):
                transport.route("GET", path, "reader", q="prefix " + SECRET)
            opener.open.assert_not_called()

    def test_cli_exact_search_and_duplicate_fields(self):
        binding = {"identity": {}, "direction": "direction", "kind": "legacy"}
        document = {"action": "get", "path": "/api/project/intake", "binding": binding, "q": "Тема & 1"}
        with patch.object(cli, "_identity", return_value=identity()), \
             patch.object(own, "OwnProjectClient") as client:
            cli.execute(document)
            client.return_value.request.assert_called_once_with("GET", document["path"], None, q=document["q"])
            client.reset_mock()
            for changes in ({"q": None}, {"q": ""}, {"q": 1}, {"action": "post"},
                            {"path": "/api/project"}, {"path": "/api/project/intake?q=x"},
                            {"query": {"q": "x"}}):
                with self.subTest(changes=changes), self.assertRaises(ValueError):
                    cli.execute(dict(document, **changes))
            missing = dict(document)
            del missing["q"]
            with self.assertRaises(ValueError):
                cli.execute(missing)
            client.assert_not_called()
        with patch.object(sys, "argv", ["cux_project_cli.py"]), \
             patch.object(sys, "stdin", io.StringIO('{"q":"one","q":"two"}')), \
             patch.object(sys, "stdout", new_callable=io.StringIO):
            self.assertEqual(cli.main(), 1)

    def test_redacted_origin_is_refused_without_network(self):
        with patch.object(core, "_ORIGIN", "https://dev.<PRIVATE_DOMAIN>"), \
             patch.object(core, "build_opener") as build_opener:
            with self.assertRaises(own.OwnProjectError):
                own._OwnTransport("project", SECRET)
            build_opener.assert_not_called()


class R2DeviceJournalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=Path(tempfile.gettempdir()).resolve())
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.source = "00000000-0000-0000-0000-000000000003"
        self.successor = THREAD
        self.project = PROJECT
        self.direction = "2" * 32
        self.enterContext(patch.dict(os.environ, CODEX_HOME=str(base / "codex"), CODEX_THREAD_ID=self.successor))
        ctx = projects.begin_pair(base, self.project, self.source, self.successor, device="device")
        self.root = ctx.project_root / ".cux" / projects.store._unit(self.source)

    def make_receipt(self, *, state="created", accepted=False, marker=""):
        header = "\n\n".join(("# CUX handoff checkpoint", f"Source thread: {self.source}",
            f"Project: {self.project}", "Successor title: R2 test successor",
            "Project connection: not_connected", f"Canonical project direction: {self.direction}"))
        content = (header + "\n\nIsolated R2 test fixture." + marker + "\n").encode("utf-8")
        self.content = content
        digest = hashlib.sha256(content).hexdigest()
        operation = str(uuid.uuid5(uuid.UUID(self.source), digest))
        receipt = dict(state=state, schema_version=2, project_id=self.project,
                       canonical_direction=self.direction, project_connection="not_connected",
                       source_thread_id=self.source, successor_thread_id=self.successor,
                       successor_title="R2 test successor", creation_attempt=1, operation_id=operation,
                       handoff_sha256=digest, checkpoint_revisions=[], ownership_release=None,
                       successor_acceptance=None,
                       creation_attempts=[dict(creation_attempt=1, operation_id=operation,
                                               successor_thread_id=self.successor, result="created")])
        core.creation.remember_creation(receipt)
        if accepted:
            snapshot = dict(admission_closed=True, main_current_context_reviewed=True,
                            drain_evidence_ref="isolated-test", work_inventory_complete=True,
                            drain_status="complete", active_dev_assignments=[], open_started_work=[],
                            transferred_waits=[])
            receipt["drain_snapshot"] = snapshot
            release_id = str(uuid.uuid4())
            receipt["ownership_release"] = dict(
                release_id=release_id, source_thread_id=self.source, project_id=self.project,
                checkpoint_sha256=digest, successor_thread_id=self.successor, drain_snapshot=snapshot,
                clean_checkpoint=True, cleanup_confirmed=True, active_subagents=0,
                pending_operations=[], source_may_continue_work=False)
            receipt["successor_acceptance"] = dict(
                successor_thread_id=self.successor, project_id=self.project, release_id=release_id,
                handoff_sha256=digest, handoff_hash_validated=True)
        self.persist(receipt, content)
        return receipt

    def persist(self, receipt, content=None):
        if content is None:
            content = self.content
        with patch.dict(os.environ, CODEX_THREAD_ID=self.source):
            projects.save_receipt(self.source, receipt, content=content)

    def load(self, *, r2=False):
        return core.creation.load_checkpoint(core, self.source, r2_device_journal=r2)

    def test_pre_release_and_accepted_states_use_explicit_r2_context(self):
        receipt = self.make_receipt()
        self.assertEqual(self.load()[1]["ownership_release"], None)
        self.assertEqual(self.load(r2=True)[1]["successor_acceptance"], None)

        for state in ("created", "archived", "navigated"):
            with self.subTest(state=state):
                receipt = self.make_receipt(state=state, accepted=True)
                self.assertEqual(self.load(r2=True)[1]["state"], state)
                with self.assertRaises(core.RoutineError):
                    self.load()

    def test_partial_missing_and_mismatched_release_markers_are_rejected(self):
        cases = (
            ("missing both", lambda value: (value.pop("ownership_release"),
                                              value.pop("successor_acceptance"))),
            ("missing acceptance", lambda value: value.pop("successor_acceptance")),
            ("missing release", lambda value: value.pop("ownership_release")),
            ("partial release", lambda value: value.update(ownership_release={}, successor_acceptance=None)),
            ("partial acceptance", lambda value: value.update(ownership_release=None, successor_acceptance={})),
            ("release id", lambda value: value["successor_acceptance"].update(release_id=str(uuid.uuid4()))),
            ("release handoff", lambda value: value["ownership_release"].update(checkpoint_sha256="f" * 64)),
            ("acceptance handoff", lambda value: value["successor_acceptance"].update(handoff_sha256="f" * 64)),
            ("acceptance hash validation", lambda value: value["successor_acceptance"].update(handoff_hash_validated=False)),
            ("predecessor", lambda value: value["ownership_release"].update(source_thread_id="00000000-0000-0000-0000-000000000004")),
            ("successor", lambda value: value["ownership_release"].update(successor_thread_id="00000000-0000-0000-0000-000000000004")),
            ("project", lambda value: value["successor_acceptance"].update(project_id="00000000-0000-0000-0000-000000000004")),
        )
        for label, mutate in cases:
            with self.subTest(case=label):
                receipt = self.make_receipt(accepted=True)
                mutate(receipt)
                self.persist(receipt)
                with self.assertRaises(core.RoutineError):
                    self.load(r2=True)

    def test_malformed_acceptance_and_creation_attempt_fail_closed(self):
        for label, mutate in (
            ("malformed markers", lambda value: value.update(ownership_release={}, successor_acceptance={})),
            ("bad attempt type", lambda value: value.update(creation_attempt=[])),
        ):
            with self.subTest(case=label):
                receipt = self.make_receipt(accepted=True)
                mutate(receipt)
                self.persist(receipt)
                with self.assertRaises(core.RoutineError):
                    self.load(r2=True)

    def test_checkpoint_hash_mismatch_is_rejected(self):
        self.make_receipt(accepted=True)
        (self.root / "HANDOFF.md").write_text("different isolated fixture", encoding="utf-8")
        with self.assertRaises(core.handoff.HandoffError):
            self.load(r2=True)

    def rotation_case(self, *, accepted=False, missing=(), damaged=(), attest_proofs=True,
                      conditions=None):
        receipt = self.make_receipt(accepted=accepted, marker=str(uuid.uuid4()))
        wire = core.grant_flow.wire
        source_token, target_token = "4" * 32, "5" * 32
        previous = core.PreviousAssignment(receipt["operation_id"], self.source, "device", source_token)
        item = identity(previous=previous)
        restriction = dict(project_id=item.project_id, native_project_id=item.native_project_id,
                           device_id=item.device_id, approval_ref="approval", deny=["archive"],
                           conditions={"limit": 1} if conditions is None else conditions,
                           not_before=None, expires_at=None)
        binding = dict(token_id=target_token, profile="author", scope=["records.read", "records.write"],
                       restrictions=restriction)
        assignment = {key: getattr(item, key) for key in wire._B}
        assignment.update(grant_id="grant", bindings=[binding])
        source_owner = dict(project_id=assignment["project_id"], direction_id=assignment["direction_id"],
                            device_id=item.previous.source_host, native_project_id=assignment["native_project_id"],
                            thread_id=self.source, principal_user_id=assignment["principal_user_id"])
        source_binding = dict(token_id=source_token, profile="author", scope=binding["scope"],
                              restrictions=restriction)
        source_assignment = dict(source_owner, grant_id="grant", bindings=[source_binding])
        stage_doc = {key: assignment[key] for key in wire._KEYS}
        stage_doc.update(native_project_id=assignment["native_project_id"], grant_id="grant",
                         source_thread_id=self.source, successor_thread_id=self.successor,
                         operation_id=receipt["operation_id"], creation_attempt=1,
                         handoff_sha256=receipt["handoff_sha256"],
                         bindings=[dict(source_token_id=source_token,
                                        new_token_hash=hashlib.sha256(SECRET.encode("ascii")).hexdigest())])
        stage_raw = wire.stage_bytes(stage_doc)
        stage_digest = wire.request_digest(stage_raw)
        receipt["device_grant_rotation"] = dict(operation_id=receipt["operation_id"],
            stage_digest=stage_digest, stage_handoff_sha256=receipt["handoff_sha256"], readback_sha256=None)
        confirmed = {key: stage_doc[key] for key in wire._R}
        confirmed.update(principal_user_id=assignment["principal_user_id"],
                         stage_handoff_sha256=receipt["handoff_sha256"], stage_digest=stage_digest,
                         status="confirmed", event_id="isolated-test", old_credential_revoked=True,
                         bindings=[dict(source_token_id=source_token, **binding)])
        source_raw = json.dumps(source_assignment).encode("utf-8")
        confirmed_raw = json.dumps(confirmed).encode("utf-8")
        self.persist(receipt)
        proof = dict(device_id=source_assignment["device_id"], native_project_id=receipt["project_id"],
                     operation_id=receipt["operation_id"], source_sha256=core._document_hash(source_assignment),
                     source_thread_id=self.source, stage_digest=stage_digest,
                     stage_handoff_sha256=receipt["handoff_sha256"],
                     stage_sha256=hashlib.sha256(stage_raw).hexdigest(), successor_thread_id=self.successor)
        if attest_proofs:
            journal_root = projects.attest_journal(self.source, receipt["operation_id"])
            for actor, role, event, record in (
                (self.source, "source", "stage", proof),
                (self.successor, "successor", "confirmed",
                 dict(proof, confirmed_sha256=core.grant_flow.Rotation._confirmed_digest(confirmed))),
            ):
                with patch.dict(os.environ, CODEX_THREAD_ID=actor):
                    context = core.LocalContext(journal_root, role, actor, receipt, item.created_epoch)
                    core._write_record(core.routine_store.grant_record_path(context, event), record)
        expected_operation = receipt["operation_id"]
        expected_owner = self.successor
        records = {"T": stage_raw, "source": source_raw, "confirmed": confirmed_raw}
        for name in missing:
            records.pop(name, None)
        for name in damaged:
            records[name] = b"changed"

        class Journal:
            saved_records = records

            def __init__(self, _core, owner, operation_id):
                self.owner = owner
                self.operation_id = operation_id

            def load(self, name):
                if (self.owner.get("thread_id") != expected_owner
                        or self.operation_id != expected_operation):
                    return None
                return records.get(name)

            def _slot(self, name):
                return SimpleNamespace(exists=lambda: name in records)

        slot_identity = SimpleNamespace(label="key:" + source_token, account=lambda _operation: "isolated-slot")
        slot = SimpleNamespace(_identity=slot_identity, _account="isolated-slot")
        return item, assignment, binding, slot, receipt["operation_id"], Journal

    def check_rotation(self, *, accepted=False, bad_stage=False, bad_slot=False, wrong_identity=None,
                       missing=(), damaged=()):
        item, assignment, binding, slot, operation, journal = self.rotation_case(
            accepted=accepted, missing=missing, damaged=damaged)
        if bad_stage:
            receipt = self.load(r2=True)[1]
            receipt["device_grant_rotation"]["stage_digest"] = "f" * 64
            self.persist(receipt)
        if bad_slot:
            secret = "b" * 43
        else:
            secret = SECRET
        if wrong_identity == "thread":
            wrong = dict(item.__dict__, thread_id="00000000-0000-0000-0000-000000000004")
            item = core.AssignmentIdentity(**wrong)
            assignment = dict(assignment, thread_id=item.thread_id)
        elif wrong_identity == "project":
            wrong = dict(item.__dict__, native_project_id="00000000-0000-0000-0000-000000000004")
            item = core.AssignmentIdentity(**wrong)
        with patch.object(core.grant_flow, "DeviceJournal", journal), \
             patch.object(evidence, "_load_r2_device_journal_record",
                          side_effect=lambda instance, name, **_: instance.load(name)):
            return evidence.check_r2_device_journal(item, assignment, binding, slot, secret, operation,
                                                    core=core, wire=core.grant_flow.wire)

    def remove_predecessor_owner(self):
        ctx = projects.binding.resolve_project_context()
        body = projects.binding._read(ctx)
        body["owners"].pop("tasks/routine-" + self.source, None)
        relative = projects.binding._relative(ctx.host_id, ctx.thread_id)
        project = projects.binding._project()
        project.atomic_write_project_artifact(ctx, relative,
                                              projects.binding._encode(projects.binding._seal(body)))
        self.assertEqual(projects.binding._read(ctx), body)
        return ctx

    def absent_node_rotation(self, *, missing=("T", "source"), drop_owner=True, conditions=None):
        item, assignment, binding, slot, operation, journal = self.rotation_case(
            accepted=True, missing=missing, attest_proofs=False, conditions=conditions)
        ctx = self.remove_predecessor_owner() if drop_owner else projects.binding.resolve_project_context()
        project = projects.binding._project()
        parent = project.project_artifact_path(ctx, "tasks/routine-" + self.source)
        unit = core.routine_store.journal_unit(self.source, operation)
        marker = project.project_artifact_path(ctx, projects.migration._marker(unit))
        return item, assignment, binding, slot, operation, journal, ctx, parent, marker

    @staticmethod
    def r2_context(item, assignment, binding):
        native = dict(grant_id=assignment["grant_id"], thread_id=item.thread_id,
                      device_id=item.device_id, direction_id=item.direction_id,
                      native_project_id=item.native_project_id, token_id=item.token_id,
                      created_epoch=item.created_epoch, api_only=item.api_only,
                      courier_continuity=item.courier_continuity, current=1, confirmed=1)
        routing = {"host_id": item.device_id, "thread_id": item.thread_id, "ready": False,
                   "api_only": True, "courier_continuity": item.courier_continuity}
        scopes = sorted(set(binding["scope"]) - set(binding["restrictions"]["deny"]))
        return {"project_id": item.project_id, "author_thread": item.thread_id,
                "profile": item.profile, "routing": routing, "native_binding": native,
                "scopes": scopes}

    def r2_client(self, item, assignment, binding, slot, operation, *, project_status=200):
        client = object.__new__(own.OwnProjectClient)
        client._identity = item
        client._direction = item.direction_id
        client._r2_assignment = assignment
        client._r2_binding = binding
        client._r2_slot = slot
        client._r2_secret = SECRET
        client._r2_slot_kind = "device-grant"
        client._r2_prior_kind = None
        client._r2_assignment_operation = operation
        client._r2_proof = None
        client._transport = own._OwnTransport(item.project_id, SECRET)
        response = Mock(status=project_status)
        response.read.return_value = json.dumps(
            self.r2_context(item, assignment, binding) if project_status == 200
            else {"code": "readback-refused"}).encode("utf-8")
        opener = MagicMock()
        opener.open.return_value.__enter__ = Mock(return_value=response)
        opener.open.return_value.__exit__ = Mock(return_value=False)
        client._transport._opener = opener
        return client, opener

    def device_grant_opener(self, responses):
        remaining = list(responses)
        requests = []
        opener = MagicMock()

        def open_request(request, timeout=15):
            requests.append(request)
            status, data = remaining.pop(0)
            response = Mock(status=status)
            response.geturl.return_value = request.full_url
            response.headers = {"Cache-Control": "no-store"}
            response.read.return_value = json.dumps(data).encode("utf-8")
            stream = MagicMock()
            stream.__enter__.return_value = response
            stream.__exit__.return_value = False
            return stream

        opener.open.side_effect = open_request
        return opener, requests

    def record_load_patch(self):
        if sys.platform.startswith("linux"):
            return nullcontext()
        return patch.object(evidence, "_load_r2_device_journal_record",
                            side_effect=lambda instance, name, **_: instance.load(name))

    def me_response(self, item, assignment, binding):
        wire = core.grant_flow.wire
        owner = {key: assignment[key] for key in wire._B}
        return dict(owner, grant_id=assignment["grant_id"], bindings=[binding],
                    current=True, confirmed=True)

    def assert_rejected_before_get(self, item, assignment, binding, slot, operation, journal):
        client, opener = self.r2_client(item, assignment, binding, slot, operation)
        device_opener, _ = self.device_grant_opener([])
        wire = core.grant_flow.wire
        with patch.object(evidence, "resolve_r2_assignment",
                          return_value=(assignment, binding, SECRET)), \
             patch.object(core.grant_flow, "DeviceJournal", journal), \
             patch.object(wire, "build_opener", return_value=device_opener), self.record_load_patch():
            with self.assertRaises(own.OwnProjectError):
                client._verify()
        device_opener.open.assert_not_called()
        opener.open.assert_not_called()

    def test_check_r2_device_journal_accepts_post_accept_and_preserves_stage_slot_identity_checks(self):
        self.assertIsNone(self.check_rotation(accepted=True))
        self.assertIsNone(self.check_rotation(accepted=False))
        for label, options in (("stage", {"accepted": True, "bad_stage": True}),
                               ("slot", {"accepted": True, "bad_slot": True}),
                               ("successor identity", {"accepted": True, "wrong_identity": "thread"}),
                               ("project identity", {"accepted": True, "wrong_identity": "project"})):
            with self.subTest(case=label), self.assertRaises(core.RoutineError):
                self.check_rotation(**options)

    def test_check_r2_device_journal_uses_own_proofs_for_absent_rotation_records(self):
        for missing in (("T",), ("source",), ("T", "source")):
            with self.subTest(missing=missing):
                if not sys.platform.startswith("linux"):
                    self.assertIsNone(self.check_rotation(accepted=True, missing=missing))
                    continue
                item, assignment, binding, slot, operation, fixture = self.rotation_case(
                    accepted=True, missing=missing)
                wire = core.grant_flow.wire
                owner = {key: assignment[key] for key in wire._B}
                journal = core.grant_flow.DeviceJournal(core, owner, operation)
                with patch.dict(os.environ, XDG_DATA_HOME=str(Path(self.temp.name) / "xdg")), \
                     patch.object(core.grant_flow, "DeviceJournal", return_value=journal):
                    for name, raw in fixture.saved_records.items():
                        journal.save(name, raw)
                    self.assertIsNone(evidence.check_r2_device_journal(
                        item, assignment, binding, slot, SECRET, operation, core=core, wire=wire))

    def test_check_r2_device_journal_does_not_treat_damaged_records_as_absent(self):
        with self.assertRaises(core.RoutineError):
            self.check_rotation(accepted=True, missing=("T",), damaged=("source",))

    def test_check_r2_device_journal_requires_both_operation_proofs_for_absent_records(self):
        for event in ("stage", "confirmed"):
            item, assignment, binding, slot, operation, journal = self.rotation_case(
                accepted=True, missing=("T", "source"))
            original_read = core.project_storage.project.read_project_artifact

            def read_project_artifact(context, relative, *, missing_event=event):
                if relative.endswith(f"-grant-{missing_event}.json"):
                    raise FileNotFoundError(relative)
                return original_read(context, relative)

            with self.subTest(event=event), \
                 patch.object(core.grant_flow, "DeviceJournal", journal), \
                 patch.object(evidence, "_load_r2_device_journal_record",
                              side_effect=lambda instance, name, **_: instance.load(name)), \
                 patch.object(core.project_storage.project, "read_project_artifact",
                              side_effect=read_project_artifact), \
                 self.assertRaises(core.RoutineError):
                evidence.check_r2_device_journal(
                    item, assignment, binding, slot, SECRET, operation,
                    core=core, wire=core.grant_flow.wire)

    @patch.object(core, "_ORIGIN", "https://example.invalid")
    def test_confirmed_legacy_rotation_without_predecessor_node_uses_two_readbacks_without_mutation(self):
        (item, assignment, binding, slot, operation, journal, ctx, parent,
         marker) = self.absent_node_rotation(conditions={})
        owner_key = "tasks/routine-" + self.source
        body = projects.binding._read(ctx)
        self.assertNotIn(owner_key, body["owners"])
        self.assertFalse(parent.exists())
        self.assertFalse(marker.exists())
        binding_path = projects.binding._relative(ctx.host_id, ctx.thread_id)
        binding_raw = projects.binding._project().read_project_artifact(ctx, binding_path)
        binding_before = json.dumps(binding, sort_keys=True)
        assignment_before = json.dumps(assignment, sort_keys=True)
        records_before = dict(journal.saved_records)
        slot_before = (slot._identity.label, slot._account, slot._identity.account(operation))
        client, opener = self.r2_client(item, assignment, binding, slot, operation)
        wire = core.grant_flow.wire
        device_opener, grant_requests = self.device_grant_opener(
            [(200, self.me_response(item, assignment, binding))])
        with patch.object(evidence, "resolve_r2_assignment",
                          return_value=(assignment, binding, SECRET)), \
             patch.object(core.grant_flow, "DeviceJournal", journal), \
             patch.object(wire, "build_opener", return_value=device_opener), self.record_load_patch():
            client._verify()

        self.assertEqual(len(grant_requests), 1)
        self.assertEqual(grant_requests[0].get_method(), "GET")
        self.assertEqual(urlsplit(grant_requests[0].full_url).path, "/api/project/device-grants/me")
        self.assertIsNone(grant_requests[0].data)
        self.assertEqual(opener.open.call_count, 1)
        project_request = opener.open.call_args.args[0]
        self.assertEqual(project_request.get_method(), "GET")
        self.assertEqual(urlsplit(project_request.full_url).path, "/api/project")
        self.assertIsNone(project_request.data)
        self.assertEqual(projects.binding._project().read_project_artifact(ctx, binding_path), binding_raw)
        self.assertEqual(json.dumps(binding, sort_keys=True), binding_before)
        self.assertEqual(json.dumps(assignment, sort_keys=True), assignment_before)
        self.assertEqual(journal.saved_records, records_before)
        self.assertEqual((slot._identity.label, slot._account, slot._identity.account(operation)), slot_before)
        self.assertFalse(parent.exists())
        self.assertFalse(marker.exists())

    @patch.object(core, "_ORIGIN", "https://example.invalid")
    def test_absent_predecessor_node_does_not_cover_owner_node_marker_or_partial_pair(self):
        (item, assignment, binding, slot, operation, journal, _ctx, _parent,
         _marker_path) = self.absent_node_rotation(drop_owner=False)
        self.assert_rejected_before_get(item, assignment, binding, slot, operation, journal)

        (item, assignment, binding, slot, operation, journal, ctx, parent,
         marker_path) = self.absent_node_rotation()
        parent.mkdir(parents=True)
        self.assert_rejected_before_get(item, assignment, binding, slot, operation, journal)
        parent.rmdir()

        (item, assignment, binding, slot, operation, journal, ctx, parent,
         marker_path) = self.absent_node_rotation()
        unit = core.routine_store.journal_unit(self.source, operation)
        projects.migration._put_marker(ctx, unit, dict(
            version=1, unit=unit, project_id=ctx.project_id, host_id=ctx.host_id,
            device_id=ctx.device_id, thread_id=ctx.thread_id, kind="new",
            evidence_ref="isolated-test", revision="isolated-test", sources={},
            state="complete", hashes={}))
        self.assertTrue(marker_path.exists())
        self.assertFalse(parent.exists())
        self.assert_rejected_before_get(item, assignment, binding, slot, operation, journal)

        (item, assignment, binding, slot, operation, journal, _ctx, _parent,
         _marker_path) = self.absent_node_rotation(missing=("T",))
        self.assert_rejected_before_get(item, assignment, binding, slot, operation, journal)

    @patch.object(core, "_ORIGIN", "https://example.invalid")
    def test_absent_predecessor_node_rejects_bad_confirmation_and_slot_before_network(self):
        (item, assignment, binding, slot, operation, journal, _ctx, _parent,
         _marker) = self.absent_node_rotation(conditions={})
        original = journal.saved_records["confirmed"]
        journal.saved_records["confirmed"] = b"invalid confirmed record"
        self.assert_rejected_before_get(item, assignment, binding, slot, operation, journal)
        confirmed = json.loads(original)
        confirmed["old_credential_revoked"] = 1
        journal.saved_records["confirmed"] = json.dumps(confirmed).encode("utf-8")
        self.assert_rejected_before_get(item, assignment, binding, slot, operation, journal)
        journal.saved_records["confirmed"] = original

        old_label = slot._identity.label
        slot._identity.label = "key:" + "0" * 32
        self.assert_rejected_before_get(item, assignment, binding, slot, operation, journal)
        slot._identity.label = old_label

        ctx = projects.binding.resolve_project_context()
        binding_path = projects.binding._relative(ctx.host_id, ctx.thread_id)
        projects.binding._project().atomic_write_project_artifact(ctx, binding_path, b"invalid binding")
        self.assert_rejected_before_get(item, assignment, binding, slot, operation, journal)

    @patch.object(core, "_ORIGIN", "https://example.invalid")
    def test_confirmed_legacy_rotation_refuses_failed_server_readbacks(self):
        (item, assignment, binding, slot, operation, journal, _ctx, _parent,
         _marker) = self.absent_node_rotation(conditions={})
        client, opener = self.r2_client(item, assignment, binding, slot, operation, project_status=503)
        wire = core.grant_flow.wire
        device_opener, requests = self.device_grant_opener(
            [(503, {"code": "readback-refused"}),
             (200, self.me_response(item, assignment, binding))])
        with patch.object(evidence, "resolve_r2_assignment",
                          return_value=(assignment, binding, SECRET)), \
             patch.object(core.grant_flow, "DeviceJournal", journal), \
             patch.object(wire, "build_opener", return_value=device_opener), self.record_load_patch():
            with self.assertRaises(own.OwnProjectError):
                client._verify()
            opener.open.assert_not_called()
            with self.assertRaises(own.OwnProjectError):
                client._verify()

        self.assertEqual(len(requests), 2)
        self.assertTrue(all(request.get_method() == "GET" for request in requests))
        self.assertTrue(all(urlsplit(request.full_url).path == "/api/project/device-grants/me"
                            for request in requests))
        self.assertEqual(opener.open.call_count, 1)
        self.assertEqual(urlsplit(opener.open.call_args.args[0].full_url).path, "/api/project")

    @patch.object(core, "_ORIGIN", "https://example.invalid")
    def test_confirmed_legacy_rotation_refuses_mismatched_http_200_readbacks(self):
        (item, assignment, binding, slot, operation, journal, _ctx, _parent,
         _marker) = self.absent_node_rotation(conditions={})
        wire = core.grant_flow.wire
        bad_me = self.me_response(item, assignment, binding)
        bad_me["current"] = False
        device_opener, device_requests = self.device_grant_opener([(200, bad_me)])
        client, project_opener = self.r2_client(item, assignment, binding, slot, operation)
        with patch.object(evidence, "resolve_r2_assignment",
                          return_value=(assignment, binding, SECRET)), \
             patch.object(core.grant_flow, "DeviceJournal", journal), \
             patch.object(wire, "build_opener", return_value=device_opener), self.record_load_patch():
            with self.assertRaises(own.OwnProjectError):
                client._verify()
        self.assertEqual(len(device_requests), 1)
        self.assertEqual(device_requests[0].get_method(), "GET")
        project_opener.open.assert_not_called()

        good_me = self.me_response(item, assignment, binding)
        device_opener, device_requests = self.device_grant_opener([(200, good_me)])
        client, project_opener = self.r2_client(item, assignment, binding, slot, operation)
        project_response = project_opener.open.return_value.__enter__.return_value
        bad_project = self.r2_context(item, assignment, binding)
        bad_project["scopes"] = ["records.admin"]
        project_response.read.return_value = json.dumps(bad_project).encode("utf-8")
        with patch.object(evidence, "resolve_r2_assignment",
                          return_value=(assignment, binding, SECRET)), \
             patch.object(core.grant_flow, "DeviceJournal", journal), \
             patch.object(wire, "build_opener", return_value=device_opener), self.record_load_patch():
            with self.assertRaises(own.OwnProjectError):
                client._verify()

        self.assertEqual(len(device_requests), 1)
        self.assertEqual(device_requests[0].get_method(), "GET")
        self.assertEqual(project_opener.open.call_count, 1)
        project_request = project_opener.open.call_args.args[0]
        self.assertEqual(project_request.get_method(), "GET")
        self.assertEqual(urlsplit(project_request.full_url).path, "/api/project")


if __name__ == "__main__":
    unittest.main()
