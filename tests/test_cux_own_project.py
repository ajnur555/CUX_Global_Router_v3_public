import hashlib
import http.client
import io
import json
import os
import sys
import tempfile
import unittest
import uuid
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
        ctx = projects.begin_pair(base, self.project, self.source, self.successor, device=None)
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

    def rotation_case(self, *, accepted=False):
        receipt = self.make_receipt(accepted=accepted, marker=str(uuid.uuid4()))
        wire = core.grant_flow.wire
        source_token, target_token = "4" * 32, "5" * 32
        previous = core.PreviousAssignment(receipt["operation_id"], self.source, "device", source_token)
        item = identity(previous=previous)
        restriction = dict(project_id=item.project_id, native_project_id=item.native_project_id,
                           device_id=item.device_id, approval_ref="approval", deny=["archive"],
                           conditions={"limit": 1}, not_before=None, expires_at=None)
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
        journal_root = projects.attest_journal(self.source, receipt["operation_id"])
        proof = dict(device_id=source_assignment["device_id"], native_project_id=receipt["project_id"],
                     operation_id=receipt["operation_id"], source_sha256=core._document_hash(source_assignment),
                     source_thread_id=self.source, stage_digest=stage_digest,
                     stage_handoff_sha256=receipt["handoff_sha256"],
                     stage_sha256=hashlib.sha256(stage_raw).hexdigest(), successor_thread_id=self.successor)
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

        class Journal:
            def __init__(self, _core, owner, operation_id):
                self.owner = owner
                self.operation_id = operation_id

            def load(self, name):
                if (self.owner.get("thread_id") != expected_owner
                        or self.operation_id != expected_operation):
                    return None
                return records.get(name)

        slot_identity = SimpleNamespace(label="key:" + source_token, account=lambda _operation: "isolated-slot")
        slot = SimpleNamespace(_identity=slot_identity, _account="isolated-slot")
        return item, assignment, binding, slot, receipt["operation_id"], Journal

    def check_rotation(self, *, accepted=False, bad_stage=False, bad_slot=False, wrong_identity=None):
        item, assignment, binding, slot, operation, journal = self.rotation_case(accepted=accepted)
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
        with patch.object(core.grant_flow, "DeviceJournal", journal):
            return evidence.check_r2_device_journal(item, assignment, binding, slot, secret, operation,
                                                    core=core, wire=core.grant_flow.wire)

    def test_check_r2_device_journal_accepts_post_accept_and_preserves_stage_slot_identity_checks(self):
        self.assertIsNone(self.check_rotation(accepted=True))
        self.assertIsNone(self.check_rotation(accepted=False))
        for label, options in (("stage", {"accepted": True, "bad_stage": True}),
                               ("slot", {"accepted": True, "bad_slot": True}),
                               ("successor identity", {"accepted": True, "wrong_identity": "thread"}),
                               ("project identity", {"accepted": True, "wrong_identity": "project"})):
            with self.subTest(case=label), self.assertRaises(core.RoutineError):
                self.check_rotation(**options)


if __name__ == "__main__":
    unittest.main()
