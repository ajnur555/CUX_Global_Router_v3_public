"""Exercise R2 registration through the real OwnProjectClient and local stores."""
from __future__ import annotations

import copy
import json
import multiprocessing
import os
import sys
import tempfile
import threading
import unittest
import uuid
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_artifacts_binding as project_binding
import cux_artifacts_migration as migration
import cux_own_project as own
import cux_primary as primary
import cux_project_routes_registration as registration
import cux_routine_client as core
import cux_routine_client_device_grants as grants


STAMP = "2026-12-29T10:00:00Z"


def _assignment(identity):
    binding = {
        "token_id": identity.token_id,
        "profile": identity.profile,
        "scope": sorted(core._NAMED_SCOPES[identity.profile]),
        "restrictions": {
            "project_id": identity.project_id,
            "device_id": identity.device_id,
            "native_project_id": identity.native_project_id,
            "approval_ref": "isolated-test-approval",
            "deny": [],
            "not_before": None,
            "expires_at": None,
            "conditions": {},
        },
    }
    return {
        "project_id": identity.project_id,
        "native_project_id": identity.native_project_id,
        "device_id": identity.device_id,
        "direction_id": identity.direction_id,
        "principal_user_id": identity.principal_user_id,
        "thread_id": identity.thread_id,
        "grant_id": identity.issuer_grant_id,
        "bindings": [binding],
    }


def _me_response(assignment):
    owner = {key: assignment[key] for key in grants._B}
    return {**owner, "grant_id": assignment["grant_id"],
            "bindings": [copy.deepcopy(assignment["bindings"][0])],
            "current": True, "confirmed": True}


def _migration(identity, assignment):
    owner = {key: assignment[key] for key in grants._B}
    binding = {**copy.deepcopy(assignment["bindings"][0]),
               "token_name": "isolated-author", "created_epoch": identity.created_epoch,
               "api_only": identity.api_only, "courier_continuity": identity.courier_continuity,
               "issuer_grant_id": identity.issuer_grant_id}
    previous = {**owner, "bindings": [binding]}
    current = {**owner, "grant_id": assignment["grant_id"], "status": "confirmed",
               "bindings": [binding], "bindings_digest": "a" * 64}
    event = {"event_id": uuid.uuid4().hex, "grant_id": assignment["grant_id"],
             "kind": "migrate", "operation_id": str(uuid.uuid4()),
             "request_digest": current["bindings_digest"],
             "payload": {"thread_id": identity.thread_id, "bindings": [binding]}}
    return {"previous": previous, "event": event, "current": current}


def _project_context(identity, assignment):
    native = {
        "grant_id": assignment["grant_id"],
        "thread_id": identity.thread_id,
        "device_id": identity.device_id,
        "direction_id": identity.direction_id,
        "native_project_id": identity.native_project_id,
        "token_id": identity.token_id,
        "created_epoch": identity.created_epoch,
        "api_only": identity.api_only,
        "courier_continuity": identity.courier_continuity,
        "current": 1,
        "confirmed": 1,
        "issuer_grant_id": identity.issuer_grant_id,
    }
    return {
        "project_id": identity.project_id,
        "author_thread": identity.thread_id,
        "profile": identity.profile,
        "routing": {"host_id": identity.device_id, "thread_id": identity.thread_id,
                    "ready": False, "api_only": True,
                    "courier_continuity": identity.courier_continuity},
        "native_binding": native,
        "scopes": copy.deepcopy(assignment["bindings"][0]["scope"]),
        "issuer_grant_id": identity.issuer_grant_id,
    }


def _result(body, actor, *, created, current=True):
    return {
        "receipt": {
            **body,
            "actor_thread_id": actor,
            "created_workspace": created,
            "consumed": True,
            "registered_at": STAMP,
        },
        "binding_current": current,
    }


def _new_process_get(pipe, identity, assignment, operation, decision_id, response):
    """Reopen the durable journal in a child process; fake only network edges."""
    try:
        with patch.object(core, "_ORIGIN", "https://example.invalid"), \
                patch.object(grants.DeviceGrantTransport, "request",
                          return_value=(200, _me_response(assignment))), \
                patch.object(own._OwnTransport, "_request",
                             return_value=(200, _project_context(identity, assignment))):
            client = own.OwnProjectClient(
                identity, identity.direction_id, kind="r2", assignment=assignment,
                slot_kind="primary", migration=_migration(identity, assignment))
            context_calls = []

            def context_request(method, operation=None, *, body=None):
                context_calls.append((method, operation, body))
                return 200, _project_context(identity, assignment)

            target_calls = []

            def target_request(method, path, profile, body=None, **kwargs):
                target_calls.append((method, path, profile, body, kwargs))
                return 200, response, True

            client._transport._request = context_request
            client._transport.route = target_request
            value = client.request(
                "GET", registration.PATH + "/" + operation,
                decision_id=decision_id)
            pipe.send({"value": value, "target_calls": target_calls,
                       "context_calls": context_calls})
    except BaseException as exc:
        pipe.send({"error": type(exc).__name__ + ": " + str(exc)})
    finally:
        pipe.close()


@unittest.skipUnless(sys.platform.startswith("linux"), "uses isolated Linux credential storage")
class RegistrationClientTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(core, "_ORIGIN", "https://example.invalid"))
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.project_root = self.root / "project"
        self.project_root.mkdir()
        self.codex_home = self.root / "codex"
        self.operator = (uuid.uuid4().hex, uuid.uuid4().hex)
        self.native_project_id = str(uuid.uuid4())
        self.principal_id = uuid.uuid4().hex
        self.session_epochs = {}
        self.current_assignment = None
        self.me_override = None
        self.me_calls = []
        self.stack.enter_context(patch.dict(os.environ, {
            "CODEX_HOME": str(self.codex_home),
            "XDG_DATA_HOME": str(self.root / "data"),
            "XDG_STATE_HOME": str(self.root / "state"),
        }))
        self.stack.enter_context(patch.object(
            grants.DeviceGrantTransport, "request", side_effect=self._me_request))
        self.identity = self._make_identity()
        self.stack.enter_context(patch.dict(os.environ, CODEX_THREAD_ID=self.identity.thread_id))
        self._bind_context(self.identity)
        self._create_primary(self.identity)

    def _session_epoch(self, actor):
        if actor in self.session_epochs:
            return self.session_epochs[actor]
        now = datetime.now(timezone.utc)
        directory = self.codex_home / "sessions" / now.strftime("%Y") / now.strftime("%m") / now.strftime("%d")
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / ("rollout-" + now.strftime("%Y-%m-%dT%H-%M-%S") + "-" + actor + ".jsonl")
        payload = {
            "id": actor,
            "session_id": actor,
            "timestamp": now.isoformat().replace("+00:00", "Z"),
            "cwd": str(self.project_root),
            "runtime_workspace_roots": [str(self.project_root)],
        }
        path.write_text(json.dumps({"type": "session_meta", "payload": payload}) + "\n",
                        encoding="utf-8")
        with patch.dict(os.environ, CODEX_THREAD_ID=actor):
            epoch = core._native_epoch(actor)
        self.session_epochs[actor] = epoch
        return epoch

    def _make_identity(self, *, actor=None, project_id=None, direction_id=None):
        actor = actor or str(uuid.uuid4())
        return core.AssignmentIdentity(
            project_id=project_id or self.operator[0],
            native_project_id=self.native_project_id,
            thread_id=actor,
            device_id="isolated-test-device",
            direction_id=direction_id or self.operator[1],
            principal_user_id=self.principal_id,
            token_id=uuid.uuid4().hex,
            profile="author",
            created_epoch=self._session_epoch(actor),
            api_only=True,
            courier_continuity=False,
            previous_known=True,
            previous=None,
            issuer_grant_id=uuid.uuid4().hex,
        )

    def _bind_context(self, identity):
        thread = {"id": identity.thread_id, "hostId": "local", "cwd": str(self.project_root)}
        ctx = project_binding.bind({
            "thread": thread,
            "project": {"projectId": identity.native_project_id, "hostId": "local",
                        "path": str(self.project_root), "rootPaths": [str(self.project_root)],
                        "catalog_complete": True},
            "membership": {**thread, "projectId": identity.native_project_id,
                           "history_complete": True},
            "native_ref": "isolated-test-readback",
            "connection": "connected",
            "device_id": identity.device_id,
            "device_ref": "isolated-test-device",
            "owners": [],
            "registration_operator": {
                "project_id": self.operator[0],
                "direction_id": self.operator[1],
                "basis": "isolated test binding",
                "evidence_ref": "isolated test decision",
            },
        })
        return ctx

    def _create_primary(self, identity):
        ctx = core.project_storage.context(identity)
        unit = f"routine-primary/{identity.device_id}/{identity.thread_id}"
        core.project_storage.attest_unit(ctx, unit, {
            "kind": "new",
            "evidence_ref": "isolated R2 primary test",
            "revision": "initial primary composition",
            "members": core.project_storage.primary_members(ctx, identity.token_id),
        })
        binding = core.PrimaryPreGrantBinding(
            identity.project_id, identity.native_project_id, identity.thread_id,
            identity.device_id, identity.profile)
        native_project = {"host_id": "local", "project_id": identity.native_project_id,
                          "cwd": str(Path.cwd())}
        native_thread = {**native_project, "thread_id": identity.thread_id,
                         "title": "R2 registration client test",
                         "created_epoch": identity.created_epoch}
        native = {"list_projects": native_project, "read_thread": native_thread}
        with patch.object(core, "_native_epoch", return_value=identity.created_epoch):
            verifier = primary.PrimaryPreGrant(binding).prepare_verifier(native=native)

        human_request = {"actor": "human", "source": "isolated test", "at": STAMP,
                         "quote": "Isolated client test input"}
        client_id = uuid.uuid4().hex
        body = {
            "native_project_id": identity.native_project_id,
            "thread_id": identity.thread_id,
            "host_id": identity.device_id,
            "profile": identity.profile,
            "human_request": human_request,
            "title": native_thread["title"],
            "created_epoch": identity.created_epoch,
            "project_token_hash": verifier,
            "mode": "existing_direction",
            "direction_id": identity.direction_id,
            "principal_user": identity.principal_user_id,
        }
        request = {**body, "client_id": client_id}
        receipt = {
            "native_project_id": identity.native_project_id,
            "thread_id": identity.thread_id,
            "host_id": identity.device_id,
            "profile": identity.profile,
            "human_request": human_request,
            "version": 1,
            "client_id": client_id,
            "grant_id": identity.issuer_grant_id,
            "token_id": identity.token_id,
            "direction_id": identity.direction_id,
            "created_at": STAMP,
            "confirmation_required": True,
            "mode": "existing_direction",
            "principal_user": identity.principal_user_id,
        }
        entry = {
            "client_id": client_id,
            "request_hash": core._document_hash(body),
            "issuer_thread": str(uuid.uuid4()),
            "target_thread": identity.thread_id,
            "native_project_id": identity.native_project_id,
            "host_id": identity.device_id,
            "direction_id": identity.direction_id,
            "project_token_id": identity.token_id,
            "profile": identity.profile,
            "receipt": receipt,
            "created_at": STAMP,
        }
        native_binding = {
            "native_project_id": identity.native_project_id,
            "thread_id": identity.thread_id,
            "device_id": identity.device_id,
            "direction_id": identity.direction_id,
            "token_id": identity.token_id,
            "created_epoch": identity.created_epoch,
            "api_only": identity.api_only,
            "courier_continuity": identity.courier_continuity,
            "current": 1,
            "confirmed": 1,
            "issuer_grant_id": identity.issuer_grant_id,
        }
        project_context = {
            "project_id": identity.project_id,
            "author_thread": identity.thread_id,
            "profile": identity.profile,
            "routing": {"host_id": identity.device_id},
            "native_binding": native_binding,
            "issuer_grant_id": identity.issuer_grant_id,
        }

        def primary_transport(method, operation=None, *, body=None):
            if method == "named-confirm":
                return 200, {"confirmed": True, "grant_id": identity.issuer_grant_id}
            if method == "context":
                return 200, project_context
            raise AssertionError("unexpected primary transport route")

        with patch.object(core, "_native_epoch", return_value=identity.created_epoch), \
                patch.object(core._Transport, "_request", side_effect=primary_transport):
            primary.PrimaryRecipient(
                identity,
                native=native,
                issuer_request=request,
                entry=entry,
                issuer_receipt_sha256=core._document_hash(receipt),
                scopes=list(core._NAMED_SCOPES[identity.profile]),
            ).confirm_once()

    def _registration_unit(self, decision_id):
        return "tasks/workspace-registration-" + decision_id

    def _bind_registration(self, identity, decision_id):
        ctx = self._bind_context(identity)
        unit = self._registration_unit(decision_id)
        project_binding.assign_owner({
            "object": unit,
            "host_id": ctx.host_id,
            "exclusive": True,
            "basis": "isolated registration test",
            "evidence_ref": "isolated test owner",
        })
        return ctx, unit

    def _attest_registration(self, identity, decision_id):
        with patch.dict(os.environ, CODEX_THREAD_ID=identity.thread_id):
            ctx, unit = self._bind_registration(identity, decision_id)
            migration.attest_unit(ctx, unit, {
                "kind": "new",
                "evidence_ref": "isolated test first use",
                "revision": "empty journal",
                "members": {"journal.json": None},
            })
            return ctx

    def _client(self, identity):
        assignment = _assignment(identity)
        self.current_assignment = assignment
        with patch.object(own._OwnTransport, "_request",
                          return_value=(200, _project_context(identity, assignment))):
            client = own.OwnProjectClient(
                identity, identity.direction_id, kind="r2", assignment=assignment,
                slot_kind="primary", migration=_migration(identity, assignment))
        context_calls = []

        def context_request(method, operation=None, *, body=None):
            context_calls.append((method, operation, body))
            return 200, _project_context(identity, assignment)

        client._transport._request = context_request
        return client, assignment, context_calls

    def _me_request(self, route, keys, *, identity=None, **kwargs):
        self.me_calls.append((route, tuple(keys), identity))
        if self.me_override is not None:
            return self.me_override
        return 200, _me_response(self.current_assignment)

    def _body(self, identity, action="bind", *, decision_id=None, operation_id=None):
        return {
            "operation_id": operation_id or str(uuid.uuid4()),
            "action": action,
            "decision_id": decision_id or uuid.uuid4().hex,
            "human_approval_ref": "human:" + str(uuid.uuid4()) + "/" + str(uuid.uuid4()),
            "workspace_id": uuid.uuid4().hex,
            "device_id": identity.device_id,
            "native_project_id": identity.native_project_id,
            "evidence_ref": "isolated local test evidence",
        }

    @staticmethod
    def _route(client, callback):
        calls = []

        def route(method, path, profile, body=None, **kwargs):
            calls.append((method, path, profile, body, kwargs))
            return callback(method, path, profile, body, **kwargs)

        client._transport.route = route
        return calls

    def _journal_path(self, decision_id):
        return self.project_root / ".cux" / self._registration_unit(decision_id) / "journal.json"

    def test_both_actions_repeat_exactly_and_get_without_wire_parameters(self):
        self.assertEqual(len(core._NAMED_SCOPES["author"]), 16)
        for action in ("create_bind", "bind"):
            with self.subTest(action=action):
                self.me_calls.clear()
                body = self._body(self.identity, action)
                self._attest_registration(self.identity, body["decision_id"])
                client, assignment, context_calls = self._client(self.identity)
                self.assertEqual(assignment["bindings"][0]["scope"],
                                 sorted(core._NAMED_SCOPES["author"]))
                responses = [
                    (201, _result(body, self.identity.thread_id,
                                  created=action == "create_bind", current=True), True),
                    (200, _result(body, self.identity.thread_id,
                                  created=action == "create_bind", current=False), True),
                    (200, _result(body, self.identity.thread_id,
                                  created=action == "create_bind", current=False), True),
                ]
                calls = self._route(client, lambda *args, **kwargs: responses.pop(0))
                first = client.request("POST", registration.PATH, body)
                repeated = client.request("POST", registration.PATH, body)
                readback = client.request(
                    "GET", registration.PATH + "/" + body["operation_id"],
                    decision_id=body["decision_id"])
                self.assertEqual(first["binding_current"], True)
                self.assertEqual(repeated["binding_current"], False)
                self.assertEqual(readback["binding_current"], False)
                self.assertEqual(first["receipt"], repeated["receipt"])
                self.assertEqual(first["receipt"], readback["receipt"])
                self.assertEqual([call[0] for call in calls], ["POST", "POST", "GET"])
                self.assertEqual([call[1] for call in calls], [
                    registration.PATH, registration.PATH,
                    registration.PATH + "/" + body["operation_id"]])
                self.assertTrue(all(call[2] == "author" for call in calls))
                self.assertEqual(calls[0][3], body)
                self.assertEqual(calls[1][3], body)
                self.assertIsNone(calls[2][3])
                self.assertTrue(all(call[4] == {"project_id": None} for call in calls))
                self.assertEqual(len(self.me_calls), 7)
                self.assertEqual(len(context_calls), 6)

    def test_live_me_context_and_designated_operator_gate_the_target_call(self):
        body = self._body(self.identity)
        self._attest_registration(self.identity, body["decision_id"])
        client, assignment, context_calls = self._client(self.identity)
        calls = self._route(client, lambda *args, **kwargs: (201, _result(
            body, self.identity.thread_id, created=False), True))

        wrong_me = _me_response(assignment)
        wrong_me["current"] = False
        self.me_override = (200, wrong_me)
        with self.assertRaises(own.OwnProjectError):
            client.request("POST", registration.PATH, body)
        self.assertEqual(calls, [])
        self.assertEqual(context_calls, [])

        self.me_override = None
        stale_context = _project_context(self.identity, assignment)
        stale_context["project_id"] = uuid.uuid4().hex
        client._transport._request = lambda method, operation=None, *, body=None: (200, stale_context)
        with self.assertRaises(own.OwnProjectError):
            client.request("POST", registration.PATH, body)
        self.assertEqual(calls, [])

        other = self._make_identity(project_id=uuid.uuid4().hex,
                                    direction_id=uuid.uuid4().hex)
        with patch.dict(os.environ, CODEX_THREAD_ID=other.thread_id):
            self._bind_context(other)
            self._create_primary(other)
            other_client, other_assignment, other_context_calls = self._client(other)
            other_calls = self._route(other_client, lambda *args, **kwargs: (
                201, _result(body, other.thread_id, created=False), True))
            self.assertEqual(len(other_assignment["bindings"][0]["scope"]), 16)
            with self.assertRaises(own.OwnProjectError):
                other_client.request("POST", registration.PATH, self._body(other))
        self.assertEqual(other_calls, [])
        self.assertEqual(other_context_calls, [])

    def test_all_registration_refusals_are_preserved(self):
        refusals = (
            (400, "invalid_request"),
            (401, "unauthorized"),
            (403, "scope_denied"),
            (409, "idempotency_conflict"),
            (409, "binding_conflict"),
        )
        for status, code in refusals:
            with self.subTest(status=status, code=code):
                body = self._body(self.identity)
                self._attest_registration(self.identity, body["decision_id"])
                client, _, _ = self._client(self.identity)
                response = {"error": "refused", "code": code}
                calls = self._route(client, lambda *args, **kwargs: (status, response, True))
                self.assertEqual(client.request("POST", registration.PATH, body),
                                 {"status": status, **response})
                self.assertEqual(len(calls), 1)

        body = self._body(self.identity)
        self._attest_registration(self.identity, body["decision_id"])
        client, _, _ = self._client(self.identity)
        absent = {"error": "absent", "code": "registration_absent"}
        responses = [(None, None, False), (None, None, False), (404, absent, True)]
        calls = self._route(client, lambda *args, **kwargs: responses.pop(0))
        path = registration.PATH + "/" + body["operation_id"]
        with self.assertRaises(own.WriteUncertain):
            client.request("POST", registration.PATH, body)
        with self.assertRaises(own.OwnProjectError):
            client.request("GET", path, decision_id=body["decision_id"])
        self.assertEqual(client.request("GET", path, decision_id=body["decision_id"]),
                         {"status": 404, **absent})
        self.assertEqual(calls, [
            ("POST", registration.PATH, "author", body, {"project_id": None}),
            ("GET", path, "author", None, {"project_id": None}),
            ("GET", path, "author", None, {"project_id": None}),
        ])

    def test_actor_change_reads_the_original_receipt_without_rewriting_it(self):
        body = self._body(self.identity, "create_bind")
        source = self._attest_registration(self.identity, body["decision_id"])
        client, _, _ = self._client(self.identity)
        original = _result(body, self.identity.thread_id, created=True, current=True)
        self._route(client, lambda *args, **kwargs: (201, original, True))
        client.request("POST", registration.PATH, body)
        before = self._journal_path(body["decision_id"]).read_bytes()

        successor = self._make_identity()
        with patch.dict(os.environ, CODEX_THREAD_ID=successor.thread_id):
            # The binding is per thread. Keep the existing journal on its original host.
            ctx, unit = self._bind_registration(successor, body["decision_id"])
            self.assertEqual(ctx.host_id, source.host_id)
            self.assertEqual(project_binding.shared_owner_for(ctx, unit), source.host_id)
            self._create_primary(successor)
            rotated, _, context_calls = self._client(successor)
            calls = self._route(rotated, lambda *args, **kwargs: (200, _result(
                body, self.identity.thread_id, created=True, current=False), True))
            readback = rotated.request(
                "GET", registration.PATH + "/" + body["operation_id"],
                decision_id=body["decision_id"])
            self.assertEqual(len(context_calls), 2)
            with self.assertRaisesRegex(ValueError, "registration already recorded"):
                rotated.request("POST", registration.PATH, body)
        after = self._journal_path(body["decision_id"]).read_bytes()
        self.assertEqual(readback["receipt"], original["receipt"])
        self.assertEqual(readback["receipt"]["actor_thread_id"], self.identity.thread_id)
        self.assertFalse(readback["binding_current"])
        self.assertEqual(before, after)
        self.assertEqual([call[0] for call in calls], ["GET"])
        self.assertIsNone(calls[0][3])
        self.assertEqual(calls[0][4], {"project_id": None})

    def test_lost_post_blocks_replay_and_new_process_recovers_by_get_only(self):
        body = self._body(self.identity)
        self._attest_registration(self.identity, body["decision_id"])
        client, assignment, _ = self._client(self.identity)
        post_calls = self._route(client, lambda *args, **kwargs: (None, None, False))
        with self.assertRaises(own.WriteUncertain):
            client.request("POST", registration.PATH, body)
        with self.assertRaises(own.WriteUncertain):
            client.request("POST", registration.PATH, body)
        self.assertEqual([call[0] for call in post_calls], ["POST"])

        saved = _result(body, self.identity.thread_id, created=False, current=False)
        parent, child = multiprocessing.get_context("spawn").Pipe(duplex=False)
        process = multiprocessing.get_context("spawn").Process(
            target=_new_process_get,
            args=(child, self.identity, assignment, body["operation_id"],
                  body["decision_id"], saved))
        try:
            process.start()
            child.close()
            process.join(20)
            if process.is_alive():
                process.terminate()
                process.join(5)
            self.assertFalse(process.is_alive())
            self.assertEqual(process.exitcode, 0)
            self.assertTrue(parent.poll())
            result = parent.recv()
        finally:
            if process.is_alive():
                process.terminate()
                process.join(5)
            parent.close()
        self.assertNotIn("error", result)
        self.assertEqual(result["value"], saved)
        self.assertEqual(len(result["target_calls"]), 1)
        method, path, profile, request_body, kwargs = result["target_calls"][0]
        self.assertEqual((method, path, profile), (
            "GET", registration.PATH + "/" + body["operation_id"], "author"))
        self.assertIsNone(request_body)
        self.assertEqual(kwargs, {"project_id": None})
        self.assertEqual([call[0] for call in result["context_calls"]], ["context", "context"])

    def test_competing_posts_claim_one_operation_before_transport(self):
        body = self._body(self.identity)
        self._attest_registration(self.identity, body["decision_id"])
        first, _, _ = self._client(self.identity)
        second, _, _ = self._client(self.identity)
        route_started = threading.Event()
        competing_finished = threading.Event()
        start = threading.Barrier(2)
        route_lock = threading.Lock()
        calls = []
        route_thread = [None]

        def route(method, path, profile, request_body=None, **kwargs):
            with route_lock:
                calls.append((method, path, profile, request_body, kwargs))
                is_first = len(calls) == 1
                if is_first:
                    route_thread[0] = threading.get_ident()
            if is_first:
                route_started.set()
                if not competing_finished.wait(10):
                    return None, None, False
                return 201, _result(body, self.identity.thread_id, created=False), True
            return 200, _result(body, self.identity.thread_id, created=False), True

        first._transport.route = route
        second._transport.route = route
        outcomes = []
        failures = []

        def submit(client):
            try:
                start.wait(10)
                outcomes.append(client.request("POST", registration.PATH, body))
            except BaseException as exc:
                failures.append(exc)
            finally:
                if route_thread[0] != threading.get_ident():
                    competing_finished.set()

        threads = [threading.Thread(target=submit, args=(first,)),
                   threading.Thread(target=submit, args=(second,))]
        for thread in threads:
            thread.start()
        self.assertTrue(route_started.wait(10))
        for thread in threads:
            thread.join(15)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(outcomes), 1)
        self.assertEqual(len(failures), 1)
        self.assertIsInstance(failures[0], ValueError)


if __name__ == "__main__":
    unittest.main()
