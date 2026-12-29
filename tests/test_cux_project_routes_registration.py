"""Workspace registration wire and author-route boundaries."""
import sys
import json
import os
import tempfile
import unittest
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_project_routes as routes
import cux_project_routes_registration as registration
import cux_project_routes_registration_state as state
import cux_routine_client as core
import cux_routine_evidence as evidence
import cux_artifacts_binding as project_binding
import cux_artifacts_migration as migration


OP = "00000000-0000-0000-0000-000000000001"
ACTOR = "00000000-0000-0000-0000-000000000002"
SUCCESSOR = "00000000-0000-0000-0000-000000000003"
APPROVAL = "human:" + OP + "/" + ACTOR


def request(action="bind"):
    return {"operation_id": OP, "action": action, "decision_id": "1" * 32,
            "human_approval_ref": APPROVAL, "workspace_id": "2" * 32,
            "device_id": "device", "native_project_id": OP, "evidence_ref": "local evidence"}


def result(body, created=False, current=True):
    return {"receipt": {**body, "actor_thread_id": ACTOR, "created_workspace": created,
                        "consumed": True, "registered_at": "2026-12-29T10:00:00Z"},
            "binding_current": current}


def identity(thread=ACTOR):
    return core.AssignmentIdentity(project_id="a" * 32, direction_id="b" * 32,
        native_project_id=OP, thread_id=thread, device_id="device", principal_user_id="c" * 32,
        token_id="d" * 32, profile="author", created_epoch=1, api_only=False,
        courier_continuity=True, previous_known=True, previous=None)


@contextmanager
def confirmed_project():
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder).resolve() / "project"
        root.mkdir()
        home = Path(folder).resolve() / "codex"
        sessions = home / "sessions" / "2026" / "01" / "01"
        sessions.mkdir(parents=True)
        unit = "tasks/workspace-registration-" + request()["decision_id"]

        def bind_thread(thread):
            transcript = sessions / ("rollout-test-" + thread + ".jsonl")
            transcript.write_text(json.dumps({"type": "session_meta", "payload": {
                "id": thread, "session_id": thread, "cwd": str(root),
                "runtime_workspace_roots": [str(root)]}}) + "\n", encoding="utf-8")
            native = {"id": thread, "hostId": "local", "cwd": str(root)}
            spec = {"thread": native,
                    "project": {"projectId": OP, "hostId": "local", "path": str(root),
                                "rootPaths": [str(root)], "catalog_complete": True},
                    "membership": {**native, "projectId": OP, "history_complete": True},
                    "native_ref": "test:readback", "connection": "connected",
                    "device_id": "device", "device_ref": "test:device", "owners": [],
                    "registration_operator": {"project_id": "a" * 32, "direction_id": "b" * 32,
                                              "basis": "test operator", "evidence_ref": "test:decision"}}
            ctx = project_binding.bind(spec)
            project_binding.assign_owner({"object": unit, "host_id": ctx.host_id, "exclusive": True,
                                          "basis": "test owner", "evidence_ref": "test:owner"})
            return ctx

        with patch.dict(os.environ, {"CODEX_THREAD_ID": ACTOR, "CODEX_HOME": str(home)}):
            ctx = bind_thread(ACTOR)
            migration.attest_unit(ctx, unit, {"kind": "new", "evidence_ref": "test:first-use",
                                            "revision": "test:empty", "members": {"journal.json": None}})
            yield root, unit, ctx, bind_thread


class RegistrationWireTest(unittest.TestCase):
    def test_only_author_routes_and_no_query(self):
        path = registration.PATH
        for profile in routes.PROFILES:
            self.assertEqual(routes.allowed("POST", path, profile), profile == "author")
            self.assertEqual(routes.allowed("GET", path + "/" + OP, profile), profile == "author")
        self.assertFalse(routes.allowed("GET", path + "/" + OP, "author", q="anything"))
        self.assertFalse(routes.allowed("GET", path + "/AAAAAAAA-0000-0000-0000-000000000001", "author"))
        self.assertFalse(routes.allowed("PUT", path, "author"))

    def test_exact_request_and_both_actions(self):
        for action in ("create_bind", "bind"):
            self.assertEqual(registration.request(request(action)), request(action))
        for changes in ({"extra": "x"}, {"workspace_id": "A" * 32}, {"action": "other"},
                        {"operation_id": "invalid"}, {"human_approval_ref": "human:bad"},
                        {"evidence_ref": " "}, {"evidence_ref": "x" * 1001}, {"device_id": 1}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                registration.request({**request(), **changes})

    def test_receipt_is_distinct_from_current_binding(self):
        for action in ("bind", "create_bind"):
            body = request(action)
            for current in (False, True):
                for created in ((False, True) if action == "create_bind" else (False,)):
                    self.assertTrue(registration.receipt(result(body, created, current), body, ACTOR))
        body = request()
        self.assertFalse(registration.receipt(result(body, True), body, ACTOR))
        changed = result(body)
        changed["receipt"]["registered_at"] = "2026-99-99T10:00:00Z"
        self.assertFalse(registration.receipt(changed, body, ACTOR))
        changed = result(body)
        changed["receipt"]["consumed"] = 1
        self.assertFalse(registration.receipt(changed, body, ACTOR))
        self.assertFalse(registration.receipt(result(body), body, OP))

    def test_only_explicit_absent_is_absent(self):
        self.assertTrue(registration.error(404, {"error": "absent", "code": "registration_absent"}))
        self.assertFalse(registration.error(404, {"error": "missing", "code": "not_found"}))
        self.assertTrue(registration.error(409, {"error": "conflict", "code": "binding_conflict"}))
        self.assertFalse(registration.error(409, {"error": "conflict", "code": "other"}))
        for status, code in ((400, "invalid_request"), (401, "unauthorized"),
                             (403, "scope_denied"), (409, "idempotency_conflict")):
            self.assertTrue(registration.error(status, {"error": "refused", "code": code}))

    def test_operator_binding_and_route_restrictions(self):
        binding = {"scope": list(core._NAMED_SCOPES["author"]),
                   "restrictions": {"conditions": {}, "deny": []}}
        with confirmed_project():
            for method, path in (("POST", registration.PATH), ("GET", registration.PATH + "/" + OP)):
                evidence.check_r2_route(identity(), binding, method, path, has_query=False, workspace=None, core=core)
                for other in (replace(identity(), project_id="e" * 32),
                              replace(identity(), direction_id="e" * 32),
                              replace(identity(), thread_id=SUCCESSOR),
                              replace(identity(), native_project_id=SUCCESSOR),
                              replace(identity(), device_id="other")):
                    with self.assertRaises(core.RoutineError):
                        evidence.check_r2_route(other, binding, method, path, has_query=False, workspace=None, core=core)
                for invalid in ({**binding, "scope": binding["scope"][:-1]},
                                {**binding, "restrictions": {"conditions": {"other": True}, "deny": []}}):
                    with self.assertRaises(core.RoutineError):
                        evidence.check_r2_route(identity(), invalid, method, path, has_query=False, workspace=None, core=core)
            with self.assertRaises(core.RoutineError):
                evidence.check_r2_route(identity(), binding, "GET", registration.PATH + "/" + OP,
                                        has_query=True, workspace=None, core=core)

    def test_persistent_intent_is_not_posted_again_and_survives_rotation(self):
        with confirmed_project() as (_, _, _, bind_thread):
            body = request("create_bind")
            state.prepare(identity(), body)
            with self.assertRaises(ValueError):
                state.prepare(identity(), body)
            with self.assertRaises(ValueError):
                state.prepare(identity(), {**body, "operation_id": SUCCESSOR})
            with patch.dict(os.environ, {"CODEX_THREAD_ID": SUCCESSOR}):
                bind_thread(SUCCESSOR)
                saved = state.lookup(body["decision_id"], identity(SUCCESSOR), OP)
                self.assertEqual(saved["actor_thread_id"], ACTOR)
                state.confirm(body["decision_id"], identity(SUCCESSOR), OP, result(body, True, False))
                state.confirm(body["decision_id"], identity(SUCCESSOR), OP, result(body, True, True))
                with self.assertRaises(ValueError):
                    state.confirm(body["decision_id"], identity(SUCCESSOR), OP, result(body, False, True))

    def test_lost_or_corrupt_journal_never_starts_another_post(self):
        for damage in ("lost", "corrupt"):
            with self.subTest(damage=damage), confirmed_project() as (root, unit, _, __):
                state.prepare(identity(), request())
                journal = root / ".cux" / unit / "journal.json"
                if damage == "lost":
                    journal.unlink()
                else:
                    journal.write_bytes(b"{}")
                with self.assertRaises((ValueError, OSError)):
                    state.prepare(identity(), {**request(), "operation_id": SUCCESSOR})
                with self.assertRaises((ValueError, OSError)):
                    state.lookup(request()["decision_id"], identity(), OP)

    def test_unknown_outcome_reconciles_same_saved_operation(self):
        with confirmed_project():
            body = request()
            state.prepare(identity(), body)
            saved = state.lookup(body["decision_id"], identity(), OP)
            self.assertEqual(registration.outcome("POST", None, None, False, saved), "unknown")
            self.assertEqual(registration.outcome("GET", 404, {"error": "missing", "code": "not_found"},
                                                  True, saved), "unknown")
            self.assertEqual(registration.outcome("GET", 404, {"error": "absent", "code": "registration_absent"},
                                                  True, saved), "error")
            for status, code in ((401, "unauthorized"), (403, "scope_denied"),
                                 (409, "idempotency_conflict"), (409, "binding_conflict")):
                self.assertEqual(registration.outcome("POST", status, {"error": "refused", "code": code},
                                                      True, saved), "error")
            for changed in (body, {**body, "operation_id": SUCCESSOR}):
                with self.assertRaises(ValueError):
                    state.prepare(identity(), changed)
            receipt = result(body, False, False)
            self.assertEqual(registration.outcome("GET", 200, receipt, True, saved), "receipt")
            state.confirm(body["decision_id"], identity(), OP, receipt)
            self.assertEqual(state.lookup(body["decision_id"], identity(), OP)["receipt"], receipt["receipt"])

    def test_compare_and_swap_rejects_stale_journal_revision(self):
        with confirmed_project() as (_, unit, ctx, __):
            state.prepare(identity(), request())
            old = migration.read_unit(ctx, unit)
            state.confirm(request()["decision_id"], identity(), OP, result(request()))
            with self.assertRaises(ValueError):
                migration.write_unit(ctx, unit, old, expected=old)
            self.assertEqual(state.lookup(request()["decision_id"], identity(), OP)["receipt"],
                             result(request())["receipt"])

if __name__ == "__main__":
    unittest.main()
