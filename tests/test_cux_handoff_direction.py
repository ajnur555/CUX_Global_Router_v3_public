import copy
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, nullcontext
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import test_cux_handoff as handoff_tests
import cux_artifacts_binding as binding
import cux_artifacts_migration as migration
import cux_artifacts_project as artifacts
import cux_handoff_machine as machine
import cux_handoff_store as store
from test_cux_handoff import (SOURCE, SUCCESSOR, PROJECT, handoff,
                              prepare_request, transition, drained_transition,
                              successor_access_preflight)


def known_local_folder(local):
    if os.name != "nt":
        return nullcontext()
    return patch.object(handoff_tests.artifacts._CtypesWindowsApi, "known_local_app_data",
                        return_value=str(local))


def machine_root(stack, base):
    root = base / "machine"
    root.mkdir(mode=0o700, exist_ok=True)
    stack.enter_context(patch.object(machine, "_setting", return_value=str(root)))
    stack.enter_context(patch.object(machine, "_legacy_paths", return_value=(base / "old" / "create-thread.lock",)))


def bind_source(base, project_id):
    project = base / "project"
    project.mkdir()
    now = datetime.now(timezone.utc)
    directory = base / "codex" / "sessions" / now.strftime("%Y/%m/%d")
    directory.mkdir(parents=True)
    path = directory / f"rollout-{now.strftime('%Y-%m-%dT%H-%M-%S')}-{SOURCE}.jsonl"
    payload = {"id": SOURCE, "session_id": SOURCE, "timestamp": now.isoformat().replace("+00:00", "Z"),
               "cwd": str(project), "runtime_workspace_roots": [str(project)]}
    path.write_text(json.dumps({"type": "session_meta", "payload": payload}) + "\n", encoding="utf-8")
    thread = {"id": SOURCE, "hostId": "local", "cwd": str(project)}
    ctx = binding.bind({"thread": thread,
        "project": {"projectId": project_id, "hostId": "local", "path": str(project),
                    "rootPaths": [str(project)], "catalog_complete": True},
        "membership": dict(thread, projectId=project_id, history_complete=True),
        "native_ref": "isolated-test", "connection": "connected", "device_id": "device",
        "device_ref": "isolated-device", "owners": [], "registration_operator": None})
    unit = store._unit(SOURCE)
    binding.assign_owner({"object": unit, "host_id": ctx.host_id, "exclusive": True,
                          "basis": "isolated test", "evidence_ref": "isolated test"})
    migration.attest_unit(ctx, unit, {"kind": "new", "evidence_ref": "isolated-test",
                                     "revision": "new", "members": dict.fromkeys(store.MEMBERS)})
    return ctx


class DirectionTests(unittest.TestCase):
    call = handoff_tests.HandoffTests.call

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        local = Path(self.temp.name)
        environment = patch.dict(os.environ, {"LOCALAPPDATA": str(local)})
        environment.start()
        self.addCleanup(environment.stop)
        self.enterContext(known_local_folder(local))
        parts = next(value for key, value in handoff_tests.artifacts._PRIVATE_ARTIFACT_ROOTS.items()
                     if key.endswith("_handoffs"))
        self.base = local.joinpath(*parts)
        self.base.mkdir(parents=True)
        profile = patch.object(handoff, "_successor_profile", return_value={
            "successor_model": "gpt-6.3-astra", "successor_thinking": "xhigh"})
        profile.start()
        self.addCleanup(profile.stop)
        self.receipt = self.call(prepare_request(
            project_connection="connected", canonical_direction="old",
            project_readback_confirmed=True, project_readback_ref="test-readback"))["receipt"]
        restrictions = {"project_id": "api", "device_id": "device", "native_project_id": PROJECT,
                        "approval_ref": "test", "deny": [], "not_before": None,
                        "expires_at": None, "conditions": {}}
        binding = {"profile": "author", "scope": ["read"], "restrictions": restrictions}
        wire = {"project_id": "api", "native_project_id": PROJECT, "thread_id": SOURCE,
                "device_id": "device", "direction_id": "new", "principal_user_id": "principal",
                "grant_id": "grant", "bindings": [dict(binding, token_id="token")]}
        self.request = transition("reconcile_prepared_direction", operation_id=self.receipt["operation_id"],
            handoff_sha256=self.receipt["handoff_sha256"], expected_direction="old", expected_revision_count=1,
            evidence_ref="test-readback", assignment={"assignment": wire, "current": True, "confirmed": True},
            previous_owner={"api_project_id": "api", "native_project_id": PROJECT, "thread_id": SOURCE,
                "device_id": "device", "principal_user_id": "principal", "direction_id": "old",
                "host_id": "local", "cwd": "F:\\GPT", "bindings": [binding]},
            native_context={"thread_id": SOURCE, "host_id": "local", "cwd": "F:\\GPT",
                "api_project_id": "api", "native_project_id": PROJECT,
                "observed_at_epoch_ms": time.time_ns() // 1_000_000})

    def _cleanup_routine_project(self, root):
        base = Path(self.temp.name)
        self.assertEqual(root, base / "routine-project")
        for path in (base, root, root / "project"):
            info = artifacts._existing_info(path)
            if info is None:
                return
            if (artifacts._is_reparse_point(path, info)
                    or not stat.S_ISDIR(info.st_mode)
                    or artifacts._resolve_path(path, strict=True) != path):
                raise AssertionError("temporary project directory is redirected or changed")
            artifacts._require_current_owner(path, info)
        shutil.rmtree(artifacts._io_path(root))

    def test_reconcile_duplicate_and_first_creation_from_new_process(self):
        project_root = Path(self.temp.name) / "routine-project"
        project_root.mkdir()
        if os.name == "nt":
            self.addCleanup(self._cleanup_routine_project, project_root)
        project_id = "33333333-3333-4333-8333-333333333333"
        env = {"CODEX_HOME": str(project_root / "codex"),
               "HOME": str(project_root), "USERPROFILE": str(project_root),
               "LOCALAPPDATA": str(project_root / "local"),
               "XDG_STATE_HOME": str(project_root / "state"), "CODEX_THREAD_ID": SOURCE}
        with patch.dict(os.environ, env), known_local_folder(project_root / "local"):
            ctx = bind_source(project_root, project_id)
            with ExitStack() as stack:
                machine_root(stack, project_root)
                machine.confirm_transition()
                with patch.dict(os.environ, {"CODEX_THREAD_ID": SOURCE}):
                    receipt = handoff.handle(prepare_request(
                        project_id=project_id,
                        project_connection="connected", canonical_direction="old",
                        project_readback_confirmed=True, project_readback_ref="test-readback"))["receipt"]
                    request = copy.deepcopy(self.request)
                    request.update(operation_id=receipt["operation_id"],
                                   handoff_sha256=receipt["handoff_sha256"])
                    request["assignment"]["assignment"]["native_project_id"] = project_id
                    request["assignment"]["assignment"]["bindings"][0]["restrictions"]["native_project_id"] = project_id
                    request["previous_owner"]["native_project_id"] = project_id
                    request["previous_owner"]["bindings"][0]["restrictions"]["native_project_id"] = project_id
                    request["native_context"]["native_project_id"] = project_id
                    request["previous_owner"].update(host_id="local", cwd=str(ctx.project_root))
                    request["native_context"].update(host_id="local", cwd=str(ctx.project_root),
                                                     observed_at_epoch_ms=time.time_ns() // 1_000_000)
                    result = handoff.handle(request)
                    self.assertTrue(handoff.handle(request)["idempotent"])
                    child = subprocess.run([sys.executable, "-B", __file__, "read-pair", str(project_root)],
                                           capture_output=True, text=True, timeout=30)
                    self.assertEqual(child.returncode, 0, child.stderr)
                seen = json.loads(child.stdout)
                self.assertEqual(seen["prepared"]["operation_id"], receipt["operation_id"])
                self.assertEqual(seen["prepared"]["handoff_sha256"], result["handoff_sha256"])
                self.assertEqual(seen["receipt"]["routine_creation_checkpoint"],
                                 {"handoff_sha256": result["handoff_sha256"], "revision_count": 1})
                self.assertEqual((seen["receipt"]["state"], seen["receipt"]["creation_attempt"]),
                                 ("created", 1))
                with patch.dict(os.environ, {"CODEX_THREAD_ID": SOURCE}):
                    self.assertEqual(handoff.handle(transition("status"))["receipt"], seen["receipt"])
                    with self.assertRaises(handoff.HandoffError):
                        handoff.handle(request)

    def test_rejects_stale_incomplete_and_unknown_inputs(self):
        for mutation in (lambda r: r.update(expected_revision_count=2),
                         lambda r: r["assignment"].update(current=False),
                         lambda r: r["previous_owner"].pop("device_id"),
                         lambda r: r.update(unexpected=True),
                         lambda r: r["assignment"]["assignment"]["bindings"][0].update(profile="issuer-unknown")):
            request = copy.deepcopy(self.request)
            mutation(request)
            with self.assertRaises(handoff.HandoffError):
                self.call(request)
        self.assertEqual(self.call(transition("status"))["receipt"], self.receipt)

    def test_interrupted_pair_recovers_and_blocks_ordinary_reads(self):
        original = handoff._atomic_json
        def interrupted(path, value):
            if Path(path).name == "CREATION-RECEIPT.json":
                raise OSError("test interruption")
            return original(path, value)
        with patch.object(handoff, "_atomic_json", side_effect=interrupted):
            with self.assertRaises(OSError):
                self.call(self.request)
        with self.assertRaises(handoff.HandoffError):
            self.call(transition("status"))
        self.assertEqual(self.call(self.request)["receipt"]["canonical_direction"], "new")
        self.assertTrue(self.call(self.request)["idempotent"])

    def test_partial_pair_and_creation_lock_block_reconciliation(self):
        path = self.base / SOURCE / "HANDOFF.md"
        original = path.read_bytes()
        path.unlink()
        with self.assertRaises(handoff.HandoffError):
            self.call(self.request)
        path.write_bytes(original)
        self.call(drained_transition("mark_pending_creation",
            successor_access_preflight=successor_access_preflight(direction="old")))
        with self.assertRaises(handoff.HandoffError):
            self.call(self.request)

    def test_locked_source_blocks_race_without_removing_lock(self):
        lock = self.base / SOURCE / ".lock"
        lock.write_text("other operation", encoding="utf-8")
        try:
            with self.assertRaises(handoff.HandoffError):
                self.call(self.request)
            self.assertTrue(lock.is_file())
        finally:
            lock.unlink()
        self.assertEqual(self.call(transition("status"))["receipt"], self.receipt)

    def test_creation_contends_with_reconciliation_under_source_lock(self):
        locked = threading.Event()
        resume = threading.Event()
        original = handoff._atomic_json

        def pause_under_lock(path, value):
            locked.set()
            if not resume.wait(60):
                raise TimeoutError("reconciliation was not resumed")
            return original(path, value)

        with patch.object(handoff, "_atomic_json", side_effect=pause_under_lock):
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(self.call, self.request)
                try:
                    self.assertTrue(locked.wait(20), "reconciliation did not acquire the lock")
                    child = subprocess.run([sys.executable, "-B", __file__, "try-creation", str(self.base)],
                                           capture_output=True, text=True, timeout=30, check=True)
                    self.assertIn("handoff is locked by another operation", child.stdout)
                finally:
                    resume.set()
                result = future.result(timeout=30)
        receipt = self.call(transition("status"))["receipt"]
        self.assertEqual(receipt, result["receipt"])
        self.assertEqual((receipt["state"], receipt["creation_attempt"], receipt["canonical_direction"]),
                         ("prepared", 0, "new"))
        pending = self.call(drained_transition("mark_pending_creation",
            successor_access_preflight=successor_access_preflight(direction="new")))
        self.assertEqual(self.call(transition("status"))["receipt"], pending["receipt"])
        self.assertEqual((pending["receipt"]["state"], pending["receipt"]["creation_attempt"]),
                         ("pending_creation", 1))

    def test_recovery_when_receipt_is_new_but_handoff_is_old(self):
        path = self.base / SOURCE / "HANDOFF.md"
        old = path.read_bytes()
        with patch.object(handoff.prepared_direction, "_remove_intent", side_effect=OSError("test interruption")):
            with self.assertRaises(OSError):
                self.call(self.request)
        path.write_bytes(old)
        with self.assertRaises(handoff.HandoffError):
            self.call(transition("status"))
        self.assertEqual(self.call(self.request)["receipt"]["canonical_direction"], "new")

    def test_h0_h1_h0_preserves_origin(self):
        first = self.call(self.request)["receipt"]
        back = copy.deepcopy(self.request)
        back.update(handoff_sha256=first["handoff_sha256"], expected_direction="new", expected_revision_count=2)
        back["previous_owner"]["direction_id"] = "new"
        back["assignment"]["assignment"]["direction_id"] = "old"
        result = self.call(back)["receipt"]
        self.assertEqual(result["handoff_sha256"], self.receipt["handoff_sha256"])
        self.assertEqual(result["checkpoint_revisions"], [self.receipt["handoff_sha256"], first["handoff_sha256"]])
        self.assertEqual(result["operation_id"], self.receipt["operation_id"])


def read_pair(base):
    import cux_routine_client as core
    from cux_routine_client_creation import load_checkpoint
    base = Path(base)
    project_id = "33333333-3333-4333-8333-333333333333"
    env = {"CODEX_HOME": str(base / "codex"), "XDG_STATE_HOME": str(base / "state"),
           "HOME": str(base), "USERPROFILE": str(base), "LOCALAPPDATA": str(base / "local"),
           "CODEX_THREAD_ID": SOURCE}
    with patch.dict(os.environ, env), known_local_folder(base / "local"), ExitStack() as stack:
        machine_root(stack, base)
        stack.enter_context(patch.object(handoff, "_successor_profile", return_value={
            "successor_model": "gpt-6.3-astra", "successor_thinking": "xhigh"}))
        machine.confirm_transition()
        status = handoff.handle(transition("status"))
        _, receipt = load_checkpoint(core, SOURCE)
        prepared = core.prepared_source(SOURCE, project_id, "new")
        try:
            core.prepared_source(SOURCE, project_id, "old")
        except core.RoutineError:
            pass
        else:
            raise AssertionError("old direction accepted")
        assert status["receipt"] == receipt
        ctx = binding.resolve_project_context()
        handoff.handle(drained_transition("mark_pending_creation",
            native_identity={"host_id": "local", "project_id": project_id,
                             "cwd": str(ctx.project_root)},
            successor_access_preflight=successor_access_preflight(direction="new", project_id=project_id)))
        handoff.handle(transition("record_created", successor_thread_id=SUCCESSOR,
            successor_id_kind="thread_id", project_id=project_id, tool_ref="test-created"))
        created = handoff.handle(transition("status"))["receipt"]
        print(json.dumps({"prepared": prepared, "receipt": created}))


def try_creation(base):
    with patch.dict(os.environ, {"CODEX_THREAD_ID": SOURCE}):
        try:
            handoff.handle(drained_transition("mark_pending_creation",
                successor_access_preflight=successor_access_preflight(direction="old")), root_override=Path(base))
        except handoff.HandoffError as exc:
            print(str(exc))
        else:
            raise AssertionError("creation succeeded while reconciliation held the lock")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] in {"read-pair", "try-creation"}:
        # A fresh interpreter inherits LOCALAPPDATA but needs its own Known Folder lookup.
        base = Path(sys.argv[2])
        with known_local_folder(base.parents[1]):
            if sys.argv[1] == "read-pair":
                read_pair(base)
            else:
                try_creation(base)
    else:
        unittest.main()
