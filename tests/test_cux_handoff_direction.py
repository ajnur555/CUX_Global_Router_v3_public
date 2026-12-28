import copy
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import test_cux_handoff as handoff_tests
from test_cux_handoff import (SOURCE, SUCCESSOR, PROJECT, handoff,
                              prepare_request, transition, drained_transition,
                              successor_access_preflight)


def known_local_folder(local):
    if os.name != "nt":
        return nullcontext()
    return patch.object(handoff_tests.artifacts._CtypesWindowsApi, "known_local_app_data",
                        return_value=str(local))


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
        self.base = local / "<PROJECT>ProjectPanel" / "Handoffs"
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

    def test_reconcile_duplicate_and_first_creation_from_new_process(self):
        result = self.call(self.request)
        self.assertTrue(self.call(self.request)["idempotent"])
        child = subprocess.run([sys.executable, "-B", __file__, "read-pair", str(self.base)],
                               capture_output=True, text=True, timeout=30, check=True)
        seen = json.loads(child.stdout)
        self.assertEqual(seen["prepared"]["operation_id"], self.receipt["operation_id"])
        self.assertEqual(seen["prepared"]["handoff_sha256"], result["handoff_sha256"])
        self.assertEqual(seen["receipt"]["routine_creation_checkpoint"],
                         {"handoff_sha256": result["handoff_sha256"], "revision_count": 1})
        self.assertEqual((seen["receipt"]["state"], seen["receipt"]["creation_attempt"]), ("created", 1))
        self.assertEqual(self.call(transition("status"))["receipt"], seen["receipt"])
        with self.assertRaises(handoff.HandoffError):
            self.call(self.request)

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
    root = Path(base)
    original_root = handoff._test_root
    with patch.dict(os.environ, {"CODEX_THREAD_ID": SOURCE}), patch.object(
            handoff, "_successor_profile", return_value={"successor_model": "gpt-6.3-astra",
                                                          "successor_thinking": "xhigh"}), patch.object(
            handoff, "_test_root", side_effect=lambda override, source, create=True:
            original_root(root, source, create=create)):
        status = handoff.handle(transition("status"), root_override=root)
        _, receipt = load_checkpoint(core, SOURCE)
        prepared = core.prepared_source(SOURCE, PROJECT, "new")
        try:
            core.prepared_source(SOURCE, PROJECT, "old")
        except core.RoutineError:
            pass
        else:
            raise AssertionError("old direction accepted")
        assert status["receipt"] == receipt
        handoff.handle(drained_transition("mark_pending_creation",
            successor_access_preflight=successor_access_preflight(direction="new")), root_override=root)
        handoff.handle(transition("record_created", successor_thread_id=SUCCESSOR,
            successor_id_kind="thread_id", project_id=PROJECT, tool_ref="test-created"), root_override=root)
        created = handoff.handle(transition("status"), root_override=root)["receipt"]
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
