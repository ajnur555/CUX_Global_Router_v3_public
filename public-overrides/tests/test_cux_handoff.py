import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3/tools"))
import cux_artifacts as artifacts
import cux_handoff as handoff
import cux_prompt_hook


SOURCE = "11111111-1111-4111-8111-111111111111"
SUCCESSOR = "22222222-2222-4222-8222-222222222222"
OTHER = "33333333-3333-4333-8333-333333333333"
THIRD = "44444444-4444-4444-8444-444444444444"
PROJECT = "project-alpha"
SUCCESSOR_TITLE = "CUX session v1.2"
NATIVE_IDENTITY = {"host_id": "local", "project_id": PROJECT, "cwd": "F:\\GPT"}
MIGRATION_SOURCE_IDENTITY = {
    "host_id": "local", "project_id": PROJECT, "cwd": "D:\\Workspace\\RotationFixture",
}
MIGRATION_SUCCESSOR_CWD = "F:\\RotationFixture"


def windows_os_proxy():
    return types.SimpleNamespace(**{**vars(os), 'name': 'nt'})


class FakeWindowsApi:
    def __init__(self, known_local, *, family=None, reparse_paths=()):
        self.known_local = str(known_local)
        self.family = family
        self.reparse_paths = {Path(path) for path in reparse_paths}
        self.closed = []

    def known_local_app_data(self):
        return self.known_local

    def process_parent_map(self):
        return {700: 701, 701: 0}

    def open_process(self, pid):
        return pid

    def process_creation_time(self, handle):
        return {700: 300, 701: 200}[handle]

    def package_family_name(self, handle):
        return self.family if handle == 701 else None

    def close_handle(self, handle):
        self.closed.append(handle)

    def is_reparse_point(self, path):
        return Path(path) in self.reparse_paths


def prepare_request(**overrides):
    request = {
        "action": "prepare",
        "source_thread_id": SOURCE,
        "project_id": PROJECT,
        "source_title": "CUX session v1.1",
        "goal": "Implement safe session succession.",
        "status": "Helper implementation in progress.",
        "active_dev_assignments": [],
        "evidence_hashes": ["a" * 64],
        "next_action": "Run the scoped DEV checks and inspect cleanup receipts.",
        "user_constraints": ["Do not create chats from this helper."],
        "non_goals": ["No provider calls or publication."],
        "exact_checkout": "C:\\workspaces\\source-repo @ abc123",
        "changed_files": ["cux-v3/tools/cux_handoff.py", "tests/test_cux_handoff.py"],
        "dirty_state": "Only these two task-owned files are changed.",
        "clean_checkpoint": True,
        "cleanup_confirmed": True,
        "active_subagents": 0,
        "pending_operations": [],
        "admission_closed": True,
        "main_current_context_reviewed": True,
        "work_inventory_complete": True,
        "drain_evidence_ref": "task-ledger-sha256-" + "b" * 64,
        "drain_status": "complete",
        "open_started_work": [],
        "completed_work": ["Implemented helper changes; evidence sha256:" + "a" * 64],
        "unstarted_backlog": ["No started work remains; carry only explicitly unstarted follow-up."],
        "project_connection": "not_connected",
        "canonical_direction": "",
        "project_readback_confirmed": False,
        "project_readback_ref": "",
    }
    request.update(overrides)
    return request


def transition(action, **extra):
    return {"action": action, "source_thread_id": SOURCE, **extra}


def drained_transition(action, **extra):
    defaults = {
        "clean_checkpoint": True,
        "cleanup_confirmed": True,
        "active_subagents": 0,
        "pending_operations": [],
        "admission_closed": True,
        "main_current_context_reviewed": True,
        "work_inventory_complete": True,
        "drain_evidence_ref": "task-ledger-sha256-" + "b" * 64,
        "drain_status": "complete",
        "active_dev_assignments": [],
        "open_started_work": [],
        "completed_work": ["Implemented helper changes; evidence sha256:" + "a" * 64],
        "unstarted_backlog": ["No started work remains; carry only explicitly unstarted follow-up."],
    }
    if action == "mark_pending_creation":
        defaults["native_identity"] = dict(NATIVE_IDENTITY)
    defaults.update(extra)
    return transition(action, **defaults)


def native_thread(thread_id, created_at_epoch_ms, *, title=SUCCESSOR_TITLE, archived=False,
                  host_id="local", project_id=PROJECT):
    return {
        "thread_id": thread_id,
        "host_id": host_id,
        "project_id": project_id,
        "title": title,
        "created_at_epoch_ms": created_at_epoch_ms,
        "archived": archived,
    }


def native_list(threads, *, observed_at_epoch_ms=None, complete=True, tool_ref="native:list_threads:readback"):
    return {
        "observed_at_epoch_ms": observed_at_epoch_ms or time.time_ns() // 1_000_000,
        "complete": complete,
        "tool_ref": tool_ref,
        "threads": threads,
    }


def fresh_native_list(previous):
    return native_list(
        previous["threads"],
        observed_at_epoch_ms=previous["observed_at_epoch_ms"] + 1,
        complete=previous["complete"],
        tool_ref=f"{previous['tool_ref']}:post-dedup",
    )


def local_evidence(candidates=(), *, complete=True, ambiguous=(), observed_at_epoch_ms=None, guardian_allowed=()):
    return {
        "complete": complete,
        "observed_at_epoch_ms": observed_at_epoch_ms or time.time_ns() // 1_000_000,
        "candidates": [
            {"thread_id": thread_id, "operation_id": operation_id}
            for thread_id, operation_id in candidates
        ],
        "ambiguous_thread_ids": list(ambiguous),
        "index_only_ambiguous_thread_ids": [],
        "migration_target_cwd_thread_ids": [],
        "exact_identity_cwd_thread_ids": [thread_id for thread_id, _ in candidates],
        "migration_conflicting_thread_ids": [],
        "guardian_decision_complete": True,
        "guardian_allowed_attempts": list(guardian_allowed),
        "source_refs": ["state_5.sqlite", "session_index.jsonl", "sessions/YYYY/MM/DD/rollout-*.jsonl"],
    }


def cwd_migration(operation_id, successor_thread_id=SUCCESSOR, **overrides):
    value = {
        "source_cwd": MIGRATION_SOURCE_IDENTITY["cwd"],
        "successor_cwd": MIGRATION_SUCCESSOR_CWD,
        "host_id": MIGRATION_SOURCE_IDENTITY["host_id"],
        "project_id": PROJECT,
        "operation_id": operation_id,
        "successor_thread_id": successor_thread_id,
        "project_list_tool_ref": "native:list_projects:registered-root-readback",
    }
    value.update(overrides)
    return value


def archived_project_proof(thread_id=OTHER, *, cwd="C:\\work\\source", host_id="local",
                           projects=None, ref="attempt-one"):
    observed = time.time_ns() // 1_000_000
    return {
        "read_thread": {
            "thread_id": thread_id,
            "host_id": host_id,
            "project_id": None,
            "title": None,
            "cwd": cwd,
            "observed_at_epoch_ms": observed,
            "tool_ref": f"native:read_thread:{ref}",
        },
        "list_projects": {
            "host_id": host_id,
            "complete": True,
            "observed_at_epoch_ms": observed,
            "tool_ref": f"native:list_projects:{ref}",
            "projects": projects if projects is not None else [
                {"project_id": PROJECT, "cwd": cwd},
            ],
        },
    }


def successor_access_preflight(direction="main -> project", **overrides):
    result = {
        "project_id": PROJECT,
        "canonical_direction": direction,
        "access_mode": "existing_credential",
        "access_evidence_ref": "access-evidence:owner-readback-17",
        "continuation_evidence_ref": "continuation-evidence:approval-17",
    }
    result.update(overrides)
    return result


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        profile_patch = patch.object(handoff, "_successor_profile", side_effect=lambda source_id, thinking=None, **kwargs: {
            "successor_model": "gpt-6.3-astra", "successor_thinking": thinking or "xhigh",
        })
        profile_patch.start()
        self.addCleanup(profile_patch.stop)

    def tearDown(self):
        self.temp.cleanup()

    def call(self, request):
        runtime_id = request.get("successor_thread_id", SUCCESSOR) if request.get("action") in {"accept_ownership", "bootstrap_status"} else request.get("source_thread_id", SOURCE)
        with patch.dict(os.environ, {"CODEX_THREAD_ID": runtime_id}):
            return handoff.handle(request, root_override=self.base)

    def checkpoint_hash(self):
        receipt = json.loads((self.base / SOURCE / "CREATION-RECEIPT.json").read_text(encoding="utf-8"))
        return receipt["handoff_sha256"]

    def correction_request(self, receipt):
        now = time.time_ns() // 1_000_000
        current = "project-current"
        identity = {"host_id": "local", "project_id": current, "cwd": "F:\\GPT"}
        scopes = [{"role": "author", "principal": "author-thread", "scope": "direction/write"},
                  {"role": "reader", "principal": "reader-thread", "scope": "direction/read"}]
        if receipt["project_connection"] != "connected":
            scopes = []
        proof = {
            "old_project_id": receipt["project_id"], "current_project_id": current,
            "source_readback": {
                **identity, "thread_id": SOURCE, "observed_at_epoch_ms": now,
                "tool_ref": "native:read_thread:source",
            },
            "native_projects": {
                "host_id": "local", "observed_at_epoch_ms": now, "complete": True,
                "tool_ref": "native:list_projects:current",
                "projects": [{"project_id": current, "cwd": "F:\\GPT"}],
            },
            "owner_readback": {
                "previous_identity": dict(NATIVE_IDENTITY), "current_identity": identity,
                "source_thread_id": SOURCE, "operation_id": receipt["operation_id"],
                "handoff_sha256": receipt["handoff_sha256"],
                "project_connection": receipt["project_connection"],
                "canonical_direction": receipt["canonical_direction"] or "",
                "previous_project_readback_ref": receipt["project_readback_ref"] or "",
                "project_readback_ref": "current-owner-readback" if receipt["project_connection"] == "connected" else "",
                "observed_at_epoch_ms": now, "tool_ref": "owner:continuity-readback",
                "complete": True, "previous_scopes": scopes, "current_scopes": copy.deepcopy(scopes),
            },
        }
        return transition("correct_prepared_project", operation_id=receipt["operation_id"],
                          handoff_sha256=receipt["handoff_sha256"], project_correction=proof)

    def test_correct_prepared_project_preserves_history_and_creation_gates(self):
        prepared = self.call(prepare_request(
            project_connection="connected", canonical_direction="main -> project",
            project_readback_confirmed=True, project_readback_ref="old-owner-readback",
        ))["receipt"]
        path = self.base / SOURCE / "HANDOFF.md"
        previous = path.read_text(encoding="utf-8")
        request = self.correction_request(prepared)
        corrected = self.call(request)["receipt"]
        self.assertEqual(corrected["project_id"], "project-current")
        self.assertNotEqual(corrected["operation_id"], prepared["operation_id"])
        self.assertEqual(corrected["checkpoint_revisions"], [prepared["handoff_sha256"]])
        history = corrected["project_corrections"][0]
        self.assertEqual(history["old_project_id"], PROJECT)
        self.assertEqual(history["operation_id"], prepared["operation_id"])
        self.assertEqual(history["handoff_sha256"], prepared["handoff_sha256"])
        self.assertEqual(history["project_readback_ref"], "old-owner-readback")
        self.assertEqual(history["previous_handoff"], previous)
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), corrected["handoff_sha256"])
        self.assertIn("Project: project-current", path.read_text(encoding="utf-8"))
        with self.assertRaises(handoff.HandoffError):
            self.call(request)
        with self.assertRaises(handoff.HandoffError):
            self.call(drained_transition("mark_pending_creation"))
        pending = self.call(drained_transition(
            "mark_pending_creation",
            native_identity={"host_id": "local", "project_id": "project-current", "cwd": "F:\\GPT"},
            successor_access_preflight=successor_access_preflight(project_id="project-current"),
        ))
        self.assertEqual(pending["status"], "pending_creation")

    def test_correct_prepared_project_rejects_incomplete_conflicting_and_stale_evidence(self):
        prepared = self.call(prepare_request())["receipt"]
        request = self.correction_request(prepared)
        path = self.base / SOURCE / "CREATION-RECEIPT.json"
        original = path.read_bytes()
        mutations = [
            lambda r: r.update(operation_id=OTHER),
            lambda r: r.update(handoff_sha256="b" * 64),
            lambda r: r["project_correction"].pop("owner_readback"),
            lambda r: r["project_correction"]["source_readback"].update(thread_id=OTHER),
            lambda r: r["project_correction"]["source_readback"].update(host_id="other"),
            lambda r: r["project_correction"]["source_readback"].update(observed_at_epoch_ms=1),
            lambda r: r["project_correction"]["native_projects"].update(complete=False),
            lambda r: r["project_correction"]["native_projects"]["projects"].append(
                {"project_id": "another", "cwd": "F:\\GPT"}),
            lambda r: r["project_correction"]["native_projects"]["projects"].append(
                {"project_id": PROJECT, "cwd": "F:\\OTHER"}),
            lambda r: r["project_correction"]["owner_readback"]["previous_identity"].update(cwd="F:\\OTHER"),
            lambda r: r["project_correction"]["owner_readback"].update(canonical_direction="other"),
            lambda r: r["project_correction"]["owner_readback"].update(
                current_scopes=[{"role": "author", "principal": "thread", "scope": "admin"}]),
            lambda r: r["project_correction"]["owner_readback"].update(operation_id=OTHER),
        ]
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                bad = copy.deepcopy(request)
                mutate(bad)
                with self.assertRaises(handoff.HandoffError):
                    self.call(bad)
                self.assertEqual(path.read_bytes(), original)
        with patch.dict(os.environ, {"CODEX_THREAD_ID": OTHER}):
            with self.assertRaisesRegex(handoff.HandoffError, "actual runtime"):
                handoff.handle(request, root_override=self.base)
        self.call(drained_transition("mark_pending_creation"))
        with self.assertRaisesRegex(handoff.HandoffError, "prepared/0"):
            self.call(request)

    def test_project_correction_requires_connected_readback_and_scopes(self):
        receipt = self.call(prepare_request(
            project_connection="connected", canonical_direction="main -> project",
            project_readback_confirmed=True, project_readback_ref="old-owner-readback",
        ))["receipt"]
        proof = self.correction_request(receipt)["project_correction"]
        handoff._project_correction(proof, receipt)
        for field, value in (("project_readback_confirmed", False), ("project_readback_ref", "")):
            with self.subTest(field=field):
                bad_receipt = copy.deepcopy(receipt)
                bad_proof = copy.deepcopy(proof)
                bad_receipt[field] = value
                if field == "project_readback_ref":
                    bad_proof["owner_readback"]["previous_project_readback_ref"] = value
                with self.assertRaises(handoff.HandoffError):
                    handoff._project_correction(bad_proof, bad_receipt)
        for previous, current in (([], []), (proof["owner_readback"]["previous_scopes"], [])):
            with self.subTest(previous=previous, current=current):
                bad = copy.deepcopy(proof)
                bad["owner_readback"].update(previous_scopes=previous, current_scopes=current)
                with self.assertRaises(handoff.HandoffError):
                    handoff._project_correction(bad, receipt)

    def test_not_connected_project_correction_rejects_scopes_and_readback(self):
        receipt = self.call(prepare_request())["receipt"]
        proof = self.correction_request(receipt)["project_correction"]
        handoff._project_correction(proof, receipt)
        scope = [{"role": "author", "principal": "thread", "scope": "direction/write"}]
        for changes in (
            {"previous_scopes": scope, "current_scopes": scope},
            {"previous_scopes": scope},
            {"current_scopes": scope},
            {"project_readback_ref": "claimed-readback"},
        ):
            with self.subTest(changes=changes):
                bad = copy.deepcopy(proof)
                bad["owner_readback"].update(changes)
                with self.assertRaises(handoff.HandoffError):
                    handoff._project_correction(bad, receipt)

    def prompt_stage(self):
        root = self.base / SOURCE
        receipt_path = root / "CREATION-RECEIPT.json"
        handoff_path = root / "HANDOFF.md"
        receipt_bytes = receipt_path.read_bytes()
        handoff_bytes = handoff_path.read_bytes()
        receipt = handoff._read_receipt(receipt_path)
        handoff._validate_checkpoint(handoff_path, receipt, SOURCE)
        stage = cux_prompt_hook._analyze_verified_receipt(SOURCE, receipt, handoff)
        self.assertEqual(receipt_path.read_bytes(), receipt_bytes)
        self.assertEqual(handoff_path.read_bytes(), handoff_bytes)
        return stage, receipt

    def release(self, **overrides):
        data = {
            "checkpoint_sha256": self.checkpoint_hash(),
            "successor_thread_id": SUCCESSOR,
            "project_id": PROJECT,
        }
        data.update(overrides)
        return self.call(drained_transition("release_ownership", **data))

    def accept(self, **overrides):
        receipt = json.loads((self.base / SOURCE / "CREATION-RECEIPT.json").read_text(encoding="utf-8"))
        release = receipt.get("ownership_release") or {}
        data = {
            "successor_thread_id": SUCCESSOR,
            "project_id": PROJECT,
            "release_id": release.get("release_id", "44444444-4444-4444-8444-444444444444"),
            "handoff_sha256": receipt.get("handoff_sha256", "a" * 64),
        }
        data.update(overrides)
        return self.call(transition("accept_ownership", **data))

    def bootstrap_request(self, **overrides):
        receipt = json.loads((self.base / SOURCE / "CREATION-RECEIPT.json").read_text(encoding="utf-8"))
        data = {
            "successor_thread_id": SUCCESSOR,
            "project_id": PROJECT,
            "operation_id": receipt["operation_id"],
            "handoff_sha256": receipt["handoff_sha256"],
        }
        data.update(overrides)
        return transition("bootstrap_status", **data)

    def begin_unknown(self):
        self.call(prepare_request())
        pending = self.call(drained_transition("mark_pending_creation"))
        operation_id = pending["receipt"]["operation_id"]
        unknown = self.call(transition("mark_creation_unknown", operation_id=operation_id))
        return {"operation_id": operation_id, "unknown": unknown}

    def expire_unknown(self):
        receipt_path = self.base / SOURCE / "CREATION-RECEIPT.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        receipt["creation_attempts"][-1]["unknown_at_epoch_ms"] = time.time_ns() // 1_000_000 - 20_000
        receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
        return receipt

    def start_retry(self):
        begun = self.begin_unknown()
        self.expire_unknown()
        evidence = local_evidence()
        with patch.object(handoff, "_scan_local_creation_evidence", return_value=evidence):
            proof = self.call(transition("reconcile_creation", native_list=native_list([])))
            self.call(transition(
                "record_no_creation", no_successor_confirmed=True,
                reconciliation_ref=proof["reconciliation_ref"],
            ))
            retry = self.call(drained_transition("mark_pending_creation"))
        return begun["operation_id"], retry

    def start_retry_with_identity(self, identity):
        self.call(prepare_request(exact_checkout="C:\\work\\repo @ abc123"))
        pending = self.call(drained_transition(
            "mark_pending_creation", native_identity=dict(identity),
        ))
        first_operation_id = pending["receipt"]["operation_id"]
        self.call(transition("mark_creation_unknown", operation_id=first_operation_id))
        self.expire_unknown()
        with patch.object(handoff, "_scan_local_creation_evidence", return_value=local_evidence()):
            proof = self.call(transition("reconcile_creation", native_list=native_list([])))
            self.call(transition(
                "record_no_creation", no_successor_confirmed=True,
                reconciliation_ref=proof["reconciliation_ref"],
            ))
            retry = self.call(drained_transition(
                "mark_pending_creation", native_identity=dict(identity),
            ))
        return first_operation_id, retry

    def archived_attempt1_fixture(self, *, migrated=False):
        source_cwd = "D:\\work\\source" if migrated else "C:\\work\\source"
        proof_cwd = "F:\\work\\source" if migrated else source_cwd
        identity = {"host_id": "local", "project_id": PROJECT, "cwd": source_cwd}
        first_operation_id, retry = self.start_retry_with_identity(identity)
        second_operation_id = retry["receipt"]["operation_id"]
        self.call(transition("mark_creation_unknown", operation_id=second_operation_id))
        receipt = self.expire_unknown()
        first_started = receipt["first_create_started_at_epoch_ms"]
        second_started = receipt["creation_attempts"][-1]["started_at_epoch_ms"]

        migration = None
        if migrated:
            migration = {
                "source_cwd": source_cwd,
                "successor_cwd": proof_cwd,
                "host_id": "local",
                "project_id": PROJECT,
                "operation_id": second_operation_id,
                "successor_thread_id": SUCCESSOR,
                "project_list_tool_ref": "native:list_projects:registered-root-readback",
            }

        def scan(**kwargs):
            if kwargs["identity"]["cwd"] != proof_cwd:
                return local_evidence()
            result = local_evidence([(SUCCESSOR, second_operation_id)])
            result["superseded_candidates"] = [{
                "thread_id": OTHER,
                "operation_id": first_operation_id,
            }] if first_operation_id in kwargs.get("superseded_operation_ids", []) else []
            result["exact_identity_cwd_thread_ids"] = [OTHER, SUCCESSOR]
            return result

        native = native_list([
            native_thread(OTHER, first_started, title=None, archived=True, project_id=None),
            native_thread(SUCCESSOR, second_started),
        ], tool_ref="native:list_threads:archived-readback")
        readback = archived_project_proof(OTHER, cwd=proof_cwd, ref="reconcile")
        return {
            "first_operation_id": first_operation_id,
            "second_operation_id": second_operation_id,
            "native": native,
            "archive_proof": readback,
            "local_scan": scan,
            "migration": migration,
            "identity": identity,
        }

    def start_migrated_retry(self):
        self.call(prepare_request())
        pending = self.call(drained_transition(
            "mark_pending_creation", native_identity=dict(MIGRATION_SOURCE_IDENTITY),
        ))
        old_operation_id = pending["receipt"]["operation_id"]
        self.call(transition("mark_creation_unknown", operation_id=old_operation_id))
        self.expire_unknown()
        with patch.object(handoff, "_scan_local_creation_evidence", return_value=local_evidence()):
            proof = self.call(transition("reconcile_creation", native_list=native_list([])))
            self.call(transition(
                "record_no_creation", no_successor_confirmed=True,
                reconciliation_ref=proof["reconciliation_ref"],
            ))
            retry = self.call(drained_transition(
                "mark_pending_creation", native_identity=dict(MIGRATION_SOURCE_IDENTITY),
            ))
        return old_operation_id, retry

    def create_successor(self):
        self.call(prepare_request())
        self.call(drained_transition("mark_pending_creation"))
        return self.call(transition(
            "record_created", successor_thread_id=SUCCESSOR,
            successor_id_kind="thread_id", project_id=PROJECT,
            tool_ref="confirmed-successor-readback",
        ))

    def test_prompt_hook_diagnoses_prepared_rotation_pending_with_open_work(self):
        self.call(prepare_request(
            drain_status="rotation_pending",
            open_started_work=["Accepted review is still running."],
        ))

        stage, receipt = self.prompt_stage()

        self.assertEqual(receipt["state"], "prepared")
        self.assertEqual(receipt["creation_attempt"], 0)
        self.assertEqual(stage["stage"], "prepared_no_create")
        self.assertEqual(stage["stage_reason"], "creation_attempt_zero")
        self.assertEqual(stage["drain_status"], "rotation_pending")
        self.assertEqual(stage["drain_reason_code"], "started_work_present_or_unknown")
        self.assertEqual(stage["next_step"], "reinventory_then_refresh_checkpoint")
        self.assertEqual(stage["open_started_work_count"], 1)

    def test_prompt_hook_tracks_real_receipt_from_mac_pending_to_acceptance(self):
        self.call(prepare_request(
            drain_status="rotation_pending",
            active_dev_assignments=[],
            open_started_work=[],
        ))
        stage, receipt = self.prompt_stage()
        self.assertEqual(receipt["state"], "prepared")
        self.assertEqual(receipt["creation_attempt"], 0)
        self.assertEqual(stage["stage"], "prepared_no_create")
        self.assertEqual(stage["drain_status"], "rotation_pending")
        self.assertEqual(stage["drain_reason_code"], "pending_reason_not_recorded")
        self.assertTrue(stage["admission_closed"])
        self.assertTrue(stage["work_inventory_complete"])
        self.assertEqual(stage["active_dev_assignments_count"], 0)
        self.assertEqual(stage["open_started_work_count"], 0)
        with self.assertRaisesRegex(handoff.HandoffError, "drain_status must be complete"):
            self.call(drained_transition(
                "mark_pending_creation", **receipt["drain_snapshot"],
            ))
        stage, receipt = self.prompt_stage()
        self.assertEqual(receipt["creation_attempt"], 0)
        self.assertEqual(stage["stage"], "prepared_no_create")

        refreshed = self.call(prepare_request(
            action="refresh_checkpoint",
            drain_status="complete",
            drain_evidence_ref="fresh-empty-inventory-readback",
        ))
        self.assertEqual(refreshed["receipt"]["state"], "prepared")
        stage, receipt = self.prompt_stage()
        self.assertEqual(stage["stage"], "prepared_no_create")
        self.assertEqual(stage["drain_status"], "complete")
        self.assertEqual(stage["next_step"], "reconfirm_drain_then_mark_pending_creation")

        pending = self.call(drained_transition(
            "mark_pending_creation", **refreshed["receipt"]["drain_snapshot"],
        ))
        stage, receipt = self.prompt_stage()
        self.assertEqual(pending["status"], "pending_creation")
        self.assertEqual(stage["stage"], "creation_pending")
        self.assertEqual(stage["stage_attempt"], 1)

        unknown = self.call(transition(
            "mark_creation_unknown", operation_id=receipt["operation_id"],
        ))
        stage, receipt = self.prompt_stage()
        self.assertEqual(unknown["status"], "creation_unknown")
        self.assertEqual(stage["stage"], "creation_unknown")
        self.assertEqual(stage["stage_reason"], "reconcile_same_attempt")

        created = self.call(transition(
            "record_created", successor_thread_id=SUCCESSOR,
            successor_id_kind="thread_id", project_id=PROJECT,
            tool_ref="native:list_threads:confirmed-readback",
        ))
        stage, receipt = self.prompt_stage()
        self.assertEqual(created["status"], "created")
        self.assertEqual(stage["stage"], "created_wait_release")

        release = self.release(**receipt["drain_snapshot"])
        stage, receipt = self.prompt_stage()
        self.assertTrue(release["ownership_released"])
        self.assertEqual(stage["stage"], "ownership_released")

        accepted = self.accept()
        stage, receipt = self.prompt_stage()
        self.assertTrue(accepted["ownership_accepted"])
        self.assertEqual(stage["stage"], "successor_accepted")
        self.assertEqual(receipt["creation_attempt"], 1)
        self.assertEqual(len(receipt["creation_attempts"]), 1)

    def test_version_increment_is_single_trailing_suffix(self):
        self.assertEqual(handoff.next_successor_title("CUX session v1.1"), "CUX session v1.2")
        self.assertEqual(handoff.next_successor_title("CUX session"), "CUX session v1.1")
        self.assertEqual(handoff.next_successor_title("CUX v1.2 notes"), "CUX v1.2 notes v1.1")

    def test_stale_version_constraints_filter_numerically_and_keep_unrelated_text(self):
        self.assertEqual(
            handoff._filter_stale_version_constraints(
                [
                    "Сохранить права v1.9",
                    "Сохранить права v1.10",
                    "Права v1.11 сохранить.",
                    "Keep the v1.9 rollout note for context.",
                    "Keep this unversioned constraint.",
                ],
                "CUX session v1.10",
            ),
            [
                "Сохранить права v1.10",
                "Права v1.11 сохранить.",
                "Keep the v1.9 rollout note for context.",
                "Keep this unversioned constraint.",
            ],
        )
        self.assertEqual(
            handoff._filter_stale_version_constraints(["Сохранить права v1.1"], "CUX session"),
            ["Сохранить права v1.1"],
        )
        self.assertEqual(
            handoff._filter_stale_version_constraints(["Сохранить права v1.1"], "CUX session v1.2"),
            [],
        )

    def test_all_stale_version_constraints_render_and_refresh_as_empty(self):
        stale = ["Сохранить права v1.1"]
        self.call(prepare_request(source_title="CUX session v1.2", user_constraints=stale))
        handoff_path = self.base / SOURCE / "HANDOFF.md"
        body = handoff_path.read_text(encoding="utf-8")
        self.assertIn("## User constraints\n- (none supplied)", body)
        self.assertNotIn(stale[0], body)

        self.call(prepare_request(
            action="refresh_checkpoint",
            source_title="CUX session v1.2",
            status="Refreshed with only stale version constraints.",
            user_constraints=stale,
        ))
        refreshed_body = handoff_path.read_text(encoding="utf-8")
        self.assertIn("## User constraints\n- (none supplied)", refreshed_body)
        self.assertNotIn(stale[0], refreshed_body)

    def test_request_path_accepts_cux_root_redirect_within_localappdata(self):
        local = self.base / "local"
        package_cache = local / "Packages" / "OpenAI.Codex" / "LocalCache" / "Local"
        redirected_cux = package_cache / "CUX"
        (redirected_cux / "tasks").mkdir(parents=True)
        lexical_cux = local / "CUX"
        local.mkdir(exist_ok=True)
        try:
            lexical_cux.symlink_to(redirected_cux, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlink creation unavailable: {exc}")
        lexical_request = lexical_cux / "tasks" / "request.json"
        self.assertEqual(
            handoff._validate_request_file(lexical_request, local_app_data=str(local)),
            lexical_request.resolve(),
        )

    def test_request_path_accepts_ordinary_local_cux_tasks_directory(self):
        local = self.base / "local"
        request_path = local / "CUX" / "tasks" / "request.json"
        request_path.parent.mkdir(parents=True)
        self.assertEqual(
            handoff._validate_request_file(request_path, local_app_data=str(local)),
            request_path.resolve(),
        )

    def test_request_path_rejects_cux_root_redirect_outside_localappdata(self):
        local = self.base / "local"
        outside_cux = self.base / "outside" / "CUX"
        (outside_cux / "tasks").mkdir(parents=True)
        local.mkdir()
        try:
            (local / "CUX").symlink_to(outside_cux, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlink creation unavailable: {exc}")
        with self.assertRaises(handoff.HandoffError):
            handoff._validate_request_file(local / "CUX" / "tasks" / "request.json", local_app_data=str(local))

    def test_request_path_accepts_only_exact_codex_private_tasks_root(self):
        local = self.base / "local"
        private_tasks = (
            local / "Packages" / artifacts._CODEX_PACKAGE_FAMILY_NAME
            / "LocalCache" / "Local" / "CUX" / "tasks"
        )
        request_path = private_tasks / "task-1" / "stage-1" / "request.json"
        request_path.parent.mkdir(parents=True)
        api = FakeWindowsApi(local, family=artifacts._CODEX_PACKAGE_FAMILY_NAME)
        with patch.object(handoff, "os", windows_os_proxy()), \
                patch.object(artifacts, "_is_windows", return_value=True), \
                patch.object(artifacts, "_get_windows_api", return_value=api), \
                patch.object(artifacts.os, "getpid", return_value=700):
            self.assertEqual(
                handoff._validate_request_file(request_path, local_app_data=str(local)),
                request_path.resolve(),
            )
            for rejected in (
                local / "CUXevil" / "tasks" / "request.json",
                local / "CUX" / "tasks-sibling" / "request.json",
                local / "CUX" / "Handoffs" / SOURCE / "request.json",
            ):
                with self.subTest(path=str(rejected)), self.assertRaises(handoff.HandoffError):
                    handoff._validate_request_file(rejected, local_app_data=str(local))
            with self.assertRaises(artifacts.ArtifactPathError):
                artifacts.validate_artifact_path(
                    local / "OtherPanel" / "Handoffs" / SOURCE / "request.json",
                    local_app_data=str(local),
                )
        self.assertEqual(api.closed, [700, 701] * 5)

    def test_private_root_resolver_rejects_unlisted_root_names(self):
        for root_kind in ("CUX/tasks", "handoffs", ("CUX", "tasks")):
            with self.subTest(root_kind=root_kind), self.assertRaises(artifacts.ArtifactPathError):
                artifacts._resolve_allowlisted_artifact_root(root_kind, local_app_data=str(self.base))

    def test_verified_codex_redirects_preserve_exact_relative_path(self):
        local = self.base / "local"
        nominal = local / "CUX" / "Handoffs"
        private = (local / "Packages" / artifacts._CODEX_PACKAGE_FAMILY_NAME
                   / "LocalCache" / "Local" / "CUX" / "Handoffs")
        real_resolve = artifacts._resolve_path
        for redirect_at in (nominal, nominal / SOURCE):
            api = FakeWindowsApi(local, family=artifacts._CODEX_PACKAGE_FAMILY_NAME)

            def resolve(path):
                path = Path(path)
                relative = artifacts._path_is_lexically_beneath(path, redirect_at)
                if relative is not None:
                    target = private if redirect_at == nominal else private / SOURCE
                    return target.joinpath(*relative.parts)
                return real_resolve(path)

            with self.subTest(redirect_at=str(redirect_at)), \
                    patch.dict(os.environ, {"LOCALAPPDATA": str(local)}), \
                    patch.object(handoff, "os", windows_os_proxy()), \
                    patch.object(artifacts, "_is_windows", return_value=True), \
                    patch.object(artifacts, "_get_windows_api", return_value=api), \
                    patch.object(artifacts.os, "getpid", return_value=700), \
                    patch.object(artifacts, "_resolve_path", side_effect=resolve):
                self.assertEqual(handoff._windows_handoff_root(SOURCE), private / SOURCE)
                self.assertEqual(handoff._safe_root(nominal / SOURCE), private / SOURCE)
                self.assertEqual(artifacts._validate_allowlisted_artifact_path(
                    nominal / SOURCE / "HANDOFF.md", root_kind="cux_handoffs",
                    local_app_data=str(local)), private / SOURCE / "HANDOFF.md")
            self.assertTrue(api.closed)
            self.assertEqual(api.closed, [700, 701] * (len(api.closed) // 2))

    def test_verified_codex_existing_nominal_data_is_not_relocated(self):
        local = self.base / "local"
        nominal = local / "CUX" / "Handoffs" / SOURCE
        nominal.mkdir(parents=True)
        (nominal / "HANDOFF.md").write_text("existing", encoding="utf-8")
        api = FakeWindowsApi(local, family=artifacts._CODEX_PACKAGE_FAMILY_NAME)
        with patch.dict(os.environ, {"LOCALAPPDATA": str(local)}), \
                patch.object(handoff, "os", windows_os_proxy()), \
                patch.object(artifacts, "_is_windows", return_value=True), \
                patch.object(artifacts, "_get_windows_api", return_value=api), \
                patch.object(artifacts.os, "getpid", return_value=700):
            self.assertEqual(handoff._windows_handoff_root(SOURCE), nominal)
            self.assertEqual(handoff._safe_root(nominal), nominal)
            private = (local / "Packages" / artifacts._CODEX_PACKAGE_FAMILY_NAME
                       / "LocalCache" / "Local" / "CUX" / "Handoffs" / SOURCE)
            self.assertEqual(handoff._safe_root(private), private)
        self.assertEqual((nominal / "HANDOFF.md").read_text(encoding="utf-8"), "existing")
        self.assertTrue(api.closed)
        self.assertEqual(api.closed, [700, 701] * (len(api.closed) // 2))

    def test_redirected_parent_keeps_existing_nominal_handoff(self):
        local = self.base / "local"
        nominal = local / "CUX" / "Handoffs"
        private = (local / "Packages" / artifacts._CODEX_PACKAGE_FAMILY_NAME
                   / "LocalCache" / "Local" / "CUX" / "Handoffs")
        receipt = nominal / SOURCE / "CREATION-RECEIPT.json"
        receipt.parent.mkdir(parents=True)
        receipt.write_text('{"state":"existing"}', encoding="utf-8")
        api = FakeWindowsApi(local, family=artifacts._CODEX_PACKAGE_FAMILY_NAME)
        real_resolve = artifacts._resolve_path

        def resolve(path):
            path = Path(path)
            return private if path == nominal else real_resolve(path)

        with patch.dict(os.environ, {"LOCALAPPDATA": str(local)}), \
                patch.object(handoff, "os", windows_os_proxy()), \
                patch.object(artifacts, "_is_windows", return_value=True), \
                patch.object(artifacts, "_get_windows_api", return_value=api), \
                patch.object(artifacts.os, "getpid", return_value=700), \
                patch.object(artifacts, "_resolve_path", side_effect=resolve):
            root = handoff._windows_handoff_root(SOURCE)
            self.assertEqual(root, nominal / SOURCE)
            self.assertEqual((root / receipt.name).read_text(encoding="utf-8"), '{"state":"existing"}')
        self.assertFalse((private / SOURCE).exists())
        self.assertEqual(receipt.read_text(encoding="utf-8"), '{"state":"existing"}')

    def test_tasks_root_redirect_accepts_exact_codex_private_path(self):
        local = self.base / "local"
        nominal = local / "CUX" / "tasks"
        private = (local / "Packages" / artifacts._CODEX_PACKAGE_FAMILY_NAME
                   / "LocalCache" / "Local" / "CUX" / "tasks")
        api = FakeWindowsApi(local, family=artifacts._CODEX_PACKAGE_FAMILY_NAME)
        real_resolve = artifacts._resolve_path

        def resolve(path):
            path = Path(path)
            relative = artifacts._path_is_lexically_beneath(path, nominal)
            return private.joinpath(*relative.parts) if relative is not None else real_resolve(path)

        with patch.object(artifacts, "_is_windows", return_value=True), \
                patch.object(artifacts, "_get_windows_api", return_value=api), \
                patch.object(artifacts.os, "getpid", return_value=700), \
                patch.object(artifacts, "_resolve_path", side_effect=resolve):
            self.assertEqual(artifacts._resolve_allowlisted_artifact_root(
                "cux_tasks", local_app_data=str(local)), private)
            self.assertEqual(handoff._validate_request_file(
                nominal / "task" / "request.json", local_app_data=str(local)),
                private / "task" / "request.json")
        self.assertEqual(api.closed, [700, 701] * 2)

    def test_private_root_rejects_other_redirects_and_tail_changes_before_io(self):
        local = self.base / "local"
        nominal = local / "CUX" / "Handoffs"
        private = (local / "Packages" / artifacts._CODEX_PACKAGE_FAMILY_NAME
                   / "LocalCache" / "Local" / "CUX" / "Handoffs")
        real_resolve = artifacts._resolve_path
        cases = ((nominal, local / "elsewhere" / "Handoffs"),
                 (nominal, local / "Packages" / "Other.App_family" / "LocalCache" / "Local"
                  / "CUX" / "Handoffs"),
                 (nominal / SOURCE, private / OTHER))
        for source, target in cases:
            api = FakeWindowsApi(local, family=artifacts._CODEX_PACKAGE_FAMILY_NAME)

            def resolve(path):
                path = Path(path)
                relative = artifacts._path_is_lexically_beneath(path, source)
                return target.joinpath(*relative.parts) if relative is not None else real_resolve(path)

            with self.subTest(target=str(target)), \
                    patch.dict(os.environ, {"LOCALAPPDATA": str(local)}), \
                    patch.object(handoff, "os", windows_os_proxy()), \
                    patch.object(artifacts, "_is_windows", return_value=True), \
                    patch.object(artifacts, "_get_windows_api", return_value=api), \
                    patch.object(artifacts.os, "getpid", return_value=700), \
                    patch.object(artifacts, "_resolve_path", side_effect=resolve), \
                    patch.object(Path, "mkdir", side_effect=AssertionError("write before guard")) as mkdir, \
                    patch.object(Path, "open", side_effect=AssertionError("open before guard")) as opened:
                with self.assertRaises(handoff.HandoffError):
                    handoff._windows_handoff_root(SOURCE)
                mkdir.assert_not_called()
                opened.assert_not_called()
            self.assertTrue(api.closed)
            self.assertEqual(api.closed, [700, 701] * (len(api.closed) // 2))

    def test_request_path_blocks_syncedfolder_and_file_read_before_open(self):
        local = self.base / "SyncedFolder" / "local"
        request_path = local / "CUX" / "tasks" / "request.json"
        with patch.object(artifacts, "_is_windows", return_value=False):
            with self.assertRaises(handoff.HandoffError):
                handoff._validate_request_file(request_path, local_app_data=str(local))

        ordinary_local = self.base / "ordinary-local"
        sibling_path = ordinary_local / "CUX" / "tasks-sibling" / "request.json"
        with patch.dict(os.environ, {"LOCALAPPDATA": str(ordinary_local)}), \
                patch.object(handoff, "os", windows_os_proxy()), \
                patch.object(artifacts, "_is_windows", return_value=False), \
                patch.object(Path, "open", side_effect=AssertionError("request read before path guard")):
            with self.assertRaises(handoff.HandoffError):
                handoff._read_request(argparse.Namespace(request_file=str(sibling_path), stdin=False))

    def test_durable_handoff_root_uses_only_verified_codex_private_equivalent(self):
        local = self.base / "local"
        expected = (
            local / "CUX" / "Handoffs" / SOURCE
        )
        api = FakeWindowsApi(local, family=artifacts._CODEX_PACKAGE_FAMILY_NAME)
        with patch.dict(os.environ, {"LOCALAPPDATA": str(local)}), \
                patch.object(handoff, "os", windows_os_proxy()), \
                patch.object(artifacts, "_is_windows", return_value=True), \
                patch.object(artifacts, "_get_windows_api", return_value=api), \
                patch.object(artifacts.os, "getpid", return_value=700):
            self.assertEqual(handoff._windows_handoff_root(SOURCE), expected)
        self.assertEqual(api.closed, [700, 701])

        ordinary_api = FakeWindowsApi(local)
        with patch.dict(os.environ, {"LOCALAPPDATA": str(local)}), \
                patch.object(handoff, "os", windows_os_proxy()), \
                patch.object(artifacts, "_is_windows", return_value=True), \
                patch.object(artifacts, "_get_windows_api", return_value=ordinary_api), \
                patch.object(artifacts.os, "getpid", return_value=700):
            self.assertEqual(
                handoff._windows_handoff_root(SOURCE),
                local / "CUX" / "Handoffs" / SOURCE,
            )

    def test_durable_handoff_root_blocks_foreign_package_and_reparse_before_write(self):
        local = self.base / "local"
        private_root = (
            local / "Packages" / artifacts._CODEX_PACKAGE_FAMILY_NAME / "LocalCache" / "Local"
            / "CUX" / "Handoffs"
        )
        cases = (
            FakeWindowsApi(local, family="Foreign.App_1234567890abc"),
            FakeWindowsApi(
                local,
                family=artifacts._CODEX_PACKAGE_FAMILY_NAME,
                reparse_paths=(local / "CUX" / "Handoffs" / SOURCE,),
            ),
        )
        for api in cases:
            with self.subTest(family=api.family, reparse=bool(api.reparse_paths)), \
                    patch.dict(os.environ, {"LOCALAPPDATA": str(local), "CODEX_THREAD_ID": SOURCE}), \
                    patch.object(handoff, "os", windows_os_proxy()), \
                    patch.object(artifacts, "_is_windows", return_value=True), \
                    patch.object(artifacts, "_get_windows_api", return_value=api), \
                    patch.object(artifacts.os, "getpid", return_value=700), \
                    patch.object(Path, "mkdir", side_effect=AssertionError("handoff write before root guard")) as mkdir:
                with self.assertRaises(handoff.HandoffError):
                    handoff.handle(prepare_request(), root_override=None)
                mkdir.assert_not_called()
                self.assertFalse((private_root / SOURCE).exists())
            self.assertTrue(api.closed)
            self.assertEqual(api.closed, [700, 701] * (len(api.closed) // 2))

    def test_safe_root_rejects_non_uuid_or_nested_handoff_roots(self):
        local = self.base / "local"
        handoffs = (
            local / "Packages" / artifacts._CODEX_PACKAGE_FAMILY_NAME / "LocalCache" / "Local"
            / "CUX" / "Handoffs"
        )
        api = FakeWindowsApi(local, family=artifacts._CODEX_PACKAGE_FAMILY_NAME)
        with patch.dict(os.environ, {"LOCALAPPDATA": str(local)}), \
                patch.object(handoff, "os", windows_os_proxy()), \
                patch.object(artifacts, "_is_windows", return_value=True), \
                patch.object(artifacts, "_get_windows_api", return_value=api), \
                patch.object(artifacts.os, "getpid", return_value=700):
            for rejected in (handoffs / "not-a-uuid", handoffs / "nested" / SOURCE):
                with self.subTest(path=str(rejected)), self.assertRaises(handoff.HandoffError):
                    handoff._safe_root(rejected)

    def test_prepare_is_idempotent_for_identical_bytes_and_rejects_mismatch(self):
        first = self.call(prepare_request())
        second = self.call(prepare_request())
        self.assertFalse(first["idempotent"])
        self.assertTrue(second["idempotent"])
        body = (self.base / SOURCE / "HANDOFF.md").read_bytes()
        self.assertLessEqual(len(body.decode("utf-8")), handoff.MAX_HANDOFF_CHARS)
        self.assertEqual(hashlib.sha256(body).hexdigest(), first["handoff_sha256"])
        with self.assertRaisesRegex(handoff.HandoffError, "different bytes"):
            self.call(prepare_request(goal="A changed goal must not reset the checkpoint."))

    def test_prepare_reuse_rejects_checkpoint_byte_tampering(self):
        self.call(prepare_request())
        checkpoint = self.base / SOURCE / "HANDOFF.md"
        checkpoint.write_bytes(checkpoint.read_bytes() + b"\nchanged\n")
        with self.assertRaisesRegex(handoff.HandoffError, "hash does not match"):
            self.call(prepare_request())

    def test_transition_tampering_blocks_created_and_archive_receipts(self):
        self.call(prepare_request())
        self.call(transition(
            "mark_pending_creation", **{key: prepare_request()[key] for key in (
                "clean_checkpoint", "cleanup_confirmed", "active_subagents", "pending_operations",
                "admission_closed", "main_current_context_reviewed", "work_inventory_complete",
                "drain_evidence_ref", "drain_status", "active_dev_assignments", "open_started_work",
                "completed_work", "unstarted_backlog",
            )},
        ))
        root = self.base / SOURCE
        checkpoint = root / "HANDOFF.md"
        receipt_path = root / "CREATION-RECEIPT.json"
        checkpoint.write_bytes(checkpoint.read_bytes() + b"tampered")
        receipt_before = receipt_path.read_bytes()
        for request in (
            transition("record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id", project_id=PROJECT, tool_ref="tool-result"),
            transition("record_archived", archived_thread_id=SOURCE, tool_ref="archive-result", release_id="44444444-4444-4444-8444-444444444444"),
            transition("status"),
        ):
            with self.assertRaisesRegex(handoff.HandoffError, "hash does not match"):
                self.call(request)
            self.assertEqual(receipt_path.read_bytes(), receipt_before)

    def test_transition_rejects_receipt_source_identity_mismatch(self):
        self.call(prepare_request())
        receipt_path = self.base / SOURCE / "CREATION-RECEIPT.json"
        receipt_before = receipt_path.read_bytes()
        receipt = json.loads(receipt_before.decode("utf-8"))
        receipt["source_thread_id"] = OTHER
        receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
        tampered_receipt = receipt_path.read_bytes()
        with self.assertRaisesRegex(handoff.HandoffError, "source identity"):
            self.call(transition("status"))
        self.assertEqual(receipt_path.read_bytes(), tampered_receipt)

    def test_pending_creation_requires_all_readiness_assertions(self):
        self.call(prepare_request())
        with self.assertRaisesRegex(handoff.HandoffError, "missing request fields"):
            self.call(transition(
                "mark_pending_creation", clean_checkpoint=True, cleanup_confirmed=True,
                active_subagents=0, pending_operations=[],
            ))
        incomplete = transition(
            "mark_pending_creation", clean_checkpoint=True, cleanup_confirmed=False,
            active_subagents=0, pending_operations=[], admission_closed=True,
            main_current_context_reviewed=True, work_inventory_complete=True,
            drain_evidence_ref="task-ledger-sha256-" + "b" * 64,
            drain_status="complete", active_dev_assignments=[], open_started_work=[],
            completed_work=[], unstarted_backlog=[],
        )
        with self.assertRaisesRegex(handoff.HandoffError, "cleanup_confirmed"):
            self.call(incomplete)
        with self.assertRaisesRegex(handoff.HandoffError, "clean_checkpoint"):
            self.call(transition(
                "mark_pending_creation", clean_checkpoint=1, cleanup_confirmed=True,
                active_subagents=0, pending_operations=[], admission_closed=True,
                main_current_context_reviewed=True, work_inventory_complete=True,
                drain_evidence_ref="task-ledger-sha256-" + "b" * 64,
                drain_status="complete", active_dev_assignments=[], open_started_work=[],
                completed_work=[], unstarted_backlog=[],
            ))
        with self.assertRaisesRegex(handoff.HandoffError, "main_current_context_reviewed must be true"):
            self.call(drained_transition("mark_pending_creation", main_current_context_reviewed=False))
        with self.assertRaisesRegex(handoff.HandoffError, "drain_evidence_ref"):
            self.call(drained_transition("mark_pending_creation", drain_evidence_ref=""))
        pending = drained_transition("mark_pending_creation")
        self.assertEqual(self.call(pending)["status"], "pending_creation")
        with self.assertRaisesRegex(handoff.HandoffError, "already pending"):
            self.call(pending)

    def test_rotation_pending_or_unknown_inventory_cannot_create_successor(self):
        self.call(prepare_request(
            drain_status="rotation_pending",
            open_started_work=["Accepted review is still running; finish it before succession."],
        ))
        with self.assertRaisesRegex(handoff.HandoffError, "drain_status must be complete"):
            self.call(drained_transition(
                "mark_pending_creation", drain_status="rotation_pending",
                open_started_work=["Accepted review is still running; finish it before succession."],
            ))
        self.call(prepare_request(
            source_thread_id=OTHER,
            work_inventory_complete=False,
            drain_status="rotation_pending",
            open_started_work=[],
        ))
        with self.assertRaisesRegex(handoff.HandoffError, "unknown is not zero"):
            self.call(drained_transition(
                "mark_pending_creation", work_inventory_complete=False,
                drain_status="rotation_pending", source_thread_id=OTHER,
            ))
        self.call(prepare_request(
            source_thread_id=THIRD,
            active_dev_assignments=["Already accepted DEV assignment remains open."],
        ))
        with self.assertRaisesRegex(handoff.HandoffError, "active_dev_assignments must be empty"):
            self.call(drained_transition(
                "mark_pending_creation", source_thread_id=THIRD,
                active_dev_assignments=["Already accepted DEV assignment remains open."],
            ))

    def test_fresh_checkpoint_refresh_preserves_completed_history_and_gates_creation(self):
        self.call(prepare_request(
            completed_work=["Initial completed review; evidence " + "a" * 64],
            unstarted_backlog=["Already authorized formatting follow-up."],
        ))
        with self.assertRaisesRegex(handoff.HandoffError, "inventory changed; refresh_checkpoint"):
            self.call(drained_transition(
                "mark_pending_creation",
                completed_work=["Initial completed review; evidence " + "a" * 64, "New clarification finished; readback ref 42"],
            ))
        refreshed = self.call(prepare_request(
            action="refresh_checkpoint",
            status="Latest user clarification completed and read back.",
            completed_work=["New clarification finished; readback ref 42"],
            drain_evidence_ref="latest-clarification-readback-42",
            unstarted_backlog=[],
            next_action="Successor continues the unstarted backlog after release.",
        ))
        self.assertTrue(refreshed["refreshed"])
        receipt = refreshed["receipt"]
        self.assertEqual(receipt["drain_snapshot"]["completed_work"], [
            "Initial completed review; evidence " + "a" * 64,
            "New clarification finished; readback ref 42",
        ])
        self.assertEqual(receipt["drain_snapshot"]["unstarted_backlog"], ["Already authorized formatting follow-up."])
        pending = self.call(drained_transition(
            "mark_pending_creation",
            **receipt["drain_snapshot"],
        ))
        self.assertEqual(pending["status"], "pending_creation")
        self.call(transition("record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id", project_id=PROJECT, tool_ref="ready-thread-readback"))
        release = self.release(**receipt["drain_snapshot"])
        self.assertTrue(release["ownership_released"])
        self.assertTrue(self.accept()["ownership_accepted"])
        handoff_text = (self.base / SOURCE / "HANDOFF.md").read_text(encoding="utf-8")
        self.assertIn("Initial completed review", handoff_text)
        self.assertIn("New clarification finished", handoff_text)
        self.assertIn("Already authorized formatting follow-up", handoff_text)
        self.assertIn("Latest user clarification completed and read back.", handoff_text)
        self.assertIn("## Started-work drain status\ncomplete", handoff_text)
        self.assertIn("## Open started work\n- (none supplied)", handoff_text)

    def test_refresh_rejects_project_binding_changes(self):
        cases = [
            (OTHER, {}, {"project_id": "project-beta"}),
            (THIRD, {}, {
                "project_connection": "connected",
                "canonical_direction": "main -> project",
                "project_readback_confirmed": True,
                "project_readback_ref": "new-project-readback",
            }),
            ("55555555-5555-4555-8555-555555555555", {"canonical_direction": "main -> alpha"}, {
                "canonical_direction": "main -> beta",
            }),
        ]
        for source_id, initial, changed in cases:
            with self.subTest(changed=changed):
                self.call(prepare_request(source_thread_id=source_id, **initial))
                before = json.loads((self.base / source_id / "CREATION-RECEIPT.json").read_text(encoding="utf-8"))
                refresh_values = {**initial, **changed}
                with self.assertRaisesRegex(handoff.HandoffError, "immutable .* binding"):
                    self.call(prepare_request(action="refresh_checkpoint", source_thread_id=source_id, **refresh_values))
                after = json.loads((self.base / source_id / "CREATION-RECEIPT.json").read_text(encoding="utf-8"))
                self.assertEqual(after["handoff_sha256"], before["handoff_sha256"])
                self.assertEqual(after["project_id"], before["project_id"])
                self.assertEqual(after["project_connection"], before["project_connection"])
                self.assertEqual(after["canonical_direction"], before["canonical_direction"])

    def test_rejected_direction_refresh_does_not_bypass_connected_successor_readback_gate(self):
        self.call(prepare_request(
            project_connection="connected",
            canonical_direction="main -> canonical project",
            project_readback_confirmed=True,
            project_readback_ref="source-project-readback",
        ))
        with self.assertRaisesRegex(handoff.HandoffError, "immutable canonical_direction binding"):
            self.call(prepare_request(
                action="refresh_checkpoint",
                project_connection="connected",
                canonical_direction="main -> substituted project",
                project_readback_confirmed=True,
                project_readback_ref="substituted-project-readback",
            ))
        self.call(drained_transition(
            "mark_pending_creation",
            successor_access_preflight=successor_access_preflight("main -> canonical project"),
        ))
        self.call(transition("record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id", project_id=PROJECT, tool_ref="created-readback"))
        with self.assertRaisesRegex(handoff.HandoffError, "successor project readback"):
            self.release()
        self.call(transition(
            "mark_project_connected", successor_thread_id=SUCCESSOR, project_id=PROJECT,
            canonical_direction="main -> canonical project", project_readback_confirmed=True,
            tool_ref="canonical-successor-project-readback",
        ))
        self.assertTrue(self.release()["ownership_released"])

    def test_refresh_preserves_unresolved_started_and_dev_work_until_evidenced_completion(self):
        started = "Accepted task A remains open."
        dev_assignment = "Accepted DEV check B remains open."
        previous_evidence = "initial-drain-ledger-1"
        self.call(prepare_request(
            active_dev_assignments=[dev_assignment],
            open_started_work=[started],
            completed_work=["Earlier completed review; evidence " + "a" * 64],
            drain_evidence_ref=previous_evidence,
        ))
        with self.assertRaisesRegex(handoff.HandoffError, "fresh drain_evidence_ref"):
            self.call(prepare_request(
                action="refresh_checkpoint",
                active_dev_assignments=[],
                open_started_work=[],
                completed_work=[started],
                drain_evidence_ref=previous_evidence,
            ))

        refreshed = self.call(prepare_request(
            action="refresh_checkpoint",
            active_dev_assignments=[],
            open_started_work=[],
            completed_work=["New completed item; evidence ref 17"],
            drain_evidence_ref="fresh-ledger-after-new-completion-2",
        ))
        snapshot = refreshed["receipt"]["drain_snapshot"]
        self.assertEqual(snapshot["open_started_work"], [started])
        self.assertEqual(snapshot["active_dev_assignments"], [dev_assignment])
        self.assertIn("Earlier completed review", "\n".join(snapshot["completed_work"]))
        with self.assertRaisesRegex(handoff.HandoffError, "open_started_work must be empty"):
            self.call(drained_transition("mark_pending_creation", **snapshot))

        completed = self.call(prepare_request(
            action="refresh_checkpoint",
            active_dev_assignments=[],
            open_started_work=[],
            completed_work=[started, dev_assignment],
            drain_evidence_ref="completion-readback-for-A-and-B",
        ))
        completed_snapshot = completed["receipt"]["drain_snapshot"]
        self.assertEqual(completed_snapshot["open_started_work"], [])
        self.assertEqual(completed_snapshot["active_dev_assignments"], [])
        self.assertIn(started, completed_snapshot["completed_work"])
        self.assertIn(dev_assignment, completed_snapshot["completed_work"])
        self.call(drained_transition("mark_pending_creation", **completed_snapshot))
        self.call(transition("record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id", project_id=PROJECT, tool_ref="ready-thread-readback"))
        self.assertTrue(self.release(**completed_snapshot)["ownership_released"])

    def test_refresh_transfers_matching_started_and_dev_work_through_release_and_acceptance(self):
        started = "Accepted task A is waiting for a provider response."
        dev_assignment = "Accepted DEV check B is waiting on another chat."
        waits = [
            {
                "item": started,
                "waiting_on": "provider",
                "evidence_ref": "provider-status-readback-1",
                "next_step": "Successor checks the provider response before continuing.",
            },
            {
                "item": dev_assignment,
                "waiting_on": "another chat",
                "evidence_ref": "dev-chat-status-readback-2",
                "next_step": "Successor resumes the DEV check after the other chat responds.",
            },
        ]
        self.call(prepare_request(
            active_dev_assignments=[dev_assignment],
            open_started_work=[started],
            drain_status="rotation_pending",
            drain_evidence_ref="initial-open-work-ledger-1",
        ))
        refreshed = self.call(prepare_request(
            action="refresh_checkpoint",
            active_dev_assignments=[],
            open_started_work=[],
            transferred_waits=waits,
            drain_status="complete",
            drain_evidence_ref="fresh-external-wait-ledger-2",
        ))
        snapshot = refreshed["receipt"]["drain_snapshot"]
        self.assertEqual(snapshot["active_dev_assignments"], [])
        self.assertEqual(snapshot["open_started_work"], [])
        self.assertEqual(snapshot["transferred_waits"], waits)

        without_waits = {key: value for key, value in snapshot.items() if key != "transferred_waits"}
        with self.assertRaisesRegex(handoff.HandoffError, "inventory changed; refresh_checkpoint first"):
            self.call(drained_transition("mark_pending_creation", **without_waits))
        pending = self.call(drained_transition("mark_pending_creation", **snapshot))
        self.assertEqual(pending["receipt"]["pre_creation_assertions"]["transferred_waits"], waits)
        self.call(transition("record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id", project_id=PROJECT, tool_ref="ready-thread-readback"))
        with self.assertRaisesRegex(handoff.HandoffError, "inventory changed; refresh_checkpoint first"):
            self.release(**without_waits)
        release = self.release(**snapshot)
        self.assertTrue(release["ownership_released"])
        self.assertEqual(release["receipt"]["ownership_release"]["drain_snapshot"]["transferred_waits"], waits)
        self.assertTrue(self.accept()["ownership_accepted"])
        handoff_text = (self.base / SOURCE / "HANDOFF.md").read_text(encoding="utf-8")
        self.assertIn("## Transferred external waits", handoff_text)
        self.assertIn("provider-status-readback-1", handoff_text)
        self.assertIn("Successor resumes the DEV check", handoff_text)

    def test_refresh_rejects_backlog_and_completed_as_transferred_waits(self):
        backlog = "Unstarted follow-up."
        completed = "Previously completed task."
        evidence = "existing-ledger-1"
        self.call(prepare_request(
            unstarted_backlog=[backlog], completed_work=[completed], drain_evidence_ref=evidence,
        ))
        receipt_path = self.base / SOURCE / "CREATION-RECEIPT.json"
        receipt_before = receipt_path.read_bytes()
        for item in (backlog, completed):
            with self.subTest(item=item):
                wait = {
                    "item": item, "waiting_on": "provider", "evidence_ref": "old-evidence",
                    "next_step": "Check the provider response.",
                }
                with self.assertRaisesRegex(handoff.HandoffError, "must exactly match prior open work"):
                    self.call(prepare_request(
                        action="refresh_checkpoint", unstarted_backlog=[], completed_work=[],
                        transferred_waits=[wait], drain_evidence_ref=evidence,
                    ))
                self.assertEqual(receipt_path.read_bytes(), receipt_before)

    def test_refresh_preserves_omitted_transfers_and_rejects_conflicts_or_stale_resolution(self):
        item = "Follow up with the provider after its queued response."
        wait = {
            "item": item,
            "waiting_on": "provider",
            "evidence_ref": "provider-queue-readback-1",
            "next_step": "Read the provider response and continue the authorized work.",
        }
        with self.assertRaisesRegex(handoff.HandoffError, "duplicate item"):
            self.call(prepare_request(transferred_waits=[wait, {**wait, "next_step": "Conflicting duplicate."}]))
        self.call(prepare_request(
            transferred_waits=[wait],
            drain_evidence_ref="initial-wait-ledger-1",
        ))
        omitted = self.call(prepare_request(
            action="refresh_checkpoint",
            drain_evidence_ref="unrelated-fresh-ledger-2",
        ))
        self.assertEqual(omitted["receipt"]["drain_snapshot"]["transferred_waits"], [wait])

        with self.assertRaisesRegex(handoff.HandoffError, "conflicting completed_work classification"):
            self.call(prepare_request(
                action="refresh_checkpoint",
                transferred_waits=[wait],
                completed_work=[item],
                drain_evidence_ref="conflicting-ledger-3",
            ))
        with self.assertRaisesRegex(handoff.HandoffError, "fresh drain_evidence_ref"):
            self.call(prepare_request(
                action="refresh_checkpoint",
                completed_work=[item],
                drain_evidence_ref="unrelated-fresh-ledger-2",
            ))

        resolved = self.call(prepare_request(
            action="refresh_checkpoint",
            completed_work=[item],
            drain_evidence_ref="provider-completion-readback-4",
        ))
        self.assertNotIn("transferred_waits", resolved["receipt"]["drain_snapshot"])
        self.assertIn(item, resolved["receipt"]["drain_snapshot"]["completed_work"])

    def test_transferred_wait_can_return_to_active_local_work_and_remains_blocked(self):
        item = "Continue the accepted server-side investigation."
        wait = {
            "item": item,
            "waiting_on": "server",
            "evidence_ref": "server-readback-1",
            "next_step": "Resume the investigation when the server response arrives.",
        }
        self.call(prepare_request(
            transferred_waits=[wait],
            drain_evidence_ref="initial-wait-ledger-1",
        ))
        refreshed = self.call(prepare_request(
            action="refresh_checkpoint",
            active_dev_assignments=[item],
            drain_evidence_ref="fresh-return-to-active-ledger-2",
        ))
        snapshot = refreshed["receipt"]["drain_snapshot"]
        self.assertEqual(snapshot["active_dev_assignments"], [item])
        self.assertNotIn("transferred_waits", snapshot)
        with self.assertRaisesRegex(handoff.HandoffError, "active_dev_assignments must be empty"):
            self.call(drained_transition("mark_pending_creation", **snapshot))

    def test_successor_accepts_after_release_without_archive_or_navigation_receipts(self):
        self.call(prepare_request())
        self.call(drained_transition("mark_pending_creation"))
        self.call(transition("record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id", project_id=PROJECT, tool_ref="ready-thread-readback"))
        release = self.release()
        self.assertTrue(self.accept()["ownership_accepted"])
        status = self.call(transition("status"))
        self.assertEqual(status["status"], "created")
        self.assertTrue(status["ownership_released"])
        self.assertTrue(status["successor_accepted"])
        with self.assertRaisesRegex(handoff.HandoffError, "release authority"):
            self.accept(release_id="55555555-5555-4555-8555-555555555555")
        with self.assertRaisesRegex(handoff.HandoffError, "project does not match"):
            self.accept(project_id="other-project")
        with self.assertRaisesRegex(handoff.HandoffError, "handoff hash does not match"):
            self.accept(handoff_sha256="f" * 64)

    def test_acceptance_requires_current_runtime_thread_identity(self):
        self.call(prepare_request())
        self.call(drained_transition("mark_pending_creation"))
        self.call(transition("record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id", project_id=PROJECT, tool_ref="ready-thread-readback"))
        self.release()
        receipt = json.loads((self.base / SOURCE / "CREATION-RECEIPT.json").read_text(encoding="utf-8"))
        release_id = receipt["ownership_release"]["release_id"]
        request = transition(
            "accept_ownership", successor_thread_id=SUCCESSOR, project_id=PROJECT,
            release_id=release_id, handoff_sha256=receipt["handoff_sha256"],
        )
        with patch.dict(os.environ, {"CODEX_THREAD_ID": SOURCE}):
            with self.assertRaisesRegex(handoff.HandoffError, "actual runtime thread ID"):
                handoff.handle(request, root_override=self.base)
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(handoff.HandoffError, "CODEX_THREAD_ID is unavailable"):
                handoff.handle(request, root_override=self.base)
        with patch.dict(os.environ, {"CODEX_THREAD_ID": SUCCESSOR}):
            self.assertTrue(handoff.handle(request, root_override=self.base)["ownership_accepted"])

    def test_source_release_requires_actual_source_runtime_identity(self):
        self.call(prepare_request())
        self.call(drained_transition("mark_pending_creation"))
        self.call(transition("record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id", project_id=PROJECT, tool_ref="ready-thread-readback"))
        request = drained_transition(
            "release_ownership", checkpoint_sha256=self.checkpoint_hash(),
            successor_thread_id=SUCCESSOR, project_id=PROJECT,
        )
        with patch.dict(os.environ, {"CODEX_THREAD_ID": SUCCESSOR}):
            with self.assertRaisesRegex(handoff.HandoffError, "only the actual source thread"):
                handoff.handle(request, root_override=self.base)
        self.assertTrue(self.release()["ownership_released"])

    def test_legacy_receipt_is_readable_but_cannot_claim_drained_or_released(self):
        self.call(prepare_request())
        receipt_path = self.base / SOURCE / "CREATION-RECEIPT.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        receipt.update(schema_version=1, state="created", successor_thread_id=SUCCESSOR)
        receipt.pop("drain_snapshot", None)
        receipt.pop("ownership_release", None)
        receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
        status = self.call(transition("status"))
        self.assertEqual(status["status"], "created")
        self.assertFalse(status["archive_ready"])
        self.assertFalse(status["ownership_released"])
        with self.assertRaisesRegex(handoff.HandoffError, "legacy receipt is read-only"):
            self.release()
        with self.assertRaisesRegex(handoff.HandoffError, "legacy receipt is read-only"):
            self.call(transition(
                "record_archived", archived_thread_id=SOURCE, tool_ref="archive-readback",
                release_id="44444444-4444-4444-8444-444444444444",
            ))

    def test_unknown_creation_blocks_second_create_until_actual_readback(self):
        begun = self.begin_unknown()
        old_operation_id = begun["operation_id"]
        with self.assertRaisesRegex(handoff.HandoffError, "reconcile"):
            self.call(drained_transition("mark_pending_creation"))
        with self.assertRaisesRegex(handoff.HandoffError, "two-source absence proof"):
            self.call(transition(
                "record_no_creation", no_successor_confirmed=True,
                reconciliation_ref="44444444-4444-4444-8444-444444444444",
            ))
        self.expire_unknown()
        with patch.object(handoff, "_scan_local_creation_evidence", return_value=local_evidence()):
            proof = self.call(transition(
                "reconcile_creation", native_list=native_list([]),
            ))
            self.assertEqual(proof["status"], "record_no_creation_ready")
            reconciled = self.call(transition(
                "record_no_creation", no_successor_confirmed=True,
                reconciliation_ref=proof["reconciliation_ref"],
            ))
            retry = self.call(drained_transition("mark_pending_creation"))
        self.assertEqual(reconciled["status"], "retry_ready")
        self.assertEqual(reconciled["receipt"]["superseded_operation_ids"], [old_operation_id])
        self.assertEqual(retry["status"], "pending_creation")
        self.assertEqual(retry["receipt"]["creation_attempt"], 2)
        self.assertNotEqual(retry["receipt"]["operation_id"], old_operation_id)
        result = self.call(transition(
            "record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id",
            project_id=PROJECT, tool_ref="confirmed-readback-1",
            operation_id=retry["receipt"]["operation_id"],
        ))
        self.assertEqual(result["status"], "created")

    def test_creation_archive_navigation_require_distinct_matching_thread_ids(self):
        self.call(prepare_request())
        self.call(drained_transition("mark_pending_creation"))
        with self.assertRaisesRegex(handoff.HandoffError, "distinct"):
            self.call(transition("record_created", successor_thread_id=SOURCE, successor_id_kind="thread_id", project_id=PROJECT, tool_ref="tool-result-1"))
        with self.assertRaisesRegex(handoff.HandoffError, "client thread IDs"):
            self.call(transition("record_created", successor_thread_id=SUCCESSOR, successor_id_kind="client_thread_id", project_id=PROJECT, tool_ref="tool-result-1"))
        with self.assertRaisesRegex(handoff.HandoffError, "does not match"):
            self.call(transition("record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id", project_id="other-project", tool_ref="tool-result-1"))
        created = self.call(transition("record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id", project_id=PROJECT, tool_ref="tool-result-1"))
        self.assertFalse(created["archive_ready"])
        self.assertFalse(self.call(transition("record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id", project_id=PROJECT, tool_ref="tool-result-1"))["archive_ready"])
        with self.assertRaisesRegex(handoff.HandoffError, "before durable source release"):
            self.accept()
        with self.assertRaisesRegex(handoff.HandoffError, "ownership-release authority"):
            self.call(transition("record_archived", archived_thread_id=SOURCE, tool_ref="archive-result", release_id="44444444-4444-4444-8444-444444444444"))
        release = self.release()
        self.assertTrue(release["ownership_released"])
        self.assertTrue(release["archive_ready"])
        accepted = self.accept()
        self.assertTrue(accepted["ownership_accepted"])
        self.assertTrue(self.call(transition("status"))["successor_accepted"])
        with self.assertRaisesRegex(handoff.HandoffError, "source thread UUID"):
            self.call(transition("record_archived", archived_thread_id=OTHER, tool_ref="archive-result", release_id=release["release_id"]))
        self.call(transition("record_archived", archived_thread_id=SOURCE, tool_ref="archive-result", release_id=release["release_id"]))
        with self.assertRaisesRegex(handoff.HandoffError, "recorded successor"):
            self.call(transition("record_navigated", navigated_thread_id=OTHER, tool_ref="navigation-result"))
        result = self.call(transition("record_navigated", navigated_thread_id=SUCCESSOR, tool_ref="navigation-result"))
        self.assertEqual(result["status"], "navigated")

    def test_bootstrap_status_waits_for_release_and_archive_recording_stays_blocked(self):
        self.create_successor()
        receipt_path = self.base / SOURCE / "CREATION-RECEIPT.json"
        receipt_before = receipt_path.read_bytes()

        result = self.call(self.bootstrap_request())

        self.assertEqual(set(result), {
            "status", "ownership_released", "successor_accepted", "release_id", "handoff_sha256",
        })
        self.assertEqual(result["status"], "created")
        self.assertFalse(result["ownership_released"])
        self.assertFalse(result["successor_accepted"])
        self.assertIsNone(result["release_id"])
        self.assertEqual(result["handoff_sha256"], self.checkpoint_hash())
        self.assertNotIn("receipt", result)
        self.assertNotIn("HANDOFF.md", repr(result))
        self.assertNotIn("Implement safe session succession.", repr(result))
        self.assertEqual(receipt_path.read_bytes(), receipt_before)

        with self.assertRaisesRegex(handoff.HandoffError, "before durable source release"):
            self.accept()
        with self.assertRaisesRegex(handoff.HandoffError, "ownership-release authority"):
            self.call(transition(
                "record_archived", archived_thread_id=SOURCE, tool_ref="archive-result",
                release_id="44444444-4444-4444-8444-444444444444",
            ))
        self.assertEqual(receipt_path.read_bytes(), receipt_before)

    def test_bootstrap_status_reads_existing_nested_release_and_accepts_while_created(self):
        self.create_successor()
        release = self.release()
        receipt_path = self.base / SOURCE / "CREATION-RECEIPT.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        self.assertEqual(receipt["state"], "created")
        self.assertNotIn("release_id", receipt)
        receipt_before = receipt_path.read_bytes()

        result = self.call(self.bootstrap_request())

        self.assertEqual(result["status"], "created")
        self.assertTrue(result["ownership_released"])
        self.assertFalse(result["successor_accepted"])
        self.assertEqual(result["release_id"], release["release_id"])
        self.assertEqual(receipt_path.read_bytes(), receipt_before)

        accepted = self.accept(release_id=result["release_id"])
        self.assertTrue(accepted["ownership_accepted"])
        self.assertEqual(accepted["receipt"]["state"], "created")
        accepted_status = self.call(self.bootstrap_request())
        self.assertTrue(accepted_status["ownership_released"])
        self.assertTrue(accepted_status["successor_accepted"])
        self.assertEqual(accepted_status["release_id"], release["release_id"])
        self.assertEqual(accepted_status["status"], "created")
        self.assertNotIn("receipt", accepted_status)

    def test_bootstrap_status_resolves_create_hash_after_created_checkpoint_refresh(self):
        self.create_successor()
        receipt_path = self.base / SOURCE / "CREATION-RECEIPT.json"
        initial_receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        create_hash = initial_receipt["handoff_sha256"]
        operation_id = initial_receipt["operation_id"]

        refreshed = self.call(prepare_request(
            action="refresh_checkpoint",
            status="Checkpoint refreshed before source release.",
        ))
        current_hash = refreshed["receipt"]["handoff_sha256"]
        self.assertNotEqual(current_hash, create_hash)
        self.assertEqual(refreshed["receipt"]["operation_id"], operation_id)
        self.assertIn(create_hash, refreshed["receipt"]["checkpoint_revisions"])
        release = self.release()
        receipt_after_release = receipt_path.read_bytes()

        with self.assertRaisesRegex(handoff.HandoffError, "operation_id does not match"):
            self.call(self.bootstrap_request(operation_id=OTHER, handoff_sha256=create_hash))
        with self.assertRaisesRegex(handoff.HandoffError, "create hash is not in the checkpoint revision history"):
            self.call(self.bootstrap_request(handoff_sha256="b" * 64))
        self.assertEqual(receipt_path.read_bytes(), receipt_after_release)

        bootstrap = self.call(self.bootstrap_request(handoff_sha256=create_hash))
        self.assertEqual(bootstrap["status"], "created")
        self.assertTrue(bootstrap["ownership_released"])
        self.assertEqual(bootstrap["release_id"], release["release_id"])
        self.assertEqual(bootstrap["handoff_sha256"], current_hash)
        accepted = self.accept(
            release_id=bootstrap["release_id"],
            handoff_sha256=bootstrap["handoff_sha256"],
        )
        self.assertTrue(accepted["ownership_accepted"])
        self.assertEqual(accepted["receipt"]["successor_acceptance"]["handoff_sha256"], current_hash)

    def test_bootstrap_status_allows_archived_and_navigated_receipts_without_release(self):
        self.create_successor()
        receipt_path = self.base / SOURCE / "CREATION-RECEIPT.json"
        receipt_before = json.loads(receipt_path.read_text(encoding="utf-8"))

        for state in ("archived", "navigated"):
            with self.subTest(state=state):
                receipt = dict(receipt_before)
                receipt["state"] = state
                receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
                result = self.call(self.bootstrap_request())
                self.assertEqual(result["status"], state)
                self.assertFalse(result["ownership_released"])
                self.assertFalse(result["successor_accepted"])
                self.assertIsNone(result["release_id"])
                self.assertNotIn("receipt", result)

        receipt_path.write_text(json.dumps(receipt_before), encoding="utf-8")

    def test_bootstrap_status_rejects_wrong_bindings_tampering_and_invalid_release(self):
        self.create_successor()
        receipt_path = self.base / SOURCE / "CREATION-RECEIPT.json"
        receipt_before = receipt_path.read_bytes()

        orphan = self.call(self.bootstrap_request(successor_thread_id=OTHER))
        self.assertEqual(orphan["status"], "orphan_duplicate")
        self.assertEqual(orphan["canonical_successor_thread_id"], SUCCESSOR)
        self.assertEqual(receipt_path.read_bytes(), receipt_before)

        for overrides in (
            {"project_id": "project-beta"},
            {"handoff_sha256": "b" * 64},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(handoff.HandoffError):
                self.call(self.bootstrap_request(**overrides))
            self.assertEqual(receipt_path.read_bytes(), receipt_before)

        for key, value, error in (
            ("source_thread_id", OTHER, "receipt source identity mismatch"),
            ("successor_thread_id", OTHER, "bootstrap successor UUID"),
            ("project_id", "project-beta", "bootstrap project"),
        ):
            with self.subTest(receipt_field=key):
                receipt = json.loads(receipt_before.decode("utf-8"))
                receipt[key] = value
                receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
                with self.assertRaisesRegex(handoff.HandoffError, error):
                    self.call(self.bootstrap_request())
                receipt_path.write_bytes(receipt_before)

        with patch.dict(os.environ, {"CODEX_THREAD_ID": OTHER}):
            with self.assertRaisesRegex(handoff.HandoffError, "actual runtime thread ID"):
                handoff.handle(self.bootstrap_request(), root_override=self.base)
        self.assertEqual(receipt_path.read_bytes(), receipt_before)

        handoff_path = self.base / SOURCE / "HANDOFF.md"
        handoff_path.write_bytes(handoff_path.read_bytes() + b"tampered")
        with self.assertRaisesRegex(handoff.HandoffError, "hash does not match receipt"):
            self.call(self.bootstrap_request())

        handoff_path.write_bytes(handoff_path.read_bytes()[:-len(b"tampered")])
        receipt = json.loads(receipt_before.decode("utf-8"))
        receipt["ownership_release"] = {"release_id": "44444444-4444-4444-8444-444444444444"}
        receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
        invalid_release_before = receipt_path.read_bytes()
        with self.assertRaisesRegex(handoff.HandoffError, "nested ownership release is invalid"):
            self.call(self.bootstrap_request())
        self.assertEqual(receipt_path.read_bytes(), invalid_release_before)

        receipt["ownership_release"] = None
        receipt["checkpoint_revisions"] = ["malformed-hash"]
        receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
        invalid_history_before = receipt_path.read_bytes()
        with self.assertRaisesRegex(handoff.HandoffError, "checkpoint revision history is invalid"):
            self.call(self.bootstrap_request())
        self.assertEqual(receipt_path.read_bytes(), invalid_history_before)

    def test_connected_creation_requires_bound_access_and_continuation_preflight(self):
        self.call(prepare_request(
            project_connection="connected",
            canonical_direction="main -> project",
            project_readback_confirmed=True,
            project_readback_ref="source-project-readback",
        ))
        receipt_path = self.base / SOURCE / "CREATION-RECEIPT.json"
        prepared_receipt = receipt_path.read_bytes()

        with self.assertRaisesRegex(handoff.HandoffError, "requires successor_access_preflight"):
            self.call(drained_transition("mark_pending_creation"))
        self.assertEqual(receipt_path.read_bytes(), prepared_receipt)

        malformed = successor_access_preflight()
        malformed.pop("continuation_evidence_ref")
        invalid_preflights = [
            malformed,
            successor_access_preflight(extra_field="not allowed"),
            successor_access_preflight(project_id="project-beta"),
            successor_access_preflight(canonical_direction="main -> substituted project"),
            successor_access_preflight(access_mode="unverified"),
            successor_access_preflight(access_evidence_ref="token=<REDACTED>"),
            successor_access_preflight(continuation_evidence_ref=" "),
        ]
        for preflight in invalid_preflights:
            with self.subTest(preflight=preflight):
                with self.assertRaises(handoff.HandoffError):
                    self.call(drained_transition(
                        "mark_pending_creation",
                        successor_access_preflight=preflight,
                    ))
                self.assertEqual(receipt_path.read_bytes(), prepared_receipt)

        valid = successor_access_preflight(
            access_mode="authorized_binder",
            access_evidence_ref="access-evidence:binder-route-readback-17",
        )
        pending = self.call(drained_transition(
            "mark_pending_creation",
            successor_access_preflight=valid,
        ))
        self.assertEqual(pending["status"], "pending_creation")
        self.assertEqual(pending["receipt"]["creation_attempt"], 1)
        self.assertEqual(pending["receipt"]["pre_creation_assertions"]["successor_access_preflight"], valid)

    def test_not_connected_creation_does_not_claim_or_accept_access_preflight(self):
        self.call(prepare_request())
        receipt_path = self.base / SOURCE / "CREATION-RECEIPT.json"
        prepared_receipt = receipt_path.read_bytes()
        with self.assertRaisesRegex(handoff.HandoffError, "not_connected project cannot claim"):
            self.call(drained_transition(
                "mark_pending_creation",
                successor_access_preflight=successor_access_preflight(),
            ))
        self.assertEqual(receipt_path.read_bytes(), prepared_receipt)

        pending = self.call(drained_transition("mark_pending_creation"))
        self.assertEqual(pending["status"], "pending_creation")
        self.assertNotIn("successor_access_preflight", pending["receipt"]["pre_creation_assertions"])

    def test_connected_project_requires_canonical_direction_and_actual_readback(self):
        with self.assertRaisesRegex(handoff.HandoffError, "referenced actual readback"):
            self.call(prepare_request(project_connection="connected", canonical_direction="canonical", project_readback_confirmed=True))
        result = self.call(prepare_request(project_connection="connected", canonical_direction="main -> project", project_readback_confirmed=True, project_readback_ref="project-readback-1"))
        self.assertEqual(result["receipt"]["project_connection"], "connected")
        self.assertFalse(result["receipt"]["succession_readback_confirmed"])
        self.call(drained_transition(
            "mark_pending_creation",
            successor_access_preflight=successor_access_preflight(),
        ))
        created = self.call(transition("record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id", project_id=PROJECT, tool_ref="created-readback"))
        self.assertFalse(created["archive_ready"])
        with self.assertRaisesRegex(handoff.HandoffError, "successor project readback"):
            self.release()
        with self.assertRaisesRegex(handoff.HandoffError, "does not match the created thread"):
            self.call(transition(
                "mark_project_connected", successor_thread_id=OTHER, project_id=PROJECT,
                canonical_direction="main -> project", project_readback_confirmed=True,
                tool_ref="wrong-successor-readback",
            ))
        confirmed = self.call(transition(
            "mark_project_connected", successor_thread_id=SUCCESSOR, project_id=PROJECT,
            canonical_direction="main -> project", project_readback_confirmed=True,
            tool_ref="successor-project-readback",
        ))
        self.assertEqual(confirmed["receipt"]["project_connection"], "connected")
        self.assertEqual(confirmed["receipt"]["project_readback_ref"], "project-readback-1")
        self.assertEqual(confirmed["receipt"]["succession_readback_ref"], "successor-project-readback")
        self.assertFalse(confirmed["archive_ready"])
        release = self.release()
        self.assertTrue(release["ownership_released"])
        self.assertEqual(self.call(transition("record_archived", archived_thread_id=SOURCE, tool_ref="archive-result", release_id=release["release_id"]))["status"], "archived")
        with self.assertRaisesRegex(handoff.HandoffError, "cannot claim"):
            self.call(prepare_request(project_connection="not_connected", canonical_direction="", project_readback_confirmed=True))

    def test_mark_connected_requires_readback_and_preserves_direction(self):
        self.call(prepare_request(
            project_connection="connected",
            canonical_direction="main -> project",
            project_readback_confirmed=True,
            project_readback_ref="source-project-readback",
        ))
        self.call(drained_transition(
            "mark_pending_creation",
            successor_access_preflight=successor_access_preflight(),
        ))
        self.call(transition("record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id", project_id=PROJECT, tool_ref="created-readback"))
        with self.assertRaisesRegex(handoff.HandoffError, "confirmed actual readback"):
            self.call(transition(
                "mark_project_connected", successor_thread_id=SUCCESSOR, project_id=PROJECT, canonical_direction="main -> project",
                project_readback_confirmed=False, tool_ref="connection-readback",
            ))
        with self.assertRaisesRegex(handoff.HandoffError, "preserve"):
            self.call(transition(
                "mark_project_connected", successor_thread_id=SUCCESSOR, project_id=PROJECT, canonical_direction="project -> main",
                project_readback_confirmed=True, tool_ref="connection-readback",
            ))
        result = self.call(transition(
            "mark_project_connected", successor_thread_id=SUCCESSOR, project_id=PROJECT, canonical_direction="main -> project",
            project_readback_confirmed=True, tool_ref="connection-readback",
        ))
        self.assertEqual(result["receipt"]["project_connection"], "connected")
        self.assertEqual(result["receipt"]["project_id"], PROJECT)
        self.assertEqual(result["receipt"]["canonical_direction"], "main -> project")
        self.assertEqual(result["receipt"]["project_readback_ref"], "source-project-readback")
        self.assertEqual(result["receipt"]["succession_readback_ref"], "connection-readback")
        before_repeat = (self.base / SOURCE / "CREATION-RECEIPT.json").read_bytes()
        repeated = self.call(transition(
            "mark_project_connected", successor_thread_id=SUCCESSOR, project_id=PROJECT, canonical_direction="main -> project",
            project_readback_confirmed=True, tool_ref="duplicate-readback",
        ))
        self.assertTrue(repeated["idempotent"])
        self.assertEqual((self.base / SOURCE / "CREATION-RECEIPT.json").read_bytes(), before_repeat)

    def test_not_connected_project_cannot_be_promoted_by_succession_readback(self):
        self.call(prepare_request())
        self.call(drained_transition("mark_pending_creation"))
        self.call(transition("record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id", project_id=PROJECT, tool_ref="created-readback"))
        receipt_path = self.base / SOURCE / "CREATION-RECEIPT.json"
        before = receipt_path.read_bytes()
        with self.assertRaisesRegex(handoff.HandoffError, "explicit project opt-in"):
            self.call(transition(
                "mark_project_connected", successor_thread_id=SUCCESSOR, project_id=PROJECT,
                canonical_direction="main -> project", project_readback_confirmed=True,
                tool_ref="must-not-promote-project",
            ))
        self.assertEqual(receipt_path.read_bytes(), before)
        unchanged = json.loads(receipt_path.read_text(encoding="utf-8"))
        self.assertEqual(unchanged["project_connection"], "not_connected")
        self.assertIsNone(unchanged["canonical_direction"])
        self.assertTrue(self.release()["ownership_released"])

    def test_request_schema_rejects_transcript_secrets_and_unbounded_data(self):
        with self.assertRaisesRegex(handoff.HandoffError, "unsupported request fields"):
            self.call(prepare_request(transcript="complete chat transcript"))
        with self.assertRaisesRegex(handoff.HandoffError, "credential"):
            self.call(prepare_request(goal="password=<REDACTED>"))
        with self.assertRaisesRegex(handoff.HandoffError, "SHA-256"):
            self.call(prepare_request(evidence_hashes=["not-a-hash"]))
        with self.assertRaisesRegex(handoff.HandoffError, "exceeds"):
            self.call(prepare_request(changed_files=["x" * 500] * 40))

    def test_unknown_creation_cannot_be_reset_by_prepare(self):
        self.call(prepare_request())
        self.call(drained_transition("mark_pending_creation"))
        self.call(transition("mark_creation_unknown"))
        with self.assertRaisesRegex(handoff.HandoffError, "different bytes"):
            self.call(prepare_request(status="Trying to reset after unknown create."))

    def test_lost_create_answer_is_reconciled_from_both_sources_after_wait(self):
        begun = self.begin_unknown()
        initial = json.loads((self.base / SOURCE / "CREATION-RECEIPT.json").read_text(encoding="utf-8"))
        started = initial["first_create_started_at_epoch_ms"]
        candidate = native_thread(SUCCESSOR, started + 1_000)
        local = local_evidence([(SUCCESSOR, begun["operation_id"])])
        too_early = native_list([candidate], observed_at_epoch_ms=begun["unknown"]["unknown_at_epoch_ms"] + 15_000)
        with patch.object(handoff, "_scan_local_creation_evidence", return_value=local):
            with self.assertRaisesRegex(handoff.HandoffError, "15 seconds"):
                self.call(transition("reconcile_creation", native_list=too_early))
            self.expire_unknown()
            incomplete_local = local_evidence(complete=False)
            with patch.object(handoff, "_scan_local_creation_evidence", return_value=incomplete_local):
                incomplete = self.call(transition(
                    "reconcile_creation", native_list=native_list([candidate], complete=False),
                ))
            self.assertEqual(incomplete["status"], "reconciliation_incomplete")
            self.assertFalse(incomplete["stop_to_human"])
            result = self.call(transition("reconcile_creation", native_list=native_list([candidate])))
        self.assertEqual(result["status"], "created")
        self.assertEqual(result["successor_thread_id"], SUCCESSOR)
        self.assertEqual(result["receipt"]["creation_attempt"], 1)

    def test_unmarked_database_ambiguity_does_not_prove_creation_absence(self):
        self.begin_unknown()
        self.expire_unknown()
        ambiguous_local = local_evidence(ambiguous=[THIRD])
        ambiguous_local["unmarked_database_thread_ids"] = [THIRD]
        ambiguous_local["exact_identity_cwd_thread_ids"] = [THIRD]

        with patch.object(handoff, "_scan_local_creation_evidence", return_value=ambiguous_local):
            blocked = self.call(transition(
                "reconcile_creation", native_list=native_list([]),
            ))
        self.assertEqual(blocked["status"], "creation_unknown")
        self.assertTrue(blocked["stop_to_human"])
        proof = blocked["receipt"]["creation_reconciliations"][-1]
        self.assertEqual(proof["local"]["ambiguous_thread_ids"], [THIRD])
        self.assertEqual(proof["local"]["ignored_unmarked_db_thread_ids"], [])
        with self.assertRaisesRegex(handoff.HandoffError, "history is invalid or exhausted"):
            self.call(transition(
                "record_no_creation", no_successor_confirmed=True,
                reconciliation_ref=proof["reconciliation_id"],
            ))

    def test_second_creation_unknown_is_a_human_stop_without_a_third_attempt(self):
        _first_operation, retry = self.start_retry()
        operation_id = retry["receipt"]["operation_id"]
        unknown = self.call(transition("mark_creation_unknown", operation_id=operation_id))
        self.assertTrue(unknown["stop_to_human"])
        receipt = self.expire_unknown()
        started = receipt["first_create_started_at_epoch_ms"]
        candidate = native_thread(SUCCESSOR, started + 10_000)
        with patch.object(handoff, "_scan_local_creation_evidence", return_value=local_evidence()):
            result = self.call(transition("reconcile_creation", native_list=native_list([candidate])))
        self.assertEqual(result["status"], "creation_unknown")
        self.assertTrue(result["stop_to_human"])
        with self.assertRaisesRegex(handoff.HandoffError, "reconcile"):
            self.call(drained_transition("mark_pending_creation"))
        with self.assertRaisesRegex(handoff.HandoffError, "invalid or exhausted"):
            self.call(transition(
                "record_no_creation", no_successor_confirmed=True,
                reconciliation_ref="44444444-4444-4444-8444-444444444444",
            ))

    def test_late_second_attempt_successor_requires_reconciliation_ref_then_dedup_release_accepts(self):
        _first_operation, retry = self.start_retry()
        operation_id = retry["receipt"]["operation_id"]
        self.call(transition("mark_creation_unknown", operation_id=operation_id))
        receipt = self.expire_unknown()
        started = receipt["creation_attempts"][-1]["started_at_epoch_ms"]
        candidate = native_thread(SUCCESSOR, started + 1_000)
        evidence = local_evidence([(SUCCESSOR, operation_id)])
        reconciled_native = native_list([candidate])
        local_scan_calls = []

        def local_scan(**kwargs):
            local_scan_calls.append(kwargs)
            return evidence

        with patch.object(handoff, "_scan_local_creation_evidence", side_effect=local_scan):
            reconciled = self.call(transition("reconcile_creation", native_list=reconciled_native))
        self.assertEqual(reconciled["status"], "record_created_ready")
        self.assertEqual(reconciled["receipt"]["state"], "creation_unknown")
        with self.assertRaisesRegex(handoff.HandoffError, "latest two-source reconciliation_ref"):
            self.call(transition(
                "record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id",
                project_id=PROJECT, tool_ref="native:list_threads:readback", operation_id=operation_id,
            ))
        created = self.call(transition(
            "record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id",
            project_id=PROJECT, tool_ref="native:list_threads:readback", operation_id=operation_id,
            reconciliation_ref=reconciled["reconciliation_ref"],
        ))
        self.assertEqual(created["status"], "created")
        self.assertIsNone(handoff._read_create_lock(self.base / "locks" / "create-thread.lock"))
        with patch.object(handoff, "_scan_local_creation_evidence", side_effect=local_scan):
            post_native = fresh_native_list(reconciled_native)
            post = self.call(transition(
                "record_post_dedup", native_list=post_native, archived_orphans=[],
            ))
        self.assertEqual(post["status"], "post_dedup_recorded")
        self.assertTrue(local_scan_calls)
        self.assertTrue(all(call.get("read_guardian_decisions") is False for call in local_scan_calls))
        release = self.release()
        self.assertTrue(release["ownership_released"])
        accepted = self.accept(operation_id=operation_id)
        self.assertTrue(accepted["ownership_accepted"])

    def test_migrated_second_attempt_reconciles_exact_target_then_dedups_both_roots(self):
        old_operation_id, retry = self.start_migrated_retry()
        operation_id = retry["receipt"]["operation_id"]
        self.call(transition("mark_creation_unknown", operation_id=operation_id))
        receipt = self.expire_unknown()
        first_started = receipt["first_create_started_at_epoch_ms"]
        second_started = receipt["creation_attempts"][-1]["started_at_epoch_ms"]
        migration = cwd_migration(operation_id)
        tool_ref = "native:list_threads:migrated-readback"
        archived_duplicate_is_index_only = [False]

        def local_scan(**kwargs):
            scan_calls.append(kwargs)
            path = kwargs["identity"]["cwd"]
            operations = set(kwargs["operation_ids"])
            superseded = set(kwargs.get("superseded_operation_ids", []))
            if path == MIGRATION_SOURCE_IDENTITY["cwd"]:
                result = local_evidence(ambiguous=[SUCCESSOR, OTHER])
                result["index_only_ambiguous_thread_ids"] = [SUCCESSOR]
                if archived_duplicate_is_index_only[0]:
                    result["index_only_ambiguous_thread_ids"].append(OTHER)
                result["migration_target_cwd_thread_ids"] = [SUCCESSOR]
                if old_operation_id in superseded:
                    result["superseded_candidates"] = [{"thread_id": OTHER, "operation_id": old_operation_id}]
                return result
            if path == MIGRATION_SUCCESSOR_CWD:
                result = local_evidence(
                    [(SUCCESSOR, operation_id)] if operation_id in operations else [],
                    ambiguous=[THIRD],
                )
                result["unmarked_database_thread_ids"] = [THIRD]
                result["exact_identity_cwd_thread_ids"].append(THIRD)
                return result
            return local_evidence(complete=False)

        scan_calls = []
        native = native_list([
            native_thread(OTHER, first_started + 1_000, archived=True),
            native_thread(SUCCESSOR, second_started + 1_000),
            native_thread(THIRD, second_started + 2_000, title="Other active project chat"),
        ], tool_ref=tool_ref)
        with patch.object(handoff, "_scan_local_creation_evidence", side_effect=local_scan):
            blocked = self.call(transition(
                "reconcile_creation", native_list=native, cwd_migration=migration,
            ))
            self.assertEqual(blocked["status"], "reconciliation_incomplete")
            archived_duplicate_is_index_only[0] = True
            reconciled = self.call(transition(
                "reconcile_creation", native_list=native, cwd_migration=migration,
            ))
        self.assertEqual(reconciled["status"], "record_created_ready")
        self.assertEqual(reconciled["successor_thread_id"], SUCCESSOR)
        self.assertEqual(reconciled["receipt"]["native_identity"], MIGRATION_SOURCE_IDENTITY)
        self.assertTrue(scan_calls)
        self.assertTrue(all(call.get("read_guardian_decisions") is False for call in scan_calls))
        proof = reconciled["receipt"]["creation_reconciliations"][-1]
        self.assertEqual(proof["cwd_migration"], migration)
        self.assertEqual(proof["canonical_successor_thread_id"], SUCCESSOR)
        self.assertEqual(proof["local"]["candidate_thread_ids"], [SUCCESSOR])
        self.assertEqual(proof["local"]["ignored_archived_superseded_thread_ids"], [OTHER])
        self.assertEqual(proof["local"]["ignored_unmarked_db_thread_ids"], [THIRD])

        created = self.call(transition(
            "record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id",
            project_id=PROJECT, tool_ref=tool_ref, operation_id=operation_id,
            reconciliation_ref=reconciled["reconciliation_ref"],
        ))
        self.assertEqual(created["status"], "created")
        post_native = fresh_native_list(native)
        with patch.object(handoff, "_scan_local_creation_evidence", side_effect=local_scan):
            post = self.call(transition(
                "record_post_dedup", native_list=post_native, archived_orphans=[],
            ))
        self.assertEqual(post["status"], "post_dedup_recorded")
        self.assertEqual(post["receipt"]["post_dedup"]["orphan_thread_ids"], [OTHER])
        self.assertEqual(post["receipt"]["post_dedup"]["cwd_migration"], migration)
        self.assertEqual(post["receipt"]["post_dedup"]["canonical_successor_thread_id"], SUCCESSOR)
        self.assertEqual(post["receipt"]["post_dedup"]["ignored_unmarked_db_thread_ids"], [THIRD])
        self.assertTrue(all(call.get("read_guardian_decisions") is False for call in scan_calls))
        release = self.release()
        self.assertTrue(release["ownership_released"])
        accepted = self.accept(operation_id=operation_id)
        self.assertTrue(accepted["ownership_accepted"])

    def test_cwd_migration_rejects_wrong_binding_and_never_proves_absence_or_retry(self):
        _old_operation_id, retry = self.start_migrated_retry()
        operation_id = retry["receipt"]["operation_id"]
        self.call(transition("mark_creation_unknown", operation_id=operation_id))
        receipt = self.expire_unknown()
        prior_reconciliations = receipt["creation_reconciliations"]
        started = receipt["creation_attempts"][-1]["started_at_epoch_ms"]
        migration = cwd_migration(operation_id)

        wrong_project = {**migration, "project_id": "project-beta"}
        with patch.object(handoff, "_scan_local_creation_evidence", return_value=local_evidence()):
            with self.assertRaisesRegex(handoff.HandoffError, "checkpoint project"):
                self.call(transition(
                    "reconcile_creation", native_list=native_list([]), cwd_migration=wrong_project,
                ))
            wrong_source_cwd = {**migration, "source_cwd": "D:\\Other\\Project"}
            with self.assertRaisesRegex(handoff.HandoffError, "exactly match"):
                self.call(transition(
                    "reconcile_creation", native_list=native_list([]), cwd_migration=wrong_source_cwd,
                ))
            wrong_drive = {**migration, "successor_cwd": "E:\\RotationFixture"}
            with self.assertRaisesRegex(handoff.HandoffError, "D:/E: to F:"):
                self.call(transition(
                    "reconcile_creation", native_list=native_list([]), cwd_migration=wrong_drive,
                ))
            wrong_native = native_list([native_thread(
                SUCCESSOR, started + 1_000, project_id="project-beta",
            )])
            def wrong_native_local_scan(**kwargs):
                if kwargs["identity"]["cwd"] == MIGRATION_SUCCESSOR_CWD:
                    return local_evidence([(SUCCESSOR, operation_id)])
                return local_evidence()
            with patch.object(handoff, "_scan_local_creation_evidence", side_effect=wrong_native_local_scan):
                with self.assertRaisesRegex(handoff.HandoffError, "host and project"):
                    self.call(transition(
                        "reconcile_creation", native_list=wrong_native, cwd_migration=migration,
                    ))
            request = transition(
                "reconcile_creation", native_list=native_list([]), cwd_migration=migration,
            )
            with patch.dict(os.environ, {"CODEX_THREAD_ID": OTHER}):
                with self.assertRaisesRegex(handoff.HandoffError, "actual source thread"):
                    handoff.handle(request, root_override=self.base)
            incomplete = self.call(transition(
                "reconcile_creation", native_list=native_list([]), cwd_migration=migration,
            ))
        self.assertEqual(incomplete["status"], "reconciliation_incomplete")
        unchanged = json.loads((self.base / SOURCE / "CREATION-RECEIPT.json").read_text(encoding="utf-8"))
        self.assertEqual(unchanged["state"], "creation_unknown")
        self.assertEqual(unchanged["creation_reconciliations"], prior_reconciliations)
        with self.assertRaisesRegex(handoff.HandoffError, "creation reconciliation history is invalid or exhausted"):
            self.call(transition(
                "record_no_creation", no_successor_confirmed=True,
                reconciliation_ref="44444444-4444-4444-8444-444444444444",
            ))
        with self.assertRaisesRegex(handoff.HandoffError, "reconcile"):
            self.call(drained_transition(
                "mark_pending_creation", native_identity=dict(MIGRATION_SOURCE_IDENTITY),
            ))
        after_rejections = json.loads((self.base / SOURCE / "CREATION-RECEIPT.json").read_text(encoding="utf-8"))
        self.assertEqual(after_rejections, unchanged)
        self.assertEqual(after_rejections["operation_id"], operation_id)
        self.assertEqual(after_rejections["creation_attempt"], 2)
        self.assertEqual(len(after_rejections["creation_attempts"]), 2)

    def test_reconciliation_ignores_only_confirmed_foreign_and_archived_superseded_chats(self):
        old_operation_id, retry = self.start_retry()
        operation_id = retry["receipt"]["operation_id"]
        self.call(transition("mark_creation_unknown", operation_id=operation_id))
        receipt = self.expire_unknown()
        first_started = receipt["first_create_started_at_epoch_ms"]
        second_started = receipt["creation_attempts"][-1]["started_at_epoch_ms"]
        current_local = local_evidence([(SUCCESSOR, operation_id)])
        current_local["foreign_source_thread_ids"] = [OTHER]
        current_local["superseded_candidates"] = [{
            "thread_id": THIRD, "operation_id": old_operation_id,
        }]
        native = native_list([
            native_thread(SUCCESSOR, second_started + 1_000),
            native_thread(OTHER, first_started + 1_000),
            native_thread(THIRD, first_started + 2_000, archived=True),
        ])
        with patch.object(handoff, "_scan_local_creation_evidence", return_value=current_local):
            reconciled = self.call(transition("reconcile_creation", native_list=native))
        self.assertEqual(reconciled["status"], "record_created_ready")
        proof = reconciled["receipt"]["creation_reconciliations"][-1]
        self.assertEqual(proof["local"]["foreign_source_thread_ids"], [OTHER])
        self.assertEqual(proof["local"]["ignored_archived_superseded_thread_ids"], [THIRD])
        self.call(transition(
            "record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id",
            project_id=PROJECT, tool_ref=native["tool_ref"], operation_id=operation_id,
            reconciliation_ref=reconciled["reconciliation_ref"],
        ))

        dedup_local = local_evidence([(SUCCESSOR, operation_id)])
        dedup_local["superseded_candidates"] = [{
            "thread_id": THIRD, "operation_id": old_operation_id,
        }]
        dedup_local["foreign_source_thread_ids"] = [OTHER]
        post_native = fresh_native_list(native)
        with patch.object(handoff, "_scan_local_creation_evidence", return_value=dedup_local):
            post = self.call(transition(
                "record_post_dedup", native_list=post_native, archived_orphans=[],
            ))
        self.assertEqual(post["status"], "post_dedup_recorded")
        self.assertEqual(post["receipt"]["post_dedup"]["ignored_foreign_source_thread_ids"], [OTHER])
        self.assertEqual(post["receipt"]["post_dedup"]["orphan_thread_ids"], [THIRD])
        release = self.release()
        accepted = self.accept(operation_id=operation_id)
        self.assertTrue(release["ownership_released"])
        self.assertTrue(accepted["ownership_accepted"])

    def test_archived_null_project_attempt1_reconciles_then_post_dedup_rechecks_binding(self):
        fixture = self.archived_attempt1_fixture()
        with patch.object(handoff, "_scan_local_creation_evidence", side_effect=fixture["local_scan"]):
            reconciled = self.call(transition(
                "reconcile_creation", native_list=fixture["native"],
                archived_project_proof=fixture["archive_proof"],
            ))
        self.assertEqual(reconciled["status"], "record_created_ready")
        reconcile_proof = reconciled["receipt"]["creation_reconciliations"][-1]["archived_project_proof"]
        self.assertIsNone(reconcile_proof["native_archive_readback"]["project_id"])
        self.assertEqual(reconcile_proof["bound_project_id"], PROJECT)
        self.assertEqual(reconcile_proof["superseded_operation_id"], fixture["first_operation_id"])
        self.assertEqual(reconcile_proof["read_thread"]["title"], None)

        receipt_path = self.base / SOURCE / "CREATION-RECEIPT.json"
        receipt_before = receipt_path.read_bytes()
        missing_archived = fresh_native_list(fixture["native"])
        missing_archived["threads"] = [
            row for row in missing_archived["threads"] if row["thread_id"] != OTHER
        ]
        with patch.object(handoff, "_scan_local_creation_evidence", return_value=local_evidence([
            (SUCCESSOR, fixture["second_operation_id"]),
        ])):
            with self.assertRaisesRegex(handoff.HandoffError, "saved archive project proof again"):
                self.call(transition("reconcile_creation", native_list=missing_archived))
        self.assertEqual(receipt_path.read_bytes(), receipt_before)

        created = self.call(transition(
            "record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id",
            project_id=PROJECT, tool_ref=fixture["native"]["tool_ref"],
            operation_id=fixture["second_operation_id"],
            reconciliation_ref=reconciled["reconciliation_ref"],
        ))
        self.assertEqual(created["status"], "created")
        repeated_proof = archived_project_proof(OTHER, cwd="C:\\work\\source", ref="post-dedup")
        with patch.object(handoff, "_scan_local_creation_evidence", side_effect=fixture["local_scan"]):
            with self.assertRaisesRegex(handoff.HandoffError, "fresh native observation"):
                self.call(transition(
                    "record_post_dedup", native_list=fixture["native"], archived_orphans=[],
                    archived_project_proof=repeated_proof,
                ))

        fresh_native = fresh_native_list(fixture["native"])
        with patch.object(handoff, "_scan_local_creation_evidence", side_effect=fixture["local_scan"]):
            with self.assertRaisesRegex(handoff.HandoffError, "fresh repeated evidence"):
                self.call(transition(
                    "record_post_dedup", native_list=fresh_native, archived_orphans=[],
                    archived_project_proof=fixture["archive_proof"],
                ))

        missing_archived = fresh_native_list(fixture["native"])
        missing_archived["threads"] = [
            row for row in missing_archived["threads"] if row["thread_id"] != OTHER
        ]
        with patch.object(handoff, "_scan_local_creation_evidence", side_effect=fixture["local_scan"]):
            with self.assertRaisesRegex(handoff.HandoffError, "saved archived attempt 1 thread"):
                self.call(transition(
                    "record_post_dedup", native_list=missing_archived, archived_orphans=[],
                ))

        repeated_proof = archived_project_proof(OTHER, cwd="C:\\work\\source", ref="post-dedup-fresh")
        post_native = fresh_native_list(fixture["native"])
        with patch.object(handoff, "_scan_local_creation_evidence", side_effect=fixture["local_scan"]):
            post = self.call(transition(
                "record_post_dedup", native_list=post_native, archived_orphans=[],
                archived_project_proof=repeated_proof,
            ))
        self.assertEqual(post["status"], "post_dedup_recorded")
        stored = post["receipt"]["post_dedup"]["archived_project_proofs"][0]
        self.assertEqual(stored["thread_id"], OTHER)
        self.assertEqual(stored["source_thread_id"], SOURCE)
        self.assertEqual(stored["superseded_operation_id"], fixture["first_operation_id"])
        self.assertEqual(post["receipt"]["orphan_duplicates"][0]["archived_project_proof"], stored)
        self.assertEqual(post["receipt"]["post_dedup"]["orphan_thread_ids"], [OTHER])

    def test_archived_null_project_attempt1_uses_registered_f_root_after_migration(self):
        fixture = self.archived_attempt1_fixture(migrated=True)
        with patch.object(handoff, "_scan_local_creation_evidence", side_effect=fixture["local_scan"]):
            reconciled = self.call(transition(
                "reconcile_creation", native_list=fixture["native"],
                cwd_migration=fixture["migration"], archived_project_proof=fixture["archive_proof"],
            ))
        self.assertEqual(reconciled["status"], "record_created_ready")
        self.assertEqual(
            reconciled["receipt"]["creation_reconciliations"][-1]["archived_project_proof"]["read_thread"]["cwd"],
            "F:\\work\\source",
        )
        created = self.call(transition(
            "record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id",
            project_id=PROJECT, tool_ref=fixture["native"]["tool_ref"],
            operation_id=fixture["second_operation_id"],
            reconciliation_ref=reconciled["reconciliation_ref"],
        ))
        self.assertEqual(created["status"], "created")
        repeated_proof = archived_project_proof(OTHER, cwd="F:\\work\\source", ref="post-dedup")
        post_native = fresh_native_list(fixture["native"])
        with patch.object(handoff, "_scan_local_creation_evidence", side_effect=fixture["local_scan"]):
            post = self.call(transition(
                "record_post_dedup", native_list=post_native, archived_orphans=[],
                archived_project_proof=repeated_proof,
            ))
        self.assertEqual(post["status"], "post_dedup_recorded")
        self.assertEqual(post["receipt"]["post_dedup"]["cwd_migration"], fixture["migration"])

    def test_archived_null_project_proof_rejects_bad_cwd_and_project_catalog(self):
        fixture = self.archived_attempt1_fixture()
        invalid_proofs = [
            ({**fixture["archive_proof"], "read_thread": {
                **fixture["archive_proof"]["read_thread"], "cwd": "C:\\work\\other",
            }}, "exact cwd"),
            ({**fixture["archive_proof"], "read_thread": {
                **fixture["archive_proof"]["read_thread"], "cwd": "C:\\work\\source\\..\\source",
            }}, "exact cwd"),
            ({**fixture["archive_proof"], "list_projects": {
                **fixture["archive_proof"]["list_projects"],
                "projects": [{"project_id": "project-beta", "cwd": "C:\\work\\source"}],
            }}, "exactly one matching project"),
            ({**fixture["archive_proof"], "list_projects": {
                **fixture["archive_proof"]["list_projects"],
                "projects": [
                    {"project_id": PROJECT, "cwd": "C:\\work\\source"},
                    {"project_id": "project-beta", "cwd": "C:\\work\\source"},
                ],
            }}, "exactly one matching project"),
            ({**fixture["archive_proof"], "list_projects": {
                **fixture["archive_proof"]["list_projects"], "complete": False,
            }}, "complete native list_projects"),
            ({**fixture["archive_proof"], "list_projects": {
                **fixture["archive_proof"]["list_projects"], "host_id": "remote",
            }}, "host or exact cwd"),
        ]
        for proof, message in invalid_proofs:
            with self.subTest(message=message, proof=proof):
                with patch.object(handoff, "_scan_local_creation_evidence", side_effect=fixture["local_scan"]):
                    with self.assertRaisesRegex(handoff.HandoffError, message):
                        self.call(transition(
                            "reconcile_creation", native_list=fixture["native"],
                            archived_project_proof=proof,
                        ))

    def test_archived_null_project_proof_rejects_wrong_local_source_or_operation(self):
        fixture = self.archived_attempt1_fixture()

        def wrong_operation(**kwargs):
            result = fixture["local_scan"](**kwargs)
            result["superseded_candidates"] = [{
                "thread_id": OTHER,
                "operation_id": "55555555-5555-4555-8555-555555555555",
            }]
            return result

        def foreign_source(**kwargs):
            result = fixture["local_scan"](**kwargs)
            result["superseded_candidates"] = []
            result["foreign_source_thread_ids"] = [OTHER]
            return result

        for scanner in (wrong_operation, foreign_source):
            with self.subTest(scanner=scanner.__name__):
                with patch.object(handoff, "_scan_local_creation_evidence", side_effect=scanner):
                    with self.assertRaisesRegex(handoff.HandoffError, "complete local cwd and superseded source/operation"):
                        self.call(transition(
                            "reconcile_creation", native_list=fixture["native"],
                            archived_project_proof=fixture["archive_proof"],
                        ))

    def test_archived_null_project_proof_rejects_active_or_canonical_thread(self):
        fixture = self.archived_attempt1_fixture()
        with patch.object(handoff, "_scan_local_creation_evidence", side_effect=fixture["local_scan"]):
            with self.assertRaisesRegex(handoff.HandoffError, "requires archived_project_proof"):
                self.call(transition("reconcile_creation", native_list=fixture["native"]))

        active_duplicate = native_list([
            native_thread(OTHER, fixture["native"]["threads"][0]["created_at_epoch_ms"],
                          title=None, archived=False, project_id=None),
            fixture["native"]["threads"][1],
        ], tool_ref=fixture["native"]["tool_ref"])
        with patch.object(handoff, "_scan_local_creation_evidence", side_effect=fixture["local_scan"]):
            with self.assertRaisesRegex(handoff.HandoffError, "exact archived attempt 1"):
                self.call(transition(
                    "reconcile_creation", native_list=active_duplicate,
                    archived_project_proof=fixture["archive_proof"],
                ))

        canonical_null = native_list([
            native_thread(SUCCESSOR, fixture["native"]["threads"][1]["created_at_epoch_ms"],
                          title=None, archived=False, project_id=None),
            native_thread(OTHER, fixture["native"]["threads"][0]["created_at_epoch_ms"],
                          archived=True, project_id=PROJECT),
        ], tool_ref=fixture["native"]["tool_ref"])
        canonical_proof = archived_project_proof(SUCCESSOR, cwd="C:\\work\\source", ref="canonical")
        with patch.object(handoff, "_scan_local_creation_evidence", side_effect=fixture["local_scan"]):
            with self.assertRaisesRegex(handoff.HandoffError, "exact archived attempt 1"):
                self.call(transition(
                    "reconcile_creation", native_list=canonical_null,
                    archived_project_proof=canonical_proof,
                ))

    def test_native_archived_same_title_project_conflict_stays_human_blocked(self):
        fixture = self.archived_attempt1_fixture()
        conflicted = native_list([
            fixture["native"]["threads"][1],
            native_thread(OTHER, fixture["native"]["threads"][0]["created_at_epoch_ms"],
                          archived=True, project_id="project-beta"),
        ], tool_ref=fixture["native"]["tool_ref"])

        def no_old_marker(**kwargs):
            result = fixture["local_scan"](**kwargs)
            result["superseded_candidates"] = []
            return result

        with patch.object(handoff, "_scan_local_creation_evidence", side_effect=no_old_marker):
            blocked = self.call(transition("reconcile_creation", native_list=conflicted))
        self.assertEqual(blocked["status"], "creation_unknown")
        self.assertTrue(blocked["stop_to_human"])
        self.assertIsNone(blocked.get("successor_thread_id"))

    def test_archived_attempt1_proof_on_migration_must_use_registered_target_scan(self):
        fixture = self.archived_attempt1_fixture(migrated=True)

        def old_root_only(**kwargs):
            result = local_evidence([(SUCCESSOR, fixture["second_operation_id"])])
            result["superseded_candidates"] = [{
                "thread_id": OTHER,
                "operation_id": fixture["first_operation_id"],
            }]
            result["exact_identity_cwd_thread_ids"] = [OTHER, SUCCESSOR]
            return result

        with patch.object(handoff, "_scan_local_creation_evidence", side_effect=old_root_only):
            blocked = self.call(transition(
                "reconcile_creation", native_list=fixture["native"],
                cwd_migration=fixture["migration"], archived_project_proof=fixture["archive_proof"],
            ))
        self.assertEqual(blocked["status"], "reconciliation_incomplete")
        self.assertEqual(blocked["reason"], "cwd migration requires the exact active candidate in complete target-root local evidence")

    def test_reconciliation_keeps_unknown_archived_candidate_ambiguous(self):
        _another_old_operation, retry = self.start_retry()
        operation_id = retry["receipt"]["operation_id"]
        self.call(transition("mark_creation_unknown", operation_id=operation_id))
        receipt = self.expire_unknown()
        started = receipt["first_create_started_at_epoch_ms"]
        ambiguous_local = local_evidence([(SUCCESSOR, operation_id)], ambiguous=[THIRD])
        ambiguous_native = native_list([
            native_thread(SUCCESSOR, receipt["creation_attempts"][-1]["started_at_epoch_ms"] + 1_000),
            native_thread(THIRD, started + 2_000, archived=True),
        ])
        with patch.object(handoff, "_scan_local_creation_evidence", return_value=ambiguous_local):
            blocked = self.call(transition("reconcile_creation", native_list=ambiguous_native))
        self.assertEqual(blocked["status"], "creation_unknown")
        self.assertTrue(blocked["stop_to_human"])

    def test_guardian_allow_uses_exact_trusted_child_request_and_next_final_answer(self):
        started = time.time_ns() // 1_000_000 - 10_000
        operation_id = "55555555-5555-4555-8555-555555555555"
        prompt = (
            "Perform the approved rotation.\n"
            f"CUX_ROTATION_SOURCE_THREAD_ID={SOURCE}\n"
            f"CUX_ROTATION_OPERATION_ID={operation_id}\n"
        )
        request = {
            "server": "codex_app", "tool": "mcp_tool_call", "tool_name": "create_thread",
            "arguments": {
                "model": "gpt-6.2-sol", "target": {"projectId": PROJECT, "type": "project"},
                "prompt": prompt,
            },
        }
        meta = {
            "id": OTHER, "thread_source": "guardian_review", "parent_thread_id": SOURCE,
            "source": {"subagent": {"other": "guardian"}}, "cwd": "\\\\?\\F:\\GPT",
            "project_id": None,
        }
        records = [
            {"timestamp": started - 1_000, "type": "session_meta", "payload": meta},
            {"timestamp": started + 1_000, "type": "response_item", "payload": {
                "type": "message", "role": "user", "content": [
                    {"type": "input_text", "text": f"quoted words: {prompt} outcome allow"},
                    {"type": "input_text", "text": json.dumps(request)},
                ],
            }},
            {"timestamp": started + 1_500, "type": "response_item", "payload": {
                "type": "message", "role": "user", "content": [
                    {"type": "input_text", "text": json.dumps(request)},
                ],
            }},
            {"timestamp": started + 2_000, "type": "response_item", "payload": {
                "type": "message", "role": "assistant", "phase": "final_answer",
                "content": [{"type": "output_text", "text": json.dumps({"outcome": "allow"})}],
            }},
        ]
        path = self.base / "guardian-rollout.jsonl"
        path.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")
        valid = handoff._scan_guardian_rollout(
            path, source_id=SOURCE, operation_ids=[operation_id], identity=NATIVE_IDENTITY,
            started_at_epoch_ms=started,
        )
        self.assertTrue(valid["relevant"])
        self.assertTrue(valid["complete"])
        self.assertEqual(valid["allowed_attempts"][0]["operation_id"], operation_id)
        self.assertEqual(valid["allowed_attempts"][0]["request_at_epoch_ms"], started + 1_500)

        mismatches = [
            ("thread_source", "other"),
            ("parent_thread_id", THIRD),
            ("cwd", "F:\\Other"),
            ("subagent", {"other": "different"}),
        ]
        for field, value in mismatches:
            changed = dict(meta)
            if field == "subagent":
                changed["source"] = {"subagent": value}
            else:
                changed[field] = value
            altered = [dict(records[0], payload=changed), *records[1:]]
            path.write_text("".join(json.dumps(record) + "\n" for record in altered), encoding="utf-8")
            with self.subTest(field=field):
                result = handoff._scan_guardian_rollout(
                    path, source_id=SOURCE, operation_ids=[operation_id], identity=NATIVE_IDENTITY,
                    started_at_epoch_ms=started,
                )
                self.assertFalse(result["relevant"])

        wrong_requests = [
            dict(request, server="other_server"),
            dict(request, tool="other_tool"),
            dict(request, tool_name="other_tool"),
            dict(request, arguments={**request["arguments"], "target": {"projectId": "project-beta"}}),
            dict(request, arguments={**request["arguments"], "prompt": prompt.replace(operation_id, THIRD)}),
        ]
        for wrong_request in wrong_requests:
            altered = [records[0], dict(records[1], payload={
                "type": "message", "role": "user",
                "content": [{"type": "input_text", "text": json.dumps(wrong_request)}],
            }), records[-1]]
            path.write_text("".join(json.dumps(record) + "\n" for record in altered), encoding="utf-8")
            with self.subTest(wrong_request=wrong_request["tool_name"]):
                rejected = handoff._scan_guardian_rollout(
                    path, source_id=SOURCE, operation_ids=[operation_id], identity=NATIVE_IDENTITY,
                    started_at_epoch_ms=started,
                )
                self.assertEqual(rejected["allowed_attempts"], [])
                self.assertTrue(rejected["complete"])

        altered = [records[0], records[1], dict(records[2], payload={
            "type": "message", "role": "assistant", "phase": "final_answer",
            "content": [{"type": "output_text", "text": json.dumps({"outcome": "deny"})}],
        })]
        path.write_text("".join(json.dumps(record) + "\n" for record in altered), encoding="utf-8")
        denied = handoff._scan_guardian_rollout(
            path, source_id=SOURCE, operation_ids=[operation_id], identity=NATIVE_IDENTITY,
            started_at_epoch_ms=started,
        )
        self.assertEqual(denied["allowed_attempts"], [])
        self.assertTrue(denied["complete"])

    def test_guardian_allow_blocks_second_create_after_negative_proof(self):
        begun = self.begin_unknown()
        receipt = self.expire_unknown()
        now_ms = time.time_ns() // 1_000_000
        attempt = receipt["creation_attempts"][-1]
        attempt["started_at_epoch_ms"] = now_ms - 30_000
        receipt["first_create_started_at_epoch_ms"] = now_ms - 30_000
        receipt_path = self.base / SOURCE / "CREATION-RECEIPT.json"
        receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
        empty = local_evidence()
        with patch.object(handoff, "_scan_local_creation_evidence", return_value=empty):
            absent = self.call(transition("reconcile_creation", native_list=native_list([])))
            self.call(transition("record_no_creation", no_successor_confirmed=True,
                                 reconciliation_ref=absent["reconciliation_ref"]))
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        fresh_now = time.time_ns() // 1_000_000
        latest_proof = receipt["creation_reconciliations"][-1]
        latest_proof["observed_at_epoch_ms"] = fresh_now - 10_000
        latest_proof["native"]["observed_at_epoch_ms"] = fresh_now - 10_000
        latest_proof["local"]["observed_at_epoch_ms"] = fresh_now - 10_000
        receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
        guardian_allow = {
            "guardian_thread_id": OTHER, "source_thread_id": SOURCE,
            "operation_id": begun["operation_id"], "project_id": PROJECT,
            "request_at_epoch_ms": fresh_now - 2_000,
            "allowed_at_epoch_ms": fresh_now - 1_000,
        }
        with patch.object(handoff, "_scan_local_creation_evidence",
                          return_value=local_evidence(guardian_allowed=(guardian_allow,))):
            with self.assertRaisesRegex(handoff.HandoffError, "in_flight_guardian_allowed"):
                self.call(drained_transition("mark_pending_creation"))

    def test_guardian_allow_is_in_flight_but_confirmed_successor_is_checked_first(self):
        begun = self.begin_unknown()
        receipt = self.expire_unknown()
        now_ms = time.time_ns() // 1_000_000
        attempt = receipt["creation_attempts"][-1]
        attempt["started_at_epoch_ms"] = now_ms - 30_000
        receipt["first_create_started_at_epoch_ms"] = now_ms - 30_000
        receipt_path = self.base / SOURCE / "CREATION-RECEIPT.json"
        receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
        guardian_allow = {
            "guardian_thread_id": OTHER, "source_thread_id": SOURCE,
            "operation_id": begun["operation_id"], "project_id": PROJECT,
            "request_at_epoch_ms": now_ms - 1_000, "allowed_at_epoch_ms": now_ms - 500,
        }
        incomplete = local_evidence(guardian_allowed=(guardian_allow,))
        with patch.object(handoff, "_scan_local_creation_evidence", return_value=incomplete):
            in_flight = self.call(transition("reconcile_creation", native_list=native_list([])))
        self.assertEqual(in_flight["status"], "creation_unknown")
        self.assertTrue(in_flight["in_flight_guardian_allowed"])

        candidate = native_thread(SUCCESSOR, now_ms - 100)
        confirmed_local = local_evidence(
            [(SUCCESSOR, begun["operation_id"])], complete=False,
            guardian_allowed=(guardian_allow,),
        )
        with patch.object(handoff, "_scan_local_creation_evidence", return_value=confirmed_local):
            confirmed = self.call(transition("reconcile_creation", native_list=native_list([candidate])))
        self.assertEqual(confirmed["status"], "created")
        self.assertEqual(confirmed["successor_thread_id"], SUCCESSOR)
        self.assertIsNone(handoff._read_create_lock(self.base / "locks" / "create-thread.lock"))

    def test_create_thread_machine_lock_blocks_other_source_and_releases_on_terminal_states(self):
        self.call(prepare_request())
        pending = self.call(drained_transition("mark_pending_creation"))
        lock_path = self.base / "locks" / "create-thread.lock"
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
        self.assertEqual(lock, {
            "source_thread_id": SOURCE,
            "operation_id": pending["receipt"]["operation_id"],
            "owner_thread_id": SOURCE,
            "acquired_at": lock["acquired_at"],
            "ttl_seconds": 240,
        })

        self.call(prepare_request(
            source_thread_id=THIRD, project_id="project-beta", source_title="Other v1.1",
        ))
        other_receipt_path = self.base / THIRD / "CREATION-RECEIPT.json"
        receipt_before = other_receipt_path.read_bytes()
        lock_before = lock_path.read_bytes()
        busy = self.call(drained_transition(
            "mark_pending_creation", source_thread_id=THIRD,
            native_identity={"host_id": "local", "project_id": "project-beta", "cwd": "F:\\GPT"},
        ))
        self.assertEqual(busy["status"], "create_lock_busy")
        self.assertEqual(busy["owner_thread_id"], SOURCE)
        self.assertGreater(busy["remaining_ttl_seconds"], 0)
        self.assertLessEqual(busy["remaining_ttl_seconds"], 240)
        self.assertEqual(other_receipt_path.read_bytes(), receipt_before)
        self.assertEqual(lock_path.read_bytes(), lock_before)
        self.call(transition("mark_creation_unknown", operation_id=pending["receipt"]["operation_id"]))
        self.assertTrue(lock_path.exists(), "creation_unknown must retain the machine lock")
        self.call(transition(
            "record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id",
            project_id=PROJECT, tool_ref="confirmed-successor-readback",
        ))
        self.assertIsNone(handoff._read_create_lock(lock_path))

        self.call(prepare_request(source_thread_id=THIRD, project_id="project-beta", source_title="Other v1.1"))
        second = self.call(drained_transition(
            "mark_pending_creation", source_thread_id=THIRD,
            native_identity={"host_id": "local", "project_id": "project-beta", "cwd": "F:\\GPT"},
        ))
        self.call(transition(
            "record_creation_error", source_thread_id=THIRD,
            operation_id=second["receipt"]["operation_id"], error_ref="create_thread:error-readback",
            error_reason="The native create request returned a terminal error.",
        ))
        self.assertIsNone(handoff._read_create_lock(lock_path))

    def test_stale_create_thread_lock_recovery_is_recorded_and_negative_creation_releases_lock(self):
        self.call(prepare_request())
        lock_path = self.base / "locks" / "create-thread.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        stale = {
            "source_thread_id": THIRD, "operation_id": OTHER, "owner_thread_id": THIRD,
            "acquired_at": time.time_ns() // 1_000_000 - 241_000, "ttl_seconds": 240,
        }
        lock_path.write_text(json.dumps(stale), encoding="utf-8")
        pending = self.call(drained_transition("mark_pending_creation"))
        recovery = pending["receipt"]["stale_create_lock_recoveries"]
        self.assertEqual(len(recovery), 1)
        self.assertEqual(recovery[0]["source_thread_id"], THIRD)
        self.assertEqual(recovery[0]["operation_id"], OTHER)
        self.assertEqual(json.loads(lock_path.read_text(encoding="utf-8"))["operation_id"], pending["receipt"]["operation_id"])

        unknown = self.call(transition("mark_creation_unknown", operation_id=pending["receipt"]["operation_id"]))
        receipt = self.expire_unknown()
        candidate = native_thread(SUCCESSOR, receipt["first_create_started_at_epoch_ms"] + 1000)
        evidence = local_evidence()
        with patch.object(handoff, "_scan_local_creation_evidence", return_value=evidence):
            proof = self.call(transition("reconcile_creation", native_list=native_list([candidate], complete=False)))
        self.assertNotEqual(proof["status"], "record_no_creation_ready")

        evidence = local_evidence()
        with patch.object(handoff, "_scan_local_creation_evidence", return_value=evidence):
            absence = self.call(transition("reconcile_creation", native_list=native_list([])))
            self.call(transition("record_no_creation", no_successor_confirmed=True,
                                 reconciliation_ref=absence["reconciliation_ref"]))
        self.assertTrue(lock_path.exists())
        self.assertIsNone(handoff._read_create_lock(lock_path))

    def test_multiple_candidates_stop_without_canonicalizing(self):
        begun = self.begin_unknown()
        receipt = self.expire_unknown()
        start = receipt["first_create_started_at_epoch_ms"]
        local = local_evidence([(SUCCESSOR, begun["operation_id"]), (OTHER, begun["operation_id"])])
        native = native_list([
            native_thread(SUCCESSOR, start + 1_000),
            native_thread(OTHER, start + 2_000),
        ])
        with patch.object(handoff, "_scan_local_creation_evidence", return_value=local):
            result = self.call(transition("reconcile_creation", native_list=native))
        self.assertEqual(result["status"], "creation_unknown")
        self.assertTrue(result["stop_to_human"])
        self.assertIsNone(result["receipt"]["successor_thread_id"])

    def test_superseded_bootstrap_is_orphan_before_and_after_canonicalization(self):
        old_operation_id, retry = self.start_retry()
        orphan_request = self.bootstrap_request(successor_thread_id=OTHER, operation_id=old_operation_id)
        with patch.object(handoff, "_validate_checkpoint", side_effect=AssertionError("orphan must not read HANDOFF.md")):
            before = self.call(orphan_request)
        self.assertEqual(before["status"], "orphan_duplicate")
        self.assertIsNone(before["canonical_successor_thread_id"])
        self.assertEqual(before["action"], "self_archive_and_exit")

        operation_id = retry["receipt"]["operation_id"]
        self.call(transition(
            "record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id",
            project_id=PROJECT, tool_ref="attempt-2-readback", operation_id=operation_id,
        ))
        after_request = self.bootstrap_request(successor_thread_id=OTHER, operation_id=old_operation_id)
        with patch.object(handoff, "_validate_checkpoint", side_effect=AssertionError("orphan must not read HANDOFF.md")):
            after = self.call(after_request)
        self.assertEqual(after["status"], "orphan_duplicate")
        self.assertEqual(after["canonical_successor_thread_id"], SUCCESSOR)

    def test_post_dedup_archives_correlated_orphans_and_preserves_release_acceptance(self):
        old_operation_id, retry = self.start_retry()
        operation_id = retry["receipt"]["operation_id"]
        self.call(transition(
            "record_created", successor_thread_id=SUCCESSOR, successor_id_kind="thread_id",
            project_id=PROJECT, tool_ref="attempt-2-readback", operation_id=operation_id,
        ))
        receipt = json.loads((self.base / SOURCE / "CREATION-RECEIPT.json").read_text(encoding="utf-8"))
        start = receipt["first_create_started_at_epoch_ms"]
        local = local_evidence([(OTHER, old_operation_id), (SUCCESSOR, operation_id)])
        initial_native = native_list([
            native_thread(OTHER, start + 1_000),
            native_thread(SUCCESSOR, receipt["creation_attempts"][1]["started_at_epoch_ms"] + 1_000),
        ])
        with patch.object(handoff, "_scan_local_creation_evidence", return_value=local):
            first = self.call(transition(
                "record_post_dedup", native_list=initial_native, archived_orphans=[],
            ))
        self.assertEqual(first["status"], "archive_required")
        self.assertEqual(first["archive_required"], [{"thread_id": OTHER, "operation_id": old_operation_id}])
        self.assertEqual(first["receipt"]["orphan_duplicates"][0]["status"], "archive_required")
        with self.assertRaisesRegex(handoff.HandoffError, "post-dedup proof"):
            self.release()

        archived_native = native_list([
            native_thread(OTHER, start + 1_000, archived=True),
            native_thread(SUCCESSOR, receipt["creation_attempts"][1]["started_at_epoch_ms"] + 1_000),
        ], tool_ref="native:list_threads:after-archive")
        with patch.object(handoff, "_scan_local_creation_evidence", return_value=local):
            final = self.call(transition(
                "record_post_dedup", native_list=archived_native,
                archived_orphans=[{
                    "thread_id": OTHER,
                    "operation_id": old_operation_id,
                    "archive_tool_ref": "archive_thread:orphan-readback",
                }],
            ))
        self.assertEqual(final["status"], "post_dedup_recorded")
        self.assertTrue(handoff._post_dedup_valid(final["receipt"]))
        release = self.release()
        self.assertTrue(release["ownership_released"])
        self.call(transition(
            "record_archived", archived_thread_id=SOURCE, tool_ref="source-archive-readback",
            release_id=release["release_id"],
        ))
        accepted = self.accept(operation_id=operation_id)
        self.assertEqual(accepted["release_id"], release["release_id"])
        self.assertEqual(accepted["operation_id"], operation_id)
        repeated = self.accept(operation_id=operation_id)
        self.assertTrue(repeated["idempotent"])
        late_orphan = self.call(self.bootstrap_request(successor_thread_id=OTHER, operation_id=old_operation_id))
        self.assertEqual(late_orphan["status"], "orphan_duplicate")
        self.assertEqual(late_orphan["canonical_successor_thread_id"], SUCCESSOR)

    def test_windows_path_comparison_accepts_only_standard_extended_drive_prefix(self):
        self.assertTrue(handoff._same_windows_path(r"\\?\D:\Project", r"D:\Project"))
        dot_segment_path = r"\\?\D:\Project\Child\.."
        self.assertTrue(handoff._same_windows_path(dot_segment_path, dot_segment_path))
        self.assertFalse(handoff._same_windows_path(dot_segment_path, r"D:\Project"))
        self.assertFalse(handoff._same_windows_path(r"\\?\D:\Project", r"D:\Other"))
        self.assertFalse(handoff._same_windows_path(r"\\?\UNC\server\share", r"\\server\share"))
        self.assertFalse(handoff._same_windows_path(r"\\.\D:\Project", r"D:\Project"))
        self.assertFalse(handoff._same_windows_path(r"\\?\D:relative", r"D:relative"))

    def test_local_scan_reads_create_thread_function_output_and_preview_fallback(self):
        from datetime import date, datetime, timezone

        now_ms = time.time_ns() // 1_000_000
        started_at = now_ms - 2_000
        created_at = now_ms - 500
        created_iso = datetime.fromtimestamp(created_at / 1000, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        codex_root = self.base / "codex"
        sessions = codex_root / "sessions"
        day = date.fromtimestamp(started_at / 1000)
        day_dir = sessions / day.strftime("%Y") / day.strftime("%m") / day.strftime("%d")
        day_dir.mkdir(parents=True)
        session_path = day_dir / f"rollout-{OTHER}.jsonl"
        source_marker = f"CUX_ROTATION_SOURCE_THREAD_ID={SOURCE}"
        operation_id = "55555555-5555-4555-8555-555555555555"
        wrong_operation = f"CUX_ROTATION_OPERATION_ID={THIRD}"
        operation_marker = f"CUX_ROTATION_OPERATION_ID={operation_id}"
        create_output = f"<codex_delegation>\n<input>\n{source_marker}\n{operation_marker}\n</input>\n</codex_delegation>"
        extended_native_cwd = "\\\\?\\" + NATIVE_IDENTITY["cwd"]
        records = [
            {"timestamp": created_iso, "type": "session_meta", "payload": {
                "id": OTHER, "cwd": extended_native_cwd, "project_id": None,
                "created_at": created_iso, "title": "Generated title",
            }},
            {"timestamp": created_iso, "type": "response_item", "payload": {
                "type": "message", "role": "user", "content": [{"type": "input_text", "text": f"Injected AGENTS\n{source_marker}\n{wrong_operation}"}],
            }},
            {"timestamp": created_iso, "type": "response_item", "payload": {
                "type": "function_call_output", "name": "create_thread", "namespace": "codex_app",
                "output": create_output,
            }},
        ]
        session_path.write_text("".join(json.dumps(item) + "\n" for item in records), encoding="utf-8")
        db_path = codex_root / "state_5.sqlite"
        connection = sqlite3.connect(db_path)
        try:
            connection.execute(
                "CREATE TABLE threads (id TEXT, rollout_path TEXT, created_at INTEGER, created_at_ms INTEGER, "
                "cwd TEXT, title TEXT, first_user_message TEXT, preview TEXT, archived INTEGER, project_id TEXT)"
            )
            connection.execute(
                "INSERT INTO threads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (OTHER, str(session_path), created_at // 1000, created_at, extended_native_cwd,
                 "Generated title", "Injected AGENTS", create_output, 0, None),
            )
            connection.commit()
        finally:
            connection.close()
        index_path = codex_root / "session_index.jsonl"
        index_path.write_text(json.dumps({
            "id": OTHER, "thread_name": "Generated title", "updated_at": created_iso,
        }) + "\n", encoding="utf-8")

        with patch.object(handoff, "_codex_data_root", return_value=codex_root):
            result = handoff._scan_local_creation_evidence(
                source_id=SOURCE, operation_ids=[operation_id], identity=NATIVE_IDENTITY,
                successor_title=SUCCESSOR_TITLE, started_at_epoch_ms=started_at,
            )
        self.assertTrue(result["complete"])
        self.assertEqual(result["candidates"], [{"thread_id": OTHER, "operation_id": operation_id}])
        self.assertEqual(result["ambiguous_thread_ids"], [])

    def _write_scanner_rollout(self, path, *, meta, created_iso, create_output=None):
        records = [{"timestamp": created_iso, "type": "session_meta", "payload": meta}]
        if create_output is not None:
            records.append({
                "timestamp": created_iso,
                "type": "response_item",
                "payload": {
                    "type": "function_call_output", "name": "create_thread",
                    "namespace": "codex_app", "output": create_output,
                },
            })
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")

    def test_local_scan_excludes_explicit_sqlite_services_and_keeps_candidates_fail_closed(self):
        from datetime import date, datetime, timezone

        now_ms = time.time_ns() // 1_000_000
        started_at = now_ms - 2_000
        created_at = now_ms - 500
        created_iso = datetime.fromtimestamp(created_at / 1000, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        codex_root = self.base / "codex-sqlite-service-sources"
        day = date.fromtimestamp(started_at / 1000)
        day_dir = codex_root / "sessions" / day.strftime("%Y") / day.strftime("%m") / day.strftime("%d")
        day_dir.mkdir(parents=True)
        operation_id = "55555555-5555-4555-8555-555555555555"
        marker = f"CUX_ROTATION_SOURCE_THREAD_ID={SOURCE}\nCUX_ROTATION_OPERATION_ID={operation_id}"
        subagent_id = "70000000-0000-4000-8000-000000000001"
        guardian_missing_id = "70000000-0000-4000-8000-000000000002"
        guardian_rollout_id = "70000000-0000-4000-8000-000000000003"
        structured_subagent_id = "70000000-0000-4000-8000-000000000004"
        unknown_source_id = "70000000-0000-4000-8000-000000000005"
        unknown_dedicated_id = "70000000-0000-4000-8000-000000000006"
        candidate_id = OTHER
        subagent_source = json.dumps({"subagent": {"thread_spawn": {
            "parent_thread_id": SOURCE, "depth": 1, "agent_path": "/root/scanner-worker",
        }}})
        guardian_source = json.dumps({"subagent": {"other": "guardian"}})
        unknown_source = json.dumps({"subagent": {"other": "unrecognized"}})
        missing_guardian_path = day_dir / f"rollout-{guardian_missing_id}.jsonl"
        guardian_path = day_dir / f"rollout-{guardian_rollout_id}.jsonl"
        subagent_path = day_dir / f"rollout-{subagent_id}.jsonl"
        structured_path = day_dir / f"rollout-{structured_subagent_id}.jsonl"
        subagent_path.write_text("{malformed service rollout\n", encoding="utf-8")
        guardian_path.write_text("{malformed guardian rollout\n", encoding="utf-8")
        structured_path.write_text("{malformed structured subagent rollout\n", encoding="utf-8")

        def row(thread_id, rollout_path, *, source, thread_source, message="", created=True, archived=0):
            return (
                thread_id, str(rollout_path), created_at // 1000 if created else None,
                created_at if created else None, NATIVE_IDENTITY["cwd"], "Scanner source",
                message, "", archived, PROJECT, source, thread_source,
            )

        db_path = codex_root / "state_5.sqlite"
        connection = sqlite3.connect(db_path)
        try:
            connection.execute(
                "CREATE TABLE threads (id TEXT, rollout_path TEXT, created_at INTEGER, created_at_ms INTEGER, "
                "cwd TEXT, title TEXT, first_user_message TEXT, preview TEXT, archived INTEGER, "
                "project_id TEXT, source TEXT, thread_source TEXT)"
            )
            connection.executemany(
                "INSERT INTO threads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    row(subagent_id, subagent_path, source=json.dumps({"vscode": {}}),
                        thread_source="subagent", message=marker, created=False, archived=1),
                    row(guardian_missing_id, missing_guardian_path, source=guardian_source,
                        thread_source="guardian_review", message=marker),
                    row(guardian_rollout_id, guardian_path, source=guardian_source,
                        thread_source="subagent", message=marker),
                    row(structured_subagent_id, structured_path, source=subagent_source,
                        thread_source=None, message=marker),
                    row(unknown_source_id, day_dir / "missing-unknown-source.jsonl",
                        source=unknown_source, thread_source=None),
                    row(unknown_dedicated_id, day_dir / "missing-unknown-dedicated.jsonl",
                        source=subagent_source, thread_source="unknown_source"),
                    row(candidate_id, day_dir / "candidate.jsonl",
                        source=guardian_source, thread_source="agent_created_thread", message=marker),
                ],
            )
            connection.commit()
        finally:
            connection.close()
        (codex_root / "session_index.jsonl").write_text("".join(
            json.dumps({"id": thread_id, "thread_name": SUCCESSOR_TITLE, "updated_at": created_iso}) + "\n"
            for thread_id in (subagent_id, guardian_missing_id, guardian_rollout_id, structured_subagent_id)
        ), encoding="utf-8")

        def scan(*, read_guardian_decisions):
            return handoff._scan_local_creation_evidence(
                source_id=SOURCE, operation_ids=[operation_id], identity=NATIVE_IDENTITY,
                successor_title=SUCCESSOR_TITLE, started_at_epoch_ms=started_at,
                read_guardian_decisions=read_guardian_decisions,
            )

        with patch.object(handoff, "_codex_data_root", return_value=codex_root):
            with patch.object(handoff, "_scan_guardian_rollout", side_effect=AssertionError("Guardian rollout must not be read")):
                skipped = scan(read_guardian_decisions=False)
            self.assertTrue(skipped["complete"])
            self.assertEqual(skipped["candidates"], [{"thread_id": candidate_id, "operation_id": operation_id}])
            self.assertIn(unknown_source_id, skipped["ambiguous_thread_ids"])
            self.assertIn(unknown_dedicated_id, skipped["ambiguous_thread_ids"])
            service_ids = {
                subagent_id, guardian_missing_id, guardian_rollout_id, structured_subagent_id,
            }
            evidence_ids = set(skipped["ambiguous_thread_ids"])
            evidence_ids.update(skipped["index_only_ambiguous_thread_ids"])
            evidence_ids.update(skipped["migration_target_cwd_thread_ids"])
            evidence_ids.update(skipped["exact_identity_cwd_thread_ids"])
            evidence_ids.update(skipped["migration_conflicting_thread_ids"])
            evidence_ids.update(skipped["foreign_source_thread_ids"])
            evidence_ids.update(item["thread_id"] for item in skipped["candidates"])
            evidence_ids.update(item["thread_id"] for item in skipped["superseded_candidates"])
            self.assertTrue(service_ids.isdisjoint(evidence_ids))
            self.assertEqual(skipped["confirmed_worker_ids"], [])

            guardian_path.unlink()
            missing_rollout = scan(read_guardian_decisions=True)
        self.assertTrue(missing_rollout["complete"])
        self.assertTrue(missing_rollout["guardian_decision_complete"])
        self.assertNotIn(guardian_missing_id, missing_rollout["ambiguous_thread_ids"])
        self.assertNotIn(guardian_missing_id, {item["thread_id"] for item in missing_rollout["candidates"]})

    def test_local_scan_keeps_malformed_guardian_decision_separate_from_candidate_completeness(self):
        from datetime import date, datetime, timezone

        now_ms = time.time_ns() // 1_000_000
        started_at = now_ms - 2_000
        created_at = now_ms - 500
        created_iso = datetime.fromtimestamp(created_at / 1000, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        guardian_id = "80000000-0000-4000-8000-000000000001"
        codex_root = self.base / "codex-malformed-guardian"
        day = date.fromtimestamp(started_at / 1000)
        day_dir = codex_root / "sessions" / day.strftime("%Y") / day.strftime("%m") / day.strftime("%d")
        guardian_path = day_dir / f"rollout-{guardian_id}.jsonl"
        self._write_scanner_rollout(guardian_path, meta={
            "id": guardian_id, "cwd": NATIVE_IDENTITY["cwd"], "project_id": PROJECT,
            "created_at": created_iso, "title": "Guardian", "thread_source": "guardian_review",
            "parent_thread_id": SOURCE, "source": {"subagent": {"other": "guardian"}},
        }, created_iso=created_iso)
        with guardian_path.open("a", encoding="utf-8") as stream:
            stream.write("{malformed trailing record\n")
        db_path = codex_root / "state_5.sqlite"
        connection = sqlite3.connect(db_path)
        try:
            connection.execute(
                "CREATE TABLE threads (id TEXT, rollout_path TEXT, created_at INTEGER, created_at_ms INTEGER, "
                "cwd TEXT, title TEXT, first_user_message TEXT, preview TEXT, archived INTEGER, "
                "project_id TEXT, source TEXT, thread_source TEXT)"
            )
            connection.execute(
                "INSERT INTO threads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (guardian_id, str(guardian_path), created_at // 1000, created_at, NATIVE_IDENTITY["cwd"],
                 "Guardian", "", "", 0, PROJECT, json.dumps({"subagent": {"other": "guardian"}}),
                 "guardian_review"),
            )
            connection.commit()
        finally:
            connection.close()

        with patch.object(handoff, "_codex_data_root", return_value=codex_root):
            result = handoff._scan_local_creation_evidence(
                source_id=SOURCE, operation_ids=["55555555-5555-4555-8555-555555555555"],
                identity=NATIVE_IDENTITY, successor_title=SUCCESSOR_TITLE,
                started_at_epoch_ms=started_at,
            )
        self.assertTrue(result["complete"])
        self.assertFalse(result["guardian_decision_complete"])
        self.assertEqual(result["candidates"], [])
        self.assertEqual(result["ambiguous_thread_ids"], [])
        self.assertEqual(result["confirmed_worker_ids"], [])

    def test_migration_index_title_uses_exact_target_cwd_and_native_candidate(self):
        from datetime import date, datetime, timezone

        now_ms = time.time_ns() // 1_000_000
        started_at = now_ms - 2_000
        created_at = now_ms - 500
        created_iso = datetime.fromtimestamp(created_at / 1000, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        operation_id = "55555555-5555-4555-8555-555555555555"
        codex_root = self.base / "codex-migration"
        day = date.fromtimestamp(started_at / 1000)
        day_dir = codex_root / "sessions" / day.strftime("%Y") / day.strftime("%m") / day.strftime("%d")
        day_dir.mkdir(parents=True)
        session_path = day_dir / f"rollout-{SUCCESSOR}.jsonl"
        source_marker = f"CUX_ROTATION_SOURCE_THREAD_ID={SOURCE}"
        operation_marker = f"CUX_ROTATION_OPERATION_ID={operation_id}"
        create_output = f"<codex_delegation>\n<input>\n{source_marker}\n{operation_marker}\n</input>\n</codex_delegation>"
        extended_target_cwd = "\\\\?\\" + MIGRATION_SUCCESSOR_CWD
        records = [
            {"timestamp": created_iso, "type": "session_meta", "payload": {
                "id": SUCCESSOR, "cwd": extended_target_cwd, "project_id": None,
                "created_at": created_iso, "title": SUCCESSOR_TITLE,
            }},
            {"timestamp": created_iso, "type": "response_item", "payload": {
                "type": "function_call_output", "name": "create_thread", "namespace": "codex_app",
                "output": create_output,
            }},
        ]
        session_path.write_text("".join(json.dumps(item) + "\n" for item in records), encoding="utf-8")
        db_path = codex_root / "state_5.sqlite"
        connection = sqlite3.connect(db_path)
        try:
            connection.execute(
                "CREATE TABLE threads (id TEXT, rollout_path TEXT, created_at INTEGER, created_at_ms INTEGER, "
                "cwd TEXT, title TEXT, archived INTEGER, project_id TEXT, first_user_message TEXT, preview TEXT)"
            )
            connection.execute(
                "INSERT INTO threads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (SUCCESSOR, str(session_path), created_at // 1000, created_at, MIGRATION_SUCCESSOR_CWD,
                 SUCCESSOR_TITLE, 0, None, create_output, ""),
            )
            connection.commit()
        finally:
            connection.close()
        index_path = codex_root / "session_index.jsonl"
        index_path.write_text("".join(json.dumps({
            "id": thread_id, "thread_name": SUCCESSOR_TITLE, "updated_at": created_iso,
        }) + "\n" for thread_id in (SUCCESSOR, OTHER)), encoding="utf-8")
        target_identity = {**MIGRATION_SOURCE_IDENTITY, "cwd": MIGRATION_SUCCESSOR_CWD}

        def scan_pair():
            with patch.object(handoff, "_codex_data_root", return_value=codex_root):
                source_local = handoff._scan_local_creation_evidence(
                    source_id=SOURCE, operation_ids=[operation_id], identity=MIGRATION_SOURCE_IDENTITY,
                    successor_title=SUCCESSOR_TITLE, started_at_epoch_ms=started_at,
                    migration_target_cwd=MIGRATION_SUCCESSOR_CWD,
                )
                target_local = handoff._scan_local_creation_evidence(
                    source_id=SOURCE, operation_ids=[operation_id], identity=target_identity,
                    successor_title=SUCCESSOR_TITLE, started_at_epoch_ms=started_at,
                )
            return source_local, target_local

        def write_runtime(*, sqlite_cwd, sqlite_project, meta_cwd, meta_project):
            connection = sqlite3.connect(db_path)
            try:
                connection.execute(
                    "UPDATE threads SET cwd = ?, project_id = ? WHERE id = ?",
                    (sqlite_cwd, sqlite_project, SUCCESSOR),
                )
                connection.commit()
            finally:
                connection.close()
            records[0]["payload"].update({"cwd": meta_cwd, "project_id": meta_project})
            session_path.write_text("".join(json.dumps(item) + "\n" for item in records), encoding="utf-8")

        source_local, target_local = scan_pair()
        self.assertTrue(source_local["complete"])
        self.assertTrue(target_local["complete"])
        self.assertIn(SUCCESSOR, source_local["index_only_ambiguous_thread_ids"])
        self.assertIn(SUCCESSOR, source_local["migration_target_cwd_thread_ids"])
        self.assertIn(OTHER, source_local["ambiguous_thread_ids"])
        self.assertEqual(target_local["candidates"], [{"thread_id": SUCCESSOR, "operation_id": operation_id}])
        self.assertIn(SUCCESSOR, target_local["exact_identity_cwd_thread_ids"])

        native = native_list([native_thread(SUCCESSOR, created_at)])
        native_wrong_project = native_list([native_thread(SUCCESSOR, created_at, project_id="project-beta")])
        handoff._corroborate_cwd_migration_index_id(
            source_local, target_local, native_wrong_project, MIGRATION_SOURCE_IDENTITY, SUCCESSOR,
            operation_id, (started_at // 1000) * 1000,
        )
        self.assertIn(SUCCESSOR, source_local["ambiguous_thread_ids"])
        handoff._corroborate_cwd_migration_index_id(
            source_local, target_local, native, MIGRATION_SOURCE_IDENTITY, SUCCESSOR,
            operation_id, (started_at // 1000) * 1000,
        )
        self.assertNotIn(SUCCESSOR, source_local["ambiguous_thread_ids"])
        self.assertIn(OTHER, source_local["ambiguous_thread_ids"])
        self.assertIn(OTHER, target_local["ambiguous_thread_ids"])
        self.assertTrue(source_local["complete"])
        self.assertTrue(target_local["complete"])

        conflicting_cwd = MIGRATION_SUCCESSOR_CWD.replace("F:", "E:", 1)
        conflict_cases = [
            (conflicting_cwd, None, extended_target_cwd, None),
            (MIGRATION_SUCCESSOR_CWD, None, "\\\\?\\" + conflicting_cwd, None),
            (MIGRATION_SUCCESSOR_CWD, "project-beta", extended_target_cwd, None),
            (MIGRATION_SUCCESSOR_CWD, None, extended_target_cwd, "project-beta"),
        ]
        for sqlite_cwd, sqlite_project, meta_cwd, meta_project in conflict_cases:
            write_runtime(
                sqlite_cwd=sqlite_cwd, sqlite_project=sqlite_project,
                meta_cwd=meta_cwd, meta_project=meta_project,
            )
            source_conflict, target_conflict = scan_pair()
            self.assertTrue(source_conflict["complete"])
            self.assertTrue(target_conflict["complete"])
            self.assertEqual(target_conflict["candidates"], [{"thread_id": SUCCESSOR, "operation_id": operation_id}])
            self.assertIn(SUCCESSOR, source_conflict["migration_conflicting_thread_ids"])
            self.assertIn(SUCCESSOR, target_conflict["migration_conflicting_thread_ids"])
            handoff._corroborate_cwd_migration_index_id(
                source_conflict, target_conflict, native, MIGRATION_SOURCE_IDENTITY, SUCCESSOR,
                operation_id, (started_at // 1000) * 1000,
            )
            self.assertIn(SUCCESSOR, source_conflict["ambiguous_thread_ids"])

    def test_blank_sqlite_title_requires_distinct_native_title_for_unmarked_noise(self):
        codex_root = self.base / "codex-blank-title"
        (codex_root / "sessions").mkdir(parents=True)
        started_at = time.time_ns() // 1_000_000 - 2_000
        created_at = started_at + 500
        connection = sqlite3.connect(codex_root / "state_5.sqlite")
        try:
            connection.execute(
                "CREATE TABLE threads (id TEXT, rollout_path TEXT, created_at INTEGER, created_at_ms INTEGER, "
                "cwd TEXT, title TEXT, archived INTEGER, project_id TEXT, first_user_message TEXT, preview TEXT)"
            )
            connection.execute(
                "INSERT INTO threads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (THIRD, "", created_at // 1000, created_at, NATIVE_IDENTITY["cwd"], "", 0, "", "", ""),
            )
            connection.commit()
        finally:
            connection.close()
        with patch.object(handoff, "_codex_data_root", return_value=codex_root):
            scan = handoff._scan_local_creation_evidence(
                source_id=SOURCE, operation_ids=["66666666-6666-4666-8666-666666666666"],
                identity=NATIVE_IDENTITY, successor_title=SUCCESSOR_TITLE, started_at_epoch_ms=started_at,
            )
        self.assertTrue(scan["complete"])
        self.assertIn(THIRD, scan["ambiguous_thread_ids"])
        self.assertIn(THIRD, scan["unmarked_database_thread_ids"])
        for title, expected in (("Other active project chat", {THIRD}), (SUCCESSOR_TITLE, set()), ("", set())):
            with self.subTest(native_title=title):
                native = native_list([native_thread(THIRD, created_at, title=title)])
                self.assertEqual(handoff._confirmed_unmarked_database_noise_ids(
                    [(scan, NATIVE_IDENTITY["cwd"])], native, identity=NATIVE_IDENTITY,
                    successor_title=SUCCESSOR_TITLE, created_not_before=started_at,
                ), expected)

    def test_local_scan_keeps_foreign_source_and_superseded_markers_distinct_from_ambiguity(self):
        codex_root = self.base / "codex"
        (codex_root / "sessions").mkdir(parents=True)
        db_path = codex_root / "state_5.sqlite"
        old_operation_id = "55555555-5555-4555-8555-555555555555"
        operation_id = "66666666-6666-4666-8666-666666666666"
        foreign_source_id = "77777777-7777-4777-8777-777777777777"
        started_at = time.time_ns() // 1_000_000 - 2_000
        created_at = started_at + 500
        connection = sqlite3.connect(db_path)
        try:
            connection.execute(
                "CREATE TABLE threads (id TEXT, rollout_path TEXT, created_at INTEGER, created_at_ms INTEGER, "
                "cwd TEXT, title TEXT, archived INTEGER, project_id TEXT, first_user_message TEXT, preview TEXT)"
            )
            rows = [
                (SUCCESSOR, "active", SOURCE, operation_id, 0),
                (OTHER, "foreign", foreign_source_id, old_operation_id, 0),
                (THIRD, "superseded", SOURCE, old_operation_id, 1),
            ]
            for thread_id, prompt, source_id, operation, archived in rows:
                marker = (
                    f"CUX_ROTATION_SOURCE_THREAD_ID={source_id}\n"
                    f"CUX_ROTATION_OPERATION_ID={operation}"
                )
                connection.execute(
                    "INSERT INTO threads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (thread_id, "", created_at // 1000, created_at, NATIVE_IDENTITY["cwd"],
                     SUCCESSOR_TITLE, archived, PROJECT, prompt + "\n" + marker, ""),
                )
            connection.commit()
        finally:
            connection.close()

        with patch.object(handoff, "_codex_data_root", return_value=codex_root):
            result = handoff._scan_local_creation_evidence(
                source_id=SOURCE, operation_ids=[operation_id],
                superseded_operation_ids=[old_operation_id], identity=NATIVE_IDENTITY,
                successor_title=SUCCESSOR_TITLE, started_at_epoch_ms=started_at,
            )
        self.assertTrue(result["complete"])
        self.assertEqual(result["candidates"], [{"thread_id": SUCCESSOR, "operation_id": operation_id}])
        self.assertEqual(result["foreign_source_thread_ids"], [OTHER])
        self.assertEqual(result["superseded_candidates"], [{"thread_id": THIRD, "operation_id": old_operation_id}])
        self.assertEqual(result["ambiguous_thread_ids"], [])

        connection = sqlite3.connect(db_path)
        try:
            connection.execute(
                "INSERT INTO threads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("88888888-8888-4888-8888-888888888888", "", created_at // 1000, created_at,
                 NATIVE_IDENTITY["cwd"], SUCCESSOR_TITLE, 1, PROJECT, "unmarked", ""),
            )
            connection.commit()
        finally:
            connection.close()
        with patch.object(handoff, "_codex_data_root", return_value=codex_root):
            ambiguous = handoff._scan_local_creation_evidence(
                source_id=SOURCE, operation_ids=[operation_id],
                superseded_operation_ids=[old_operation_id], identity=NATIVE_IDENTITY,
                successor_title=SUCCESSOR_TITLE, started_at_epoch_ms=started_at,
            )
        self.assertIn("88888888-8888-4888-8888-888888888888", ambiguous["ambiguous_thread_ids"])


class SuccessorProfileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        root_patch = patch.object(handoff, "_codex_data_root", return_value=self.base)
        root_patch.start()
        self.addCleanup(root_patch.stop)
        self.addCleanup(self.temp.cleanup)
        runtime = patch.dict(os.environ, {"CODEX_THREAD_ID": SOURCE})
        runtime.start()
        self.addCleanup(runtime.stop)

    def configure(self, model, effort="xhigh"):
        (self.base / "config.toml").write_text(
            f'model = "{model}"\nmodel_reasoning_effort = "{effort}"\n[profiles.other]\n'
            'model = "ignored"\n', encoding="utf-8",
        )

    def call(self, request):
        return handoff.handle(request, root_override=self.base / "handoffs")

    def rollout(self, thread_id, records, *, meta_id=None, archived=False):
        directory = self.base / ("archived_sessions" if archived else "sessions/2026/12/20")
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"rollout-2026-12-20T12-00-00-{thread_id}.jsonl"
        entries = [{"type": "session_meta", "payload": {"id": meta_id or thread_id}}]
        entries.extend({"type": "turn_context", "payload": item} for item in records)
        path.write_text("".join(json.dumps(item) + "\n" for item in entries), encoding="utf-8")
        return path

    def test_source_runtime_overrides_opposite_config(self):
        for model, config, effort in (("gpt-6.3-astra", "gpt-6.2-sol", "max"),
                                      ("gpt-6.2-sol", "gpt-6.3-astra", "xhigh")):
            with self.subTest(model=model):
                self.configure(config, "max" if effort == "xhigh" else "xhigh")
                self.rollout(SOURCE, [{"model": model, "effort": effort}])
                expected = {"successor_model": model, "successor_thinking": effort}
                self.assertEqual(self.call(transition("successor_profile")), expected)
                self.assertEqual(self.call(transition("successor_profile", successor_thinking=effort)), expected)
                with self.assertRaisesRegex(handoff.HandoffError, "conflicts"):
                    self.call(transition("successor_profile", successor_thinking="xhigh" if effort == "max" else "max"))

    def test_source_latest_context_and_missing_or_unsupported_values(self):
        self.configure("gpt-6.2-sol", "max")
        self.rollout(OTHER, [{"model": "gpt-6.3-astra", "effort": "xhigh"}])
        self.assertEqual(self.call(transition("successor_profile"))["successor_model"], "gpt-6.2-sol")
        self.rollout(SOURCE, [{"model": "gpt-6.3-astra", "effort": "max"}], meta_id=OTHER)
        self.assertEqual(self.call(transition("successor_profile"))["successor_model"], "gpt-6.2-sol")
        path = self.rollout(SOURCE, [{"model": "gpt-6.3-astra", "effort": "max"},
                                     {"model": "unsupported", "effort": "xhigh"}])
        self.assertEqual(self.call(transition("successor_profile")), {
            "successor_model": "gpt-6.2-sol", "successor_thinking": "max",
        })
        self.rollout(SOURCE, [{"model": "gpt-6.3-astra", "effort": "high"}])
        with path.open("a", encoding="utf-8") as stream:
            stream.write('{"type":')
        self.assertEqual(self.call(transition("successor_profile")), {
            "successor_model": "gpt-6.3-astra", "successor_thinking": "xhigh",
        })
        self.assertEqual(self.call(transition("successor_profile", successor_thinking="max"))["successor_thinking"], "max")
        self.rollout(SOURCE, [{}])
        self.assertEqual(self.call(transition("successor_profile"))["successor_model"], "gpt-6.2-sol")

    def test_duplicate_source_rollouts_and_chronological_conflicts(self):
        self.configure("gpt-6.2-sol")
        source = self.rollout(SOURCE, [{"model": "gpt-6.3-astra", "effort": "max"}])
        archived = self.rollout(SOURCE, [{"model": "gpt-6.3-astra", "effort": "max"}], archived=True)
        self.assertEqual(self.call(transition("successor_profile"))["successor_model"], "gpt-6.3-astra")

        def set_context(path, model, effort, timestamp):
            records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
            records[-1].update(timestamp=timestamp, payload={"model": model, "effort": effort})
            path.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")

        set_context(source, "gpt-6.3-astra", "max", "2026-12-20T12:01:00Z")
        set_context(archived, "gpt-6.2-sol", "xhigh", "2026-12-20T12:00:00Z")
        self.assertEqual(self.call(transition("successor_profile")), {
            "successor_model": "gpt-6.3-astra", "successor_thinking": "max",
        })
        set_context(archived, "gpt-6.2-sol", "xhigh", "2026-12-20T12:01:00Z")
        self.assertEqual(self.call(transition("successor_profile"))["successor_model"], "gpt-6.2-sol")
        set_context(archived, "gpt-6.2-sol", "xhigh", None)
        self.assertEqual(self.call(transition("successor_profile"))["successor_model"], "gpt-6.2-sol")

        self.configure("gpt-6.2-sol", "max")
        set_context(archived, "gpt-6.3-astra", "xhigh", "2026-12-20T12:00:00Z")
        self.assertEqual(self.call(transition("successor_profile")), {
            "successor_model": "gpt-6.3-astra", "successor_thinking": "max",
        })
        set_context(archived, "unsupported", "xhigh", "2026-12-20T12:02:00Z")
        self.assertEqual(self.call(transition("successor_profile")), {
            "successor_model": "gpt-6.2-sol", "successor_thinking": "max",
        })

        timestamp = "2026-12-20T12:01:00Z"
        for source_timestamp, archived_timestamp in ((timestamp, timestamp), (timestamp, None), (None, None)):
            with self.subTest(source_timestamp=source_timestamp, archived_timestamp=archived_timestamp):
                set_context(source, "gpt-6.3-astra", "max", source_timestamp)
                set_context(archived, "gpt-6.3-astra", "xhigh", archived_timestamp)
                self.assertEqual(self.call(transition("successor_profile")), {
                    "successor_model": "gpt-6.3-astra", "successor_thinking": "xhigh",
                })
                self.assertEqual(self.call(transition("successor_profile", successor_thinking="max")), {
                    "successor_model": "gpt-6.3-astra", "successor_thinking": "max",
                })

    def test_duplicate_source_rollouts_skip_copies_without_turn_context(self):
        self.configure("gpt-6.2-sol")
        context = [{"model": "gpt-6.3-astra", "effort": "max"}]
        expected = {"successor_model": "gpt-6.3-astra", "successor_thinking": "max"}
        self.rollout(SOURCE, context)
        self.rollout(SOURCE, [], archived=True)
        self.assertEqual(self.call(transition("successor_profile")), expected)

        self.rollout(SOURCE, [])
        self.rollout(SOURCE, context, archived=True)
        self.assertEqual(self.call(transition("successor_profile")), expected)

        self.rollout(SOURCE, [], archived=True)
        self.assertEqual(self.call(transition("successor_profile")), {
            "successor_model": "gpt-6.2-sol", "successor_thinking": "xhigh",
        })

    def test_legacy_prepared_override_is_hint_on_refresh_and_mark(self):
        self.configure("gpt-6.2-sol")
        self.call(prepare_request(successor_thinking="xhigh"))
        self.rollout(SOURCE, [{"model": "gpt-6.3-astra", "effort": "max"}])
        with self.assertRaisesRegex(handoff.HandoffError, "profile changed"):
            self.call(drained_transition("mark_pending_creation"))
        with self.assertRaisesRegex(handoff.HandoffError, "conflicts"):
            self.call(prepare_request(action="refresh_checkpoint", successor_thinking="xhigh"))
        refreshed = self.call(prepare_request(action="refresh_checkpoint"))
        expected = {"successor_model": "gpt-6.3-astra", "successor_thinking": "max"}
        self.assertEqual(refreshed["receipt"]["successor_profile"], expected)
        self.assertEqual(self.call(drained_transition("mark_pending_creation"))["receipt"]["successor_profile"], expected)

    def test_runtime_changes_refresh_prepared_but_preserve_started_profile(self):
        self.configure("gpt-6.2-sol")
        self.rollout(SOURCE, [{"model": "gpt-6.3-astra", "effort": "max"}])
        prepared = self.call(prepare_request())
        profile = prepared["receipt"]["successor_profile"]
        self.assertEqual(profile, {"successor_model": "gpt-6.3-astra", "successor_thinking": "max"})
        self.rollout(SOURCE, [{"model": "gpt-6.2-sol", "effort": "xhigh"}])
        with self.assertRaisesRegex(handoff.HandoffError, "profile changed"):
            self.call(drained_transition("mark_pending_creation"))
        self.call(prepare_request(action="refresh_checkpoint"))
        pending = self.call(drained_transition("mark_pending_creation"))
        self.assertEqual(pending["receipt"]["successor_profile"]["successor_model"], "gpt-6.2-sol")
        self.rollout(SOURCE, [{"model": "gpt-6.3-astra", "effort": "max"}])
        with patch.object(handoff, "_source_runtime_profile", side_effect=AssertionError("started profile recalculated")):
            self.assertEqual(self.call(transition("status"))["receipt"]["successor_profile"],
                             pending["receipt"]["successor_profile"])

    def test_selects_root_model_and_explicit_max_in_both_directions(self):
        for model in ("gpt-6.2-sol", "gpt-6.3-astra"):
            self.configure(model)
            self.assertEqual(self.call(transition("successor_profile")), {
                "successor_model": model, "successor_thinking": "xhigh",
            })
            self.assertEqual(self.call(transition("successor_profile", successor_thinking="max"))["successor_thinking"], "max")
            self.configure(model, "max")
            self.assertEqual(self.call(transition("successor_profile"))["successor_thinking"], "max")
        self.configure("unsupported")
        with self.assertRaises(handoff.HandoffError):
            self.call(transition("successor_profile"))

    def test_profile_is_read_only_and_toml_multiline_values_are_not_settings(self):
        config = self.base / "config.toml"
        config.write_text('note = """\nmodel = "gpt-6.2-sol"\n[not.a.table]\n"""\n'
                          'model = "gpt-6.3-astra"\n', encoding="utf-8")
        original = config.read_bytes()
        self.assertEqual(self.call(transition("successor_profile", successor_thinking="max")), {
            "successor_model": "gpt-6.3-astra", "successor_thinking": "max",
        })
        self.assertEqual(config.read_bytes(), original)
        self.assertFalse((self.base / "handoffs").exists())
        config.write_text('model = "gpt-6.2-sol"\nmodel = "gpt-6.3-astra"\n', encoding="utf-8")
        with self.assertRaises(handoff.HandoffError):
            self.call(transition("successor_profile"))

    def test_prepare_explicit_max_is_preserved_in_pending(self):
        self.configure("gpt-6.2-sol")
        prepared = self.call(prepare_request(successor_thinking="max"))
        profile = prepared["receipt"]["successor_profile"]
        self.assertEqual(profile, {"successor_model": "gpt-6.2-sol", "successor_thinking": "max"})
        pending = self.call(drained_transition("mark_pending_creation", successor_profile=profile))
        self.assertEqual(pending["receipt"]["successor_profile"], profile)

    def test_prepared_receipt_without_profile_can_be_refreshed(self):
        self.configure("gpt-6.2-sol")
        self.call(prepare_request())
        path = self.base / "handoffs" / SOURCE / "CREATION-RECEIPT.json"
        receipt = json.loads(path.read_text(encoding="utf-8"))
        receipt.pop("successor_profile")
        receipt.pop("successor_thinking_override")
        path.write_text(json.dumps(receipt), encoding="utf-8")
        self.assertEqual(self.call(transition("status"))["status"], "prepared")
        refreshed = self.call(prepare_request(action="refresh_checkpoint"))
        self.assertEqual(refreshed["receipt"]["successor_profile"]["successor_model"], "gpt-6.2-sol")

    def test_config_change_requires_refresh_and_pending_keeps_original_pair(self):
        self.configure("gpt-6.2-sol")
        prepared = self.call(prepare_request())
        self.assertIn("gpt-6.2-sol / xhigh", (self.base / "handoffs" / SOURCE / "HANDOFF.md").read_text(encoding="utf-8"))
        self.configure("gpt-6.3-astra", "max")
        with self.assertRaisesRegex(handoff.HandoffError, "profile changed"):
            self.call(drained_transition("mark_pending_creation"))
        self.call(prepare_request(action="refresh_checkpoint"))
        profile = self.call(transition("successor_profile"))
        with self.assertRaisesRegex(handoff.HandoffError, "differs"):
            self.call(drained_transition("mark_pending_creation", successor_profile=prepared["receipt"]["successor_profile"]))
        pending = self.call(drained_transition("mark_pending_creation", successor_profile=profile))
        self.configure("gpt-6.2-sol")
        status = self.call(transition("status"))
        self.assertEqual(status["receipt"]["successor_profile"], profile)
        self.assertEqual(pending["receipt"]["creation_attempts"][0]["successor_profile"], profile)


if __name__ == "__main__":
    unittest.main()
