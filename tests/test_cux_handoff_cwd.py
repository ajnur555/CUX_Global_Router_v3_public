from pathlib import Path
import copy
import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3/tools"))
import test_cux_handoff as handoff_tests
import cux_artifacts_binding_core as binding_core


class CwdMigrationHandleTests(unittest.TestCase):
    def setUp(self):
        self.case = handoff_tests.HandoffTests("runTest")
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        self.addCleanup(self.case.tearDown)
        if os.name == "nt":
            profile = Path(self.case.temp.name) / "profile"
            local = profile / "AppData" / "Local"
            roaming = profile / "AppData" / "Roaming"
            local.mkdir(parents=True)
            roaming.mkdir(parents=True)
            env_patch = patch.dict(os.environ, {
                "USERPROFILE": str(profile),
                "HOME": str(profile),
                "LOCALAPPDATA": str(local),
                "APPDATA": str(roaming),
            })
            env_patch.start()
            self.addCleanup(env_patch.stop)
            self.case.base = local.joinpath(*handoff_tests.HANDOFF_ROOT)

    def test_existing_migrated_second_attempt_reconciles_and_deduplicates(self):
        self.case.test_migrated_second_attempt_reconciles_exact_target_then_dedups_both_roots()

    def test_existing_migration_rejects_wrong_binding(self):
        self.case.test_cwd_migration_rejects_wrong_binding_and_never_proves_absence_or_retry()

    def context(self, identity, roots):
        return binding_core.ProjectContext(
            project_root=self.case.base.resolve(),
            project_id=identity["project_id"],
            thread_id=handoff_tests.SOURCE,
            host_id=identity["host_id"],
            device_id=None,
            project_roots=tuple(roots),
        )

    def migration_intent(self, identity, successor_cwd, operation_id, roots):
        return {
            "source_cwd": identity["cwd"],
            "successor_cwd": successor_cwd,
            "host_id": identity["host_id"],
            "project_id": handoff_tests.PROJECT,
            "operation_id": operation_id,
            "project_list_tool_ref": "native:list_projects:source-and-target-readback",
            "project_roots": list(roots),
        }

    def begin_migration(self, identity):
        prepared = self.case.call(handoff_tests.prepare_request())
        self.assertEqual(prepared["status"], "prepared")
        operation_id = prepared["receipt"]["operation_id"]
        successor_cwd = "F:\\workspace\\source"
        roots = [str(self.case.base.resolve()), identity["cwd"], successor_cwd]
        migration = self.migration_intent(identity, successor_cwd, operation_id, roots)
        context = self.context(identity, roots)
        with patch.object(
            handoff_tests.handoff.handoff_runtime.project,
            "resolve_project_context",
            return_value=context,
        ):
            pending = self.case.call(handoff_tests.drained_transition(
                "mark_pending_creation", native_identity=dict(identity), cwd_migration=migration,
            ))
        self.assertEqual(pending["status"], "pending_creation")
        self.assertEqual(pending["receipt"]["creation_attempt"], 1)
        migration = pending["receipt"]["cwd_migration_intent"]
        self.assertEqual(set(migration["project_roots"]), set(roots))
        self.assertIn(str(self.case.base.resolve()), migration["project_roots"])
        self.assertTrue((self.case.base / handoff_tests.SOURCE / "CREATION-RECEIPT.json").is_file())
        return operation_id, migration, context, pending

    def local_scan(self, identity, migration, operation_id):
        source = handoff_tests.local_evidence(ambiguous=[handoff_tests.SUCCESSOR])
        source["index_only_ambiguous_thread_ids"] = [handoff_tests.SUCCESSOR]
        source["migration_target_cwd_thread_ids"] = [handoff_tests.SUCCESSOR]
        target = handoff_tests.local_evidence([(handoff_tests.SUCCESSOR, operation_id)])

        def scan(**kwargs):
            cwd = kwargs["identity"]["cwd"]
            if cwd == identity["cwd"]:
                return copy.deepcopy(source)
            if cwd == migration["successor_cwd"]:
                return copy.deepcopy(target)
            return handoff_tests.local_evidence(complete=False)

        return scan

    def candidate_readback(self, migration, started_at):
        return {
            **migration,
            "successor_thread_id": handoff_tests.SUCCESSOR,
        }, handoff_tests.native_list(
            [handoff_tests.native_thread(handoff_tests.SUCCESSOR, started_at)],
            tool_ref="native:list_threads:migration-readback",
        )

    def test_direct_migration_without_pending_intent_rejects_before_recording(self):
        identity = dict(handoff_tests.MIGRATION_SOURCE_IDENTITY)
        self.case.call(handoff_tests.prepare_request())
        pending = self.case.call(handoff_tests.drained_transition(
            "mark_pending_creation", native_identity=identity,
        ))["receipt"]
        target = "F:\\workspace\\source"
        roots = [str(self.case.base.resolve()), identity["cwd"], target]
        migration = self.migration_intent(identity, target, pending["operation_id"], roots)
        candidate, native = self.candidate_readback(migration, pending["creation_attempts"][-1]["started_at_epoch_ms"])
        request = handoff_tests.transition(
            "record_created", successor_thread_id=handoff_tests.SUCCESSOR,
            successor_id_kind="thread_id", project_id=handoff_tests.PROJECT,
            tool_ref=native["tool_ref"], operation_id=pending["operation_id"],
            cwd_migration=candidate, native_list={**native, "complete": False},
        )
        with self.assertRaisesRegex(handoff_tests.handoff.HandoffError, "saved first-attempt intent"):
            self.case.call(request)
        del request["cwd_migration"]
        with self.assertRaisesRegex(handoff_tests.handoff.HandoffError, "cwd_migration and native_list together"):
            self.case.call(request)
        receipt = self.case.call(handoff_tests.transition("status"))["receipt"]
        self.assertEqual((receipt["state"], receipt["creation_attempt"]), ("pending_creation", 1))
        self.assertIsNone(receipt["successor_thread_id"])

    def test_prepared_first_attempt_records_direct_migration_and_reads_it_back(self):
        identity = dict(handoff_tests.MIGRATION_SOURCE_IDENTITY)
        operation_id, migration, context, pending = self.begin_migration(identity)
        attempt = pending["receipt"]["creation_attempts"][-1]
        candidate, native = self.candidate_readback(migration, attempt["started_at_epoch_ms"])

        with patch.object(
            handoff_tests.handoff.handoff_runtime.project,
            "resolve_project_context",
            return_value=context,
        ), patch.object(
            handoff_tests.handoff,
            "_scan_local_creation_evidence",
            side_effect=self.local_scan(identity, migration, operation_id),
        ):
            created = self.case.call(handoff_tests.transition(
                "record_created", successor_thread_id=handoff_tests.SUCCESSOR,
                successor_id_kind="thread_id", project_id=handoff_tests.PROJECT,
                tool_ref=native["tool_ref"], operation_id=operation_id,
                cwd_migration=candidate, native_list=native,
            ))

        self.assertEqual(created["status"], "created")
        self.assertEqual(created["receipt"]["creation_attempt"], 1)
        self.assertTrue(created["receipt"]["creation_attempts"][-1]["direct_confirmed"])
        self.assertEqual(created["receipt"]["creation_reconciliations"][-1]["cwd_migration"], candidate)
        with patch.object(
            handoff_tests.handoff.handoff_runtime.project,
            "resolve_project_context",
            return_value=context,
        ):
            first_read = self.case.call(handoff_tests.transition("status"))["receipt"]
            second_read = self.case.call(handoff_tests.transition("status"))["receipt"]
            self.assertEqual(first_read, second_read)
            self.assertEqual(handoff_tests.handoff._current_cwd_migration(second_read), candidate)
            receipt_path = self.case.base / handoff_tests.SOURCE / "CREATION-RECEIPT.json"
            saved = receipt_path.read_bytes()
            damaged = json.loads(saved)
            damaged["creation_reconciliations"][-1].pop("cwd_migration")
            receipt_path.write_text(json.dumps(damaged), encoding="utf-8")
            with self.assertRaises(handoff_tests.handoff.HandoffError):
                self.case.call(handoff_tests.transition("status"))
            with self.assertRaises(handoff_tests.handoff.HandoffError):
                self.case.release()
            receipt_path.write_bytes(saved)
            self.assertTrue(self.case.release()["ownership_released"])
            self.assertTrue(self.case.call(self.case.bootstrap_request())["ownership_released"])
            released = receipt_path.read_bytes()
            damaged = json.loads(released)
            damaged["creation_reconciliations"][-1]["cwd_migration"]["successor_thread_id"] = handoff_tests.SOURCE
            receipt_path.write_text(json.dumps(damaged), encoding="utf-8")
            with self.assertRaises(handoff_tests.handoff.HandoffError):
                self.case.call(self.case.bootstrap_request())
            with self.assertRaises(handoff_tests.handoff.HandoffError):
                self.case.accept()
            receipt_path.write_bytes(released)
            self.assertTrue(self.case.accept()["ownership_accepted"])

    def test_unknown_first_attempt_reconciles_migration_and_preserves_readback(self):
        identity = {**handoff_tests.MIGRATION_SOURCE_IDENTITY, "cwd": "E:\\workspace\\source"}
        operation_id, migration, context, pending = self.begin_migration(identity)
        unknown = self.case.call(handoff_tests.transition(
            "mark_creation_unknown", operation_id=operation_id,
        ))
        self.assertEqual(unknown["status"], "creation_unknown")
        self.case.expire_unknown()
        started_at = pending["receipt"]["creation_attempts"][-1]["started_at_epoch_ms"]
        candidate, native = self.candidate_readback(migration, started_at + 1_000)

        scan = self.local_scan(identity, migration, operation_id)
        def denied(**kwargs):
            result = dict(scan(**kwargs))
            if kwargs["identity"]["cwd"] == identity["cwd"]:
                result["guardian_decision_complete"] = False
            return result
        with patch.object(
            handoff_tests.handoff.handoff_runtime.project, "resolve_project_context", return_value=context,
        ), patch.object(handoff_tests.handoff, "_scan_local_creation_evidence", side_effect=denied):
            blocked = self.case.call(handoff_tests.transition(
                "reconcile_creation", native_list=native, cwd_migration=candidate,
            ))
            self.assertEqual(blocked["status"], "reconciliation_incomplete")
            self.assertEqual(blocked["retry_action"], "reconcile_creation")

        with patch.object(
            handoff_tests.handoff.handoff_runtime.project,
            "resolve_project_context",
            return_value=context,
        ), patch.object(
            handoff_tests.handoff,
            "_scan_local_creation_evidence",
            side_effect=scan,
        ):
            reconciled = self.case.call(handoff_tests.transition(
                "reconcile_creation", native_list=native, cwd_migration=candidate,
            ))

        self.assertEqual(reconciled["status"], "created")
        proof = reconciled["receipt"]["creation_reconciliations"][-1]
        self.assertEqual(proof["canonical_successor_thread_id"], handoff_tests.SUCCESSOR)
        self.assertEqual(proof["cwd_migration"], candidate)
        with patch.object(
            handoff_tests.handoff.handoff_runtime.project,
            "resolve_project_context",
            return_value=context,
        ):
            first_read = self.case.call(handoff_tests.transition("status"))["receipt"]
            second_read = self.case.call(handoff_tests.transition("status"))["receipt"]
            self.assertEqual(first_read, second_read)
            self.assertEqual(handoff_tests.handoff._current_cwd_migration(second_read), candidate)

    def test_direct_incomplete_readback_and_guardian_refusal_allow_confirmation_retry(self):
        identity = dict(handoff_tests.MIGRATION_SOURCE_IDENTITY)
        operation_id, migration, context, pending = self.begin_migration(identity)
        candidate, native = self.candidate_readback(migration, pending["receipt"]["creation_attempts"][-1]["started_at_epoch_ms"])
        request = handoff_tests.transition(
            "record_created", successor_thread_id=handoff_tests.SUCCESSOR,
            successor_id_kind="thread_id", project_id=handoff_tests.PROJECT,
            tool_ref=native["tool_ref"], operation_id=operation_id,
            cwd_migration=candidate, native_list=native,
        )
        scan = self.local_scan(identity, migration, operation_id)
        def denied(**kwargs):
            result = dict(scan(**kwargs))
            if kwargs["identity"]["cwd"] == identity["cwd"]:
                result["guardian_decision_complete"] = False
            return result
        with patch.object(handoff_tests.handoff.handoff_runtime.project, "resolve_project_context", return_value=context):
            incomplete = dict(request, native_list={**native, "complete": False})
            result = self.case.call(incomplete)
            self.assertEqual(result["retry_action"], "record_created")
            with patch.object(handoff_tests.handoff, "_scan_local_creation_evidence", side_effect=denied):
                result = self.case.call(request)
            self.assertEqual(result["status"], "reconciliation_incomplete")
            self.assertEqual(result["retry_action"], "record_created")
            self.assertEqual(self.case.call(handoff_tests.transition("status"))["receipt"]["creation_attempt"], 1)
            with patch.object(handoff_tests.handoff, "_scan_local_creation_evidence", side_effect=scan):
                self.assertEqual(self.case.call(request)["status"], "created")

    def test_first_attempt_rejects_migration_tampering_and_incomplete_roots(self):
        identity = dict(handoff_tests.MIGRATION_SOURCE_IDENTITY)
        prepared = self.case.call(handoff_tests.prepare_request())
        operation_id = prepared["receipt"]["operation_id"]
        successor_cwd = "F:\\workspace\\source"
        roots = [str(self.case.base.resolve()), identity["cwd"], successor_cwd]
        migration = self.migration_intent(identity, successor_cwd, operation_id, roots)
        context = self.context(identity, roots)
        incomplete = {**migration, "project_roots": [identity["cwd"]]}
        missing = {key: value for key, value in migration.items() if key != "project_roots"}
        changed_source = {**migration, "source_cwd": "D:\\workspace\\other"}
        changed_target = {**migration, "successor_cwd": "E:\\workspace\\source"}
        changed_host = {**migration, "host_id": "other-host"}
        changed_project = {**migration, "project_id": "project-beta"}
        different_operation_id = operation_id[:-1] + ("0" if operation_id[-1] != "0" else "1")
        changed_operation = {**migration, "operation_id": different_operation_id}

        with patch.object(
            handoff_tests.handoff.handoff_runtime.project,
            "resolve_project_context",
            return_value=context,
        ):
            for bad_migration in (missing, incomplete, changed_source, changed_target, changed_host, changed_project):
                with self.subTest(migration=bad_migration), self.assertRaises(handoff_tests.handoff.HandoffError):
                    self.case.call(handoff_tests.drained_transition(
                        "mark_pending_creation", native_identity=dict(identity),
                        cwd_migration=bad_migration,
                    ))
                receipt = self.case.call(handoff_tests.transition("status"))["receipt"]
                self.assertEqual(receipt["state"], "prepared")
                self.assertEqual(receipt["creation_attempt"], 0)
                self.assertEqual(receipt["creation_attempts"], [])

            with self.assertRaises(handoff_tests.handoff.HandoffError) as error:
                self.case.call(handoff_tests.drained_transition(
                    "mark_pending_creation", native_identity=dict(identity),
                    cwd_migration=changed_operation,
                ))
            self.assertEqual(
                str(error.exception),
                "cwd_migration operation does not match the active creation attempt",
            )
            receipt = self.case.call(handoff_tests.transition("status"))["receipt"]
            self.assertEqual(receipt["state"], "prepared")
            self.assertEqual(receipt["creation_attempt"], 0)
            self.assertEqual(receipt["creation_attempts"], [])
            self.assertEqual(receipt["operation_id"], operation_id)
            self.assertIsNone(receipt["successor_thread_id"])
