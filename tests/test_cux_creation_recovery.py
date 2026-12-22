"""Receipt recovery contracts; integration and platform calls are separate."""
import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
from cux_creation_recovery import reset_empty_attempt


class EmptyAttemptRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.operation = "46ddc933-420b-4e8d-a3c8-10511bc00590"
        self.reference = "4fc52cc1-5a9a-456a-b3d9-f4a4fd759ad9"
        self.receipt = {
            "state": "creation_error", "creation_attempt": 1,
            "operation_id": self.operation, "handoff_sha256": "a" * 64,
            "creation_attempts": [{"creation_attempt": 1, "operation_id": self.operation,
                "result": "creation_error", "completion_kind": "rpc_timeout",
                "started_at_epoch_ms": 1_000_000, "failed_at_epoch_ms": 1_030_000}],
            "superseded_operation_ids": [], "manual_reconciliation_required": True,
            "creation_reconciliations": [{
                "reconciliation_id": self.reference, "operation_id": self.operation,
                "creation_attempt": 1, "result": "no_successor_found",
                "observed_at_epoch_ms": 1_060_000,
                "native": {"complete": True, "active_complete": True, "archived_complete": True,
                           "candidate_thread_ids": [], "observed_at_epoch_ms": 1_060_000},
                "local": {"complete": True, "candidate_thread_ids": [], "ambiguous_thread_ids": [],
                          "superseded_candidate_thread_ids": [],
                          "observed_at_epoch_ms": 1_060_000},
            }],
        }
        self.local = {"complete": True, "candidates": [], "ambiguous_thread_ids": [],
                      "superseded_candidates": [], "guardian_decision_complete": True}

    def reset(self, *, now=1_060_000):
        return reset_empty_attempt(self.receipt, self.reference, now, self.local, freshness_ms=240_000)

    def test_completed_timeout_preserves_handoff_and_prior_attempt(self):
        before = copy.deepcopy(self.receipt)
        result = self.reset()
        self.assertEqual(self.receipt, before)
        self.assertEqual(result["state"], "prepared")
        self.assertEqual(result["creation_attempt"], 0)
        self.assertEqual(result["creation_attempts"], [])
        self.assertEqual(result["aborted_timeout_attempts"], before["creation_attempts"])
        self.assertEqual(result["superseded_operation_ids"], [self.operation])
        self.assertEqual(result["handoff_sha256"], before["handoff_sha256"])
        self.assertFalse(result["manual_reconciliation_required"])

    def test_second_attempt_is_preserved_without_renumbering(self):
        first = copy.deepcopy(self.receipt["creation_attempts"][0])
        first["operation_id"] = "fc9fe2ea-e16a-4bfc-b0e6-6140d47559cb"
        first["result"] = "no_successor_found"
        self.receipt["creation_attempts"].insert(0, first)
        self.receipt["creation_attempt"] = 2
        self.receipt["creation_attempts"][-1]["creation_attempt"] = 2
        self.receipt["creation_reconciliations"][-1]["creation_attempt"] = 2
        result = self.reset()
        self.assertEqual([x["creation_attempt"] for x in result["aborted_timeout_attempts"]], [1, 2])
        self.assertEqual(result["superseded_operation_ids"], [first["operation_id"], self.operation])

    def test_terminal_result_survives_intermediate_reconciliation(self):
        attempt = self.receipt["creation_attempts"][-1]
        attempt.update(terminal_result="creation_error", result="in_flight_guardian_allowed")
        with self.assertRaises(ValueError):
            self.reset()
        attempt["result"] = "creation_error"
        self.assertEqual(self.reset()["state"], "prepared")
        attempt["terminal_result"] = "creation_unknown"
        with self.assertRaises(ValueError):
            self.reset()

    def test_unknown_denial_and_incomplete_proofs_are_rejected(self):
        for field, value in (("state", "creation_unknown"),):
            with self.subTest(field=field):
                original = self.receipt[field]
                self.receipt[field] = value
                with self.assertRaises(ValueError):
                    self.reset()
                self.receipt[field] = original
        attempt = self.receipt["creation_attempts"][-1]
        for kind in ("permission_denied", None):
            attempt["completion_kind"] = kind
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                self.reset()
        attempt["completion_kind"] = "rpc_timeout"
        native = self.receipt["creation_reconciliations"][-1]["native"]
        native["archived_complete"] = False
        with self.assertRaises(ValueError):
            self.reset()
        native["archived_complete"] = True
        self.local["ambiguous_thread_ids"] = ["candidate"]
        with self.assertRaises(ValueError):
            self.reset()

    def test_observation_must_be_fresh_and_after_terminal_result(self):
        with self.assertRaises(ValueError):
            self.reset(now=1_059_999)
        self.receipt["creation_reconciliations"][-1]["native"]["observed_at_epoch_ms"] = 1_029_999
        with self.assertRaises(ValueError):
            self.reset()
        self.receipt["creation_reconciliations"][-1]["native"]["observed_at_epoch_ms"] = 1_060_000
        with self.assertRaises(ValueError):
            self.reset(now=1_400_001)
