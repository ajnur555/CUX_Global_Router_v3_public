"""Receipt checks for existing-successor reservations."""

import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_existing_successor_history as history


SOURCE = "0cda34a2-69e5-4e71-aaef-19c5da655c0d"
OTHER = "5a5d0849-c1d0-41bd-b493-f78d7ff21c5d"
TARGET = "652c98db-1a13-415d-983c-2ca621ba6559"
PROJECT = "2eed1f1a-2e38-46af-afe0-9054dc6839b1"
OPERATION = "41081135-b9e0-51ec-8592-28c6bfdfee37"


class ReceiptChecks(unittest.TestCase):
    def setUp(self):
        self.link = {"source_thread_id": SOURCE, "successor_thread_id": TARGET,
                     "project_id": PROJECT, "operation_id": OPERATION, "handoff_sha256": "a" * 64}
        self.receipt = {"source_thread_id": SOURCE, "project_id": PROJECT, "operation_id": OPERATION,
                        "schema_version": 2, "state": "prepared", "handoff_sha256": "a" * 64,
                        "creation_attempt": 0, "creation_attempts": [], "aborted_timeout_attempts": [],
                        "superseded_operation_ids": [], "creation_reconciliations": [], "orphan_duplicates": [],
                        "successor_thread_id": None, "successor_client_thread_id": None,
                        "ownership_release": None, "successor_acceptance": None}

    def test_incomplete_receipt_is_not_proof_of_absence(self):
        raw = json.dumps(self.receipt).encode()
        self.assertEqual(history._receipt(raw, SOURCE, PROJECT), self.receipt)
        for field in ("creation_attempts", "superseded_operation_ids", "successor_thread_id"):
            receipt = dict(self.receipt)
            del receipt[field]
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "incomplete"):
                history._receipt(json.dumps(receipt).encode(), SOURCE, PROJECT)

    def test_old_attempt_and_other_reservation_refuse(self):
        for field in ("creation_attempts", "aborted_timeout_attempts", "creation_reconciliations"):
            receipt = copy.deepcopy(self.receipt)
            receipt[field] = [{"successor_thread_id": TARGET}]
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "already belongs"):
                history._check_receipt(receipt, SOURCE, self.link, False)
        receipt = dict(self.receipt, source_thread_id=OTHER,
                       operation_id=OTHER, handoff_sha256="b" * 64,
                       existing_successor_binding={
                           "status": "awaiting_confirmation", "source_thread_id": OTHER,
                           "successor_thread_id": TARGET, "project_id": PROJECT,
                           "operation_id": OTHER, "handoff_sha256": "b" * 64,
                           "created_at_epoch_ms": 10, "reserved_at_epoch_ms": 20,
                       })
        with self.assertRaisesRegex(ValueError, "already belongs"):
            history._check_receipt(receipt, OTHER, self.link, False)

    def test_only_exact_current_reservation_can_confirm(self):
        self.receipt["existing_successor_binding"] = dict(
            self.link, status="awaiting_confirmation", created_at_epoch_ms=10, reserved_at_epoch_ms=20)
        history._check_receipt(self.receipt, SOURCE, self.link, True)
        with self.assertRaisesRegex(ValueError, "already belongs"):
            history._check_receipt(self.receipt, SOURCE, self.link, False)
        self.receipt["existing_successor_binding"]["operation_id"] = OTHER
        with self.assertRaisesRegex(ValueError, "existing successor binding"):
            history._check_receipt(self.receipt, SOURCE, self.link, True)

    def test_binding_records_are_complete_canonical_and_consistent(self):
        valid = dict(self.link, status="awaiting_confirmation",
                     created_at_epoch_ms=10, reserved_at_epoch_ms=20)
        malformed = (
            {"status": "awaiting_confirmation"},
            dict(valid, source_thread_id=SOURCE.upper()),
            dict(valid, handoff_sha256="A" * 64),
            dict(valid, reserved_at_epoch_ms=9),
            dict(valid, extra="unrecognized"),
        )
        for binding in malformed:
            with self.subTest(binding=binding), self.assertRaisesRegex(ValueError, "binding"):
                history._check_receipt(dict(self.receipt, existing_successor_binding=binding),
                                       SOURCE, self.link, True)

    def test_confirmed_binding_is_a_valid_historical_outcome(self):
        successor = "7a5a4fe1-22cc-4bc4-a038-cfc253f53aac"
        attempt = {"origin": "existing_ui", "creation_attempt": 1, "operation_id": OPERATION,
                   "successor_thread_id": successor, "result": "created",
                   "started_at_epoch_ms": 10, "confirmed_at_epoch_ms": 30}
        binding = {"status": "confirmed", "source_thread_id": SOURCE,
                   "successor_thread_id": successor, "project_id": PROJECT,
                   "operation_id": OPERATION, "handoff_sha256": "a" * 64,
                   "created_at_epoch_ms": 10, "reserved_at_epoch_ms": 20,
                   "confirmed_by": successor, "confirmed_at_epoch_ms": 30}
        receipt = dict(self.receipt, state="archived", creation_attempt=1,
                       creation_attempts=[attempt], successor_thread_id=successor,
                       existing_successor_binding=binding)
        history._check_receipt(receipt, SOURCE, self.link, False)

    def test_target_as_source_and_incomplete_attempt_are_refused(self):
        with self.assertRaisesRegex(ValueError, "own handoff"):
            history._check_receipt(self.receipt, TARGET, self.link, False)
        self.receipt["creation_attempts"] = [None]
        with self.assertRaisesRegex(ValueError, "invalid handoff attempt"):
            history._check_receipt(self.receipt, SOURCE, self.link, False)


if __name__ == "__main__":
    unittest.main()
