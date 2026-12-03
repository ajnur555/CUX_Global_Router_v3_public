"""Native rotation timestamp tests; execute on DEV."""
import io
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_native_epoch


class TrackingInput(io.BytesIO):
    def __init__(self, value):
        super().__init__(value)
        self.readline_calls = 0
        self.read_calls = 0

    def readline(self, size=-1):
        self.readline_calls += 1
        return super().readline(size)

    def read(self, size=-1):
        self.read_calls += 1
        return super().read(size)


class NativeEpochTests(unittest.TestCase):
    def setUp(self):
        self.thread_id = "01234567-89ab-cdef-0123-456789abcdef"

    def record(self, timestamp, thread_id=None):
        return json.dumps({
            "timestamp": "2026-11-12T14:15:16.695Z",
            "type": "session_meta",
            "payload": {"id": thread_id or self.thread_id, "timestamp": timestamp},
        }, separators=(",", ":"))

    def parse(self, timestamp, thread_id=None):
        return cux_native_epoch.parse_native_session_meta(
            self.record(timestamp, thread_id), self.thread_id)

    def test_incident_timestamp_keeps_utc_instant_and_integer_seconds(self):
        result = self.parse("2026-11-12T14:15:14.987Z")
        self.assertEqual(result, {
            "thread_id": self.thread_id,
            "created_at_utc": "2026-11-12T14:15:14.987Z",
            "created_at_unix_seconds": 1794492914,
        })

    def test_explicit_offset_normalizes_to_same_utc_instant(self):
        result = self.parse("2026-11-12T16:15:14.987+02:00")
        self.assertEqual(result["created_at_utc"], "2026-11-12T14:15:14.987Z")
        self.assertEqual(result["created_at_unix_seconds"], 1794492914)

    def test_missing_payload_timestamp_does_not_fall_back_to_event_time(self):
        record = json.loads(self.record("2026-11-12T14:15:14.987Z"))
        del record["payload"]["timestamp"]
        with self.assertRaisesRegex(cux_native_epoch.NativeEpochError, "timestamp_missing_or_invalid"):
            cux_native_epoch.parse_native_session_meta(json.dumps(record), self.thread_id)

    def test_payload_id_is_required_and_conflicting_ids_fail(self):
        record = json.loads(self.record("2026-11-12T14:15:14.987Z"))
        record["id"] = self.thread_id
        del record["payload"]["id"]
        with self.assertRaisesRegex(cux_native_epoch.NativeEpochError, "thread_id_missing"):
            cux_native_epoch.parse_native_session_meta(json.dumps(record), self.thread_id)
        record["payload"]["id"] = self.thread_id
        record["payload"]["session_id"] = "fedcba98-7654-3210-fedc-ba9876543210"
        with self.assertRaisesRegex(cux_native_epoch.NativeEpochError, "thread_id_conflict"):
            cux_native_epoch.parse_native_session_meta(json.dumps(record), self.thread_id)

    def test_malformed_and_timezone_less_timestamps_fail_closed(self):
        for timestamp in (
            "11/12/2026 2:15:14 PM",
            "2026-11-12T14:15:14.987",
            "2026-11-12T14:15:14-00:00",
            "2026-13-12T14:15:14Z",
        ):
            with self.subTest(timestamp=timestamp):
                with self.assertRaises(cux_native_epoch.NativeEpochError):
                    self.parse(timestamp)

    def test_wrong_thread_id_fails_closed(self):
        wrong_id = "fedcba98-7654-3210-fedc-ba9876543210"
        with self.assertRaisesRegex(cux_native_epoch.NativeEpochError, "thread_id_mismatch"):
            self.parse("2026-11-12T14:15:14.987Z", wrong_id)

    def test_cli_reads_one_bounded_record_and_emits_compact_result_only(self):
        first = self.record("2026-11-12T14:15:14.987Z").encode("utf-8") + b"\n"
        later = b'{"type":"event_msg","private":"must not be read or echoed"}\n'
        stdin = TrackingInput(first + later)
        stdout = io.StringIO()
        stderr = io.StringIO()

        status = cux_native_epoch.main(
            ["--thread-id", self.thread_id], stdin=stdin, stdout=stdout, stderr=stderr)

        self.assertEqual(status, 0)
        self.assertEqual(stdin.readline_calls, 1)
        self.assertEqual(stdin.read_calls, 0)
        self.assertEqual(stdin.getvalue()[stdin.tell():], later)
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["created_at_unix_seconds"], 1794492914)
        self.assertNotIn(" ", stdout.getvalue().strip())
        self.assertEqual(stderr.getvalue(), "")
        self.assertNotIn("private", stdout.getvalue() + stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
