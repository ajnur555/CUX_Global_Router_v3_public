"""The legacy directory walk is restricted to an explicitly selected test root."""

import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_existing_successor as existing


SOURCE = "0cda34a2-69e5-4e71-aaef-19c5da655c0d"
OTHER = "5a5d0849-c1d0-41bd-b493-f78d7ff21c5d"
TARGET = "652c98db-1a13-415d-983c-2ca621ba6559"


def read_receipt(path):
    return json.loads(path.read_text(encoding="utf-8"))


class TestExplicitRoot(unittest.TestCase):
    def test_exact_test_root_and_old_attempt_conflict(self):
        with TemporaryDirectory() as temp:
            base = Path(temp).resolve()
            source = base / SOURCE
            other = base / OTHER
            source.mkdir()
            other.mkdir()
            receipt = other / "CREATION-RECEIPT.json"
            receipt.write_text(json.dumps({"creation_attempts": [{"successor_thread_id": TARGET}]}),
                               encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "another handoff"):
                existing._other_bindings(source, TARGET, read_receipt, root_override=base)
            with self.assertRaisesRegex(ValueError, "test root"):
                existing._other_bindings(source, TARGET, read_receipt, root_override=source)
            with self.assertRaisesRegex(ValueError, "test root is required"):
                existing._other_bindings(source, TARGET, read_receipt, root_override=None)


if __name__ == "__main__":
    unittest.main()
