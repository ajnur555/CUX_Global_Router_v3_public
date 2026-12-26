import unittest

import test_cux_stream_guard_zones as fixtures


class CleanLocTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.ZoneTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_code_thresholds_and_stages(self):
        for stage in ("pre-install", "release"):
            for count, code in ((800, None), (801, "CLEAN_LOC_WARN"),
                                (1000, "CLEAN_LOC_WARN"), (1001, "CLEAN_LOC")):
                with self.subTest(stage=stage, count=count):
                    result = self.fixture.check_zones({**self.fixture.base, "orders/new.py": b"pass\n" * count}, stage)
                    self.assertEqual("CLEAN_LOC" in self.fixture.codes(result), code == "CLEAN_LOC")
                    self.assertEqual("CLEAN_LOC_WARN" in self.fixture.codes(result, "warnings"), code == "CLEAN_LOC_WARN")
                    self.assertEqual(result["ok"], code != "CLEAN_LOC")

    def test_exclusions_preserve_boundary(self):
        for path in ("orders/data.json", "orders/readme.md", "orders/yarn.lock",
                     "orders/tests/a.py", "orders/test_a.py", "orders/a.test.js", "orders/a.spec.ts"):
            with self.subTest(path=path):
                result = self.fixture.check_zones({**self.fixture.base, path: b"line\n" * 1001})
                self.assertNotIn("CLEAN_LOC", self.fixture.codes(result))
                self.assertNotIn("CLEAN_LOC_WARN", self.fixture.codes(result, "warnings"))
        result = self.fixture.check_zones({**self.fixture.base, "billing/test_a.py": b"line\n" * 1001})
        self.assertIn("ZONE_BOUNDARY", self.fixture.codes(result))
