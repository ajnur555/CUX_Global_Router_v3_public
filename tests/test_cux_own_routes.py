"""Project route/profile boundaries; runs as part of the isolated DEV suite."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_project_routes as routes


class ProjectRoutesTest(unittest.TestCase):
    def test_five_profiles_and_reader_writes(self):
        for profile in ("author", "reader", "coordinator", "designer", "security"):
            with self.subTest(profile=profile):
                self.assertTrue(routes.allowed("GET", "/api/records", profile))
                self.assertTrue(routes.allowed("GET", "/api/project", profile))
                self.assertEqual(routes.allowed("POST", "/api/records", profile), profile != "reader")
                self.assertTrue(routes.allowed("POST", "/api/project/center/confirm", profile))

    def test_center_specific_profile_permissions(self):
        identifier = "a" * 32
        for profile in routes.PROFILES:
            with self.subTest(profile=profile):
                self.assertEqual(routes.allowed("POST", "/api/project/center/publications/claim-next", profile),
                                 profile == "coordinator")
                self.assertEqual(routes.allowed("POST", f"/api/project/center/publications/{identifier}/approve", profile),
                                 profile in {"author", "designer", "security"})
                self.assertTrue(routes.allowed("POST", f"/api/project/center/requests/{identifier}/take", profile))

    def test_invalid_or_outside_scope_paths(self):
        for path in ("/api/capture", "/api/project/center/capture", "/api/project/center/captures",
                     "/api/project/center/../issuer", "/api/project/center/%2e%2e/issuer",
                     "//evil.example/api/project", "/api/project?x=1", "/api/records/ABC"):
            with self.subTest(path=path):
                self.assertFalse(routes.allowed("GET", path, "coordinator"))
        self.assertFalse(routes.allowed("GET", "/api/project", "issuer"))
        self.assertFalse(routes.allowed("get", "/api/project", "reader"))
