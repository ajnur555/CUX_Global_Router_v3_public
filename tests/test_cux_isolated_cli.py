import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


TOOLS = Path(__file__).resolve().parents[1] / "cux-v3" / "tools"
MODULES = (
    "artifacts", "creation_recovery", "existing_successor", "handoff", "inventory",
    "launch", "linux_credentials", "linux_fs", "macos_fs", "macos_keychain",
    "native_epoch", "own_project", "packet", "primary", "project_cli",
    "project_routes", "prompt_hook", "rotation", "routine_client", "routine_evidence",
    "runner", "stream_guard", "usage_json", "windows_dpapi", "zones",
)
CLI = ("handoff", "inventory", "launch", "native_epoch", "packet",
       "prompt_hook", "runner", "stream_guard")


class IsolatedCLITests(unittest.TestCase):
    def run_isolated(self, args, cwd, **kwargs):
        return subprocess.run(
            [sys.executable, "-I", "-B", *map(str, args)],
            cwd=cwd, capture_output=True, text=True, timeout=30, **kwargs,
        )

    def test_module_startup_and_cli_help(self):
        probe = (
            "import runpy, sys; from pathlib import Path; "
            "p = Path(sys.argv[1]).resolve(); "
            "assert str(p.parent) not in sys.path; "
            "runpy.run_path(str(p), run_name='cux_probe')"
        )
        with tempfile.TemporaryDirectory() as cwd:
            for name in MODULES:
                # These platform filesystem adapters import pwd at module startup.
                if name in ("macos_fs", "linux_fs") and os.name == "nt":
                    continue
                with self.subTest(module=name):
                    result = self.run_isolated(["-c", probe, TOOLS / f"cux_{name}.py"], cwd)
                    self.assertEqual(result.returncode, 0, result.stderr)
            for name in CLI:
                with self.subTest(cli=name):
                    result = self.run_isolated([TOOLS / f"cux_{name}.py", "--help"], cwd)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("usage:", result.stdout.lower())

    def test_handoff_lazy_artifacts_import(self):
        probe = (
            "import runpy, sys; from pathlib import Path; "
            "p = Path(sys.argv[1]).resolve(); "
            "assert str(p.parent) not in sys.path; "
            "m = runpy.run_path(str(p), run_name='cux_probe'); "
            "assert 'cux_artifacts' not in sys.modules; "
            "a = m['_artifacts_module'](); "
            "assert Path(a.__file__).resolve() == p.with_name('cux_artifacts.py')"
        )
        with tempfile.TemporaryDirectory() as cwd:
            result = self.run_isolated(["-c", probe, TOOLS / "cux_handoff.py"], cwd)
            self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(os.name == "nt", "Windows request-file path validation")
    def test_windows_handoff_request_file(self):
        root = Path(os.environ["LOCALAPPDATA"]) / "CUX" / "tasks"
        if not root.is_dir():
            self.skipTest("local CUX tasks root unavailable")
        with tempfile.TemporaryDirectory(dir=root) as run_dir, tempfile.TemporaryDirectory() as cwd:
            request = Path(run_dir) / "invalid.json"
            request.write_text("{", encoding="utf-8")
            result = self.run_isolated(
                [TOOLS / "cux_handoff.py", "--request-file", request], cwd,
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("request must be valid UTF-8 JSON", result.stderr)


if __name__ == "__main__":
    unittest.main()
