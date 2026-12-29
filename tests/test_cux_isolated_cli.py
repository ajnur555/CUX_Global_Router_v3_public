import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch


TOOLS = Path(__file__).resolve().parents[1] / "cux-v3" / "tools"
sys.path.insert(0, str(TOOLS))

import cux_artifacts_migration as migration
import cux_artifacts_project as project
import cux_handoff_store as handoff_store
import test_cux_artifacts_migration as migration_tests
import test_cux_handoff as handoff_tests


def isolate_private_roots(testcase, base):
    roots = {
        "LOCALAPPDATA": str(base / "localappdata"),
        "XDG_DATA_HOME": str(base / "xdg"),
        "HOME": str(base / "home"),
    }
    for root in roots.values():
        Path(root).mkdir(parents=True, exist_ok=True)
    env = patch.dict(os.environ, roots)
    env.start()
    testcase.addCleanup(env.stop)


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
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        isolate_private_roots(self, self.base)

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
        with tempfile.TemporaryDirectory(dir=self.base) as cwd:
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
        with tempfile.TemporaryDirectory(dir=self.base) as cwd:
            result = self.run_isolated(["-c", probe, TOOLS / "cux_handoff.py"], cwd)
            self.assertEqual(result.returncode, 0, result.stderr)



class IsolatedHandoffCLITests(unittest.TestCase):
    owner = migration_tests.MigrationTests.owner
    legacy_evidence = migration_tests.MigrationTests.legacy_evidence
    run_isolated = IsolatedCLITests.run_isolated

    def setUp(self):
        migration_tests.MigrationTests.setUp(self)
        isolate_private_roots(self, self.base)

    def _write_task_request(self, payload):
        task_id = str(uuid.uuid4())
        unit = f"tasks/{task_id}"
        self.owner("tasks", task_id)
        migration.attest_unit(self.ctx, unit, {
            "kind": "new", "evidence_ref": "isolated-cli-task",
            "revision": "new-task", "members": {"request.json": None},
        })
        migration.write_unit(self.ctx, unit, {"request.json": payload})
        path = project.project_artifact_path(self.ctx, unit + "/request.json")
        return task_id, path

    def _prepare_handoff_unit(self):
        source = self.ctx.thread_id
        self.owner("handoffs", source)
        migration.attest_unit(self.ctx, "handoffs/" + source, {
            "kind": "new", "evidence_ref": "isolated-cli-handoff",
            "revision": "new-handoff",
            "members": {name: None for name in handoff_store.MEMBERS},
        })
        (self.base / "codex" / "config.toml").write_text(
            'model = "gpt-6.3-astra"\nmodel_reasoning_effort = "xhigh"\n',
            encoding="utf-8",
        )
        return source

    def _cwd(self):
        cwd = self.base / "different-cwd"
        cwd.mkdir(exist_ok=True)
        return cwd

    def test_request_file_and_stdin_use_confirmed_project_from_fresh_processes(self):
        source = self._prepare_handoff_unit()
        request = handoff_tests.prepare_request(
            source_thread_id=source, project_id=self.ctx.project_id,
        )
        task_id, request_path = self._write_task_request(
            json.dumps(request).encode("utf-8"),
        )
        unit = f"tasks/{task_id}"
        marker_before = migration._read_marker(self.ctx, unit)[1]
        request_before = request_path.read_bytes()

        prepared = self.run_isolated(
            [TOOLS / "cux_handoff.py", "--request-file", request_path],
            self._cwd(),
        )
        self.assertEqual(prepared.returncode, 0, prepared.stderr)
        prepared_result = json.loads(prepared.stdout)
        self.assertEqual(prepared_result["status"], "prepared")
        self.assertEqual(prepared_result["receipt"]["project_id"], self.ctx.project_id)

        pair_before_status = handoff_store.read_pair(source)
        status = self.run_isolated(
            [TOOLS / "cux_handoff.py", "--stdin"], self._cwd(),
            input=json.dumps({"action": "status", "source_thread_id": source}),
        )
        self.assertEqual(status.returncode, 0, status.stderr)
        status_result = json.loads(status.stdout)
        self.assertEqual(status_result["receipt"], prepared_result["receipt"])
        self.assertEqual(handoff_store.read_pair(source), pair_before_status)
        self.assertEqual(migration._read_marker(self.ctx, unit)[1], marker_before)
        self.assertEqual(request_path.read_bytes(), request_before)

    def test_request_file_refusals(self):
        with tempfile.TemporaryDirectory(dir=self.base) as outside:
            invalid_path = Path(outside) / "request.json"
            invalid_path.write_text('{"action":"status"}', encoding="utf-8")
            result = self.run_isolated(
                [TOOLS / "cux_handoff.py", "--request-file", invalid_path], self._cwd(),
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("under the confirmed project .cux/tasks tree", result.stderr)

        cases = (
            (b"{", "request must be valid UTF-8 JSON"),
            (b'{"action":"status","source_thread_id":"a","source_thread_id":"b"}',
             "duplicate JSON key: source_thread_id"),
            (b" " * (handoff_tests.handoff.MAX_REQUEST_BYTES + 1), "request exceeds"),
        )
        for payload, expected_error in cases:
            with self.subTest(expected_error=expected_error):
                _, request_path = self._write_task_request(payload)
                result = self.run_isolated(
                    [TOOLS / "cux_handoff.py", "--request-file", request_path], self._cwd(),
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn(expected_error, result.stderr)

        _, request_path = self._write_task_request(b'{"action":"status"}')
        empty_home = self.base / "unbound-codex"
        empty_home.mkdir(exist_ok=True)
        env = os.environ.copy()
        env["CODEX_HOME"] = str(empty_home)
        env["CODEX_THREAD_ID"] = str(uuid.uuid4())
        result = self.run_isolated(
            [TOOLS / "cux_handoff.py", "--request-file", request_path], self._cwd(), env=env,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("request-file requires a confirmed current project task", result.stderr)

    @unittest.skipUnless(sys.platform == "linux", "native Linux legacy task root")
    def test_legacy_task_request_is_read_only_and_loss_does_not_fall_back(self):
        xdg = self.base / "xdg"
        source = self._prepare_handoff_unit()
        request = handoff_tests.prepare_request(
            source_thread_id=source, project_id=self.ctx.project_id,
        )
        payload = json.dumps(request).encode("utf-8")
        task_id = str(uuid.uuid4())
        unit = f"tasks/{task_id}"
        self.owner("tasks", task_id)
        legacy_path = xdg / "cux" / "tasks" / task_id / "request.json"
        legacy_path.parent.mkdir(parents=True, mode=0o700)
        for directory in (xdg, xdg / "cux", xdg / "cux" / "tasks", legacy_path.parent):
            directory.chmod(0o700)
        legacy_path.write_bytes(payload)
        legacy_path.chmod(0o600)
        migration.attest_unit(self.ctx, unit, self.legacy_evidence({"request.json": legacy_path}))
        marker_before = migration._read_marker(self.ctx, unit)[1]
        request_path = project.project_artifact_path(self.ctx, unit + "/request.json")
        self.assertFalse(request_path.exists())

        prepared = self.run_isolated(
            [TOOLS / "cux_handoff.py", "--request-file", request_path], self._cwd(),
        )
        self.assertEqual(prepared.returncode, 0, prepared.stderr)
        self.assertEqual(json.loads(prepared.stdout)["status"], "prepared")
        self.assertEqual(legacy_path.read_bytes(), payload)
        self.assertFalse(request_path.exists())
        self.assertEqual(migration._read_marker(self.ctx, unit)[1], marker_before)

        self.assertEqual(migration.migrate_unit(self.ctx, unit), {"request.json": payload})
        complete_marker = migration._read_marker(self.ctx, unit)[1]
        self.assertTrue(request_path.is_file())
        self.assertEqual(request_path.read_bytes(), payload)
        self.assertEqual(legacy_path.read_bytes(), payload)

        request_path.unlink()
        lost = self.run_isolated(
            [TOOLS / "cux_handoff.py", "--request-file", request_path], self._cwd(),
        )
        self.assertEqual(lost.returncode, 2)
        self.assertIn("legacy request read is not authorized by an unstarted migration", lost.stderr)
        self.assertTrue(legacy_path.is_file())
        self.assertEqual(legacy_path.read_bytes(), payload)
        self.assertFalse(request_path.exists())
        self.assertEqual(migration._read_marker(self.ctx, unit)[1], complete_marker)


if __name__ == "__main__":
    unittest.main()
