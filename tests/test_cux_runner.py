"""Unit coverage for the CUX foreground runner; execute on the DEV VPS."""

import io
import json
import os
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_runner


class CuxRunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.logs = self.root / "private-runs"
        self.logs.mkdir()
        self.source_root = self.root / "src"
        self.source_root.mkdir()
        self.source = self.source_root / "input.txt"
        self.source.write_text("version one", encoding="utf-8")
        (self.root / "outside.txt").write_text("outside", encoding="utf-8")
        self.cache = self.logs / "cache.json"

    def request(self, code, **overrides):
        request = {
            "request_id": "unit-test",
            "argv": [sys.executable, "-c", code],
            "cwd": str(self.root),
            "wait_seconds": 5,
            "log_root": str(self.logs),
        }
        request.update(overrides)
        return request

    def reusable(self, code="print('ok')", **overrides):
        request = self.request(
            code,
            mode="test",
            source_root=str(self.source_root),
            source_files=["input.txt"],
            environment={"python": sys.version.split()[0], "platform": sys.platform},
            env={"CUX_TEST_MODE": "1"},
            conditions={"network": "disabled", "database": "isolated",
                        "deterministic": True, "effects": "read_only"},
            cache_file=str(self.cache),
        )
        request.update(overrides)
        return request

    @staticmethod
    def raw_stdout(result):
        receipt = result["receipt"]
        return (Path(receipt["run_dir"]) / receipt["stdout"]["file"]).read_text(encoding="utf-8")

    def test_compact_output_is_bounded_and_raw_logs_are_preserved(self):
        result = cux_runner.run_request(self.request("import sys; print('x' * 40000); print('problem', file=sys.stderr)"))
        encoded = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
        self.assertLessEqual(len(encoded), 8000)
        self.assertLessEqual(encoded.count("\\n") + 1, 120)
        self.assertNotIn("stdout", result)
        self.assertNotIn("stderr", result)
        receipt = result["receipt"]
        self.assertEqual(Path(receipt["stdout"]["file"]).name, "stdout.log")
        raw_out = Path(receipt["run_dir"]) / "stdout.log"
        raw_err = Path(receipt["run_dir"]) / "stderr.log"
        self.assertEqual(raw_out.stat().st_size, 40001)
        self.assertIn(b"problem", raw_err.read_bytes())
        self.assertEqual(cux_runner._sha256_file(raw_out), receipt["stdout"]["sha256"])

    def test_small_success_response_has_recoverable_persisted_receipt(self):
        request = self.request("print('compact pass')", output_max_chars=1024)
        result = cux_runner.run_request(request)
        self.assertEqual(result["status"], "completed")
        reference = result["receipt_ref"]
        receipt_path = (Path(request["log_root"]) / reference["path"]
                        if reference.get("path_base") == "request.log_root"
                        else Path(reference["path"]))
        payload = receipt_path.read_bytes()
        self.assertEqual(len(payload), reference["bytes"])
        self.assertEqual(cux_runner.hashlib.sha256(payload).hexdigest(), reference["sha256"])
        persisted = json.loads(payload.decode("utf-8"))
        self.assertEqual(Path(persisted["run_dir"]), receipt_path.parent)
        for stream in ("stdout", "stderr"):
            log_path = Path(persisted["run_dir"]) / persisted[stream]["file"]
            self.assertEqual(cux_runner._sha256_file(log_path), persisted[stream]["sha256"])
        self.assertTrue(persisted["cleanup_verified"])

    def test_long_log_root_uses_relative_receipt_reference_through_omission(self):
        long_root = self.root
        for index in range(4):
            long_root = long_root / (f"segment{index}-" + "x" * 170)
            long_root.mkdir()
        request = self.request("print('long path pass')", log_root=str(long_root), output_max_chars=1024)
        result = cux_runner.run_request(request)
        reference = result["receipt_ref"]
        self.assertEqual(reference["path_base"], "request.log_root")
        self.assertLess(len(reference["path"]), 128)
        receipt_path = Path(request["log_root"]) / reference["path"]
        payload = receipt_path.read_bytes()
        self.assertEqual(cux_runner.hashlib.sha256(payload).hexdigest(), reference["sha256"])
        self.assertEqual(json.loads(payload.decode("utf-8"))["run_dir"],
                         str(receipt_path.parent))

    def test_nonzero_exit_is_failed_and_receipt_is_kept(self):
        result = cux_runner.run_request(self.request("import sys; print('bad', file=sys.stderr); sys.exit(7)"))
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["exit_code"], 7)
        self.assertEqual(result["stderr"], "bad\n")
        self.assertEqual(result["diagnostic_source"], "stderr")
        self.assertTrue(result["diagnostics_complete"])
        self.assertIn("bad", (Path(result["receipt"]["run_dir"]) / "stderr.log").read_text())

    def test_failure_preserves_complete_diagnostic_over_success_output_cap(self):
        trace = "Traceback (most recent call last):\n" + "diagnostic-quote-\"\n" * 2500 + "ValueError: exact-end\n"
        code = f"import sys; sys.stderr.write({trace!r}); sys.exit(3)"
        result = cux_runner.run_request(self.request(code))
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["stderr"], trace)
        self.assertIn("ValueError: exact-end", result["stderr"])
        self.assertGreater(len(json.dumps(result, ensure_ascii=False)), 8000)
        self.assertTrue(result["diagnostics_complete"])

    def test_unverified_descendant_cleanup_never_reports_completion(self):
        with patch.object(cux_runner, "_stop_owned_process", return_value=("cleanup_unverified", False)):
            result = cux_runner.run_request(self.request("print('parent exited')"))
        self.assertEqual(result["status"], "cleanup_blocked")
        self.assertEqual(result["receipt"]["lifecycle"], "cleanup_unverified")

    def test_timeout_stops_owned_process_and_reports_unknown(self):
        result = cux_runner.run_request(self.request("import time; time.sleep(30)", wait_seconds=0.2))
        self.assertEqual(result["status"], "timeout_unknown")
        self.assertIn(result["receipt"]["lifecycle"], {"process_group_stopped", "group_absent", "tree_termination_requested", "exited"})
        self.assertLess(result["wait_seconds"], 10)

    @unittest.skipIf(os.name == "nt", "POSIX process-group readback is tested on the DEV VPS")
    def test_successful_parent_cannot_leave_sigterm_ignoring_descendant(self):
        ready = self.root / "child-ready.txt"
        child_code = ("import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                      f"open({str(ready)!r},'w').write(str(__import__('os').getpid())); time.sleep(60)")
        code = ("import subprocess,sys,time,pathlib\n"
                f"p=subprocess.Popen([sys.executable,'-c',{child_code!r}])\n"
                "deadline=time.monotonic()+3\n"
                f"while not pathlib.Path({str(ready)!r}).exists() and time.monotonic()<deadline:\n"
                " time.sleep(.01)\n"
                "print(p.pid, flush=True)\n")
        result = cux_runner.run_request(self.request(code))
        child_pid = int(ready.read_text()) if ready.exists() else None
        try:
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["receipt"]["lifecycle"], "process_group_stopped")
            self.assertIsNotNone(child_pid, "descendant did not install its SIGTERM handler")
            self.assertEqual(child_pid, int(self.raw_stdout(result).strip()))
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                proc_stat = Path(f"/proc/{child_pid}/stat")
                if not proc_stat.exists() or proc_stat.read_text().split()[2] == "Z":
                    break
                time.sleep(0.05)
            else:
                self.fail("SIGTERM-ignoring descendant remained alive after group cleanup")
        finally:
            if child_pid is not None:
                try:
                    os.kill(child_pid, 9)
                except ProcessLookupError:
                    pass

    @unittest.skipIf(os.name == "nt", "setsid escape verification requires Linux cgroups")
    def test_new_session_descendant_blocks_full_tree_cleanup_claim(self):
        ready = self.root / "escaped-ready.txt"
        child_code = ("import os,time; os.setsid(); "
                      f"open({str(ready)!r},'w').write(str(os.getpid())); time.sleep(60)")
        code = ("import subprocess,sys,time,pathlib\n"
                f"p=subprocess.Popen([sys.executable,'-c',{child_code!r}])\n"
                "deadline=time.monotonic()+3\n"
                f"while not pathlib.Path({str(ready)!r}).exists() and time.monotonic()<deadline:\n"
                " time.sleep(.01)\n"
                "print(p.pid, flush=True)\n")
        result = cux_runner.run_request(self.request(code))
        child_pid = int(ready.read_text()) if ready.exists() else None
        try:
            self.assertIsNotNone(child_pid, "escaped descendant did not initialize")
            self.assertEqual(child_pid, int(self.raw_stdout(result).strip()))
            self.assertEqual(result["status"], "cleanup_blocked")
            self.assertFalse(result["receipt"]["cgroup_verified"])
            self.assertNotEqual(result["receipt"]["cleanup_scope"], "systemd_cgroup+process_group")
        finally:
            if child_pid is not None:
                try:
                    os.kill(child_pid, 9)
                except ProcessLookupError:
                    pass
                deadline = time.monotonic() + 5
                while Path(f"/proc/{child_pid}/stat").exists() and time.monotonic() < deadline:
                    try:
                        if Path(f"/proc/{child_pid}/stat").read_text().split()[2] == "Z":
                            break
                    except FileNotFoundError:
                        break
                    time.sleep(0.05)

    def test_read_text_returns_the_actual_tail_after_two_megabytes(self):
        path = self.root / "large.log"
        path.write_bytes(b"a" * (2_100_000) + b"TAIL_SENTINEL")
        self.assertEqual(cux_runner._read_text(path)[-13:], "TAIL_SENTINEL")

    def test_huge_request_id_and_receipt_are_bounded_with_omission_reference(self):
        result = cux_runner._emit("r" * 100_000, "completed", receipt={"run_dir": "p" * 100_000},
                                  max_chars=1024)
        encoded = json.dumps(result, separators=(",", ":"))
        self.assertLessEqual(len(encoded), 1024)
        self.assertTrue(result["omitted"]["request_id"])
        self.assertTrue(result["omitted"]["receipt"])

    def test_receipt_locator_survives_metadata_fallback(self):
        reference = {"path": "run-123/receipt.json", "path_base": "request.log_root",
                     "sha256": "a" * 64, "bytes": 512}
        result = cux_runner._emit("id", "completed", receipt={"metadata": "x" * 2000},
                                  receipt_ref=reference, cache="c" * 2000, max_chars=1024)
        self.assertEqual(result["receipt_ref"], reference)
        self.assertLessEqual(len(json.dumps(result, separators=(",", ":"))), 1024)

    def test_json_escaping_trimming_records_stdout_and_stderr_omissions(self):
        quoted = '"' * 4000
        result = cux_runner._emit(None, "completed", stdout=quoted, stderr=quoted)
        encoded = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
        self.assertLessEqual(len(encoded), 8000)
        self.assertNotIn("stdout", result)
        self.assertNotIn("stderr", result)

    def test_successful_read_only_check_is_reused_for_identical_fingerprints(self):
        request = self.reusable()
        first = cux_runner.run_request(request)
        second = cux_runner.run_request(dict(request))
        self.assertEqual(first["status"], "completed")
        self.assertEqual(first["cache"], "stored")
        self.assertEqual(second["cache"], "hit")
        self.assertEqual(first["receipt"], second["receipt"])

    def test_explicit_reuse_false_overrides_safe_default(self):
        result = cux_runner.run_request(self.reusable(reuse=False))
        self.assertEqual(result["status"], "completed")
        self.assertIsNone(result.get("cache"))
        self.assertFalse(self.cache.exists())

    def test_missing_context_does_not_enable_reuse(self):
        result = cux_runner.run_request(self.request("print('uncached')", mode="test"))
        self.assertEqual(result["status"], "completed")
        self.assertIsNone(result.get("cache"))
        self.assertFalse(self.cache.exists())

    def test_provider_dependent_read_only_declaration_fails_closed(self):
        request = self.reusable()
        request["reuse"] = True
        request["conditions"] = dict(request["conditions"], provider_calls=True)
        with self.assertRaisesRegex(cux_runner.RequestError, "network-disabled, provider-free"):
            cux_runner.run_request(request)

    def test_publisher_and_capability_roles_never_use_implicit_reuse(self):
        for role in ("publisher", "capability"):
            request = self.reusable(role=role)
            with self.subTest(role=role):
                result = cux_runner.run_request(request)
                self.assertEqual(result["status"], "completed")
                self.assertIsNone(result.get("cache"))
                self.assertFalse(self.cache.exists())
        with self.assertRaisesRegex(cux_runner.RequestError, "role execution cannot be reused"):
            cux_runner.run_request(self.reusable(role="publisher", reuse=True))

    def test_final_release_forces_execution_and_never_reuses_or_stores(self):
        request = self.reusable("import time; print(time.time_ns())")
        first = cux_runner.run_request(request)
        self.assertEqual(first["cache"], "stored")
        final_request = dict(request)
        final_request["final_release"] = True
        second = cux_runner.run_request(final_request)
        self.assertEqual(second["status"], "completed")
        self.assertEqual(second["cache"], "miss")
        self.assertNotEqual(first["receipt"]["run_dir"], second["receipt"]["run_dir"])

    def test_final_release_cli_flag_does_not_rewrite_conditions(self):
        request = self.reusable()
        original_conditions = dict(request["conditions"])
        captured = {}

        def run_and_capture(value):
            captured.update(value)
            return {"status": "completed"}

        with patch.object(sys, "stdin", io.StringIO(json.dumps(request))), patch.object(
            cux_runner, "run_request", side_effect=run_and_capture
        ), redirect_stdout(io.StringIO()):
            self.assertEqual(cux_runner.main(["--final-release"]), 0)
        self.assertTrue(captured["final_release"])
        self.assertEqual(captured["conditions"], original_conditions)
        self.assertNotIn("final_release", captured["conditions"])

    def test_reuse_without_verified_isolated_cgroup_is_blocked(self):
        with patch.object(cux_runner, "_runner_cgroup_scope", return_value=None):
            result = cux_runner.run_request(self.reusable())
        self.assertEqual(result["status"], "cleanup_blocked")
        self.assertEqual(result["cache"], "miss")
        self.assertIn("codex-tests.slice", result["error"])

    def test_cgroup_scope_accepts_nested_systemd_slice_ancestry_only(self):
        self.assertEqual(
            cux_runner._validated_cgroup_parts(
                "/codex.slice/codex-tests.slice/cux-efficiency.service"),
            ["codex.slice", "codex-tests.slice", "cux-efficiency.service"],
        )
        self.assertIsNone(cux_runner._validated_cgroup_parts(
            "/codex.slice/other.slice/cux-efficiency.service"))
        self.assertIsNone(cux_runner._validated_cgroup_parts(
            "/codex.slice/codex-tests.slice/unrelated.service"))
        self.assertIsNone(cux_runner._validated_cgroup_parts(
            "/codex.slice/codex-tests.slice/cux-efficiency.service/child.scope"))

    def test_source_change_invalidates_reuse(self):
        cux_runner.run_request(self.reusable())
        self.source.write_text("version two", encoding="utf-8")
        result = cux_runner.run_request(self.reusable())
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["cache"], "stored")
        self.assertNotEqual(result["receipt"]["run_dir"], "")

    def test_source_mutation_during_success_is_not_reported_as_accepted(self):
        code = f"from pathlib import Path; Path({str(self.source)!r}).write_text('changed'); print('done')"
        result = cux_runner.run_request(self.reusable(code))
        self.assertEqual(result["status"], "source_changed_unknown")
        self.assertFalse(result["receipt"]["source_unchanged"])
        self.assertFalse(self.cache.exists())

    def test_inherited_environment_change_invalidates_cache(self):
        with patch.dict(os.environ, {"CUX_RUNNER_ENV_FINGERPRINT": "first"}):
            first = cux_runner.run_request(self.reusable())
        with patch.dict(os.environ, {"CUX_RUNNER_ENV_FINGERPRINT": "second"}):
            second = cux_runner.run_request(self.reusable())
        self.assertEqual(first["cache"], "stored")
        self.assertEqual(second["cache"], "stored")
        self.assertNotEqual(first["receipt"]["run_dir"], second["receipt"]["run_dir"])

    @unittest.skipIf(os.name == "nt", "relative executable scripts are tested on the Linux DEV VPS")
    def test_relative_path_search_uses_request_cwd_and_hashes_actual_executable(self):
        cwd_a, cwd_b = self.root / "cwd-a", self.root / "cwd-b"
        for folder in (cwd_a / "bin", cwd_b / "bin"):
            folder.mkdir(parents=True)
        check_a, check_b = cwd_a / "bin" / "check", cwd_b / "bin" / "check"
        check_a.write_text("#!/bin/sh\nprintf 'A'\n", encoding="utf-8")
        check_b.write_text("#!/bin/sh\nprintf 'B'\n", encoding="utf-8")
        check_a.chmod(0o755)
        check_b.chmod(0o755)

        first = cux_runner.run_request(self.reusable(argv=["check"], cwd=str(cwd_a), env={"PATH": "./bin"}))
        self.assertEqual(first["status"], "completed")
        self.assertIn("A", self.raw_stdout(first))

        check_a.write_text("#!/bin/sh\nprintf 'A2'\n", encoding="utf-8")
        check_a.chmod(0o755)
        changed = cux_runner.run_request(self.reusable(argv=["check"], cwd=str(cwd_a), env={"PATH": "./bin"}))
        self.assertEqual(changed["status"], "completed")
        self.assertEqual(changed["cache"], "stored")
        self.assertIn("A2", self.raw_stdout(changed))
        self.assertNotEqual(first["receipt"]["run_dir"], changed["receipt"]["run_dir"])

        other_cwd = cux_runner.run_request(self.reusable(argv=["check"], cwd=str(cwd_b), env={"PATH": "./bin"}))
        self.assertEqual(other_cwd["status"], "completed")
        self.assertIn("B", self.raw_stdout(other_cwd))

    def test_reuse_refuses_unresolved_executable(self):
        with self.assertRaises(cux_runner.RequestError):
            cux_runner.run_request(self.reusable(argv=["missing-cux-runner-command"], env={"PATH": ""}))

    @unittest.skipIf(os.name == "nt", "relative executable scripts are tested on the Linux DEV VPS")
    def test_dot_slash_executable_resolves_from_each_request_cwd(self):
        cwd_a, cwd_b = self.root / "direct-a", self.root / "direct-b"
        cwd_a.mkdir()
        cwd_b.mkdir()
        check_a, check_b = cwd_a / "check", cwd_b / "check"
        for path, value in ((check_a, "A"), (check_b, "B")):
            path.write_text(f"#!/bin/sh\nprintf '{value}'\n", encoding="utf-8")
            path.chmod(0o755)
        first = cux_runner.run_request(self.reusable(argv=["./check"], cwd=str(cwd_a)))
        self.assertEqual(first["status"], "completed")
        self.assertIn("A", self.raw_stdout(first))

        check_a.write_text("#!/bin/sh\nprintf 'A2'\n", encoding="utf-8")
        check_a.chmod(0o755)
        changed = cux_runner.run_request(self.reusable(argv=["./check"], cwd=str(cwd_a)))
        self.assertEqual(changed["status"], "completed")
        self.assertIn("A2", self.raw_stdout(changed))
        self.assertNotEqual(first["receipt"]["run_dir"], changed["receipt"]["run_dir"])

        other = cux_runner.run_request(self.reusable(argv=["./check"], cwd=str(cwd_b)))
        self.assertEqual(other["status"], "completed")
        self.assertIn("B", self.raw_stdout(other))

    def test_nonfinite_wait_is_rejected(self):
        with self.assertRaises(cux_runner.RequestError):
            cux_runner.run_request(self.request("print('x')", wait_seconds=float("nan")))

    def test_log_directory_creation_failure_returns_no_invalid_receipt(self):
        blocked_path = self.root / "not-a-directory"
        blocked_path.write_text("file", encoding="utf-8")
        result = cux_runner.run_request(self.request("print('must not run')", log_root=str(blocked_path)))
        self.assertEqual(result["status"], "failed")
        self.assertIsNone(result.get("receipt"))
        self.assertIn("log_creation_error", result["error"])

    def test_cache_refuses_missing_invalid_or_mutating_reuse_metadata(self):
        base = self.reusable()
        base["reuse"] = True
        for changes in (
            {"conditions": {}},
            {"conditions": {"deterministic": True, "effects": "write"}},
            {"environment": {}},
            {"source_files": []},
            {"source_files": ["input.txt", "input.txt"]},
            {"source_files": ["../outside.txt"]},
            {"mode": "publication"},
            {"argv": []},
        ):
            request = dict(base)
            request.update(changes)
            with self.subTest(changes=changes), self.assertRaises(cux_runner.RequestError):
                cux_runner.run_request(request)

    def test_invalid_or_tampered_cache_receipt_is_a_miss(self):
        first = cux_runner.run_request(self.reusable())
        raw = Path(first["receipt"]["run_dir"]) / "stdout.log"
        raw.write_text("tampered", encoding="utf-8")
        second = cux_runner.run_request(self.reusable())
        self.assertEqual(second["status"], "completed")
        self.assertEqual(second["cache"], "stored")
        self.assertNotEqual(first["receipt"]["run_dir"], second["receipt"]["run_dir"])

    def test_cache_rejects_v1_and_receipts_without_verified_cleanup(self):
        run_dir = self.logs / "legacy-receipt"
        run_dir.mkdir()
        stdout_path, stderr_path = run_dir / "stdout.log", run_dir / "stderr.log"
        stdout_path.write_text("ok", encoding="utf-8")
        stderr_path.write_text("", encoding="utf-8")
        valid_receipt = {
            "run_dir": str(run_dir),
            "stdout": {"file": "stdout.log", "sha256": cux_runner._sha256_file(stdout_path)},
            "stderr": {"file": "stderr.log", "sha256": cux_runner._sha256_file(stderr_path)},
            "cleanup_verified": True,
            "cgroup_verified": True,
            "process_group_verified": True,
            "source_unchanged": True,
            "cleanup_scope": "systemd_cgroup+process_group",
        }
        receipt_path = run_dir / "receipt.json"
        receipt_payload = cux_runner._canonical_json(valid_receipt) + b"\n"
        receipt_path.write_bytes(receipt_payload)
        valid_entry = {"key": "cache-key", "status": "completed", "exit_code": 0,
                       "receipt": valid_receipt,
                       "receipt_file_sha256": cux_runner.hashlib.sha256(receipt_payload).hexdigest()}
        self.assertTrue(cux_runner._cache_entry_valid(valid_entry, "cache-key", self.logs))

        for update in (
            {"cleanup_verified": False},
            {"cgroup_verified": False},
            {"process_group_verified": False},
            {"source_unchanged": False},
            {"cleanup_scope": "process_group_only"},
        ):
            receipt = dict(valid_receipt)
            receipt.update(update)
            entry = dict(valid_entry, receipt=receipt)
            self.assertFalse(cux_runner._cache_entry_valid(entry, "cache-key", self.logs))

        missing_flags = dict(valid_receipt)
        for name in ("cleanup_verified", "cgroup_verified", "process_group_verified", "source_unchanged"):
            missing_flags.pop(name)
        self.assertFalse(cux_runner._cache_entry_valid(
            dict(valid_entry, receipt=missing_flags), "cache-key", self.logs))

        self.cache.write_text(json.dumps({"version": 1, "entries": {"cache-key": valid_entry}}),
                              encoding="utf-8")
        self.assertEqual(cux_runner._load_cache(self.cache)["entries"], {})

    def test_run_directory_is_exclusive_and_private_on_posix(self):
        one = cux_runner.run_request(self.request("print('one')"))
        two = cux_runner.run_request(self.request("print('two')"))
        self.assertNotEqual(one["receipt"]["run_dir"], two["receipt"]["run_dir"])
        if os.name != "nt":
            self.assertEqual(Path(one["receipt"]["run_dir"]).stat().st_mode & 0o777, 0o700)
            self.assertEqual((Path(one["receipt"]["run_dir"]) / "stdout.log").stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
