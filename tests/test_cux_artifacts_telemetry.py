from datetime import datetime, timedelta, timezone
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_artifacts_telemetry as telemetry
import cux_artifacts_binding as binding
import cux_artifacts_migration as migration
import cux_artifacts_project as project

TOOLS = Path(__file__).resolve().parents[1] / "cux-v3" / "tools"
ZONE_PROBE = """
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from cux_inventory import full_diff
from cux_stream_guard import check, cyclic_edges, dependency_graph
from cux_zones import check_zones
data = json.loads(Path(sys.argv[2]).read_text(encoding='utf-8'))
before = {path: value.encode() for path, value in data['before'].items()}
after = {path: value.encode() for path, value in data['after'].items()}
if sys.argv[3] == 'zones':
    result = check_zones(data['card'], 'pre-install', before, after, data['files'],
                         dependency_graph, cyclic_edges)
else:
    diff = full_diff(before, after)
    result = check(data['card'], Path(sys.argv[4]), 'pre-install', diff,
                   zone_data=(before, after))
print(json.dumps(result))
"""


class TelemetryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=Path(tempfile.gettempdir()).resolve())
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name).resolve() / "project"
        root.mkdir()
        self.project_root = root
        self.home = Path(self.tmp.name).resolve() / "codex-home"
        self.sid = "12345678-1234-1234-1234-123456789abc"
        self.session = self.home / "sessions" / "2026" / "12" / f"rollout-{self.sid}.jsonl"
        self.session.parent.mkdir(parents=True)
        self.header = {"type": "session_meta", "payload": {"id": self.sid, "session_id": self.sid,
                       "cwd": str(root), "runtime_workspace_roots": [str(root)]}}
        self.session.write_text(json.dumps(self.header) + "\n", encoding="utf-8")
        patcher = mock.patch.dict(os.environ, {"XDG_DATA_HOME": self.tmp.name, "LOCALAPPDATA": self.tmp.name,
                                               "CODEX_HOME": str(self.home), "HOME": self.tmp.name,
                                               "CODEX_THREAD_ID": self.sid})
        patcher.start()
        self.addCleanup(patcher.stop)
        project_id = "12345678-1234-1234-1234-123456789abd"
        binding.bind({"thread": {"id": self.sid, "hostId": "local", "cwd": str(root)},
                      "project": {"projectId": project_id, "hostId": "local", "path": str(root),
                                  "rootPaths": [str(root)], "catalog_complete": True},
                      "membership": {"id": self.sid, "projectId": project_id, "hostId": "local",
                                     "cwd": str(root), "history_complete": True},
                      "native_ref": "test:project", "connection": "not_connected", "device_id": None,
                      "device_ref": None, "owners": [], "registration_operator": None})

    def cli_event_path(self):
        return telemetry.event_path()

    def run_isolated(self, command, input_text=None, extra_env=None):
        event_path = self.cli_event_path()
        prior = event_path.read_text(encoding="utf-8").splitlines() if event_path.exists() else []
        env = dict(os.environ)
        env.update({"LOCALAPPDATA": self.tmp.name, "XDG_DATA_HOME": self.tmp.name,
                    "CODEX_HOME": str(self.home), "HOME": self.tmp.name})
        if extra_env:
            env.update(extra_env)
        result = subprocess.run(
            [sys.executable, "-I", "-B", *map(str, command)],
            cwd=self.tmp.name, env=env, input=input_text, capture_output=True,
            text=True, timeout=30, check=False,
        )
        self.assertNotIn("Traceback", result.stderr)
        lines = event_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), len(prior) + 1, (command, result.stdout, result.stderr, lines))
        event = json.loads(lines[-1])
        self.assertLessEqual(set(event), {"utc", "tool", "stage", "status", "warnings", "errors", "rotation_status"})
        self.assertTrue({"utc", "tool", "stage", "status", "warnings", "errors"} <= set(event))
        timestamp = datetime.fromisoformat(event["utc"].replace("Z", "+00:00"))
        self.assertEqual(timestamp.utcoffset(), timedelta(0))
        self.assertNotIn(self.tmp.name, json.dumps(event))
        return result, event

    def run_cli(self, tool, *args, input_text=None, extra_env=None):
        return self.run_isolated([str(TOOLS / tool), *args], input_text=input_text, extra_env=extra_env)

    def test_isolated_clis_emit_one_safe_event_per_invocation(self):
        tasks = Path(self.tmp.name) / "tasks"
        tasks.mkdir()
        result, guard = self.run_cli("cux_stream_guard.py", "--stage", "wip", "--tasks-dir", tasks)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        packet_path, ledger_path, ctx, unit = self.packet_path()
        result, packet_event = self.run_cli("cux_packet.py", "validate", "--packet", packet_path)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)["role"], "reviewer")
        result, read_event = self.run_cli("cux_packet.py", "consume-read", "--packet", packet_path,
                                          "--ledger", ledger_path)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)["reads"], 1)
        state = migration.read_unit(ctx, unit)
        self.assertEqual(set(state), {"packet.json", "proof.txt", "review-read-budget.json"})
        ledger_state = json.loads(state["review-read-budget.json"].decode())
        self.assertEqual((ledger_state["stage_id"], ledger_state["reads"]), ("stage-1", 1))
        result, hook = self.run_cli("cux_prompt_hook.py", "--status")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        request = {"action": "bootstrap_status", "source_thread_id": "12345678-1234-1234-1234-123456789abc",
                   "successor_thread_id": "87654321-4321-4321-4321-cba987654321",
                   "project_id": "test-project", "operation_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                   "handoff_sha256": "a" * 64}
        result, handoff = self.run_cli("cux_handoff.py", "--stdin", input_text=json.dumps(request))
        self.assertEqual(result.returncode, 2)

        self.assertEqual((guard["tool"], guard["stage"], guard["status"]),
                         ("cux_stream_guard", "wip", "ok"))
        self.assertEqual((packet_event["tool"], packet_event["stage"], packet_event["status"]),
                         ("cux_packet", "validate", "ok"))
        self.assertEqual((read_event["tool"], read_event["stage"], read_event["status"]),
                         ("cux_packet", "consume-read", "ok"))
        self.assertEqual((hook["tool"], hook["stage"], hook["rotation_status"]),
                         ("cux_prompt_hook", "pending", "pending"))
        self.assertEqual((handoff["tool"], handoff["stage"], handoff["status"]),
                         ("cux_handoff", "bootstrap_status", "blocked"))

    def packet_path(self):
        source = self.project_root / "source.txt"
        source.write_text("source", encoding="utf-8")
        proof = b"receipt"
        digest = lambda data: hashlib.sha256(data).hexdigest()
        ctx = project.resolve_project_context()
        task = str(uuid.uuid4())
        binding.assign_owner({"object": f"tasks/{task}", "host_id": ctx.host_id, "exclusive": True,
                              "basis": "isolated telemetry packet", "evidence_ref": "isolated telemetry packet"})
        unit = f"tasks/{task}"
        ledger_name = "review-read-budget.json"

        packet = {
            "schema_version": 1, "role": "reviewer", "stage_id": "stage-1", "goal": "review",
            "revision": "v1", "environment_digest": "env-v1", "conditions_digest": "criteria-v1",
            "source_root": str(self.project_root), "invariants": ["preserve"], "criteria": ["check"],
            "non_goals": ["publish"], "read_budget": 2,
            "files": [{"path": "source.txt", "sha256": digest(source.read_bytes())}],
            "reviewer_delivery": {"path": "proof.txt", "sha256": digest(proof),
                                  "available_chars": 100, "available_lines": 10},
            "evidence": [{"path": "proof.txt", "sha256": digest(proof), "scope": "test", "status": "pass"}],
        }
        members = {"packet.json": json.dumps(packet).encode(), "proof.txt": proof, ledger_name: None}
        migration.attest_unit(ctx, unit, {
            "kind": "new", "evidence_ref": "isolated telemetry packet", "revision": "v1",
            "members": dict.fromkeys(members),
        })
        migration.write_unit(ctx, unit, members)
        return (project.project_artifact_path(ctx, unit + "/packet.json"),
                project.project_artifact_path(ctx, unit + "/" + ledger_name), ctx, unit)

    def test_zone_checks_keep_warning_and_nested_event_distinct_at_2500(self):
        tasks = Path(self.tmp.name) / "tasks"
        tasks.mkdir()
        policy = {"mode": "enforce", "zones": {
            "orders": {"clean_zone": ["orders/**"], "legacy_freeze": ["old.py"], "streams": ["C"]},
            "billing": {"clean_zone": ["billing/**"], "legacy_freeze": []},
            "common": {"clean_zone": ["shared/**"], "legacy_freeze": [], "shared": True},
        }}
        card = {"id": "T", "module": "orders", "stream": "C", "status": "WIP", "base": "origin/main",
                "updated_at": datetime.now(timezone.utc).isoformat(), "tracking_parity": True,
                "migrations": False, "rollback": False, "runtime_sha": "a" * 40, "main_sha": "a" * 40,
                "changed_files": ["orders/new.py"]}

        def check(count, mode):
            before = {"cux-zones.json": json.dumps(policy), "orders/a.py": "pass\n", "old.py": "one\ntwo\n"}
            after = {**before, "orders/new.py": "pass\n" * count}
            data = {"card": card, "before": before, "after": after,
                    "files": [{"old": None, "new": "orders/new.py"}]}
            path = Path(self.tmp.name) / f"zones-{mode}-{count}.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            result, event = self.run_isolated(["-c", ZONE_PROBE, str(TOOLS), str(path), mode, str(tasks)])
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            return json.loads(result.stdout), event

        direct_warning, warning_event = check(2501, "zones")
        direct_at_limit, limit_event = check(2500, "zones")
        self.assertEqual((warning_event["tool"], warning_event["stage"], warning_event["status"],
                          warning_event["warnings"], warning_event["errors"]),
                         ("cux_zones", "pre-install", "ok", ["CLEAN_LOC_WARN"], []))
        self.assertEqual((limit_event["tool"], limit_event["stage"], limit_event["status"],
                          limit_event["warnings"], limit_event["errors"]),
                         ("cux_zones", "pre-install", "ok", [], []))
        self.assertIn("CLEAN_LOC_WARN", {item["code"] for item in direct_warning[1]})
        self.assertNotIn("CLEAN_LOC", {item["code"] for item in direct_warning[1]})
        self.assertEqual(direct_at_limit[1], [])

        nested_warning, warning_event = check(2501, "guard")
        nested_at_limit, limit_event = check(2500, "guard")
        self.assertTrue(nested_warning["ok"], nested_warning)
        self.assertTrue(nested_at_limit["ok"], nested_at_limit)
        self.assertEqual((warning_event["tool"], warning_event["stage"], warning_event["status"],
                          warning_event["warnings"], warning_event["errors"]),
                         ("cux_stream_guard", "pre-install", "ok", ["CLEAN_LOC_WARN"], []))
        self.assertEqual((limit_event["tool"], limit_event["stage"], limit_event["status"],
                          limit_event["warnings"], limit_event["errors"]),
                         ("cux_stream_guard", "pre-install", "ok", [], []))

    def test_xray_keeps_historical_clean_loc_gate_codes(self):
        path = telemetry.event_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        event = {"utc": datetime.now(timezone.utc).isoformat(), "tool": "cux_stream_guard",
                 "stage": "pre-install", "status": "blocked", "warnings": [],
                 "errors": ["CLEAN_LOC"], "rotation_status": "clear"}
        path.write_text(json.dumps(event) + "\n", encoding="utf-8")
        report = telemetry.xray(1)
        self.assertEqual(report["gates"], {"CLEAN_LOC": 1})

    def test_security_gate_codes_block_warn_and_missing_scope(self):
        for scope in ({"mode": "warn"}, None):
            for code in ("FAKE_SOURCE_TEST", "SECURITY_GATE_REQUIRED", "SECURITY_RED_FLAG"):
                emitted = []
                wrapped = telemetry.wrap("cux_zones", lambda: (scope, [{"code": code}]))
                with self.subTest(scope=scope, code=code), mock.patch.object(
                        telemetry, "emit", side_effect=emitted.append):
                    wrapped()
                self.assertEqual(len(emitted), 1)
                self.assertEqual((emitted[0]["status"], emitted[0]["warnings"], emitted[0]["errors"]),
                                 ("blocked", [], [code]))

    def test_xray_reports_all_new_gate_codes_from_handlers(self):
        import cux_stream_guard
        import cux_zones

        policy = {"mode": "warn", "zones": {
            "orders": {"clean_zone": ["orders/**"], "legacy_freeze": [],
                       "streams": ["C"], "security_sensitive": True},
        }}
        before = {"cux-zones.json": json.dumps(policy).encode(), "orders/a.py": b"pass\n"}
        card = {"id": "T", "module": "orders", "stream": "C"}
        files = [
            {"old": "orders/a.py", "new": "orders/a.py", "added": ["verify=False"]},
            {"old": None, "new": "orders/test_fake.py", "added": [
                "source = Path('cux-v3/tools/cux_zones.py').read_text()",
                "mark = source.index('def check_zones')",
                "body = source[mark:]",
            ]},
        ]
        with mock.patch.object(telemetry, "event_path", return_value=self.cli_event_path()):
            _, issues = cux_zones.check_zones(card, "pre-install", before, before, files,
                                              cux_stream_guard.dependency_graph,
                                              cux_stream_guard.cyclic_edges)
        self.assertTrue({"FAKE_SOURCE_TEST", "SECURITY_GATE_REQUIRED", "SECURITY_RED_FLAG"} <=
                        {issue["code"] for issue in issues})

        result, launch_event = self.run_isolated(
            [str(TOOLS / "cux_launch.py")],
            input_text=json.dumps({"task": "code", "caller_role": "coordinator"}))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(launch_event["errors"], ["LAUNCH_BLOCKED", "SOLO_SUBAGENT_FORBIDDEN"])

        result, packet_event = self.run_cli("cux_packet.py", "validate", "--packet",
                                            str(Path(self.tmp.name) / "missing-packet.json"))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(packet_event["errors"], ["PACKET_BLOCKED"])

        request = {"action": "bootstrap_status", "source_thread_id": "12345678-1234-1234-1234-123456789abc",
                   "successor_thread_id": "87654321-4321-4321-4321-cba987654321",
                   "project_id": "test-project", "operation_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                   "handoff_sha256": "a" * 64}
        result, handoff_event = self.run_cli("cux_handoff.py", "--stdin", input_text=json.dumps(request))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(handoff_event["errors"], ["HANDOFF_BLOCKED"])

        builder_path = Path(__file__).resolve().parents[1] / "scripts" / "build-public-export.py"
        spec = importlib.util.spec_from_file_location("public_export_xray", builder_path)
        builder = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(builder)
        source = Path(self.tmp.name) / "builder-source"
        source.mkdir()
        output = Path(self.tmp.name) / "builder-output"
        key = "password"
        leak_value = "abcdefgh" + "1234"
        source_files = {
            "cux-zones.json": "{}\n",
            "docs/ARCHITECTURE_MAP.md": "# map\n",
            "cux-v3/policies/TASK_SEPARATION.md": "# policy\n",
            "cux-v3/templates/TASK_CARD.md": "# card\n",
            "cux-v3/templates/FEATURE_FLAGS_AND_SHADOW.md": "# flags\n",
            "cux-v3/tools/cux_stream_guard.py": "pass\n",
            "tests/leak.py": f"{key} = {leak_value!r}\n",
        }
        tracked = []
        for relative, content in source_files.items():
            path = source / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            tracked.append((relative, "100644"))
        with mock.patch.object(builder, "_verify_source", return_value="a" * 40), \
                mock.patch.object(builder, "_run_git", return_value="2026-12-27T00:00:00Z"), \
                mock.patch.object(builder, "_tracked_source_files", return_value=tracked), \
                mock.patch.object(telemetry, "event_path", return_value=self.cli_event_path()), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(builder.main(["--source", str(source), "--output", str(output), "--dry-run"]), 1)

        env = dict(os.environ)
        env.update({"LOCALAPPDATA": self.tmp.name, "XDG_DATA_HOME": self.tmp.name,
                    "CODEX_HOME": str(self.home), "HOME": self.tmp.name})
        xray = subprocess.run(
            [sys.executable, "-I", "-B", str(TOOLS / "cux_artifacts_telemetry.py"), "--xray", "--hours", "1"],
            cwd=self.tmp.name, env=env, capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(xray.returncode, 0, xray.stderr)
        report = json.loads(xray.stdout)
        self.assertEqual(report["gates"], {
            "FAKE_SOURCE_TEST": 1, "HANDOFF_BLOCKED": 1, "LAUNCH_BLOCKED": 1,
            "LEAK_GATE": 1, "PACKET_BLOCKED": 1, "SECURITY_GATE_REQUIRED": 1,
            "SECURITY_RED_FLAG": 1, "SOLO_SUBAGENT_FORBIDDEN": 1,
        })

    def test_write_failures_do_not_change_operation(self):
        wrapped = telemetry.wrap("cux_packet", lambda: 7)
        with mock.patch.object(telemetry, "emit", side_effect=OSError("failed")):
            self.assertEqual(wrapped(), 7)

    def test_current_session_metadata_only(self):
        sid = "12345678-1234-1234-1234-123456789abc"
        path = self.session
        rows = [
            self.header,
            {"type": "response_item", "payload": {"type": "function_call", "name": "spawn_agent", "arguments": "private"}},
            {"type": "event_msg", "payload": {"type": "token_count", "info": {
                "last_token_usage": {"input_tokens": 9}, "total_token_usage": {"input_tokens": 9,
                "cached_input_tokens": 0, "output_tokens": 2, "reasoning_output_tokens": 1, "total_tokens": 11}}}},
        ]
        path.write_text("\n".join(json.dumps(row) for row in rows) + "\n")
        with mock.patch.dict(os.environ, {"CODEX_THREAD_ID": sid}):
            result = telemetry.session_metadata()
        self.assertEqual((result["modelsteps"], result["subagent_calls"], result["latest_input_tokens"]), (1, 1, 9))
        self.assertNotIn("private", json.dumps(result))

    def test_xray_cli_is_read_only_for_windows_and_safe_session_metadata(self):
        event_path = self.cli_event_path()
        event_path.parent.mkdir(parents=True, exist_ok=True)
        now = datetime.now(timezone.utc)
        rows = [
            {"utc": (now - timedelta(hours=1)).isoformat(), "tool": "cux_stream_guard", "stage": "pre-install",
             "status": "ok", "warnings": ["CLEAN_LOC_WARN"], "errors": [], "rotation_status": "pending"},
            {"utc": (now - timedelta(hours=5)).isoformat(), "tool": "cux_packet", "stage": "validate",
             "status": "blocked", "warnings": [], "errors": ["CB-4"]},
            {"utc": (now - timedelta(hours=25)).isoformat(), "tool": "cux_prompt_hook", "stage": "pending",
             "status": "ok", "warnings": [], "errors": [], "rotation_status": "required"},
            {"utc": (now - timedelta(hours=1)).isoformat(), "tool": "unlisted_tool", "stage": "private",
             "status": "ok", "warnings": [], "errors": []},
        ]
        event_path.write_text("\n".join(json.dumps(row) for row in rows) + "\nnot-json\n", encoding="utf-8")

        sid = "12345678-1234-1234-1234-123456789abc"
        codex_home = self.home
        session = codex_home / "sessions" / "2026" / "12" / f"rollout-{sid}.jsonl"
        session.parent.mkdir(parents=True, exist_ok=True)
        session.write_text("\n".join(json.dumps(row) for row in [
            self.header,
            {"type": "response_item", "payload": {"type": "function_call", "name": "spawn_agent",
                                                       "arguments": "PRIVATE_TRANSCRIPT /sensitive/path"}},
            {"type": "event_msg", "payload": {"type": "token_count", "info": {
                "last_token_usage": {"input_tokens": 9}, "total_token_usage": {
                    "input_tokens": 25, "cached_input_tokens": 0, "output_tokens": 2,
                    "reasoning_output_tokens": 1, "total_tokens": 28}}}},
        ]) + "\n", encoding="utf-8")

        def xray(hours):
            before = event_path.read_bytes()
            env = dict(os.environ)
            env.update({"LOCALAPPDATA": self.tmp.name, "XDG_DATA_HOME": self.tmp.name,
                        "CODEX_HOME": str(codex_home), "HOME": self.tmp.name, "CODEX_THREAD_ID": sid})
            result = subprocess.run(
                [sys.executable, "-I", "-B", str(TOOLS / "cux_artifacts_telemetry.py"),
                 "--xray", "--hours", str(hours)], cwd=self.tmp.name, env=env,
                capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(event_path.read_bytes(), before)
            self.assertNotIn(str(codex_home), result.stdout)
            self.assertNotIn("PRIVATE_TRANSCRIPT", result.stdout)
            self.assertNotIn("/sensitive/path", result.stdout)
            return json.loads(result.stdout)

        short = xray(2)
        self.assertEqual(short["tools"], {"cux_stream_guard": 1})
        self.assertEqual(short["stages"], {"pre-install": 1})
        self.assertEqual(short["rotations"], {"pending": 1})
        self.assertEqual(short["gates"], {"CLEAN_LOC_WARN": 1})
        self.assertEqual(short["thresholds"], {"warning": 2500, "blocking": None})
        self.assertEqual(short["session"], {"status": "complete", "modelsteps": 1,
                                             "latest_input_tokens": 9, "total_tokens": 28,
                                             "subagent_calls": 1})

        broad = xray(6)
        self.assertEqual(broad["tools"], {"cux_stream_guard": 1, "cux_packet": 1})
        self.assertEqual(broad["statuses"], {"ok": 1, "blocked": 1})
        self.assertEqual(broad["gates"], {"CLEAN_LOC_WARN": 1, "CB-4": 1})
