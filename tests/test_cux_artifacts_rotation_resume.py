"""Exercise the initial rotation continuation through its real stdin CLI."""

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import uuid

TOOLS = Path(__file__).resolve().parents[1] / "cux-v3" / "tools"
sys.path.insert(0, str(TOOLS))

import cux_artifacts_binding as binding
import cux_artifacts_migration as migration
import cux_artifacts_project as project
import cux_linux_fs
import cux_rotation_store


@unittest.skipUnless(sys.platform == "linux", "isolated legacy roots use the Linux XDG contract")
class RotationResumeCliTests(unittest.TestCase):
    def case(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name).resolve()
        root = base / "project"
        root.mkdir()
        xdg = base / "xdg"
        xdg.mkdir(mode=0o700)
        home = base / "codex-home"
        sid = str(uuid.uuid4())
        project_id = str(uuid.uuid4())
        sessions = home / "sessions" / "2026" / "12"
        sessions.mkdir(parents=True)
        transcript = sessions / ("rollout-test-" + sid + ".jsonl")
        transcript.write_text(json.dumps({
            "type": "session_meta",
            "payload": {
                "id": sid,
                "session_id": sid,
                "cwd": str(root),
                "runtime_workspace_roots": [str(root)],
            },
        }) + "\n", encoding="utf-8")
        env = {
            "CODEX_THREAD_ID": sid,
            "CODEX_HOME": str(home),
            "XDG_DATA_HOME": str(xdg),
            "HOME": str(base),
        }
        with self.activated(env):
            ctx = binding.bind({
                "thread": {"id": sid, "hostId": "local", "cwd": str(root)},
                "project": {"projectId": project_id, "hostId": "local", "path": str(root),
                            "rootPaths": [str(root)], "catalog_complete": True},
                "membership": {"id": sid, "projectId": project_id, "hostId": "local",
                               "cwd": str(root), "history_complete": True},
                "native_ref": "isolated-rotation-resume-test",
                "connection": "not_connected",
                "device_id": None,
                "device_ref": None,
                "owners": [],
                "registration_operator": None,
            })
            unit = f"rotation/{ctx.host_id}/{sid}"
        return {"base": base, "ctx": ctx, "env": env, "root": root, "sid": sid, "unit": unit}

    @contextmanager
    def activated(self, values):
        prior = {key: os.environ.get(key) for key in values}
        os.environ.update(values)
        try:
            yield
        finally:
            for key, value in prior.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def prepare_legacy(self, case, *, started=True):
        sid, ctx, unit = case["sid"], case["ctx"], case["unit"]
        primary = json.dumps({
            "session_id": sid,
            "modelsteps": 611,
            "history": [{"step": 610, "input_tokens": 640000}],
        }, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sticky = json.dumps({
            "session_id": sid,
            "sticky_rotation_required": True,
            "sticky_reasons": ["modelsteps>=585"],
            "modelsteps": 611,
        }, sort_keys=True, separators=(",", ":")).encode("utf-8")
        contents = {sid + ".json": primary, sid + ".sticky.json": sticky}
        with self.activated(case["env"]):
            old_root = cux_linux_fs.root("rotation", create=True)
            paths = {}
            for name, data in contents.items():
                path = old_root / name
                path.write_bytes(data)
                path.chmod(0o600)
                paths[name] = path
            evidence = {
                "kind": "legacy",
                "evidence_ref": "isolated-initial-rotation",
                "revision": "isolated-rotation-source-revision",
                "members": {
                    name: {"paths": [str(paths[name])],
                           "sha256": hashlib.sha256(data).hexdigest()}
                    for name, data in contents.items()
                },
            }
            migration.attest_unit(ctx, unit, evidence)
            marker, marker_raw = migration._read_marker(ctx, unit)
            if started:
                target = {name: hashlib.sha256(data).hexdigest()
                          for name, data in contents.items()}
                marker = dict(marker, state="started", target=target)
                marker_raw = migration._put_marker(
                    ctx, unit, marker, expected_previous=marker_raw
                )
        return {"contents": contents, "marker_sha256": hashlib.sha256(marker_raw).hexdigest(),
                "marker_raw": marker_raw, "paths": paths, "unit": unit}

    def request(self, state):
        return json.dumps({
            "action": "continue_rotation",
            "started_marker_sha256": state["marker_sha256"],
        }, separators=(",", ":"))

    def run_cli(self, case, request):
        env = dict(os.environ)
        env.update(case["env"])
        return subprocess.run(
            [sys.executable, "-I", "-B", str(TOOLS / "cux_artifacts_migration.py"), "--stdin"],
            cwd=case["base"], env=env, input=request, capture_output=True,
            text=True, timeout=30, check=False,
        )

    def assert_finished(self, case, state, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        output = json.loads(result.stdout)
        hashes = {name: hashlib.sha256(data).hexdigest()
                  for name, data in state["contents"].items()}
        self.assertEqual(set(output), {"status", "unit", "hashes"})
        self.assertEqual(output, {"status": "finished", "unit": case["unit"], "hashes": hashes})
        for data in state["contents"].values():
            self.assertNotIn(data.decode("utf-8"), result.stdout)

    def read_rotation(self, case, state, *, modelsteps=611, input_tokens=640000):
        with self.activated(case["env"]):
            records = cux_rotation_store.RotationStore(case["sid"]).read()
        self.assertEqual(records[0]["modelsteps"], modelsteps)
        self.assertEqual(records[0]["history"], [{"step": modelsteps - 1, "input_tokens": input_tokens}])
        self.assertTrue(records[1]["sticky_rotation_required"])
        self.assertEqual(records[1]["sticky_reasons"], ["modelsteps>=585"])
        self.assertNotEqual(*state["contents"].values())
        return records

    def write_target(self, case, name, data):
        with self.activated(case["env"]):
            project.atomic_write_project_artifact(
                case["ctx"], case["unit"] + "/" + name, data, expected_previous=None
            )

    def assert_absent(self, case, name):
        with self.activated(case["env"]):
            with self.assertRaises(FileNotFoundError):
                project.read_project_artifact(case["ctx"], case["unit"] + "/" + name)

    def test_cli_continues_zero_of_two_and_lost_response_retry_reads_normally(self):
        case = self.case()
        state = self.prepare_legacy(case)
        source_before = {name: path.read_bytes() for name, path in state["paths"].items()}
        self.assert_finished(case, state, self.run_cli(case, self.request(state)))
        self.assertEqual({name: path.read_bytes() for name, path in state["paths"].items()}, source_before)
        for path in state["paths"].values():
            path.unlink()
        self.assert_finished(case, state, self.run_cli(case, self.request(state)))
        self.read_rotation(case, state)

    def test_cli_continues_each_one_of_two_and_does_not_replace_matching_member(self):
        for existing_name in ("json", "sticky"):
            with self.subTest(existing=existing_name):
                case = self.case()
                state = self.prepare_legacy(case)
                name = (case["sid"] + ".sticky.json" if existing_name == "sticky"
                        else case["sid"] + ".json")
                self.write_target(case, name, state["contents"][name])
                with self.activated(case["env"]):
                    target_path = project.project_artifact_path(case["ctx"], case["unit"] + "/" + name)
                    before = target_path.stat()
                self.assert_finished(case, state, self.run_cli(case, self.request(state)))
                after = target_path.stat()
                self.assertEqual((after.st_ino, after.st_mtime_ns), (before.st_ino, before.st_mtime_ns))
                self.read_rotation(case, state)

    def test_cli_finalizes_two_of_two_started_pair_without_rewriting_members(self):
        case = self.case()
        state = self.prepare_legacy(case)
        before = {}
        for name, data in state["contents"].items():
            self.write_target(case, name, data)
            with self.activated(case["env"]):
                before[name] = project.project_artifact_path(
                    case["ctx"], case["unit"] + "/" + name
                ).stat()
        self.assert_finished(case, state, self.run_cli(case, self.request(state)))
        for name in state["contents"]:
            with self.activated(case["env"]):
                after = project.project_artifact_path(
                    case["ctx"], case["unit"] + "/" + name
                ).stat()
            self.assertEqual((after.st_ino, after.st_mtime_ns),
                             (before[name].st_ino, before[name].st_mtime_ns))
        self.read_rotation(case, state)

    def test_competing_cli_writers_serialize_and_both_return_the_same_revision(self):
        case = self.case()
        state = self.prepare_legacy(case)
        env = dict(os.environ)
        env.update(case["env"])
        command = [sys.executable, "-I", "-B", str(TOOLS / "cux_artifacts_migration.py"), "--stdin"]
        processes = [subprocess.Popen(command, cwd=case["base"], env=env, stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                     for _ in range(2)]
        try:
            for process in processes:
                process.stdin.write(self.request(state))
                process.stdin.flush()
            for process in processes:
                process.stdin.close()
                process.stdin = None
            results = []
            for process in processes:
                stdout, stderr = process.communicate(timeout=30)
                results.append((process.returncode, stdout, stderr))
        finally:
            for process in processes:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
        for returncode, stdout, stderr in results:
            self.assert_finished(case, state,
                                 subprocess.CompletedProcess(command, returncode, stdout, stderr))
        self.read_rotation(case, state)

    def test_changed_source_or_conflicting_target_refuses_without_overwrite(self):
        case = self.case()
        state = self.prepare_legacy(case)
        changed = next(iter(state["paths"].values()))
        changed.write_bytes(b'{"session_id":"changed"}\n')
        changed.chmod(0o600)
        result = self.run_cli(case, self.request(state))
        self.assertNotEqual(result.returncode, 0)
        for name in state["contents"]:
            self.assert_absent(case, name)

        case = self.case()
        state = self.prepare_legacy(case)
        name = case["sid"] + ".json"
        conflict = b'{"session_id":"foreign"}\n'
        self.write_target(case, name, conflict)
        result = self.run_cli(case, self.request(state))
        self.assertNotEqual(result.returncode, 0)
        with self.activated(case["env"]):
            self.assertEqual(project.read_project_artifact(case["ctx"], case["unit"] + "/" + name), conflict)
        self.assert_absent(case, case["sid"] + ".sticky.json")

    def test_invalid_source_format_is_rejected_before_destination_writes(self):
        case = self.case()
        state = self.prepare_legacy(case)
        name = case["sid"] + ".json"
        bad = state["paths"][name]
        malformed = b"not-json"
        bad.write_bytes(malformed)
        bad.chmod(0o600)
        with self.activated(case["env"]):
            marker, marker_raw = migration._read_marker(case["ctx"], case["unit"])
            digest = hashlib.sha256(malformed).hexdigest()
            marker["sources"][name]["sha256"] = digest
            marker["target"][name] = digest
            marker_raw = migration._put_marker(case["ctx"], case["unit"], marker,
                                               expected_previous=marker_raw)
        state["marker_sha256"] = hashlib.sha256(marker_raw).hexdigest()
        result = self.run_cli(case, self.request(state))
        self.assertNotEqual(result.returncode, 0)
        for name in state["contents"]:
            self.assert_absent(case, name)

    def test_stale_marker_wrong_unit_and_duplicate_request_are_rejected(self):
        case = self.case()
        state = self.prepare_legacy(case)
        with self.activated(case["env"]):
            marker, marker_raw = migration._read_marker(case["ctx"], case["unit"])
            marker["revision"] = "later-source-revision"
            migration._put_marker(case["ctx"], case["unit"], marker, expected_previous=marker_raw)
        self.assertNotEqual(self.run_cli(case, self.request(state)).returncode, 0)

        case = self.case()
        state = self.prepare_legacy(case)
        wrong_unit = json.dumps({
            "action": "continue_rotation",
            "started_marker_sha256": state["marker_sha256"],
            "unit": "rotation/other/other",
        })
        self.assertNotEqual(self.run_cli(case, wrong_unit).returncode, 0)
        duplicate = ('{"action":"continue_rotation","action":"continue_rotation",'
                     '"started_marker_sha256":"' + state["marker_sha256"] + '"}')
        self.assertNotEqual(self.run_cli(case, duplicate).returncode, 0)
        for name in state["contents"]:
            self.assert_absent(case, name)

    def test_authorized_new_and_later_started_states_are_rejected(self):
        case = self.case()
        state = self.prepare_legacy(case, started=False)
        self.assertNotEqual(self.run_cli(case, self.request(state)).returncode, 0)

        case = self.case()
        state = self.prepare_legacy(case)
        with self.activated(case["env"]):
            marker, marker_raw = migration._read_marker(case["ctx"], case["unit"])
            marker["kind"] = "new"
            marker_raw = migration._put_marker(case["ctx"], case["unit"], marker,
                                               expected_previous=marker_raw)
        state["marker_sha256"] = hashlib.sha256(marker_raw).hexdigest()
        self.assertNotEqual(self.run_cli(case, self.request(state)).returncode, 0)

        case = self.case()
        state = self.prepare_legacy(case)
        with self.activated(case["env"]):
            marker, marker_raw = migration._read_marker(case["ctx"], case["unit"])
            marker["hashes"] = {case["sid"] + ".json": "0" * 64}
            marker_raw = migration._put_marker(case["ctx"], case["unit"], marker,
                                               expected_previous=marker_raw)
        state["marker_sha256"] = hashlib.sha256(marker_raw).hexdigest()
        self.assertNotEqual(self.run_cli(case, self.request(state)).returncode, 0)

    def test_changed_marker_thread_or_host_is_rejected_with_valid_envelopes(self):
        case = self.case()
        state = self.prepare_legacy(case)
        with self.activated(case["env"]):
            marker, marker_raw = migration._read_marker(case["ctx"], case["unit"])
            marker["thread_id"] = str(uuid.uuid4())
            marker_raw = migration._put_marker(case["ctx"], case["unit"], marker,
                                               expected_previous=marker_raw)
        state["marker_sha256"] = hashlib.sha256(marker_raw).hexdigest()
        self.assertNotEqual(self.run_cli(case, self.request(state)).returncode, 0)

        case = self.case()
        state = self.prepare_legacy(case)
        with self.activated(case["env"]):
            marker, marker_raw = migration._read_marker(case["ctx"], case["unit"])
            marker["host_id"] = "host-other"
            marker_raw = migration._put_marker(case["ctx"], case["unit"], marker,
                                               expected_previous=marker_raw)
        state["marker_sha256"] = hashlib.sha256(marker_raw).hexdigest()
        self.assertNotEqual(self.run_cli(case, self.request(state)).returncode, 0)

    def test_changed_binding_thread_id_is_rejected(self):
        case = self.case()
        state = self.prepare_legacy(case)
        with self.activated(case["env"]):
            relative = f"project-bindings/{case['ctx'].host_id}/{case['sid']}.json"
            raw = project.read_project_artifact(case["ctx"], relative)
            envelope = json.loads(raw.decode("utf-8"))
            body = envelope["body"]
            body["thread_id"] = str(uuid.uuid4())
            replacement = binding._encode(binding._seal(body))
            project.atomic_write_project_artifact(case["ctx"], relative, replacement,
                                                  expected_previous=raw)
        self.assertNotEqual(self.run_cli(case, self.request(state)).returncode, 0)
        for name in state["contents"]:
            self.assert_absent(case, name)

    def test_retry_after_a_later_counter_write_cannot_restore_the_older_rotation(self):
        case = self.case()
        state = self.prepare_legacy(case)
        self.assert_finished(case, state, self.run_cli(case, self.request(state)))
        newer = json.dumps({
            "session_id": case["sid"],
            "modelsteps": 612,
            "history": [{"step": 611, "input_tokens": 641000}],
        }, sort_keys=True, separators=(",", ":")).encode("utf-8")
        with self.activated(case["env"]):
            cux_rotation_store.RotationStore(case["sid"]).write(
                False, json.loads(newer.decode("utf-8"))
            )
        result = self.run_cli(case, self.request(state))
        self.assertNotEqual(result.returncode, 0)
        self.read_rotation(case, state, modelsteps=612, input_tokens=641000)
        with self.activated(case["env"]):
            current = project.read_project_artifact(
                case["ctx"], case["unit"] + "/" + case["sid"] + ".json"
            )
        self.assertEqual(current, newer)


if __name__ == "__main__":
    unittest.main()
