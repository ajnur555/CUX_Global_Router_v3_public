# SPDX-License-Identifier: MPL-2.0
"""Regression tests for the public export content gate."""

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
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "build-public-export.py"
TOOLS = SCRIPT.parents[1] / "cux-v3" / "tools"
sys.path.insert(0, str(TOOLS))
import cux_artifacts_binding as binding

SPEC = importlib.util.spec_from_file_location("public_export", SCRIPT)
EXPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EXPORT)

PUBLIC_LICENSE_SIZE = 16726
PUBLIC_LICENSE_SHA256 = "3f3d9e0024b1921b067d6f7f88deb4a60cbe7a78e76c64e3f1d7fc3b779b9d04"


def public_license_source():
    configured = os.environ.get("CUX_PUBLIC_LICENSE")
    path = (Path(configured).expanduser() if configured else
            Path(__file__).resolve().parents[2] / "public" / "public-overrides" / "LICENSE")
    if path.is_symlink() or not path.is_file():
        raise AssertionError(f"verified public LICENSE source is unavailable: {path}")
    data = path.read_bytes()
    if len(data) != PUBLIC_LICENSE_SIZE or hashlib.sha256(data).hexdigest() != PUBLIC_LICENSE_SHA256:
        raise AssertionError("public LICENSE source does not match the approved Mozilla text")
    return path, data


def public_export_source(root):
    source = root / ".cux" / "tasks" / "test-task" / "private"
    files = {
        "cux-zones.json": (SCRIPT.parents[1] / "cux-zones.json").read_text(encoding="utf-8"),
        "docs/ARCHITECTURE_MAP.md": "# map\n",
        "cux-v3/policies/TASK_SEPARATION.md": "# policy\n",
        "cux-v3/templates/TASK_CARD.md": "# card\n",
        "cux-v3/templates/FEATURE_FLAGS_AND_SHADOW.md": "# flags\n",
        "cux-v3/tools/cux_stream_guard.py": "\ndef guard():\n    return True\n",
        "cux-v3/tools/example.py": "def public():\n    return 'ok'\n",
        "cux-v3/data/sample.json": '{"unchanged": true}\n',
    }
    tracked = []
    for relative, content in files.items():
        path = source / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        tracked.append((relative, "100644"))
    return source, files, tracked


def project_environment(root):
    project = root / "project"
    project.mkdir()
    home = root / "codex"
    sessions = home / "sessions"
    sessions.mkdir(parents=True)
    sid = "12345678-1234-1234-1234-123456789abc"
    pid = "12345678-1234-1234-1234-123456789abd"
    (sessions / ("rollout-" + sid + ".jsonl")).write_text(json.dumps({
        "type": "session_meta", "payload": {"id": sid, "session_id": sid, "cwd": str(project),
                                               "runtime_workspace_roots": [str(project)]}}) + "\n", encoding="utf-8")
    env = dict(os.environ, LOCALAPPDATA=str(root), XDG_DATA_HOME=str(root), HOME=str(root),
               CODEX_HOME=str(home), CODEX_THREAD_ID=sid)
    with patch.dict(os.environ, env, clear=True):
        ctx = binding.bind({"thread": {"id": sid, "hostId": "local", "cwd": str(project)},
                            "project": {"projectId": pid, "hostId": "local", "path": str(project),
                                        "rootPaths": [str(project)], "catalog_complete": True},
                            "membership": {"id": sid, "projectId": pid, "hostId": "local",
                                           "cwd": str(project), "history_complete": True},
                            "native_ref": "test:project", "connection": "not_connected", "device_id": None,
                            "device_ref": None, "owners": [], "registration_operator": None})
    return env, project / ".cux" / "telemetry" / ctx.host_id / "events.jsonl"


class PublicExportScanTests(unittest.TestCase):
    def scan(self, content, suffix=".py"):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ("source" + suffix)
            path.write_bytes(content.encode("utf-8"))
            return EXPORT._scan_tree(Path(directory))

    def test_runtime_expressions(self):
        key = "secret"
        cases = [
            f'item = {{"{key}": value.decode("ascii")}}',
            f'{key} = store._own_secret()',
            f'{key} = os.getenv("MY_SECRET_NAME")',
            f'{key} = os.environ["MY_SECRET_NAME"]',
            f'{key} = config.get("MY_SECRET_NAME")',
            f'{key} = config["MY_SECRET_NAME"]',
            f'{key} = secrets.token_urlsafe(32)',
            f'{key} = generate(True)',
            f'{key} = generate(+32)',
            f'{key} = generate(-32)',
            f'{key} = generate(0.125)',
            f'def bind(project_id, {key}):\n    self._project_id, self._{key} = project_id, {key}',
            f'{key} = raw.decode("utf-8")',
            f'{key} = store._own_secret()',
        ]
        for source in cases:
            with self.subTest(source=source):
                self.assertEqual(self.scan(source), [])

    def test_literal_fields_and_unparseable_python(self):
        key, value = "password", "abcdefgh1234"
        cases = [
            f"{key} = {value!r}",
            f"self._{key} = {value!r}",
            f"record = {{\n    {key!r}:\n        {value!r}\n}}",
            f"{key} = {value}",
            f"{key} = str({value!r})",
            f"{key} = wrap(str({value!r}))",
            f"{key} = f'{{user}}{value}'",
            f"{key} = os.getenv('MY_SECRET_NAME', {value!r})",
            f"{key} = config.get('MY_SECRET_NAME', {value!r})",
            f"{key} = str({value.encode()!r})",
            f"{key} = str(12345678)",
            f"{key} = str(+12345678)",
            f"{key} = str(-1234567)",
            f"{key} = wrap(str(-12345678))",
            f"{key} = str(0.123456)",
            f"{key} = str(-0.12345)",
            f"{key} = str(1.234567e-12)",
            f"{key} = str(1234567j)",
            f"{key} = config.get('MY_SECRET_NAME', 12345678)",
            f"{key} = str(\n    12345678\n)",
            f"def bind({key}):\n    {key} = {value!r}\n    self._{key} = {key}",
        ]
        for source in cases:
            with self.subTest(source=source):
                self.assertIn("secret_value", [rule for _, rule, _ in self.scan(source)])
        self.assertIn("unparseable_python", [rule for _, rule, _ in self.scan("def broken(")])

    def test_string_lookup_keys_are_excluded_but_values_remain_scanned(self):
        key, field = "abcdefgh1234", "password"

        def assignment(expression):
            return f"{field} = {expression}"

        for expression in (
            f"config[{key!r}]",
            f"config.get({key!r})",
            f"holder[{key!r}]",
            f"holder.get({key!r})",
        ):
            source = assignment(expression)
            with self.subTest(source=source):
                self.assertEqual(self.scan(source), [])

        for expression in (
            f'config[{key!r}] or "default-value"',
            f'config.get({key!r}, "default-value")',
            f'config.get({key!r}, fallback="default-value")',
            f'holder[{key!r}] or "default-value"',
            f'holder.get({key!r}, "default-value")',
            f'holder.get({key!r}, fallback="default-value")',
            'config[selector("dynamic-value")]',
            f'"object-value"[config[{key!r}]]',
            'holder[selector("dynamic-value")]',
            f'"object-value"[holder[{key!r}]]',
        ):
            source = assignment(expression)
            with self.subTest(source=source):
                self.assertIn("secret_value", [rule for _, rule, _ in self.scan(source)])

    def test_test_file_passes_the_content_gate(self):
        self.assertEqual(self.scan(Path(__file__).read_text(encoding="utf-8")), [])

    def test_standard_open_wb_modes_survive_sanitizing_and_recheck(self):
        mode = "w" + "b"
        cases = (
            f'stream = open(path, "{mode}")',
            f'stream = open(path, mode="{mode}")',
            f'stream = os.fdopen(fd, "{mode}")',
            f'stream = os.fdopen(fd, mode="{mode}")',
            f'путь = "файл"; stream = open(path, "{mode}")',
        )
        for source in cases:
            with self.subTest(source=source):
                raw = (source + "\n").encode("utf-8")
                self.assertEqual(
                    EXPORT._neutralize_text(raw, python_source=True), raw
                )
                self.assertEqual(self.scan(source), [])

        source = f'путь = "файл"; stream = open(path, mode="{mode}")\n'
        bom = b"\xef\xbb\xbf"
        self.assertEqual(
            EXPORT._neutralize_text(bom + source.encode("utf-8"), python_source=True),
            bom + source.encode("utf-8"),
        )

        source = "\r\n".join((
            'путь = "файл"; stream = open("имя", mode=(',
            '    ""',
            f'    "{mode}"  # {mode.upper()}',
            "  ))",
            "",
        ))
        expected = source.replace(f"# {mode.upper()}", "# <MARKETPLACE>")
        self.assertEqual(
            EXPORT._neutralize_text(source.encode("utf-8"), python_source=True),
            expected.encode("utf-8"),
        )
        self.assertIn("infra_marker", [rule for _, rule, _ in self.scan(source)])

        source = f'путь = "файл"; stream = open(path, ("" # {mode.upper()}\r\n "{mode}"))\r\n'
        expected = source.replace(f"# {mode.upper()}", "# <MARKETPLACE>")
        self.assertEqual(
            EXPORT._neutralize_text(source.encode("utf-8"), python_source=True),
            expected.encode("utf-8"),
        )
        self.assertIn("infra_marker", [rule for _, rule, _ in self.scan(source)])

        source = source.replace("\r\n", "\r\r\n")
        expected = source.replace(f"# {mode.upper()}", "# <MARKETPLACE>")
        self.assertEqual(
            EXPORT._neutralize_text(source.encode("utf-8"), python_source=True),
            expected.encode("utf-8"),
        )
        self.assertIn("infra_marker", [rule for _, rule, _ in self.scan(source)])

    def test_only_the_exact_open_mode_is_exempt_from_wb_marker(self):
        mode = "w" + "b"
        source = f'stream = open(path, mode="{mode}"); marker = "{mode.upper()}"\n'
        expected = f'stream = open(path, mode="{mode}"); marker = "<MARKETPLACE>"\n'
        self.assertEqual(
            EXPORT._neutralize_text(source.encode("utf-8"), python_source=True),
            expected.encode("utf-8"),
        )
        self.assertIn("infra_marker", [rule for _, rule, _ in self.scan(source)])

        for source in (
            f'stream = open("{mode}")',
            f'stream = custom.open(path, "{mode}")',
            f'stream = open(path, "{mode.upper()}")',
        ):
            with self.subTest(source=source):
                raw = (source + "\n").encode("utf-8")
                self.assertNotEqual(
                    EXPORT._neutralize_text(raw, python_source=True), raw
                )

    def test_builder_marker_scan_and_fixture_neutralization(self):
        builder = SCRIPT.read_text(encoding="utf-8")
        self.assertIsNone(EXPORT.WB_MARKER_PATTERN.search(builder))
        self.assertNotIn("infra_marker", [rule for _, rule, _ in self.scan(builder)])
        tests = Path(__file__).read_text(encoding="utf-8")
        fixtures = tests[tests.index("    def test_standard_open_"):tests.index("    def test_builder_marker_scan_")]
        raw = fixtures.encode("utf-8")
        self.assertEqual(EXPORT._neutralize_text(raw, python_source=True), raw)

    def test_text_and_known_patterns_remain_strict(self):
        key, value = "password", "abcdefgh1234"
        for suffix in (".txt", ".toml", ".py"):
            with self.subTest(suffix=suffix):
                source = f"{key} = {value!r}"
                self.assertIn("secret_value", [rule for _, rule, _ in self.scan(source, suffix)])
        token = "gh" + "p_" + "A" * 24
        private_key = "-----BEGIN " + "PRIVATE KEY-----"
        for value in (token, private_key):
            self.assertIn("secret_value", [rule for _, rule, _ in self.scan(f"x = {value!r}")])

    def test_architecture_paths_are_exactly_allowlisted(self):
        for path in ("cux-zones.json", "docs/ARCHITECTURE_MAP.md"):
            with self.subTest(path=path):
                self.assertTrue(EXPORT._is_allowed_source_path(path))
                self.assertTrue(EXPORT._is_allowed_override_path(path))
        for path in ("docs/OTHER.md", "docs/nested/ARCHITECTURE_MAP.md", "cux-zones.example.json"):
            with self.subTest(path=path):
                self.assertFalse(EXPORT._is_allowed_source_path(path))
                self.assertFalse(EXPORT._is_allowed_override_path(path))

    def test_service_paths_are_excluded_even_inside_allowlisted_subtrees(self):
        for path in (
            ".cux/telemetry/local/events.jsonl",
            "cux-v3/tools/.cux/telemetry/local/events.jsonl",
            "agents/.cux/profile.toml",
            "public-overrides/cux-v3/tools/.cux/events.jsonl",
        ):
            with self.subTest(path=path):
                self.assertFalse(EXPORT._is_allowed_source_path(path))
                self.assertFalse(EXPORT._is_allowed_override_path(path))

    def test_architecture_overrides_are_preserved_and_applied(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            stage = Path(directory) / "stage"
            for relative in ("cux-zones.json", "docs/ARCHITECTURE_MAP.md"):
                path = output / "public-overrides" / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(relative.encode())
            EXPORT._copy_overrides(output, stage)
            for relative in ("cux-zones.json", "docs/ARCHITECTURE_MAP.md"):
                self.assertEqual((stage / relative).read_bytes(), relative.encode())
                self.assertEqual((stage / "public-overrides" / relative).read_bytes(), relative.encode())

    def test_copy_overrides_excludes_nested_service_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output, stage = root / "output", root / "stage"
            service = output / "public-overrides" / "cux-v3" / "tools" / ".cux" / "telemetry" / "events.jsonl"
            service.parent.mkdir(parents=True)
            service.write_bytes(b"service data")
            EXPORT._copy_overrides(output, stage)
            self.assertFalse((stage / "cux-v3" / "tools" / ".cux").exists())
            self.assertFalse((stage / "public-overrides" / "cux-v3" / "tools" / ".cux").exists())
            self.assertEqual(service.read_bytes(), b"service data")

    def test_source_symlink_is_rejected_without_changing_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.py"
            target.write_bytes(b"original source")
            source = root / "source.py"
            source.symlink_to(target)
            destination = root / "stage.py"
            with self.assertRaises(EXPORT.BuildError):
                EXPORT._write_source_file(source, destination, "100644")
            self.assertTrue(source.is_symlink())
            self.assertFalse(destination.exists())
            self.assertEqual(target.read_bytes(), b"original source")

    def test_manifest_has_one_row_per_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "agents").mkdir()
            (root / "agents" / "a.toml").write_text("a", encoding="utf-8")
            (root / "agents" / "б.toml").write_text("б", encoding="utf-8")
            (root / "docs").mkdir()
            (root / "docs" / "ARCHITECTURE_MAP.md").write_text("map", encoding="utf-8")
            (root / "docs" / "OTHER.md").write_text("excluded", encoding="utf-8")
            (root / "cux-zones.json").write_text("{}", encoding="utf-8")
            (root / "unsupported.txt").write_text("excluded", encoding="utf-8")
            service = root / "cux-v3" / "tools" / ".cux" / "telemetry" / "local" / "events.jsonl"
            service.parent.mkdir(parents=True)
            service.write_bytes(b"service data")
            EXPORT._write_manifest(root, "2026-12-22T00:00:00Z")
            text = (root / "manifest.json").read_text(encoding="utf-8")
            manifest = json.loads(text)
            rows = [line.strip().rstrip(",") for line in text.splitlines()
                    if line.startswith("    {")]
            self.assertEqual([json.loads(row) for row in rows], manifest["files"])
            paths = [entry["path"] for entry in manifest["files"]]
            self.assertEqual(paths, ["agents/a.toml", "agents/б.toml", "cux-zones.json", "docs/ARCHITECTURE_MAP.md"])
            self.assertNotIn("docs/OTHER.md", paths)
            self.assertNotIn("unsupported.txt", paths)
            self.assertFalse(any(".cux" in path.split("/") for path in paths))
            self.assertTrue(all(set(entry) == {"path", "sha256", "size"}
                                for entry in manifest["files"]))

    def test_existing_output_service_tree_is_preserved_by_refusal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / ".cux" / "tasks" / "test-task" / "private"
            source.mkdir(parents=True)
            (source / "source.txt").write_bytes(b"source remains")
            output = root / "public"
            service = output / ".cux" / "telemetry" / "local" / "events.jsonl"
            service.parent.mkdir(parents=True)
            service.write_bytes(b"keep existing service data")
            args = EXPORT.parse_args(["--source", str(source), "--output", str(output)])
            with self.assertRaisesRegex(EXPORT.BuildError, r"reserved \.cux"):
                EXPORT.build(args)
            self.assertEqual(service.read_bytes(), b"keep existing service data")
            self.assertEqual((source / "source.txt").read_bytes(), b"source remains")

    def test_sync_refuses_service_tree_created_after_initial_check(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output, stage = root / "output", root / "stage"
            output.mkdir()
            stage.mkdir()
            (output / "old.txt").write_bytes(b"old")
            (stage / "new.txt").write_bytes(b"new")
            self.assertFalse(EXPORT._contains_service_path(output))
            service = output / "nested" / ".cux" / "state"
            service.parent.mkdir(parents=True)
            service.write_bytes(b"keep")
            with self.assertRaisesRegex(EXPORT.BuildError, r"reserved \.cux"):
                EXPORT._sync_stage(stage, output)
            self.assertEqual(service.read_bytes(), b"keep")
            self.assertEqual((output / "old.txt").read_bytes(), b"old")
            self.assertEqual((stage / "new.txt").read_bytes(), b"new")

    def test_sync_restores_output_when_service_scan_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output, stage = root / "output", root / "stage"
            output.mkdir()
            stage.mkdir()
            (output / "old.txt").write_bytes(b"old")

            def inaccessible_walk(root, *, followlinks, onerror):
                onerror(PermissionError("inaccessible"))
                yield

            with patch.object(EXPORT.os, "walk", side_effect=inaccessible_walk):
                with self.assertRaises(PermissionError):
                    EXPORT._sync_stage(stage, output)
            self.assertEqual((output / "old.txt").read_bytes(), b"old")
            self.assertTrue(stage.is_dir())

    def test_builder_leak_gate_emits_code_and_keeps_cli_diagnostics(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source = root / ".cux" / "tasks" / "test-task" / "private"
            source.mkdir(parents=True)
            output = root / "public"
            _, license_data = public_license_source()
            license_override = output / "public-overrides" / "LICENSE"
            license_override.parent.mkdir(parents=True)
            license_override.write_bytes(license_data)
            stderr = io.StringIO()
            key = "password"
            leak_value = "abcdefgh" + "1234"
            source_files = {
                "cux-zones.json": (SCRIPT.parents[1] / "cux-zones.json").read_text(encoding="utf-8"),
                "docs/ARCHITECTURE_MAP.md": "# map\n",
                "cux-v3/policies/TASK_SEPARATION.md": "# policy\n",
                "cux-v3/templates/TASK_CARD.md": "# card\n",
                "cux-v3/templates/FEATURE_FLAGS_AND_SHADOW.md": "# flags\n",
                "cux-v3/tools/cux_stream_guard.py": "\npass\n",
                "tests/leak.py": f"{key} = {leak_value!r}\n",
            }
            tracked = []
            for relative, content in source_files.items():
                path = source / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
                tracked.append((relative, "100644"))
            env, events_path = project_environment(root)
            with patch.object(EXPORT, "_verify_source", return_value="a" * 40), \
                    patch.object(EXPORT, "_run_git", return_value="2026-12-27T00:00:00Z"), \
                    patch.object(EXPORT, "_tracked_source_files", return_value=tracked), \
                    patch.dict(os.environ, env), \
                    redirect_stderr(stderr):
                result = EXPORT.main(["--source", str(source), "--output", str(output), "--dry-run"])
            self.assertEqual(result, 1)
            # Leak Gate scans the staged file after its SPDX header is inserted.
            self.assertEqual(stderr.getvalue(), "tests/leak.py: secret_value: line=2\n")
            rows = events_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(rows), 1)
            event = json.loads(rows[0])
            self.assertEqual((event["tool"], event["status"], event["errors"]),
                             ("build-public-export", "blocked", ["LEAK_GATE"]))
            xray = subprocess.run(
                [sys.executable, "-I", "-B", str(Path(__file__).resolve().parents[1] /
                 "cux-v3" / "tools" / "cux_artifacts_telemetry.py"), "--xray", "--hours", "1"],
                cwd=root, env=env, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(xray.returncode, 0, xray.stderr)
            report = json.loads(xray.stdout)
            self.assertEqual(report["tools"], {"build-public-export": 1})
            self.assertEqual(report["gates"], {"LEAK_GATE": 1})

    def test_public_license_is_exported_once_and_private_data_stays_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source, source_files, tracked = public_export_source(root)
            output = root / "public"
            _, license_data = public_license_source()
            license_override = output / "public-overrides" / "LICENSE"
            license_override.parent.mkdir(parents=True)
            license_override.write_bytes(license_data)
            env, _ = project_environment(root)
            stdout = io.StringIO()
            with patch.object(EXPORT, "_verify_source", return_value="a" * 40), \
                    patch.object(EXPORT, "_run_git", return_value="2026-12-27T00:00:00Z"), \
                    patch.object(EXPORT, "_tracked_source_files", return_value=tracked), \
                    patch.dict(os.environ, env), \
                    redirect_stdout(stdout):
                result = EXPORT.main(["--source", str(source), "--output", str(output)])
                self.assertEqual(result, 0)
                source_code = source / "cux-v3" / "tools" / "example.py"
                source_data = source / "cux-v3" / "data" / "sample.json"
                self.assertEqual(source_code.read_text(encoding="utf-8"), source_files["cux-v3/tools/example.py"])
                self.assertEqual(source_data.read_text(encoding="utf-8"), source_files["cux-v3/data/sample.json"])

                exported_license = output / "LICENSE"
                self.assertEqual(exported_license.read_bytes(), license_data)
                self.assertEqual((output / "public-overrides" / "LICENSE").read_bytes(), license_data)
                self.assertEqual(len(license_data), PUBLIC_LICENSE_SIZE)
                self.assertEqual(hashlib.sha256(license_data).hexdigest(), PUBLIC_LICENSE_SHA256)
                manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
                license_entry = next(item for item in manifest["files"] if item["path"] == "LICENSE")
                self.assertEqual(license_entry, {
                    "path": "LICENSE", "size": PUBLIC_LICENSE_SIZE, "sha256": PUBLIC_LICENSE_SHA256,
                })
                self.assertNotIn("public-overrides/LICENSE", {item["path"] for item in manifest["files"]})

                exported_code = output / "cux-v3" / "tools" / "example.py"
                first_export = exported_code.read_bytes()
                self.assertEqual(first_export.count(b"SPDX-License-Identifier: MPL-2.0"), 1)
                guard_source = source_files["cux-v3/tools/cux_stream_guard.py"].encode("utf-8")
                exported_guard = output / "cux-v3" / "tools" / "cux_stream_guard.py"
                first_guard = exported_guard.read_bytes()
                self.assertEqual(first_guard, b"# SPDX-License-Identifier: MPL-2.0\n" + guard_source[1:])
                self.assertEqual(len(first_guard.splitlines()), len(guard_source.splitlines()))
                self.assertEqual((source / "cux-v3" / "tools" / "cux_stream_guard.py").read_bytes(), guard_source)
                self.assertEqual((output / "cux-v3" / "data" / "sample.json").read_bytes(),
                                 source_files["cux-v3/data/sample.json"].encode("utf-8"))

                result = EXPORT.main(["--source", str(source), "--output", str(output)])
                self.assertEqual(result, 0)
                self.assertEqual(exported_code.read_bytes(), first_export)
                self.assertEqual(exported_guard.read_bytes(), first_guard)
                self.assertEqual(exported_code.read_bytes().count(b"SPDX-License-Identifier: MPL-2.0"), 1)
                self.assertIn("no-change", stdout.getvalue())

    def test_missing_or_substituted_public_license_preserves_existing_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source = root / ".cux" / "tasks" / "test-task" / "private"
            source.mkdir(parents=True)
            output = root / "public"
            output.mkdir()
            sentinel = output / "previous-release.txt"
            sentinel.write_bytes(b"previous public output")
            _, approved_data = public_license_source()
            license_override = output / "public-overrides" / "LICENSE"
            license_override.parent.mkdir()
            tampered = approved_data[:-1] + bytes((approved_data[-1] ^ 1,))
            env, _ = project_environment(root)

            for content in (None, b"", tampered):
                with self.subTest(content=content):
                    if content is None:
                        license_override.unlink(missing_ok=True)
                    else:
                        license_override.write_bytes(content)
                    stderr = io.StringIO()
                    with patch.object(EXPORT, "_verify_source", return_value="a" * 40), \
                            patch.object(EXPORT, "_run_git", return_value="2026-12-27T00:00:00Z"), \
                            patch.dict(os.environ, env), \
                            redirect_stderr(stderr):
                        result = EXPORT.main(["--source", str(source), "--output", str(output)])
                    self.assertEqual(result, 2)
                    self.assertIn("public MPL license", stderr.getvalue())
                    self.assertEqual(sentinel.read_bytes(), b"previous public output")
                    self.assertEqual(sorted(path.name for path in output.iterdir()), [sentinel.name, "public-overrides"])
                    self.assertEqual(license_override.read_bytes() if license_override.exists() else None, content)


if __name__ == "__main__":
    unittest.main()
