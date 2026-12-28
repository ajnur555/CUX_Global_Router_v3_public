"""Regression tests for the public export content gate."""

import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "build-public-export.py"
SPEC = importlib.util.spec_from_file_location("public_export", SCRIPT)
EXPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EXPORT)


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
            self.assertTrue(all(set(entry) == {"path", "sha256", "size"}
                                for entry in manifest["files"]))

    def test_builder_leak_gate_emits_code_and_keeps_cli_diagnostics(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            output = root / "public"
            stderr = io.StringIO()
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
            env = dict(os.environ)
            env.update({"LOCALAPPDATA": str(root), "XDG_DATA_HOME": str(root),
                        "HOME": str(root), "CODEX_HOME": str(root), "CODEX_THREAD_ID": ""})
            if os.name == "nt":
                events_path = root / "CUX" / "telemetry" / "events.jsonl"
            elif sys.platform == "darwin":
                events_path = root / "Library" / "Application Support" / "CUX" / "telemetry" / "events.jsonl"
            else:
                events_path = root / "cux" / "telemetry" / "events.jsonl"
            with patch.object(EXPORT, "_verify_source", return_value="a" * 40), \
                    patch.object(EXPORT, "_run_git", return_value="2026-12-27T00:00:00Z"), \
                    patch.object(EXPORT, "_tracked_source_files", return_value=tracked), \
                    patch.dict(os.environ, env), \
                    redirect_stderr(stderr):
                result = EXPORT.main(["--source", str(source), "--output", str(output), "--dry-run"])
            self.assertEqual(result, 1)
            self.assertIn("tests/leak.py: secret_value: line=1", stderr.getvalue())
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


if __name__ == "__main__":
    unittest.main()
