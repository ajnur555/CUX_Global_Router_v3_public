"""Regression tests for the public export content gate."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "build-public-export.py"
SPEC = importlib.util.spec_from_file_location("public_export", SCRIPT)
EXPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EXPORT)


class PublicExportScanTests(unittest.TestCase):
    def scan(self, content, suffix=".py"):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ("source" + suffix)
            path.write_text(content, encoding="utf-8")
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
            f"{key} = holder[{value!r}]",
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


if __name__ == "__main__":
    unittest.main()
