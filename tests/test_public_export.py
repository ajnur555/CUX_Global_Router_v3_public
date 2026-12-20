"""Regression tests for the public export content gate."""

import importlib.util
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


if __name__ == "__main__":
    unittest.main()
