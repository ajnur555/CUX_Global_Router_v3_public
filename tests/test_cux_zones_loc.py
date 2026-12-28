import json
import unittest

import test_cux_stream_guard_zones as fixtures


class CleanLocTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.ZoneTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.base = dict(self.fixture.base)

    def check_fake_source(self, path, added, stage="pre-install", mode="enforce", prior=None):
        zones = self.base["cux-zones.json"].decode().replace('"mode": "enforce"', f'"mode": "{mode}"')
        base = {**self.base, "cux-zones.json": zones.encode()}
        prefix = prior + "\n" if prior is not None else ""
        if prior is not None:
            base[path] = prefix.encode()
        self.fixture.base = base
        content = prefix + "\n".join(added) + "\n"
        return self.fixture.check_zones({**base, path: content.encode()}, stage)

    def assert_fake_source(self, path, lines, detected, prior=None):
        for stage in ("pre-install", "release"):
            for mode in ("enforce", "warn"):
                with self.subTest(path=path, stage=stage, mode=mode, lines=lines):
                    result = self.check_fake_source(path, lines, stage, mode, prior)
                    self.assertEqual("FAKE_SOURCE_TEST" in self.fixture.codes(result), detected)
                    self.assertNotIn("FAKE_SOURCE_TEST", self.fixture.codes(result, "warnings"))
                    self.assertEqual(result["ok"], not detected)

    def test_code_thresholds_modes_and_stages(self):
        for stage in ("pre-install", "release"):
            for mode in ("enforce", "warn"):
                for count, warning in ((2500, False), (2501, True)):
                    with self.subTest(stage=stage, mode=mode, count=count):
                        result = self.check_fake_source("orders/new.py", ["pass"] * count,
                                                        stage=stage, mode=mode)
                        self.assertNotIn("CLEAN_LOC", self.fixture.codes(result))
                        self.assertEqual("CLEAN_LOC_WARN" in self.fixture.codes(result, "warnings"), warning)
                        self.assertTrue(result["ok"])

    def test_exclusions_preserve_boundary(self):
        for path in ("orders/data.json", "orders/readme.md", "orders/yarn.lock",
                     "orders/tests/a.py", "orders/test_a.py", "orders/a.test.js", "orders/a.spec.ts"):
            with self.subTest(path=path):
                result = self.fixture.check_zones({**self.fixture.base, path: b"line\n" * 2501})
                self.assertNotIn("CLEAN_LOC", self.fixture.codes(result))
                self.assertNotIn("CLEAN_LOC_WARN", self.fixture.codes(result, "warnings"))
        result = self.fixture.check_zones({**self.fixture.base, "billing/test_a.py": b"line\n" * 2501})
        self.assertIn("ZONE_BOUNDARY", self.fixture.codes(result))

    def test_fake_source_test_detects_added_substring_execution(self):
        lines = [
            'const source = fs.readFileSync("src/legacy.js", "utf8");',
            'const start = source.indexOf("function handler");',
            'const body = source.slice(start);',
            "vm.runInNewContext(body);",
        ]
        for path in ("orders/tests/test_legacy.py", "orders/test_legacy.py",
                     "orders/legacy.test.js", "orders/legacy.spec.ts"):
            for stage in ("pre-install", "release"):
                for mode in ("enforce", "warn"):
                    with self.subTest(path=path, stage=stage, mode=mode):
                        result = self.check_fake_source(path, lines, stage, mode)
                        self.assertIn("FAKE_SOURCE_TEST", self.fixture.codes(result))
                        self.assertNotIn("FAKE_SOURCE_TEST", self.fixture.codes(result, "warnings"))
                        self.assertFalse(result["ok"])

    def test_fake_source_test_detects_textual_module_splice(self):
        lines = [
            'const legacy = fs.readFileSync("src/legacy.js", "utf8");',
            'const extracted = fs.readFileSync("src/feature.js", "utf8");',
            'const combined = legacy + "\\n" + extracted;',
        ]
        for stage in ("pre-install", "release"):
            result = self.check_fake_source("orders/tests/test_legacy.py", lines, stage)
            self.assertIn("FAKE_SOURCE_TEST", self.fixture.codes(result))

    def test_fake_source_test_detects_python_read_text_exec(self):
        lines = [
            'source = Path("src/worker.py").read_text()',
            'start = source.index("def handler")',
            "exec(source[start:])",
        ]
        for stage in ("pre-install", "release"):
            result = self.check_fake_source("orders/tests/test_python.py", lines, stage)
            self.assertIn("FAKE_SOURCE_TEST", self.fixture.codes(result))

    def test_fake_source_test_detects_direct_extraction_without_vm(self):
        lines = [
            'const source = fs.readFileSync("src/legacy.js", "utf8");',
            'const body = source.slice(source.indexOf("function handler"));',
            "assert(body);",
        ]
        for stage in ("pre-install", "release"):
            result = self.check_fake_source("orders/tests/test_legacy.py", lines, stage)
            self.assertIn("FAKE_SOURCE_TEST", self.fixture.codes(result))

    def test_fake_source_test_multiline_and_distant_read(self):
        cases = [
            ['const source = fs.readFileSync(', '  "src/legacy.js", "utf8"', ');'],
            ['const source = fs.readFileSync("src/legacy.js", "utf8");'] + ['// comment'] * 7,
        ]
        for read in cases:
            for stage in ("pre-install", "release"):
                lines = read + ['vm.runInNewContext(source.slice(source.indexOf("function handler")));']
                result = self.check_fake_source("orders/legacy.test.js", lines, stage)
                self.assertIn("FAKE_SOURCE_TEST", self.fixture.codes(result))

    def test_fake_source_test_direct_ast_splice_and_code_fixture(self):
        cases = [
            ['const leftText = fs.readFileSync("src/a.js", "utf8");',
             'const rightText = fs.readFileSync("src/b.js", "utf8");',
             'parser.parse(leftText + "\\n" + rightText);'],
            ['const fixture = fs.readFileSync("fixtures/sample.js", "utf8");',
             'new vm.Script(fixture.slice(1));'],
        ]
        for lines in cases:
            for stage in ("pre-install", "release"):
                result = self.check_fake_source("orders/legacy.test.js", lines, stage)
                self.assertNotIn("FAKE_SOURCE_TEST", self.fixture.codes(result))
        lines = cases[0] + ['vm.runInNewContext(leftText.slice(leftText.indexOf("function handler")));']
        result = self.check_fake_source("orders/legacy.test.js", lines)
        self.assertIn("FAKE_SOURCE_TEST", self.fixture.codes(result))

    def test_fake_source_test_ast_exempts_only_the_parsed_splice(self):
        reads = [
            'const a = fs.readFileSync("src/a.js", "utf8");',
            'const b = fs.readFileSync("src/b.js", "utf8");',
        ]
        for stage in ("pre-install", "release"):
            for analysis, execution in (
                (['parser.parse(a + "\\n" + b);'], 'vm.runInNewContext(a + "\\n" + b);'),
                (['lintText(a + b);'], 'new vm.Script(a + b);'),
                (['const combined = a + b;', 'parser.parse(combined);'], 'vm.runInNewContext(combined);'),
            ):
                with self.subTest(stage=stage, execution=execution):
                    lines = reads + analysis
                    result = self.check_fake_source("orders/legacy.test.js", lines, stage)
                    self.assertNotIn("FAKE_SOURCE_TEST", self.fixture.codes(result))
                    result = self.check_fake_source("orders/legacy.test.js", lines + [execution], stage)
                    self.assertIn("FAKE_SOURCE_TEST", self.fixture.codes(result))

    def test_fake_source_test_outer_splice_used_inside_tests(self):
        outer = [
            'const a = fs.readFileSync("src/a.js", "utf8");',
            'const b = fs.readFileSync("src/b.js", "utf8");',
            'const combined = a + b;',
        ]
        parse = ['test("parse", () => {', '  parser.parse(combined);', '});']
        execute = ['test("execute", () => {', '  vm.runInNewContext(combined);', '});']
        shadow = [
            'test("fixture", () => {',
            '  const combined = fs.readFileSync("fixtures/sample.js", "utf8");',
            '  vm.runInNewContext(combined);',
            '});',
        ]
        for stage in ("pre-install", "release"):
            for lines in (outer + parse, outer + shadow + parse):
                result = self.check_fake_source("orders/legacy.test.js", lines, stage)
                self.assertNotIn("FAKE_SOURCE_TEST", self.fixture.codes(result))
            for lines in (outer + ['parser.parse(combined);'] + execute,
                          outer + parse + shadow + execute):
                result = self.check_fake_source("orders/legacy.test.js", lines, stage)
                self.assertIn("FAKE_SOURCE_TEST", self.fixture.codes(result))

    def test_fake_source_test_splice_declared_between_tests(self):
        reads = [
            'const a = fs.readFileSync("src/a.js", "utf8");',
            'const b = fs.readFileSync("src/b.js", "utf8");',
        ]
        first = ['test("first", () => {});']
        combined = ['const combined = a + b;', 'parser.parse(combined);']
        execute = ['test("execute", () => {', '  vm.runInNewContext(combined);', '});']
        local = ['test("first", () => {', '  const a = fs.readFileSync("fixtures/sample.js", "utf8");',
                 '  parser.parse(a);', '});']
        short = ['test("first", () => { const combined = a + b; parser.parse(combined); });']
        for stage in ("pre-install", "release"):
            for lines in (reads + first + combined + execute, reads + local + combined + execute,
                          first + reads + combined + ['it("execute", () => vm.runInNewContext(combined));']):
                result = self.check_fake_source("orders/legacy.test.js", lines, stage)
                self.assertIn("FAKE_SOURCE_TEST", self.fixture.codes(result))
            for lines in (reads + first + combined, reads + local + combined,
                          reads + short + ['const combined = fs.readFileSync("fixtures/sample.js", "utf8");'] + execute):
                result = self.check_fake_source("orders/legacy.test.js", lines, stage)
                self.assertNotIn("FAKE_SOURCE_TEST", self.fixture.codes(result))

    def test_fake_source_test_quoted_and_commented_boundaries(self):
        path = "orders/legacy.test.js"
        outer = [
            'const a = fs.readFileSync("src/a.js", "utf8");',
            'const b = fs.readFileSync("src/b.js", "utf8");',
            'const combined = a + b;',
            'parser.parse(combined);',
        ]
        execute = ['test("execute", () => {', '  vm.runInNewContext(combined);', '});']
        for boundary in (
            ['  const label = ";)";'],
            ["  const label = ';)';"],
            ['  const label = `;)`;'],
            ['  const label = "escaped \\";)"; // );'],
            ['  const label = "ok"; // ); vm.runInNewContext(combined);'],
            ['  /* );', '     vm.runInNewContext(combined); */'],
            ['  expect(check(";)")).toBe(true);'],
        ):
            lines = outer + ['test("first", () => {'] + boundary + [
                '  const combined = fs.readFileSync("fixtures/sample.js", "utf8");',
                '  vm.runInNewContext(combined);',
                '});',
            ]
            self.assert_fake_source(path, lines, False)
            self.assert_fake_source(path, lines + execute, True)

    def test_fake_source_test_outer_and_local_splice_origins(self):
        path = "orders/legacy.test.js"
        reads = [
            'const a = fs.readFileSync("src/a.js", "utf8");',
            'const b = fs.readFileSync("src/b.js", "utf8");',
        ]
        splice = ['const combined = a + b;']
        first = ['test("first", () => {});']
        parse = ['it("parse", () => expect(parser.parse(combined)).toBeDefined());']
        execute = ['test("execute", () => { vm.runInNewContext(combined); });']
        for prefix in (reads + splice, reads + first + splice, first + reads + splice):
            self.assert_fake_source(path, prefix, True)
            self.assert_fake_source(path, prefix + parse, False)
            self.assert_fake_source(path, prefix + parse + execute, True)
        local = ['test("local", () => { const combined = a + b; lintText(combined); });']
        self.assert_fake_source(path, reads + splice + local, True)
        self.assert_fake_source(path, reads + splice + local + parse, False)
        self.assert_fake_source(path, reads + splice + local + parse + execute, True)
        self.assert_fake_source(path, reads + splice + ['parser.parse("combined");'], True)
        shadow = ['test("fixture", () => { const combined = fs.readFileSync("fixtures/sample.js", "utf8"); '
                  'vm.runInNewContext(combined) });']
        self.assert_fake_source(path, reads + splice + parse + shadow, False)
        self.assert_fake_source(path, reads + splice + parse + shadow + execute, True)
        template = ['const combined = `${a};)${b}`;']
        self.assert_fake_source(path, reads + template + parse, False)
        self.assert_fake_source(path, reads + template + parse + execute, True)

    def test_fake_source_test_python_scope_and_dedent(self):
        path = "orders/test_legacy.py"
        reads = [
            'a = Path("src/a.py").read_text()',
            'b = Path("src/b.py").read_text()',
        ]
        for header in ("def test_first():", "async def test_first():"):
            local = [
                header,
                '    label = ";)"  # ); exec(combined)',
                '    combined = Path("fixtures/sample.py").read_text()',
                '    exec(combined)',
            ]
            splice = ['combined = a + b', 'ast.parse(combined)']
            for lines in (reads + splice + local, reads + local + splice):
                self.assert_fake_source(path, lines, False)
                self.assert_fake_source(path, lines + ["exec(combined)"], True)
                self.assert_fake_source(path, lines + ["def test_next():", "    exec(combined)"], True)
            self.assert_fake_source(path, reads + local + ['combined = a + b'], True)

    def test_fake_source_test_right_hand_side_and_exclusions(self):
        path = "orders/legacy.test.js"
        source = ['let source = fs.readFileSync("src/a.js", "utf8");']
        extract = ['source = source.slice(source.indexOf("function handler"));']
        self.assert_fake_source(path, source + extract, True)
        self.assert_fake_source(path, extract, False, prior=source[0])
        for filename, detected in (("src/a.js", True), ("fixtures/sample.js", False)):
            read = [f'let source = "{filename}";', 'source = fs.readFileSync(source, "utf8");']
            self.assert_fake_source(path, read + extract, detected)
        self.assert_fake_source(path, source + [
            'source = fs.readFileSync("fixtures/sample.js", "utf8");',
            'new vm.Script(source.slice(1));',
        ], False)
        for extension in ("json", "md", "toml"):
            self.assert_fake_source(path, [
                f'const source = fs.readFileSync("src/data.{extension}", "utf8");',
                'new vm.Script(source.slice(1));',
            ], False)
        self.assert_fake_source("orders/legacy.js", source + extract, False)
        for checked_name in ("orders/test_cux_zones_loc.py", "orders/test_cux_stream_guard_zones.py"):
            for stage in ("pre-install", "release"):
                for mode in ("enforce", "warn"):
                    with self.subTest(path=checked_name, stage=stage, mode=mode):
                        result = self.check_fake_source(checked_name, source + extract, stage, mode)
                        self.assertIn("FAKE_SOURCE_TEST", self.fixture.codes(result))
                        self.assertNotIn("FAKE_SOURCE_TEST", self.fixture.codes(result, "warnings"))
                        self.assertFalse(result["ok"])

    def test_fake_source_test_multiline_splice(self):
        reads = [
            'const a = fs.readFileSync("src/a.js", "utf8");',
            'const b = fs.readFileSync("src/b.js", "utf8");',
        ]
        for splice in (['const combined = a', '  + b;'],
                       ['const combined = a +', '  b;'],
                       ['const combined = a', '  +', '  b;'],
                       ['const combined = a + // );', '  b;'],
                       ['const combined = a + /* ); */', '  // comment', '  b;']):
            lines = reads + splice
            self.assert_fake_source("orders/legacy.test.js", lines + ['vm.runInNewContext(combined);'], True)
            self.assert_fake_source("orders/legacy.test.js", lines + ['parser.parse(combined);'], False)

    def test_fake_source_test_scopes_reused_names_to_each_test(self):
        first = [
            'test("parse", () => {',
            '  const source = fs.readFileSync("src/a.js", "utf8");',
            '  parser.parse(source);',
            '});',
            '// 1', '// 2', '// 3', '// 4',
        ]
        second = [
            'test("fixture", () => {',
            '  const source = fs.readFileSync("fixtures/sample.js", "utf8");',
            '  new vm.Script(source.slice(1));',
            '});',
        ]
        for stage in ("pre-install", "release"):
            for lines in (first + second, first[1:3] + second[1:3], first + [second[0], *second[2:]]):
                result = self.check_fake_source("orders/legacy.test.js", lines, stage)
                self.assertNotIn("FAKE_SOURCE_TEST", self.fixture.codes(result))
            second_read = '  const source = fs.readFileSync("src/b.js", "utf8");'
            lines = first + [second[0], second_read, *second[2:]]
            result = self.check_fake_source("orders/legacy.test.js", lines, stage)
            self.assertIn("FAKE_SOURCE_TEST", self.fixture.codes(result))

    def test_fake_source_test_allows_read_and_static_function_index(self):
        lines = [
            'const source = fs.readFileSync("src/legacy.js", "utf8");',
            'const start = source.indexOf("function handler");',
            "assert(start >= 0);",
        ]
        result = self.check_fake_source("orders/tests/test_legacy.py", lines)
        self.assertNotIn("FAKE_SOURCE_TEST", self.fixture.codes(result))

    def test_fake_source_test_ast_does_not_hide_explicit_execution(self):
        lines = [
            'const source = fs.readFileSync("src/legacy.js", "utf8");',
            "const tree = ast.parse(unrelatedText);",
            'const start = source.indexOf("function handler");',
            "vm.runInNewContext(source.slice(start));",
        ]
        result = self.check_fake_source("orders/tests/test_legacy.py", lines)
        self.assertIn("FAKE_SOURCE_TEST", self.fixture.codes(result))

    def test_fake_source_test_ignores_non_added_and_unrelated_reads(self):
        old = '\n'.join([
            'const source = fs.readFileSync("src/legacy.js", "utf8");',
            'const start = source.indexOf("function handler");',
            'const body = source.slice(start);',
            "vm.runInNewContext(body);",
        ])
        result = self.check_fake_source("orders/tests/test_legacy.py", ["assertTrue(true)"], prior=old)
        self.assertNotIn("FAKE_SOURCE_TEST", self.fixture.codes(result))

        cases = [
            ("orders/tests/test_data.py", [
                'const fixture = fs.readFileSync("fixtures/input.json", "utf8");',
                'const body = fixture.slice(0, 20);', "vm.runInNewContext(body);",
            ]),
            ("orders/tests/test_ast.py", [
                'const source = fs.readFileSync("src/legacy.py", "utf8");',
                "const tree = ast.parse(source);",
            ]),
            ("orders/tests/test_lint.py", [
                'const legacy = fs.readFileSync("src/legacy.js", "utf8");',
                'const extracted = fs.readFileSync("src/feature.js", "utf8");',
                'const combined = legacy + "\\n" + extracted;',
                "parser.parse(combined);",
            ]),
            ("orders/tests/test_test_sources.py", [
                'const source = fs.readFileSync("tests/fixture.js", "utf8");',
                'const body = source.slice(source.indexOf("function handler"));',
                "new vm.Script(body);",
            ]),
            ("orders/tests/test_test_sources.py", [
                'const source = fs.readFileSync("src/test_fixture.py", "utf8");',
                'const body = source.slice(source.indexOf("function handler"));',
                "new vm.Script(body);",
            ]),
            ("orders/tests/test_test_sources.py", [
                'const source = fs.readFileSync("src/fixture.test.ts", "utf8");',
                'const body = source.slice(source.indexOf("function handler"));',
                "new vm.Script(body);",
            ]),
            ("orders/tests/test_test_sources.py", [
                'const source = fs.readFileSync("src/fixture.spec.jsx", "utf8");',
                'const body = source.slice(source.indexOf("function handler"));',
                "new vm.Script(body);",
            ]),
            ("orders/tests/test_unrelated.py", [
                'const source = fs.readFileSync("src/legacy.js", "utf8");',
                'const start = rows.indexOf("function handler");',
                "const body = rows.slice(start);", "vm.runInNewContext(otherText);",
            ]),
            ("orders/legacy.js", [
                'const source = fs.readFileSync("src/legacy.js", "utf8");',
                'const body = source.slice(source.indexOf("function handler"));',
                "new vm.Script(body);",
            ]),
        ]
        for path, lines in cases:
            with self.subTest(path=path):
                result = self.check_fake_source(path, lines)
                self.assertNotIn("FAKE_SOURCE_TEST", self.fixture.codes(result))

    def security_case(self, path, added, stage="pre-install", mode="enforce", reviewed=None,
                      sensitive=False, no_map=False):
        zones = {name: dict(zone) for name, zone in self.fixture.policy["zones"].items()}
        if sensitive is not False:
            zones["orders"]["security_sensitive"] = sensitive
        policy = {"mode": mode, "zones": zones}
        base = dict(self.base)
        if no_map:
            base.pop("cux-zones.json", None)
        else:
            base["cux-zones.json"] = json.dumps(policy).encode()
        self.fixture.base = base
        target = {**base, path: ("\n".join(added) + "\n").encode()}
        card = {"security_review_ref": reviewed} if reviewed is not None else {}
        return self.fixture.check_zones(target, stage, **card)

    def test_security_sensitive_policy_bool_and_default(self):
        for value in (True, False):
            policy = {"mode": "enforce", "zones": {"orders": {
                "clean_zone": ["orders/**"], "legacy_freeze": [], "security_sensitive": value}}}
            parsed = self.fixture.zones.policy(json.dumps(policy).encode())
            self.assertIs(parsed["zones"]["orders"]["security_sensitive"], value)
        policy = {"mode": "enforce", "zones": {"orders": {
            "clean_zone": ["orders/**"], "legacy_freeze": []}}}
        parsed = self.fixture.zones.policy(json.dumps(policy).encode())
        self.assertNotIn("security_sensitive", parsed["zones"]["orders"])
        policy["zones"]["orders"]["security_sensitive"] = 1
        with self.assertRaises(ValueError):
            self.fixture.zones.policy(json.dumps(policy).encode())

    def test_performance_sensitive_policy_is_bool_and_defaults_false(self):
        for value in (True, False):
            policy = {"mode": "enforce", "zones": {"orders": {
                "clean_zone": ["orders/**"], "legacy_freeze": [], "performance_sensitive": value}}}
            parsed = self.fixture.zones.policy(json.dumps(policy).encode())
            self.assertIs(parsed["zones"]["orders"]["performance_sensitive"], value)
        policy = {"mode": "enforce", "zones": {"orders": {
            "clean_zone": ["orders/**"], "legacy_freeze": []}}}
        parsed = self.fixture.zones.policy(json.dumps(policy).encode())
        self.assertIs(parsed["zones"]["orders"]["performance_sensitive"], False)
        for invalid in (1, "false", None):
            policy["zones"]["orders"]["performance_sensitive"] = invalid
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.fixture.zones.policy(json.dumps(policy).encode())

    def test_security_gate_is_hard_in_warn_and_accepts_only_nonblank_ref(self):
        for ref, blocked in ((None, True), ("", True), ("   ", True), ("SEC-APPROVED", False)):
            with self.subTest(ref=ref):
                result = self.security_case("orders/new.py", ["pass"], mode="warn",
                                            reviewed=ref, sensitive=True)
                self.assertEqual("SECURITY_GATE_REQUIRED" in self.fixture.codes(result), blocked)
                self.assertEqual(result["ok"], not blocked)

    def test_security_gate_checks_old_and_new_owners_on_rename(self):
        for sensitive_owner in ("orders", "billing"):
            zones = {name: dict(zone) for name, zone in self.fixture.policy["zones"].items()}
            zones[sensitive_owner]["security_sensitive"] = True
            base = {**self.base, "cux-zones.json": json.dumps(
                {"mode": "enforce", "zones": zones}).encode()}
            self.fixture.base = base
            target = dict(base)
            moved = target.pop("orders/a.py")
            target["billing/moved.py"] = moved
            result = self.fixture.check_zones(target)
            with self.subTest(sensitive_owner=sensitive_owner):
                self.assertIn("SECURITY_GATE_REQUIRED", self.fixture.codes(result))

    def test_tls_bypass_requires_ref_even_in_warn_but_clean_values_pass(self):
        for line in ("verify=False", '"verify": false', "ssl.CERT_NONE",
                     '"NODE_TLS_REJECT_UNAUTHORIZED": "0"', "InsecureSkipVerify: true",
                     "skip_signature_check = true", "verify_signature = false"):
            with self.subTest(line=line):
                blocked = self.security_case("orders/client.py", [line], mode="warn")
                approved = self.security_case("orders/client.py", [line], reviewed="SEC-APPROVED")
                self.assertIn("SECURITY_RED_FLAG", self.fixture.codes(blocked))
                self.assertFalse(blocked["ok"])
                self.assertNotIn("SECURITY_RED_FLAG", self.fixture.codes(approved))
        for line in ("unverify=False", "auto_verify = False", "verify=True", "InsecureSkipVerify: false"):
            with self.subTest(clean=line):
                result = self.security_case("orders/client.py", [line])
                self.assertNotIn("SECURITY_RED_FLAG", self.fixture.codes(result))

    def test_tokens_are_unconditional_and_explicit_placeholders_pass(self):
        prefix = "gh" + "p_"
        token = prefix + "A" * 24
        placeholder = prefix + "X" * 24
        example = prefix + "EXAMPLE_" + "A" * 24
        embedded_example = prefix + "abcEXAMPLEdef" + "A" * 12
        for reviewed in (None, "SEC-APPROVED"):
            result = self.security_case("orders/config.json", [f'token = "{token}"'], reviewed=reviewed)
            self.assertIn("SECURITY_RED_FLAG", self.fixture.codes(result))
            same_line = self.security_case("orders/config.json",
                                           [f'test = "{placeholder}"; token = "{token}"'], reviewed=reviewed)
            self.assertIn("SECURITY_RED_FLAG", self.fixture.codes(same_line))
            embedded = self.security_case("orders/config.json", [f'token = "{embedded_example}"'])
            self.assertIn("SECURITY_RED_FLAG", self.fixture.codes(embedded))
        for value in (placeholder, example, "<TOKEN>"):
            with self.subTest(value=value):
                result = self.security_case("orders/config.json", [f'token = "{value}"'])
                self.assertNotIn("SECURITY_RED_FLAG", self.fixture.codes(result))
        marker = "-" * 5 + "BEGIN " + "PRIVATE KEY" + "-" * 5
        result = self.security_case("orders/key.pem", [marker], reviewed="SEC-APPROVED")
        self.assertIn("SECURITY_RED_FLAG", self.fixture.codes(result))

    def test_security_scans_without_zone_map_through_guard_and_zone_handler(self):
        for stage in ("pre-install", "release"):
            with self.subTest(stage=stage):
                base, target = {}, {"orders/client": b"verify=False\n"}
                diff = self.fixture.inventory.full_diff(base, target)
                card = {**self.fixture.card, "changed_files": ["orders/client"]}
                result = fixtures.guard.check(card, self.fixture.root, stage, diff, zone_data=None)
                self.assertNotIn("zone_scope", result)
                self.assertIn("SECURITY_RED_FLAG", self.fixture.codes(result))
                files = fixtures.guard.parse_diff(diff)
                scope, issues = self.fixture.zones.check_zones(card, stage, base, target, files,
                                                                fixtures.guard.dependency_graph)
                self.assertIsNone(scope)
                self.assertIn("SECURITY_RED_FLAG", {issue["code"] for issue in issues})

    def test_ordinary_warn_and_faked_source_remain_distinct(self):
        result = self.security_case("billing/new.py", ["pass"], mode="warn")
        self.assertIn("ZONE_BOUNDARY", self.fixture.codes(result, "warnings"))
        self.assertTrue(result["ok"])
        lines = [
            'const source = fs.readFileSync("src/legacy.js", "utf8");',
            'const start = source.indexOf("function handler");',
            'const body = source.slice(start);',
            "vm.runInNewContext(body);",
        ]
        result = self.check_fake_source("orders/tests/test_legacy.py", lines, mode="warn")
        self.assertIn("FAKE_SOURCE_TEST", self.fixture.codes(result))
        self.assertFalse(result["ok"])
