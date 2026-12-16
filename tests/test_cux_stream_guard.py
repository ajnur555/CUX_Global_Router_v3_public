import importlib.util
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path


SPEC = importlib.util.spec_from_file_location(
    "cux_stream_guard", Path(__file__).resolve().parents[1] / "cux-v3" / "tools" / "cux_stream_guard.py"
)
guard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guard)


class StreamGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tasks = Path(self.tmp.name)
        self.now = datetime(2026, 12, 16, 12, tzinfo=timezone.utc)
        self.card = {
            "id": "T1", "module": "orders", "stream": "C", "status": "WIP",
            "updated_at": self.now.isoformat(), "base": "origin/main", "migrations": False,
            "runtime_sha": "a" * 40, "main_sha": "a" * 40, "rollback": False,
            "resource_incident": False, "backup_verified": True, "wal_within_rpo": True,
            "tracking_parity": True, "changed_files": ["src/orders.py"],
        }
        self.diff = "diff --git a/src/orders.py b/src/orders.py\n--- a/src/orders.py\n+++ b/src/orders.py\n@@ -1 +1 @@\n-old\n+new\n"

    def check(self, stage="pre-install", diff=None):
        return guard.check(self.card, self.tasks, stage, self.diff if diff is None else diff, self.now)

    def codes(self, result):
        return {entry["code"] for entry in result["errors"]}

    def test_valid_and_missing_facts(self):
        self.assertTrue(self.check()["ok"])
        self.card["runtime_sha"] = None
        self.assertIn("CB-1", self.codes(self.check()))
        self.card["stream"] = "D"
        self.card["resource_incident"] = True
        self.assertIn("CB-2", self.codes(self.check("plan")))
        self.card["migrations"] = True
        self.card["wal_within_rpo"] = None
        self.assertIn("CB-3", self.codes(self.check()))

    def test_tracking_and_base(self):
        self.card["tracking_parity"] = False
        self.assertIn("CB-4", self.codes(self.check("plan")))
        self.card["stream"] = "E"
        self.assertTrue(self.check("plan")["ok"])
        self.card["base"] = "origin/develop"
        self.assertIn("BASE", self.codes(self.check("plan")))
        for base in ("origin/release/../develop", "origin/release/foo..bar", "origin/release/x/", "origin/release/.hidden"):
            self.card["base"] = base
            self.assertIn("BASE", self.codes(self.check("plan")))
        self.card["base"] = "origin/release/train-1"
        self.assertNotIn("BASE", self.codes(self.check("plan")))

    def test_deploy_scope_and_added_sha(self):
        self.card["changed_files"] = ["deploy/app.sh"]
        diff = "diff --git a/deploy/app.sh b/deploy/app.sh\n--- a/deploy/app.sh\n+++ b/deploy/app.sh\n@@ -1 +1 @@\n-" + "a" * 40 + "\n+safe\n"
        self.assertIn("SCOPE", self.codes(self.check(diff=diff)))
        self.card["stream"] = "A"
        self.assertTrue(self.check(diff=diff)["ok"])
        diff = diff.replace("@@ -1 +1 @@", "@@ -1 +1,2 @@") + "+" + "b" * 40 + "\n"
        self.assertIn("G3", self.codes(self.check(diff=diff)))
        self.card["changed_files"].append("src/orders.py")
        self.assertIn("SCOPE", self.codes(self.check(diff=diff + self.diff)))

    def test_tracking_parity_all_stages(self):
        for stream in ("A", "B", "C", "D", "E"):
            self.card["stream"] = stream
            for stage in ("plan", "pre-install", "release"):
                for parity in (True, False, None):
                    with self.subTest(stream=stream, stage=stage, parity=parity):
                        self.card["tracking_parity"] = parity
                        blocked = "CB-4" in self.codes(self.check(stage))
                        self.assertEqual(blocked, parity is not True and not (stream == "E" and stage == "plan"))

    def test_deploy_sha_hex_boundaries(self):
        self.card["stream"] = "A"
        self.card["changed_files"] = ["deploy/app.sh"]
        for value, blocked in (("release_" + "a" * 40, True), ("a" * 41, False),
                               ("a" * 40 + "f", False), ("a" * 40 + "-next", True)):
            diff = f"diff --git a/deploy/app.sh b/deploy/app.sh\n--- a/deploy/app.sh\n+++ b/deploy/app.sh\n@@ -0,0 +1 @@\n+IMAGE=app:{value}\n"
            with self.subTest(value=value):
                self.assertEqual("G3" in self.codes(self.check(diff=diff)), blocked)

    def test_child_process_only_added_runtime_lines(self):
        self.card["changed_files"] = ["services/job.py"]
        diff = "diff --git a/services/job.py b/services/job.py\n--- a/services/job.py\n+++ b/services/job.py\n@@ -1 +1 @@\n-subprocess.run(x)\n+done()\n"
        self.assertTrue(self.check(diff=diff)["ok"])
        diff = diff.replace("@@ -1 +1 @@", "@@ -1 +1,2 @@") + "+subprocess.run(x)\n"
        self.assertIn("G2", self.codes(self.check(diff=diff)))
        for path, call in (("src/service.py", "exec(command)"), ("app/worker.js", "execSync(command)")):
            self.card["changed_files"] = [path]
            diff = f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -0,0 +1 @@\n+{call}\n"
            with self.subTest(path=path):
                self.assertIn("G2", self.codes(self.check(diff=diff)))

    def test_exec_methods_and_child_process_calls(self):
        path = "services/parser.js"
        self.card["changed_files"] = [path]
        for call, blocked in (("pattern.exec(text)", False), ("pattern . exec(text)", False),
                              ("child_process.exec(x)", True), ("cp.exec(x)", True),
                              ("childProcess.exec(x)", True), ("exec(x)", True),
                              ("execSync(x)", True), ("return exec(x)", True),
                              ("await exec(x)", True), ("return\nexec(x)", True),
                              ("const cp = require('child_process')", True),
                              ("import subprocess", True)):
            lines = call.splitlines()
            added = "".join(f"+{line}\n" for line in lines)
            diff = f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -0,0 +1,{len(lines)} @@\n{added}"
            with self.subTest(call=call):
                self.assertEqual("G2" in self.codes(self.check(diff=diff)), blocked)

    def test_rename_without_added_lines(self):
        self.card["changed_files"] = ["src/old.py", "src/service.py"]
        diff = "diff --git a/src/old.py b/src/service.py\nsimilarity index 100%\nrename from src/old.py\nrename to src/service.py\n"
        self.assertNotIn("G2", self.codes(self.check(diff=diff)))

    def test_rename_delete_and_spaces(self):
        diff = "diff --git a/old name.py b/new name.py\nrename from old name.py\nrename to new name.py\ndiff --git a/gone.py b/gone.py\ndeleted file mode 100644\n--- a/gone.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-old\n"
        self.card["changed_files"] = ["old name.py", "new name.py", "gone.py"]
        self.assertTrue(self.check(diff=diff)["ok"])
        self.card["changed_files"].pop()
        self.assertIn("DIFF", self.codes(self.check(diff=diff)))

    def test_wip_ttl_and_registry_scope(self):
        task = {"id": "T2", "module": "orders", "status": "WIP", "updated_at": (self.now - timedelta(hours=25)).isoformat()}
        path = self.tasks / "task.json"
        path.write_text(json.dumps(task), encoding="utf-8")
        self.assertIn("WIP_TTL", self.codes(self.check("plan")))
        self.assertEqual(self.check("wip")["findings"][0]["state"], "STALE_WIP")
        self.assertIn("WIP_TTL", self.codes(self.check("wip")))
        task["updated_at"] = (self.now - timedelta(hours=73)).isoformat()
        path.write_text(json.dumps(task), encoding="utf-8")
        self.assertEqual(self.check("wip")["findings"][0]["state"], "PARK_OR_FINISH")
        task["status"] = "PARKED"
        path.write_text(json.dumps(task), encoding="utf-8")
        self.assertTrue(self.check("plan")["ok"])
        path.write_text("{", encoding="utf-8")
        self.assertIn("REGISTRY", self.codes(self.check("plan")))

    def test_explicit_stale_and_finishing_own_task(self):
        task = {"id": "T2", "module": "orders", "status": "STALE_WIP", "updated_at": self.now.isoformat()}
        (self.tasks / "task.json").write_text(json.dumps(task), encoding="utf-8")
        self.assertIn("WIP_TTL", self.codes(self.check("plan")))
        self.assertEqual(self.check("wip")["findings"][0]["state"], "STALE_WIP")
        self.card["id"] = "T2"
        self.assertNotIn("WIP_TTL", self.codes(self.check("plan")))
        self.card["id"], self.card["module"] = "T3", "other"
        self.assertNotIn("WIP_TTL", self.codes(self.check("plan")))

    def test_cli_wip_and_bad_json(self):
        script = str(Path(guard.__file__))
        task = {"id": "T2", "module": "orders", "status": "STALE_WIP", "updated_at": datetime.now(timezone.utc).isoformat()}
        (self.tasks / "task.json").write_text(json.dumps(task), encoding="utf-8")
        result = subprocess.run([sys.executable, "-I", "-B", script, "--stage", "wip", "--tasks-dir", str(self.tasks)], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["findings"][0]["id"], "T2")
        self.assertNotIn("Traceback", result.stderr)
        card = self.tasks / "card.txt"
        for value in ("{", json.dumps({**self.card, "status": []})):
            card.write_text(value, encoding="utf-8")
            result = subprocess.run([sys.executable, "-I", "-B", script, "--stage", "plan", "--tasks-dir", str(self.tasks), "--card", str(card)], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(json.loads(result.stdout)["ok"])
            self.assertNotIn("Traceback", result.stderr)

    def test_paths_override_and_missing_diff(self):
        self.card["paths"] = {"deploy": ["ops/*"], "runtime": ["app/*"]}
        self.card["changed_files"] = ["app/job.py"]
        diff = "diff --git a/app/job.py b/app/job.py\n--- a/app/job.py\n+++ b/app/job.py\n@@ -0,0 +1 @@\n+subprocess.run(x)\n"
        self.assertIn("G2", self.codes(self.check(diff=diff)))
        self.assertIn("DIFF", self.codes(guard.check(self.card, self.tasks, "release", None, self.now)))

    def test_malformed_diff_rejected(self):
        for diff in ("", "diff --git a/x b/x\n", self.diff.replace("+new\n", ""),
                     self.diff + "+extra\n"):
            with self.subTest(diff=diff):
                with self.assertRaises(ValueError):
                    self.check(diff=diff)

    def test_paths_add_to_defaults(self):
        self.card["paths"] = {"deploy": ["ops/*"]}
        self.card["changed_files"] = ["deploy/app.sh"]
        diff = "diff --git a/deploy/app.sh b/deploy/app.sh\n--- a/deploy/app.sh\n+++ b/deploy/app.sh\n@@ -1 +1 @@\n-old\n+new\n"
        self.assertIn("SCOPE", self.codes(self.check(diff=diff)))


class TangleTests(unittest.TestCase):
    def test_revision_delta_with_unchanged_cycle_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)

            def git(*args):
                return subprocess.run(
                    ["git", "-C", tmp, "-c", "core.hooksPath=" + str(repo / "no-hooks"),
                     "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
                    check=True, capture_output=True, text=True,
                ).stdout.strip()

            def write(path, content):
                dest = repo / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8")

            git("init")
            write("a.py", "import b\n")
            write("b.py", "import c\n")
            write("c.py", "pass\n")
            write("web/a.ts", "import './b';\n")
            quote = "const quote = /'/g;\n"
            write("web/b.ts", quote + "// import './a';\nexport const b = 1;\n")
            git("add", ".")
            git("commit", "-m", "base")
            base = git("rev-parse", "HEAD")
            write("c.py", "import a\n")
            write("web/b.ts", quote + "import './a';\nexport const b = 1;\n")
            write("large.py", "# line\n" * 801)
            write("copy.sh", "echo hello\n")
            write("other.sh", "echo hello\n")
            git("add", ".")
            git("commit", "-m", "target")
            target = git("rev-parse", "HEAD")
            # Uncommitted files must not affect either revision.
            write("c.py", "pass\n")
            report = guard.tangle_report(repo, base, target)
            self.assertEqual(report, guard.tangle_report(repo, base, target))
            self.assertIn(["c.py", "a.py"], report["new_imports"])
            self.assertNotIn(["a.py", "b.py"], report["new_imports"])
            self.assertIn(["a.py", "b.py"], report["new_cyclic_edges"])
            self.assertIn(["b.py", "c.py"], report["new_cyclic_edges"])
            self.assertIn(["web/a.ts", "web/b.ts"], report["new_cyclic_edges"])
            self.assertIn(["web/b.ts", "web/a.ts"], report["new_imports"])
            self.assertIn(["web/b.ts", "web/a.ts"], report["new_cyclic_edges"])
            self.assertEqual(report["growing_files_over_800"][0]["target_lines"], 801)
            self.assertIn(["copy.sh", "other.sh"], report["new_duplicate_groups"])
            self.assertEqual(report["loc"]["net"], report["loc"]["added"] - report["loc"]["removed"])
            self.assertEqual(report["delta"]["cyclic_edges"], 5)

    def test_cli_errors_and_legacy_mode_conflict(self):
        for args in (["--tangle-report"], ["--tangle-report", "--base", "HEAD", "--target", "HEAD"],
                     ["--tangle-report", "--stage", "wip"]):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(guard.main(args), 1)
            self.assertFalse(json.loads(output.getvalue())["ok"])

    def test_static_imports_and_gaps(self):
        files = {"pkg/__init__.py", "pkg/a.py", "pkg/b.py", "web/a.js", "web/b.ts", "broken.py"}
        sources = {"pkg/__init__.py": "", "pkg/a.py": "from . import b\n",
                   "pkg/b.py": "from .a import value\n", "web/a.js": "const b = require('./b.js');",
                   "web/b.ts": "export const b = 1;", "broken.py": "def ("}
        gaps = []
        graph = guard.dependency_graph(files, sources, gaps, "target")
        self.assertIn("pkg/b.py", graph["pkg/a.py"])
        self.assertIn("pkg/a.py", graph["pkg/b.py"])
        self.assertIn("web/b.ts", graph["web/a.js"])
        self.assertEqual(gaps[0]["reason"], "python_parse")

    def test_js_imports_ignore_comments_and_strings(self):
        source = '''
            // import './fake1';
            /* require('./fake2'); export { x } from './fake3'; */
            const text = "import './fake4'";
            const template = `require('./fake5')`;
            import /* comment */ {
                x
            } from /* comment */ './one';
            export { x } from './two';
            import /* comment */ './three';
            const x = require(/* comment */ './four');
            import(/* comment */ './five');
        '''
        self.assertEqual(list(guard.js_imports(source)),
                         ['./one', './two', './three', './four', './five'])

    def test_js_imports_after_regexp_and_line_breaks(self):
        source = r'''
            const pattern = /import 'fake'/;
            const quote = /[/"]\/'/g; import './one';
            const continued = "escaped \" quote \
                import './fake'";
            const ratio = value / require('./two') / scale;
        '''
        self.assertEqual(list(guard.js_imports(source)), ['./one', './two'])
        self.assertEqual(list(guard.js_imports("const s = 'unfinished\nimport './three';")), ['./three'])


if __name__ == "__main__":
    unittest.main()
