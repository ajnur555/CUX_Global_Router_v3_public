import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path


SPEC = importlib.util.spec_from_file_location(
    "cux_stream_guard", Path(__file__).resolve().parents[1] / "cux-v3" / "tools" / "cux_stream_guard.py"
)
guard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guard)
import cux_stream_guard_zones as zone_guard


class ZoneTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.zones = guard.sibling_module("cux_zones")
        self.inventory = guard.sibling_module("cux_inventory")
        self.policy = {"mode": "enforce", "zones": {
            "orders": {"clean_zone": ["orders/**"], "legacy_freeze": ["old.py"], "streams": ["C"]},
            "billing": {"clean_zone": ["billing/**"], "legacy_freeze": []},
            "common": {"clean_zone": ["shared/**"], "legacy_freeze": [], "shared": True}}}
        self.base = {"cux-zones.json": json.dumps(self.policy).encode(), "orders/a.py": b"pass\n",
                     "billing/b.py": b"pass\n", "old.py": b"one\ntwo\n"}
        self.card = {"id": "T", "module": "orders", "stream": "C", "status": "WIP", "base": "origin/main",
                     "updated_at": datetime.now(timezone.utc).isoformat(), "tracking_parity": True,
                     "migrations": False, "rollback": False, "runtime_sha": "a" * 40, "main_sha": "a" * 40}

    def check_zones(self, target, stage="pre-install", **card):
        changed = sorted(p for p in self.base.keys() | target.keys() if self.base.get(p) != target.get(p))
        diff = self.inventory.full_diff(self.base, target)
        return guard.check({**self.card, "changed_files": changed, **card}, self.root, stage,
                           diff, zone_data=(self.base, target))

    def codes(self, result, field="errors"):
        return {entry["code"] for entry in result[field]}

    def test_confirmed_service_paths_and_both_move_sides(self):
        data = zone_guard.ZoneData((self.base, self.base), self.root.resolve(), set())
        paths = {".cux/tasks/t/CHECKPOINT.md", "foo/.cux/data", ".cux-other/a"}
        self.assertEqual(zone_guard.product_paths(paths, data), {"foo/.cux/data", ".cux-other/a"})
        self.assertEqual(zone_guard.product_paths(paths, (self.base, self.base)), paths)
        linked = zone_guard.ZoneData((self.base, self.base), self.root.resolve(), {".cux/tasks"})
        self.assertEqual(zone_guard.product_paths(paths, linked), paths)
        for old, new, product in (
            ("billing/b.py", ".cux/tasks/t/b.py", "billing/b.py"),
            (".cux/tasks/t/b.py", "billing/b.py", "billing/b.py"),
        ):
            files = [{"old": old, "new": new, "added": [], "change": True}]
            filtered = zone_guard.product_files(files, data)
            self.assertEqual({p for f in filtered for p in (f["old"], f["new"]) if p}, {product})
            _, issues = self.zones.check_zones(self.card, "release", self.base, self.base, files,
                                               guard.dependency_graph,
                                               service=lambda p: zone_guard.service_path(p, data))
            self.assertIn("ZONE_BOUNDARY", {issue["code"] for issue in issues})

    def test_service_and_product_diff_keeps_full_declaration(self):
        target = {**self.base, ".cux/tasks/t/CHECKPOINT.md": b"state\n", "billing/new.py": b"pass\n"}
        diff = self.inventory.full_diff(self.base, target)
        data = zone_guard.ZoneData((self.base, target), self.root.resolve(), set())
        changed = [".cux/tasks/t/CHECKPOINT.md", "billing/new.py"]
        result = guard.check({**self.card, "changed_files": changed}, self.root, "release", diff, zone_data=data)
        self.assertNotIn("DIFF", self.codes(result))
        self.assertIn("ZONE_BOUNDARY", self.codes(result))
        result = guard.check({**self.card, "changed_files": changed[1:]}, self.root, "release", diff, zone_data=data)
        self.assertIn("DIFF", self.codes(result))

    def test_absent_and_plan(self):
        self.assertNotIn("zone_scope", guard.check(self.card, self.root, "plan", zone_data=({}, {})))
        result = self.check_zones(self.base, "plan")
        self.assertEqual(result["zone_scope"], {"clean_zone": ["orders/**"], "legacy_freeze": ["old.py"],
                                                "extra_allowed_paths": [], "mode": "enforce"})
        self.assertIn("ZONE_BOUNDARY", self.codes(self.check_zones(self.base, "plan", module="unknown")))
        self.assertIn("ZONE_BOUNDARY", self.codes(self.check_zones(self.base, "plan", stream="A")))

    def test_boundaries_and_ratchet(self):
        for path, data, expected in (("orders/new.py", b"pass\n", set()),
                                      ("billing/new.py", b"pass\n", {"ZONE_BOUNDARY"}),
                                      ("other.py", b"pass\n", {"UNMAPPED_PATH"}),
                                      ("old.py", b"one\n", set()),
                                      ("old.py", b"one\ntwo\nthree\n", {"LEGACY_RATCHET"})):
            with self.subTest(path=path, data=data):
                self.assertEqual(self.codes(self.check_zones({**self.base, path: data})), expected)
        target = {**self.base, "other.py": b"pass\n"}
        self.assertIn("UNMAPPED_PATH", self.codes(self.check_zones(target, extra_allowed_paths=["other.py"])))
        self.assertFalse(self.zones.matches("orders/deep/a.py", "orders/*.py"))
        self.assertTrue(self.zones.matches("orders/deep/a.py", "orders/**/*.py"))

    def test_policy_protection_adoption_and_warn(self):
        target = {**self.base, "cux-zones.json": json.dumps({**self.policy, "mode": "warn"}).encode()}
        self.assertIn("ZONES_FILE_PROTECTED", self.codes(self.check_zones(target)))
        self.assertIn("ZONES_FILE_PROTECTED", self.codes(self.check_zones(target, allow_zones_edit=1)))
        self.assertFalse(self.codes(self.check_zones(target, allow_zones_edit=True)))
        self.assertIn("ZONES_FILE_PROTECTED", self.codes(self.check_zones(
            {p: d for p, d in self.base.items() if p != "cux-zones.json"})))
        before = {p: d for p, d in self.base.items() if p != "cux-zones.json"}
        diff = self.inventory.full_diff(before, self.base)
        card = {**self.card, "changed_files": ["cux-zones.json"]}
        result = guard.check(card, self.root, "release", diff, zone_data=(before, self.base))
        self.assertIn("ZONES_FILE_PROTECTED", self.codes(result))
        warn_base = {**self.base, "cux-zones.json": target["cux-zones.json"]}
        warn_target = {**warn_base, "billing/new.py": b"pass\n"}
        result = guard.check({**self.card, "changed_files": ["billing/new.py"]}, self.root, "release",
                             self.inventory.full_diff(warn_base, warn_target), zone_data=(warn_base, warn_target))
        self.assertTrue(result["ok"], result)
        self.assertIn("ZONE_BOUNDARY", self.codes(result, "warnings"))

    def test_imports_and_approval(self):
        original = {**self.base, "orders/a.py": b"import billing.b\n"}
        target = {**original, "orders/a.py": b"import billing.b\nimport shared.x\n", "shared/x.py": b"pass\n"}
        def issues(before, after, files):
            return self.zones.check_zones(self.card, "release", before, after, files, guard.dependency_graph)[1]
        files = [{"old": "orders/a.py", "new": "orders/a.py"}, {"old": None, "new": "shared/x.py"}]
        self.assertNotIn("CLEAN_ZONE_ISOLATION", {i["code"] for i in issues(original, target, files)})
        self.assertIn("CLEAN_ZONE_ISOLATION", {i["code"] for i in issues(self.base, original, files[:1])})
        moved = {**original, "orders/moved.py": original["orders/a.py"]}
        del moved["orders/a.py"]
        self.assertNotIn("CLEAN_ZONE_ISOLATION", {i["code"] for i in issues(
            original, moved, [{"old": "orders/a.py", "new": "orders/moved.py"}])})
        policy = json.loads(self.base["cux-zones.json"])
        policy["zones"]["orders"]["requires_extra_approval"] = True
        data = {**self.base, "cux-zones.json": json.dumps(policy).encode()}
        self.assertIn("ZONE_BOUNDARY", self.codes(guard.check(self.card, self.root, "plan", zone_data=(data, data))))
        self.assertFalse(self.codes(guard.check({**self.card, "approval_ref": "decision"}, self.root,
                                                "plan", zone_data=(data, data))))

    def test_extra_path_respects_owners_constraints(self):
        self.policy["zones"]["billing"].update(requires_extra_approval=True, streams=["A"])
        self.base["cux-zones.json"] = json.dumps(self.policy).encode()
        target = {**self.base, "billing/b.py": b"changed\n"}
        result = self.check_zones(target, extra_allowed_paths=["billing/b.py"])
        messages = [i["message"] for i in result["errors"]]
        self.assertTrue(any("approval_ref" in m for m in messages))
        self.assertTrue(any("stream" in m for m in messages))
        self.policy["zones"]["billing"]["streams"] = ["C"]
        self.base["cux-zones.json"] = json.dumps(self.policy).encode()
        self.assertFalse(self.codes(self.check_zones(target | {"cux-zones.json": self.base["cux-zones.json"]},
                                                     extra_allowed_paths=["billing/b.py"], approval_ref="ok")))
        self.assertFalse(self.codes(self.check_zones({**self.base, "orders/a.py": b"changed\n"})))

    def test_rename_ratchet_and_isolation(self):
        def issues(before, after, old, new):
            return self.zones.check_zones({**self.card, "extra_allowed_paths": [old, new]}, "release",
                                          before, after, [{"old": old, "new": new}], guard.dependency_graph)[1]
        moved = {k: v for k, v in self.base.items() if k != "old.py"}
        moved["orders/moved.py"] = b"one\ntwo\nthree\n"
        self.assertIn("LEGACY_RATCHET", {i["code"] for i in issues(self.base, moved, "old.py", "orders/moved.py")})
        moved["orders/moved.py"] = b"one\ntwo\n"
        self.assertNotIn("LEGACY_RATCHET", {i["code"] for i in issues(self.base, moved, "old.py", "orders/moved.py")})
        before = {**self.base, "orders/a.py": b"import orders.b\n", "orders/b.py": b"pass\n"}
        after = {k: v for k, v in before.items() if k != "orders/a.py"}
        after["billing/a.py"] = b"import orders.b\n"
        self.assertIn("CLEAN_ZONE_ISOLATION", {i["code"] for i in issues(before, after, "orders/a.py", "billing/a.py")})

    def test_policy_reconfiguration_and_invalid_candidate(self):
        target = {**self.base, "cux-zones.json": json.dumps({**self.policy, "mode": "warn"}).encode()}
        self.assertFalse(self.codes(self.check_zones(target, allow_zones_edit=True, module="architect")))
        self.assertFalse(self.codes(self.check_zones(target, "plan", allow_zones_edit=True, module="architect")))
        self.assertIn("ZONES_FILE_PROTECTED", self.codes(self.check_zones(target, module="architect")))
        with self.assertRaises(ValueError):
            self.check_zones({**self.base, "cux-zones.json": b"{}"}, allow_zones_edit=True)
        before = {k: v for k, v in self.base.items() if k != "cux-zones.json"}
        files = [{"old": None, "new": "cux-zones.json"}]
        _, found = self.zones.check_zones({**self.card, "module": "architect", "allow_zones_edit": True},
                                           "release", before, self.base, files, guard.dependency_graph)
        self.assertEqual(found, [])

    def test_plan_reads_only_config_and_validates_target(self):
        sha = "a" * 40
        data = self.base["cux-zones.json"]
        entries = {"cux-zones.json": ("z", len(data), "100644"),
                   "orders/a.py": ("a", 5, "100644")}
        requested = []
        def read(root, *args):
            if args[:2] == ("rev-parse", "--show-toplevel"):
                return str(self.root).encode()
            return sha.encode()
        def blobs(root, trees, paths):
            requested.append(paths)
            return {"z": data}
        state, _ = self.zones.git_inputs(self.root, sha, self.card["base"], "plan", None, read,
                                         lambda root, rev: entries, blobs, guard.parse_diff)
        self.assertEqual(requested, [{"cux-zones.json"}, {"cux-zones.json"}])
        self.assertEqual(state[0], {"cux-zones.json": data})
        for invalid in ("", "HEAD", sha[:12], sha + "^{}"):
            with self.subTest(target=invalid), self.assertRaises(ValueError):
                self.zones.git_inputs(self.root, invalid, self.card["base"], "plan", None, read,
                                      lambda root, rev: entries, blobs, guard.parse_diff)

    def test_git_cli_worktree_and_target(self):
        self.base["unmapped.txt"] = b"unchanged\n"
        repo = self.root / "repo"
        repo.mkdir()
        tasks = self.root / "tasks"
        tasks.mkdir()
        def git(*args):
            return subprocess.run(["git", "-C", str(repo), "-c", "core.hooksPath=" + str(self.root / "no-hooks"),
                                   "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
                                  check=True, capture_output=True, text=True).stdout.strip()
        def write(path, data):
            file = repo / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(data)
        git("init")
        for path, data in self.base.items():
            write(path, data)
        git("add", ".")
        git("commit", "-m", "base")
        git("update-ref", "refs/remotes/origin/main", "HEAD")
        target = {**self.base, "orders/a.py": b"import billing.b\n", "orders/new.py": b"pass\n"}
        write("orders/a.py", target["orders/a.py"])
        write("orders/new.py", target["orders/new.py"])
        card = self.root / "card.json"
        diff = self.root / "change.diff"
        card.write_text(json.dumps({**self.card, "changed_files": ["orders/a.py", "orders/new.py"]}), encoding="utf-8")
        diff.write_bytes(self.inventory.full_diff(self.base, target).encode())
        def run(*args):
            result = subprocess.run([sys.executable, "-I", "-B", str(Path(guard.__file__)), "--stage", "release",
                                     "--card", str(card), "--tasks-dir", str(tasks), "--diff", str(diff), *args],
                                    cwd=repo, capture_output=True, text=True)
            self.assertNotIn("Traceback", result.stderr)
            return result.returncode, json.loads(result.stdout)
        def assert_snapshot(target_sha=None):
            states, _ = self.zones.git_inputs(repo, target_sha, self.card["base"], "release",
                diff.read_text(encoding="utf-8"), guard.git_read, guard.git_tree, guard.git_blobs, guard.parse_diff)
            self.assertEqual(set(states[0]), set(self.base))
            self.assertEqual(set(states[1]), set(target))
            self.assertIsNone(states[0]["unmapped.txt"])
            self.assertIsNone(states[1]["unmapped.txt"])
            self.assertEqual(states[1]["orders/a.py"], target["orders/a.py"])
        assert_snapshot()
        code, result = run("--repo", str(repo))
        self.assertEqual(code, 1, result)
        self.assertIn("CLEAN_ZONE_ISOLATION", self.codes(result))
        self.assertIn("UNMAPPED_PATH", self.codes(result))

        diff.write_bytes(self.inventory.full_diff(self.base, {**self.base, "orders/a.py": target["orders/a.py"]}).encode())
        self.assertIn("INPUT", self.codes(run("--repo", str(repo))[1]))  # Untracked path cannot be omitted.
        diff.write_bytes(self.inventory.full_diff(self.base, target).encode())
        git("add", ".")
        git("commit", "-m", "target")
        assert_snapshot(git("rev-parse", "HEAD"))
        code, result = run("--repo", str(repo), "--target", git("rev-parse", "HEAD"))
        self.assertEqual(code, 1, result)
        self.assertIn("CLEAN_ZONE_ISOLATION", self.codes(result))
        self.assertIn("UNMAPPED_PATH", self.codes(result))

        cycle = {**target, "billing/b.py": b"import orders.a\n"}
        write("billing/b.py", cycle["billing/b.py"])
        card.write_text(json.dumps({**self.card, "changed_files": ["billing/b.py", "orders/a.py", "orders/new.py"]}),
                        encoding="utf-8")
        diff.write_bytes(self.inventory.full_diff(self.base, cycle).encode())
        self.assertIn("TANGLE", self.codes(run("--repo", str(repo))[1]))
        write("billing/b.py", self.base["billing/b.py"])

        with self.subTest("release base with a plus sign protects a deleted zone file"):
            base = "origin/release/v1+build"
            git("update-ref", f"refs/remotes/{base}", "HEAD")
            (repo / "cux-zones.json").unlink()
            card.write_text(json.dumps({**self.card, "base": base, "changed_files": ["cux-zones.json"]}),
                            encoding="utf-8")
            diff.write_bytes(self.inventory.full_diff(target, {p: d for p, d in target.items()
                                                               if p != "cux-zones.json"}).encode())
            code, result = run()
            self.assertEqual(code, 1, result)
            self.assertIn("ZONES_FILE_PROTECTED", self.codes(result))

    def test_dynamic_paths_git_cli(self):
        routes = [f"app/shop/{segment}/advertising/products/page.js"
                  for segment in ("[slug]", "[...slug]", "[[...slug]]")]
        directory = routes[0].rsplit("/", 1)[0]
        local = directory + "/Local.js"
        other = directory + "/ProductAdvertisingProducts.js"
        for mode in ("warn", "enforce"):
            with self.subTest(mode=mode):
                repo = self.root / mode
                repo.mkdir()
                tasks = self.root / (mode + "-tasks")
                tasks.mkdir()

                def git(*args):
                    return subprocess.run(
                        ["git", "-C", str(repo), "-c", "core.hooksPath=" + str(self.root / "no-hooks"),
                         "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
                        check=True, capture_output=True, text=True).stdout.strip()

                def write(path, data):
                    file = repo / path
                    file.parent.mkdir(parents=True, exist_ok=True)
                    file.write_bytes(data)

                policy = {"mode": mode, "zones": {
                    "orders": {"clean_zone": ["app/shop/**/page.js", "app/shop/**/Local.js"],
                               "legacy_freeze": [], "streams": ["C"]},
                    "billing": {"clean_zone": ["app/shop/**/ProductAdvertisingProducts.js"],
                                "legacy_freeze": []}}}
                base = {"cux-zones.json": json.dumps(policy).encode(),
                        **{path: b"export default 1;\n" for path in routes},
                        local: b"export default 1;\n", other: b"export default 1;\n"}
                git("init")
                for path, data in base.items():
                    write(path, data)
                git("add", ".")
                git("commit", "-m", "base")
                git("update-ref", "refs/remotes/origin/main", "HEAD")
                card = self.root / (mode + "-card.json")
                diff = self.root / (mode + "-change.diff")

                def run(target, *args):
                    changed = sorted(p for p in base.keys() | target.keys() if base.get(p) != target.get(p))
                    card.write_text(json.dumps({**self.card, "changed_files": changed}), encoding="utf-8")
                    diff.write_bytes(self.inventory.full_diff(base, target).encode())
                    result = subprocess.run(
                        [sys.executable, "-I", "-B", str(Path(guard.__file__)), "--stage", "release",
                         "--card", str(card), "--tasks-dir", str(tasks), "--diff", str(diff),
                         "--repo", str(repo), *args], cwd=repo, capture_output=True, text=True)
                    self.assertNotIn("Traceback", result.stderr)
                    return result.returncode, json.loads(result.stdout)

                target = dict(base)
                target[routes[0]] = b'import Local from "./Local.js";\n'
                for path in routes:
                    target[path] = b"export default 2;\n" if path != routes[0] else target[path]
                    write(path, target[path])
                code, result = run(target)
                self.assertEqual(code, 0, result)
                self.assertNotIn("CLEAN_ZONE_ISOLATION", self.codes(result, "warnings"))
                target[routes[0]] += b'import Product from "./ProductAdvertisingProducts.js";\n'
                write(routes[0], target[routes[0]])
                for committed in (False, True):
                    if committed:
                        git("add", ".")
                        git("commit", "-m", "target")
                    code, result = run(target, *(("--target", git("rev-parse", "HEAD")) if committed else ()))
                    self.assertEqual(code, 0 if mode == "warn" else 1, result)
                    field = "warnings" if mode == "warn" else "errors"
                    self.assertIn({"code": "CLEAN_ZONE_ISOLATION", "message": f"{routes[0]} -> {other}"},
                                  result[field])
                    self.assertNotIn("INPUT", self.codes(result))

    def test_literal_brackets_and_path_patterns(self):
        for segment in ("[slug]", "[...slug]", "[[...slug]]"):
            path = f"app/{segment}/page.js"
            self.assertEqual(self.zones.path_parts(path), ["app", segment, "page.js"])
            target = {**self.base, path: b"pass\n"}
            self.assertIn("UNMAPPED_PATH", self.codes(self.check_zones(target, extra_allowed_paths=[path])))
            self.assertIn("UNMAPPED_PATH", self.codes(self.check_zones(
                target, extra_allowed_paths=["app/[other]/page.js"])))
        self.assertTrue(self.zones.matches("app/s/page.js", "app/[slug]/page.js"))
        self.assertFalse(self.zones.matches("app/[slug]/page.js", "app/[slug]/page.js"))
        self.assertTrue(self.zones.matches("app/[slug]/page.js", "app/[[]slug[]]/page.js"))
        for path in ("../[slug]", "/[slug]", "app/../[slug]", "app//[slug]", r"app\[slug]",
                     "C:/[slug]", "app/*", "app/?"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.zones.path_parts(path)

    def test_inventory_cli_uses_base_policy(self):
        self.base["unmapped.txt"] = b"unchanged\n"
        target = {**self.base, "orders/a.py": b"import billing.b\n", "billing/b.py": b"import orders.a\n"}
        roots, manifests = [], []
        for label, files in (("base", self.base), ("target", target)):
            root = self.root / label
            root.mkdir()
            roots.append(root)
            for path, data in files.items():
                file = root / path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(data)
            manifest = self.root / (label + ".json")
            manifest.write_text(json.dumps({"project": "p", "component": "orders",
                "files": {p: self.inventory.digest(data) for p, data in files.items()}}), encoding="utf-8")
            manifests.append(manifest)
        base_sha, target_sha = (self.inventory.digest(p.read_bytes()) for p in manifests)
        config = {"project": "p", "component": "orders", "no_clean_git_base": True,
                  "base_root": str(roots[0]), "target_root": str(roots[1]),
                  "base_manifest": str(manifests[0]), "target_manifest": str(manifests[1]),
                  "consent": {"approved": True, "project": "p", "component": "orders", "base_sha256": base_sha},
                  "wip": {"owner": "o", "version": "v", "reference": target_sha,
                          "updated_at": self.card["updated_at"]}}
        card = self.root / "card.json"
        card.write_text(json.dumps({**self.card, "base": base_sha, "runtime_sha": base_sha, "main_sha": base_sha,
                                    "changed_files": ["billing/b.py", "orders/a.py"], "closed_inventory": config}), encoding="utf-8")
        diff = self.root / "change.diff"
        diff.write_bytes(self.inventory.full_diff(self.base, target).encode())
        tasks = self.root / "tasks"
        tasks.mkdir()
        result = subprocess.run([sys.executable, "-I", "-B", str(Path(guard.__file__)), "--stage", "release",
                                 "--card", str(card), "--tasks-dir", str(tasks), "--diff", str(diff)],
                                capture_output=True, text=True)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.returncode, 1)
        self.assertTrue({"CLEAN_ZONE_ISOLATION", "TANGLE"} <= self.codes(json.loads(result.stdout)))
        self.assertIn("UNMAPPED_PATH", self.codes(json.loads(result.stdout)))

    def test_complete_coverage_and_candidate_policy(self):
        self.base["unmapped.txt"] = b"unchanged\n"
        self.assertIn("UNMAPPED_PATH", self.codes(self.check_zones(
            {**self.base, "orders/a.py": b"changed\n"}, extra_allowed_paths=["unmapped.txt"])))
        self.assertNotIn("UNMAPPED_PATH", self.codes(self.check_zones(self.base, "plan")))

        base_policy = json.loads(self.base["cux-zones.json"])
        base_policy["zones"]["orders"]["clean_zone"].append("unmapped.txt")
        base_policy["zones"]["billing"]["legacy_freeze"].append("unmapped.txt")
        self.base["cux-zones.json"] = json.dumps(base_policy).encode()
        self.assertIn("AMBIGUOUS_ZONE", self.codes(self.check_zones({**self.base, "orders/a.py": b"changed\n"})))

        base_policy["zones"]["billing"]["legacy_freeze"].remove("unmapped.txt")
        self.base["cux-zones.json"] = json.dumps(base_policy).encode()
        candidate = json.loads(self.base["cux-zones.json"])
        candidate["zones"]["billing"]["clean_zone"].append("orders/a.py")
        target = {**self.base, "cux-zones.json": json.dumps(candidate).encode()}
        self.assertIn("AMBIGUOUS_ZONE", self.codes(self.check_zones(target, allow_zones_edit=True)))
        candidate["zones"]["billing"]["clean_zone"].remove("orders/a.py")
        candidate["zones"]["orders"]["clean_zone"].remove("unmapped.txt")
        target["cux-zones.json"] = json.dumps(candidate).encode()
        self.assertIn("UNMAPPED_PATH", self.codes(self.check_zones(target, allow_zones_edit=True)))

        candidate["zones"]["orders"]["clean_zone"].extend(["unmapped.txt", "cux-zones.json"])
        target["cux-zones.json"] = json.dumps(candidate).encode() + b"\n" * 801
        self.assertIn("ZONES_FILE_PROTECTED", self.codes(self.check_zones(target)))

    def test_protected_map_structural_loc(self):
        policy = json.loads(self.base["cux-zones.json"])
        policy["zones"]["orders"]["clean_zone"].append("cux-zones.json")
        self.base["cux-zones.json"] = json.dumps(policy).encode()
        large_map = json.dumps(policy).encode() + b"\n" * 801
        target = {**self.base, "cux-zones.json": large_map}
        authorization = {"allow_zones_edit": True, "approval_ref": "approved decision"}
        for stage in ("pre-install", "release"):
            with self.subTest(stage=stage):
                result = self.check_zones(target, stage, **authorization)
                self.assertTrue(result["ok"], result)
                self.assertEqual(result["zone_scope"]["protected_map_loc"]["target"],
                                 self.zones.text_lines(large_map))
                self.assertTrue(result["zone_scope"]["protected_map_loc"]["structural_checks"])
                for card in ({"allow_zones_edit": False, "approval_ref": "approved"},
                             {"allow_zones_edit": True},
                             {"allow_zones_edit": True, "approval_ref": "  "}):
                    result = self.check_zones(target, stage, **card)
                    self.assertNotIn("CLEAN_LOC", self.codes(result))
                    self.assertFalse(result["zone_scope"]["protected_map_loc"]["structural_checks"])
                mixed = {**target, "orders/a.py": b"pass\n" * 2501, "orders/test_adapter.js": b"line\n" * 2501}
                result = self.check_zones(mixed, stage, **authorization)
                loc_paths = {i["message"].split(":", 1)[0]
                             for i in result["warnings"] if i["code"] == "CLEAN_LOC_WARN"}
                self.assertEqual(loc_paths, {"orders/a.py", "orders/test_adapter.js"})
                for defect, code in (("gap", "UNMAPPED_PATH"), ("overlap", "AMBIGUOUS_ZONE")):
                    invalid = json.loads(large_map)
                    if defect == "gap":
                        invalid["zones"]["orders"]["clean_zone"].remove("orders/**")
                    else:
                        invalid["zones"]["billing"]["clean_zone"].append("orders/a.py")
                    result = self.check_zones({**target, "cux-zones.json": json.dumps(invalid).encode() + b"\n" * 801},
                                              stage, **authorization)
                    self.assertIn(code, self.codes(result))
                warn = {**policy, "mode": "warn"}
                result = self.check_zones({**target, "cux-zones.json": json.dumps(warn).encode() + b"\n" * 801},
                                          stage, **authorization)
                self.assertNotIn("CLEAN_LOC", self.codes(result))

    def test_protected_map_owner_stream(self):
        root = "cux-zones.json"
        authorization = {"allow_zones_edit": True, "approval_ref": "approved decision"}
        policy = json.loads(self.base[root])
        policy["zones"]["orders"]["clean_zone"].append(root)
        policy["zones"]["orders"]["streams"] = ["A"]
        self.base[root] = json.dumps(policy).encode()
        # A change to the target owner's streams must not override the base owner.
        candidate = json.loads(self.base[root])
        candidate["zones"]["orders"]["streams"] = ["B"]
        target = {**self.base, root: json.dumps(candidate).encode() + b"\n" * 801}
        for stage in ("pre-install", "release"):
            for stream, allowed in (("A", True), ("B", False), (None, False), ("invalid", False)):
                with self.subTest(stage=stage, stream=stream):
                    result = self.check_zones(target, stage, stream=stream, **authorization)
                    self.assertEqual(result["zone_scope"]["protected_map_loc"]["structural_checks"], allowed)
                    self.assertNotIn("CLEAN_LOC", self.codes(result))

            # An unowned base root uses the uniquely assigned target owner.
            unowned = json.loads(self.base[root])
            unowned["zones"]["orders"]["clean_zone"].remove(root)
            self.base[root] = json.dumps(unowned).encode()
            for stream, allowed in (("B", True), ("A", False)):
                with self.subTest(stage=stage, fallback_stream=stream):
                    result = self.check_zones(target, stage, stream=stream, **authorization)
                    self.assertEqual(result["zone_scope"]["protected_map_loc"]["structural_checks"], allowed)
                    self.assertNotIn("CLEAN_LOC", self.codes(result))
            self.base[root] = json.dumps(policy).encode()

    def test_protected_map_root_owner_transitions(self):
        root = "cux-zones.json"
        authorization = {"allow_zones_edit": True, "approval_ref": "approved decision"}
        clean = json.loads(self.base[root])
        clean["zones"]["orders"]["clean_zone"].append(root)
        frozen = json.loads(json.dumps(clean))
        frozen["zones"]["orders"]["clean_zone"].remove(root)
        frozen["zones"]["orders"]["legacy_freeze"].append(root)
        unowned = json.loads(json.dumps(clean))
        unowned["zones"]["orders"]["clean_zone"].remove(root)
        for stage in ("pre-install", "release"):
            for before, after in ((clean, frozen), (frozen, clean), (clean, unowned)):
                with self.subTest(stage=stage, before=before, after=after):
                    self.base[root] = json.dumps(before).encode()
                    target = {**self.base, root: json.dumps(after).encode() + b"\n" * 801}
                    result = self.check_zones(target, stage, **authorization)
                    self.assertFalse(result["zone_scope"]["protected_map_loc"]["structural_checks"])
                    self.assertNotIn("CLEAN_LOC", self.codes(result))
            self.base[root] = json.dumps(clean).encode()
            with self.assertRaises(ValueError):
                self.check_zones({**self.base, root: b'{"mode":"enforce","zones":{}}'}, stage, **authorization)
            nested = "orders/cux-zones.json"
            result = self.check_zones({**self.base, nested: b"{}\n" * 801}, stage, **authorization)
            self.assertNotIn("CLEAN_LOC", self.codes(result))

    def test_text_limits_and_frozen_paths(self):
        lines = lambda n: b"pass\n" * n
        cases = (("orders/new.py", 2500, set(), set()),
                 ("orders/test_adapter.js", 2501, set(), {"CLEAN_LOC_WARN"}),
                 ("orders/test_adapter.ts", 2501, set(), {"CLEAN_LOC_WARN"}),
                 ("orders/test_adapter.py", 2501, set(), set()),
                 ("orders/new.py", 2501, set(), {"CLEAN_LOC_WARN"}),
                 ("orders/a.py", 2501, set(), {"CLEAN_LOC_WARN"}),
                 ("old.py", 1, set(), set()), ("old.py", 3, {"LEGACY_RATCHET"}, set()))
        for path, count, errors, warnings in cases:
            with self.subTest(path=path, count=count):
                result = self.check_zones({**self.base, path: lines(count)})
                self.assertEqual(self.codes(result), errors)
                self.assertEqual(self.codes(result, "warnings"), warnings)
        self.assertIsNone(self.zones.text_lines(b"binary\0data"))
        self.assertIsNone(self.zones.text_lines(b"\xff"))
        self.assertEqual(self.zones.text_lines(b"\xef\xbb\xbfline\r\nlast"), 2)
        _, issues = self.zones.check_zones(self.card, "release", self.base,
            {**self.base, "orders/image.bin": b"\0" * 801},
            [{"old": None, "new": "orders/image.bin"}], guard.dependency_graph)
        self.assertFalse(issues)
        policy = json.loads(self.base["cux-zones.json"])
        policy["zones"]["orders"]["legacy_freeze"].append("frozen/**")
        base = {**self.base, "cux-zones.json": json.dumps(policy).encode()}
        def issues(old, new, old_path, new_path):
            return {i["code"] for i in self.zones.check_zones(
                {**self.card, "extra_allowed_paths": [p for p in (old_path, new_path) if p]},
                "release", old, new, [{"old": old_path, "new": new_path}], guard.dependency_graph)[1]}
        renamed = {p: d for p, d in base.items() if p != "old.py"}
        self.assertNotIn("LEGACY_RATCHET", issues(base, {**renamed, "orders/m.py": lines(2)}, "old.py", "orders/m.py"))
        self.assertIn("LEGACY_RATCHET", issues(base, {**renamed, "orders/m.py": lines(3)}, "old.py", "orders/m.py"))
        self.assertIn("LEGACY_RATCHET", issues(base, {**base, "frozen/new.py": lines(1)}, "old.py", "frozen/new.py"))
        self.assertIn("LEGACY_RATCHET", issues(base, {**base, "frozen/new.py": lines(1)}, None, "frozen/new.py"))
        self.assertIn("CLEAN_LOC_WARN", issues(base, {**base, "orders/copy.py": lines(2501)}, "old.py", "orders/copy.py"))
        invalid_base = {**base, "old.py": b"one\0\ntwo\n"}
        self.assertIn("ANALYSIS_GAP", issues(invalid_base, base, "old.py", "old.py"))
        self.assertIn("ANALYSIS_GAP", issues(base, {**base, "orders/source": "pass\n".encode("utf-16")},
                                            None, "orders/source"))

    def test_generated_locks_keep_zone_guards(self):
        names = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
                 "Cargo.lock", "poetry.lock", "go.sum", "composer.lock")
        self.policy["zones"]["orders"]["legacy_freeze"].append("frozen/**")
        self.policy["zones"]["billing"]["requires_extra_approval"] = True
        self.base["cux-zones.json"] = json.dumps(self.policy).encode()
        long_text = b"line\n" * 2501
        for name in names:
            with self.subTest(name=name):
                target = {**self.base, "orders/" + name: long_text, "frozen/" + name: long_text}
                self.assertFalse(self.codes(self.check_zones(target)))
                target = {**self.base, "billing/" + name: long_text}
                result = self.check_zones(target, extra_allowed_paths=["billing/" + name])
                self.assertIn("ZONE_BOUNDARY", self.codes(result))
                self.assertTrue(any("approval_ref" in i["message"] for i in result["errors"]))
                self.assertIn("UNMAPPED_PATH", self.codes(self.check_zones({**self.base, "other/" + name: long_text})))
        for path, code in (("frozen/package.json", "LEGACY_RATCHET"),):
            self.assertIn(code, self.codes(self.check_zones({**self.base, path: long_text})))
        before = {**self.base, "frozen/yarn.lock": long_text}
        after = {**before, "frozen/source.py": b"pass\n"}
        del after["frozen/yarn.lock"]
        issues = self.zones.check_zones(self.card, "release", before, after,
            [{"old": "frozen/yarn.lock", "new": "frozen/source.py"}], guard.dependency_graph)[1]
        self.assertIn("LEGACY_RATCHET", {i["code"] for i in issues})

        def transition(before, after, old, new):
            issues = self.zones.check_zones(self.card, "release", before, after,
                [{"old": old, "new": new}], guard.dependency_graph)[1]
            return {i["code"] for i in issues}

        for copy in (False, True):
            with self.subTest(copy=copy):
                before = {**self.base, "frozen/source.py": b"pass\n"}
                after = {**before, "frozen/yarn.lock": b"line\n" * 2}
                if not copy:
                    del after["frozen/source.py"]
                self.assertIn("LEGACY_RATCHET", transition(
                    before, after, "frozen/source.py", "frozen/yarn.lock"))
                before = {**self.base, "orders/source.py": b"pass\n"}
                after = {**before, "frozen/yarn.lock": long_text}
                if not copy:
                    del after["orders/source.py"]
                self.assertNotIn("CLEAN_LOC_WARN", transition(
                    before, after, "orders/source.py", "frozen/yarn.lock"))
        before = {**self.base, "frozen/yarn.lock": long_text}
        after = {**before, "frozen/yarn.lock": long_text + b"line\n"}
        self.assertNotIn("LEGACY_RATCHET", transition(before, after, "frozen/yarn.lock", "frozen/yarn.lock"))
        after = {**before, "orders/source.py": long_text}
        del after["frozen/yarn.lock"]
        self.assertIn("CLEAN_LOC_WARN", transition(before, after, "frozen/yarn.lock", "orders/source.py"))

    def test_authorized_map_repair_checks_candidate_coverage(self):
        self.base["unmapped.txt"] = b"existing\n"
        candidate = json.loads(self.base["cux-zones.json"])
        candidate["zones"]["orders"]["clean_zone"].append("unmapped.txt")
        target = {**self.base, "cux-zones.json": json.dumps(candidate).encode()}
        for stage in ("pre-install", "release"):
            with self.subTest(stage=stage):
                self.assertFalse(self.codes(self.check_zones(target, stage, allow_zones_edit=True)))
                self.assertTrue({"UNMAPPED_PATH", "ZONES_FILE_PROTECTED"} <=
                                self.codes(self.check_zones(target, stage)))
                self.assertIn("UNMAPPED_PATH", self.codes(self.check_zones(
                    {**self.base, "orders/a.py": b"changed\n"}, stage, allow_zones_edit=True)))
                self.assertIn("UNMAPPED_PATH", self.codes(self.check_zones(
                    {**target, "unmapped.txt": b"changed\n"}, stage, allow_zones_edit=True)))
        incomplete = json.loads(target["cux-zones.json"])
        incomplete["zones"]["orders"]["clean_zone"].remove("unmapped.txt")
        incomplete["mode"] = "warn"
        self.assertIn("UNMAPPED_PATH", self.codes(self.check_zones(
            {**self.base, "cux-zones.json": json.dumps(incomplete).encode()}, allow_zones_edit=True)))
        candidate["zones"]["billing"]["clean_zone"].append("unmapped.txt")
        self.assertIn("AMBIGUOUS_ZONE", self.codes(self.check_zones(
            {**target, "cux-zones.json": json.dumps(candidate).encode()}, allow_zones_edit=True)))

        # An existing unowned endpoint acquires its owner only in the repaired map.
        self.base = {**self.base, "unmapped.py": b"pass\n"}
        candidate = json.loads(self.base["cux-zones.json"])
        candidate["zones"]["orders"]["clean_zone"].append("unmapped.txt")
        candidate["zones"]["billing"]["clean_zone"].append("unmapped.py")
        repaired = json.dumps(candidate).encode()
        target = {**self.base, "cux-zones.json": repaired, "orders/a.py": b"import unmapped\n"}
        self.assertIn("CLEAN_ZONE_ISOLATION", self.codes(self.check_zones(target, allow_zones_edit=True)))
        self.base["orders/a.py"] = b"import unmapped\n"
        self.assertNotIn("CLEAN_ZONE_ISOLATION", self.codes(self.check_zones(target, allow_zones_edit=True)))

        self.base["unmapped.py"] = b"import orders.new\n"
        target = {**self.base, "cux-zones.json": repaired, "orders/new.py": b"pass\n"}
        self.assertIn("CLEAN_ZONE_ISOLATION", self.codes(self.check_zones(target, allow_zones_edit=True)))

        self.base["orders/a.py"] = b"pass\n"
        self.base["unmapped.py"] = b"pass\n"
        candidate["zones"]["billing"]["clean_zone"].remove("unmapped.py")
        candidate["zones"]["common"]["clean_zone"].append("unmapped.py")
        target = {**self.base, "cux-zones.json": json.dumps(candidate).encode(),
                  "orders/a.py": b"import unmapped\n"}
        self.assertNotIn("CLEAN_ZONE_ISOLATION", self.codes(self.check_zones(target, allow_zones_edit=True)))
        candidate["zones"]["billing"]["clean_zone"].remove("billing/**")
        candidate["zones"]["common"]["clean_zone"].append("billing/**")
        target = {**self.base, "cux-zones.json": json.dumps(candidate).encode(),
                  "orders/a.py": b"import billing.b\n"}
        self.assertIn("CLEAN_ZONE_ISOLATION", self.codes(self.check_zones(target, allow_zones_edit=True)))

    def test_git_and_inventory_encoding_and_cycle_parity(self):
        repo = self.root / "repo"
        repo.mkdir()
        tasks = self.root / "tasks"
        tasks.mkdir()
        self.policy["zones"]["orders"]["clean_zone"].append(".gitattributes")
        self.policy["zones"]["orders"]["legacy_freeze"].append("old.psm1")
        base = {**self.base, "cux-zones.json": json.dumps(self.policy).encode(),
                ".gitattributes": b"old.psm1 -diff\n", "orders/clean.ps1": b"Write-Host 'ok'\n",
                "old.psm1": b"Write-Host 'ok'\n", "orders/a.py": b"import b\n", "orders/b.py": b"import a\n"}

        def git(*args):
            return subprocess.run(["git", "-C", str(repo), "-c", "core.hooksPath=" + str(self.root / "no-hooks"),
                                   "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
                                  check=True, capture_output=True).stdout

        def write(root, path, data):
            file = root / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(data)

        git("init")
        for path, data in base.items():
            write(repo, path, data)
        git("add", ".")
        git("commit", "-m", "base")
        base_sha = git("rev-parse", "HEAD").decode().strip()
        git("update-ref", "refs/remotes/origin/main", base_sha)
        card_path, diff_path = self.root / "card.json", self.root / "change.diff"

        def changed(target):
            return sorted(p for p in base.keys() | target.keys() if base.get(p) != target.get(p))

        def run(card, diff, stage, *args):
            card_path.write_text(json.dumps(card), encoding="utf-8")
            diff_path.write_bytes(diff)
            result = subprocess.run([sys.executable, "-I", "-B", str(Path(guard.__file__)), "--stage", stage,
                                     "--card", str(card_path), "--tasks-dir", str(tasks), "--diff", str(diff_path),
                                     *args], cwd=repo, capture_output=True, text=True)
            self.assertNotIn("Traceback", result.stderr)
            return result.returncode, json.loads(result.stdout)

        def git_diff(*revs):
            return git("diff", "--no-ext-diff", "--no-textconv", "--find-renames", base_sha, *revs, "--")

        def run_git(target, stage, sha=None):
            return run({**self.card, "changed_files": changed(target)}, git_diff(*((sha,) if sha else ())),
                       stage, "--repo", str(repo), *(("--target", sha) if sha else ()))

        def run_inventory(target, label, diff, stage):
            roots, manifests = [], []
            for side, files in (("base", base), ("target", target)):
                root = self.root / (label + "-" + side)
                root.mkdir()
                roots.append(root)
                for path, data in files.items():
                    write(root, path, data)
                manifest = self.root / (label + "-" + side + ".json")
                manifest.write_text(json.dumps({"project": "p", "component": "orders",
                    "files": {p: self.inventory.digest(data) for p, data in files.items()}}), encoding="utf-8")
                manifests.append(manifest)
            old_sha, new_sha = (self.inventory.digest(p.read_bytes()) for p in manifests)
            config = {"project": "p", "component": "orders", "no_clean_git_base": True,
                      "base_root": str(roots[0]), "target_root": str(roots[1]),
                      "base_manifest": str(manifests[0]), "target_manifest": str(manifests[1]),
                      "consent": {"approved": True, "project": "p", "component": "orders", "base_sha256": old_sha},
                      "wip": {"owner": "o", "version": "v", "reference": new_sha,
                              "updated_at": self.card["updated_at"]}}
            return run({**self.card, "base": old_sha, "runtime_sha": old_sha, "main_sha": old_sha,
                        "changed_files": changed(target), "closed_inventory": config}, diff, stage)

        # A pre-existing cycle neither blocks unrelated valid text nor forgives a changed cyclic edge.
        clean = {**base, "orders/clean.ps1": b"Write-Host 'updated'\n"}
        write(repo, "orders/clean.ps1", clean["orders/clean.ps1"])
        for stage in ("pre-install", "release"):
            code, result = run_git(clean, stage)
            self.assertEqual(code, 0, result)
        code, result = run_inventory(clean, "clean", self.inventory.full_diff(base, clean).encode(), "release")
        self.assertEqual(code, 0, result)
        write(repo, "orders/clean.ps1", base["orders/clean.ps1"])

        image = "orders/image.png"
        png = bytes.fromhex("89504e470d0a1a0a0000000d4948445200000001000000010804000000b51c0c02"
                            "0000000b4944415478da6364f80f00010501012718e3660000000049454e44ae426082")
        write(repo, image, png)
        git("add", "--", image)
        code, result = run_git({**base, image: png}, "release")
        self.assertEqual(code, 0, result)
        git("rm", "-f", "--", image)

        invalid_cases = (("orders/clean.ps1", ("Write-Host 'x'\n" * 801).encode("utf-16")),
                         ("old.psm1", ("Write-Host 'x'\n" * 2).encode("utf-16")),
                         ("orders/clean.ps1", b"Write-Host\0 'x'\n"), ("old.psm1", b"Write-Host '\xff'\n"))
        for index, (path, data) in enumerate(invalid_cases):
            with self.subTest(path=path, index=index):
                target = {**base, path: data}
                write(repo, path, data)
                for stage in ("pre-install", "release"):
                    code, result = run_git(target, stage)
                    self.assertEqual(code, 1, result)
                    self.assertIn({"code": "ANALYSIS_GAP", "message": f"{path}: unsupported text encoding for LOC"},
                                  result["errors"])
                code, result = run_inventory(target, f"invalid-{index}", git_diff(), "release")
                self.assertEqual(code, 1, result)
                self.assertIn("INPUT", self.codes(result))
                self.assertIn(path, result["errors"][0]["message"])
                write(repo, path, base[path])

        path, data = invalid_cases[1]
        write(repo, path, data)
        git("commit", "-am", "unsupported encoding in frozen source")
        invalid_sha = git("rev-parse", "HEAD").decode().strip()
        code, result = run_git({**base, path: data}, "release", invalid_sha)
        self.assertEqual(code, 1, result)
        self.assertIn("ANALYSIS_GAP", self.codes(result))
        git("checkout", "--detach", base_sha)

        renamed = dict(base)
        renamed["orders/renamed.py"] = renamed.pop("orders/a.py")
        renamed["orders/b.py"] = b"import renamed\n"
        git("mv", "orders/a.py", "orders/renamed.py")
        write(repo, "orders/b.py", renamed["orders/b.py"])
        self.assertIn(b"rename from orders/a.py", git_diff())
        code, result = run_git(renamed, "pre-install")
        self.assertEqual(code, 1, result)
        self.assertIn("TANGLE", self.codes(result))
        git("commit", "-am", "rename cycled source and update import")
        sha = git("rev-parse", "HEAD").decode().strip()
        expected = [["orders/b.py", "orders/renamed.py"], ["orders/renamed.py", "orders/b.py"]]
        code, result = run_git(renamed, "release", sha)
        self.assertEqual(code, 1, result)
        self.assertEqual([entry["message"] for entry in result["errors"] if entry["code"] == "TANGLE"],
                         [f"new cyclic dependency: {src} -> {dst}" for src, dst in expected])
        self.assertEqual(guard.tangle_report(repo, base_sha, sha)["new_cyclic_edges"], expected)
        code, result = run_inventory(renamed, "cycle", self.inventory.full_diff(base, renamed).encode(), "release")
        self.assertEqual(code, 1, result)
        self.assertIn("TANGLE", self.codes(result))
        self.assertEqual(result["tangle"]["new_cyclic_edges"], expected)

    def test_unique_owner_and_extra_path_constraints(self):
        policy = json.loads(self.base["cux-zones.json"])
        policy["zones"]["billing"]["legacy_freeze"].append("orders/a.py")
        self.base["cux-zones.json"] = json.dumps(policy).encode()
        target = {**self.base, "orders/a.py": b"changed\n"}
        self.assertIn("AMBIGUOUS_ZONE", self.codes(self.check_zones(target, extra_allowed_paths=["orders/a.py"])))
        self.assertIn("UNMAPPED_PATH", self.codes(self.check_zones(
            {**self.base, "unknown.py": b"pass\n"}, extra_allowed_paths=["unknown.py"])))

    def test_sibling_cycles_loaders_gaps_and_shared(self):
        policy = {"mode": "enforce", "zones": {
            "orders": {"clean_zone": ["tools/a.py"], "legacy_freeze": []},
            "billing": {"clean_zone": ["tools/b.py"], "legacy_freeze": []},
            "common": {"clean_zone": ["tools/shared.py"], "legacy_freeze": [], "shared": True}}}
        base = {"cux-zones.json": json.dumps(policy).encode(), "tools/a.py": b"import b\n",
                "tools/b.py": b"pass\n", "tools/shared.py": b"pass\n"}
        target = {**base, "tools/a.py": b'import b\nimport shared\n',
                  "tools/b.py": b'from pathlib import Path\nimport importlib.util\n'
                                b'importlib.util.spec_from_file_location("a", Path(__file__).with_name("a.py"))\n'}
        files = [{"old": p, "new": p} for p in ("tools/a.py", "tools/b.py")]
        issues = self.zones.check_zones(self.card, "release", base, target, files,
                                        guard.dependency_graph, guard.cyclic_edges)[1]
        self.assertTrue({"TANGLE", "CLEAN_ZONE_ISOLATION"} <= {i["code"] for i in issues})
        self.assertFalse(any("shared.py" in i["message"] for i in issues))
        broken = {**base, "tools/a.py": b'from .missing import value\n'}
        issues = self.zones.check_zones(self.card, "release", base, broken, files[:1],
                                        guard.dependency_graph, guard.cyclic_edges)[1]
        self.assertIn("ANALYSIS_GAP", {i["code"] for i in issues})


if __name__ == "__main__":
    unittest.main()
