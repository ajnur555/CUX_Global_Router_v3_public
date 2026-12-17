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
        self.assertFalse(self.codes(self.check_zones(target, extra_allowed_paths=["other.py"])))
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
        code, result = run("--repo", str(repo))
        self.assertEqual(code, 1, result)
        self.assertIn("CLEAN_ZONE_ISOLATION", self.codes(result))

        diff.write_bytes(self.inventory.full_diff(self.base, {**self.base, "orders/a.py": target["orders/a.py"]}).encode())
        self.assertIn("INPUT", self.codes(run("--repo", str(repo))[1]))  # Untracked path cannot be omitted.
        diff.write_bytes(self.inventory.full_diff(self.base, target).encode())
        git("add", ".")
        git("commit", "-m", "target")
        code, result = run("--repo", str(repo), "--target", git("rev-parse", "HEAD"))
        self.assertEqual(code, 1, result)
        self.assertIn("CLEAN_ZONE_ISOLATION", self.codes(result))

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
            self.assertFalse(self.codes(self.check_zones(target, extra_allowed_paths=[path])))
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
        target = {**self.base, "orders/a.py": b"import billing.b\n"}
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
                                    "changed_files": ["orders/a.py"], "closed_inventory": config}), encoding="utf-8")
        diff = self.root / "change.diff"
        diff.write_bytes(self.inventory.full_diff(self.base, target).encode())
        tasks = self.root / "tasks"
        tasks.mkdir()
        result = subprocess.run([sys.executable, "-I", "-B", str(Path(guard.__file__)), "--stage", "release",
                                 "--card", str(card), "--tasks-dir", str(tasks), "--diff", str(diff)],
                                capture_output=True, text=True)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.returncode, 1)
        self.assertIn("CLEAN_ZONE_ISOLATION", self.codes(json.loads(result.stdout)))


if __name__ == "__main__":
    unittest.main()
