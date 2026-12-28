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
    def test_jsonl_external_approval_cli(self):
        import hashlib

        def sha(data):
            return hashlib.sha256(data).hexdigest()

        root = self.tasks
        registry, before, after = (root / name for name in ("registry", "before", "after"))
        for directory in (registry, before, after):
            directory.mkdir()
        (before / "файл.txt").write_bytes(b"old\n")
        (after / "файл.txt").write_bytes(b"new\n")
        base, target, approval = (root / name for name in ("base.jsonl", "target.json", "approval.json"))
        card_path, diff_path = root / "card.json", root / "change.diff"
        spec = importlib.util.spec_from_file_location("cux_inventory", Path(guard.__file__).with_name("cux_inventory.py"))
        inv = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(inv)
        record = {"path": "файл.txt", "bytes": 4, "sha256": sha(b"old\n")}
        line = json.dumps(record, ensure_ascii=False).encode("utf-8")
        base.write_bytes(line + b"\r\n")
        target.write_text(json.dumps({"project": "p", "component": "c",
                                      "files": {"файл.txt": sha(b"new\n")}}), encoding="utf-8")
        diff_path.write_bytes(inv.full_diff(inv.snapshot(before), inv.snapshot(after)).encode("utf-8"))
        now = datetime.now(timezone.utc).isoformat()
        config = {"project": "p", "component": "c", "no_clean_git_base": True, "base_format": "jsonl",
                  "base_root": str(before), "target_root": str(after), "base_manifest": str(base),
                  "target_manifest": str(target), "consent": {"approved": True, "project": "p",
                  "component": "c", "decision_reference": "decision", "base_sha256": sha(base.read_bytes())},
                  "wip": {"owner": "o", "version": "v", "reference": sha(target.read_bytes()), "updated_at": now}}
        approved = {"project": "p", "component": "c", "format": "jsonl", "approved": True,
                    "base_sha256": sha(base.read_bytes()), "decision_reference": "decision"}

        def save():
            approval.write_text(json.dumps(approved), encoding="utf-8")
            card = {**self.card, "module": "c", "base": config["consent"]["base_sha256"],
                    "runtime_sha": config["consent"]["base_sha256"], "main_sha": config["consent"]["base_sha256"],
                    "updated_at": now, "changed_files": ["файл.txt"], "closed_inventory": config}
            card_path.write_text(json.dumps(card), encoding="utf-8")

        def run(stage, path=approval):
            cmd = [sys.executable, "-I", "-B", str(Path(guard.__file__)), "--stage", stage,
                   "--card", str(card_path), "--tasks-dir", str(registry), "--diff", str(diff_path)]
            if path is not None:
                cmd += ["--base-approval", str(path)]
            result = subprocess.run(cmd, capture_output=True, text=True)
            self.assertNotIn("Traceback", result.stderr)
            return result.returncode, json.loads(result.stdout)

        save()
        for stage in ("wip", "plan", "pre-install", "release"):
            code, result = run(stage)
            self.assertEqual(code, 0, result)
            self.assertNotEqual(run(stage, None)[0], 0)
        for path in (Path("approval.json"), root, card_path, base, before / "файл.txt"):
            self.assertNotEqual(run("plan", path)[0], 0)
        for field, value in (("project", "other"), ("component", "other"), ("format", "json"),
                             ("approved", False), ("base_sha256", "0" * 64), ("decision_reference", "other")):
            original = approved[field]
            approved[field] = value
            save()
            self.assertNotEqual(run("release")[0], 0, field)
            approved[field] = original
        save()
        base.write_bytes(line + b"\n")
        self.assertNotEqual(run("plan")[0], 0)  # Same records, different approved bytes.
        bad_lines = [line + b"\r", line + b"\n\n", line + b"\n" + line, b"\xef\xbb\xbf" + line,
                     b"\xff", json.dumps({**record, "bytes": True}).encode(),
                     json.dumps({**record, "bytes": -1}).encode(),
                     json.dumps({**record, "bytes": 5}).encode(),
                     json.dumps({**record, "sha256": "0" * 64}).encode(),
                     json.dumps({**record, "path": "../bad"}).encode(),
                     b'{"path":"x","path":"y","bytes":0,"sha256":"' + b"0" * 64 + b'"}']
        for raw in bad_lines:
            base.write_bytes(raw)
            config["consent"]["base_sha256"] = approved["base_sha256"] = sha(raw)
            save()
            self.assertNotEqual(run("release")[0], 0, raw)
        for ending in (b"", b"\n", b"\r\n"):
            raw = line + ending
            base.write_bytes(raw)
            config["consent"]["base_sha256"] = approved["base_sha256"] = sha(raw)
            save()
            self.assertEqual(run("plan")[0], 0)
        from unittest.mock import patch
        snapshot = inv.snapshot
        def change_approval(directory):
            approval.write_bytes(approval.read_bytes() + b" ")
            return snapshot(directory)
        with patch.object(inv, "snapshot", side_effect=change_approval):
            with self.assertRaisesRegex(ValueError, "approval changed"):
                inv.verify(config, "plan", diff_path.read_bytes().decode("utf-8"), approval)
        (before / "extra").write_bytes(b"extra")
        save()
        self.assertNotEqual(run("release")[0], 0)

    def test_closed_inventory_cli_all_stages_and_refusals(self):
        spec = importlib.util.spec_from_file_location("cux_inventory", Path(guard.__file__).with_name("cux_inventory.py"))
        inv = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(inv)
        root = self.tasks
        registry = root / "registry"
        registry.mkdir()
        before, after = root / "base", root / "target"
        before.mkdir()
        after.mkdir()
        (before / "x.py").write_bytes(b"old\r\n")
        (after / "x.py").write_bytes(b"new\r\n")
        for directory, name, data in ((before, "removed", b"old\n"), (before, "removed-empty", b""),
                                      (after, "added", b"new\n"), (after, "added-empty", b"")):
            (directory / name).write_bytes(data)
        manifests = []
        for directory in (before, after):
            path = root / (directory.name + ".json")
            path.write_text(json.dumps({"project": "p", "component": "c", "files":
                            {p: inv.digest(data) for p, data in inv.snapshot(directory).items()}}), encoding="utf-8")
            manifests.append(path)
        base_sha, target_sha = (inv.digest(p.read_bytes()) for p in manifests)
        now = datetime.now(timezone.utc).isoformat()
        config = {"project": "p", "component": "c", "no_clean_git_base": True,
                  "base_root": str(before), "target_root": str(after),
                  "base_manifest": str(manifests[0]), "target_manifest": str(manifests[1]),
                  "consent": {"approved": True, "project": "p", "component": "c", "base_sha256": base_sha},
                  "wip": {"owner": "owner", "version": "v1", "reference": target_sha, "updated_at": now}}
        card = {**self.card, "module": "c", "base": base_sha, "runtime_sha": base_sha,
                "main_sha": base_sha, "updated_at": now,
                "changed_files": ["x.py", "removed", "removed-empty", "added", "added-empty"], "closed_inventory": config}
        card_path, diff_path = root / "card.json", root / "change.diff"
        subprocess.run([sys.executable, "-I", "-B", str(Path(inv.__file__)), "diff", str(before),
                        str(after), "--output", str(diff_path)], check=True, capture_output=True)
        self.assertEqual(diff_path.read_bytes(), inv.full_diff(inv.snapshot(before), inv.snapshot(after)).encode())
        def run(stage, candidate, diff=True):
            card_path.write_text(json.dumps(candidate), encoding="utf-8")
            cmd = [sys.executable, "-I", "-B", str(Path(guard.__file__)), "--stage", stage,
                   "--tasks-dir", str(registry), "--card", str(card_path)]
            if diff:
                cmd += ["--diff", str(diff_path)]
            result = subprocess.run(cmd, capture_output=True, text=True)
            self.assertNotIn("Traceback", result.stderr)
            return result.returncode, json.loads(result.stdout)
        for stage in ("wip", "plan", "pre-install", "release"):
            code, result = run(stage, card)
            self.assertEqual(code, 0, result)
            self.assertIn("duplicate_pairs", result["tangle"]["delta"])
        self.assertFalse(guard.check(card, registry, "plan", now=datetime.now(timezone.utc))["ok"])
        for change in ({"changed_files": []}, {"changed_files": ["x.py", "x.py"]},
                       {"module": "other"}, {"project": "other"}, {"closed_inventory": []}, {"runtime_sha": "a" * 40}):
            code, _ = run("release", {**card, **change})
            self.assertNotEqual(code, 0, change)
        diff_path.write_bytes(b"incomplete")
        self.assertNotEqual(run("release", card)[0], 0)
        self.assertNotEqual(run("wip", card)[0], 0)
        diff_path.write_bytes(inv.full_diff(inv.snapshot(before), inv.snapshot(after)).encode())
        duplicate = {**config, "consent": {**config["consent"], "approved": False}}
        self.assertNotEqual(run("plan", {**card, "closed_inventory": duplicate})[0], 0)
        for field, value in (("project", "other"), ("component", "other"), ("base_sha256", "0" * 64)):
            bad = {**config, "consent": {**config["consent"], field: value}}
            self.assertNotEqual(run("plan", {**card, "closed_inventory": bad})[0], 0)
        stale = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()
        old_config = {**config, "wip": {**config["wip"], "updated_at": stale}}
        self.assertNotEqual(run("wip", {**card, "updated_at": stale, "closed_inventory": old_config})[0], 0)
        self.assertEqual(run("release", {**card, "updated_at": stale, "closed_inventory": old_config})[0], 0)
        (after / "x.py").write_bytes(b"changed without updating manifest\n")
        self.assertNotEqual(run("plan", card)[0], 0)
        (after / "x.py").write_bytes(b"new\r\n")
        manifests[0].write_text('{"project":"p","project":"p","component":"c","files":{}}', encoding="utf-8")
        self.assertNotEqual(run("plan", card)[0], 0)
        manifests[0].write_text(json.dumps({"project": "p", "component": "c", "files":
            {p: inv.digest(data) for p, data in inv.snapshot(before).items()}}), encoding="utf-8")
        (after / "extra.txt").write_text("extra", encoding="utf-8")
        self.assertNotEqual(run("plan", card, False)[0], 0)

    def test_closed_inventory_real_files(self):
        spec = importlib.util.spec_from_file_location(
            "cux_inventory", Path(__file__).resolve().parents[1] / "cux-v3/tools/cux_inventory.py")
        inv = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(inv)
        root = self.tasks
        before, after = root / "before", root / "after"
        before.mkdir()
        after.mkdir()
        (before / "x.py").write_text("a\n", encoding="utf-8")
        (after / "x.py").write_text("b\n", encoding="utf-8")
        manifests = []
        for directory in (before, after):
            manifest = root / (directory.name + ".json")
            manifest.write_text(json.dumps({"project": "p", "component": "c",
                "files": {"x.py": inv.digest((directory / "x.py").read_bytes())}}), encoding="utf-8")
            manifests.append(manifest)
        config = {"project": "p", "component": "c", "no_clean_git_base": True,
            "base_root": str(before), "target_root": str(after),
            "base_manifest": str(manifests[0]), "target_manifest": str(manifests[1]),
            "consent": {"approved": True, "project": "p", "component": "c",
                        "base_sha256": inv.digest(manifests[0].read_bytes())},
            "wip": {"owner": "o", "version": "v", "reference": inv.digest(manifests[1].read_bytes()),
                    "updated_at": self.now.isoformat()}}
        diff = inv.full_diff(inv.snapshot(before), inv.snapshot(after))
        for stage in ("wip", "plan", "pre-install", "release"):
            inv.verify(config, stage, diff)
        with self.assertRaises(ValueError):
            inv.verify(config, "release", diff.replace("+b", "+c"))
        (after / "extra").write_text("unexpected", encoding="utf-8")
        with self.assertRaises(ValueError):
            inv.verify(config, "plan", None)

    def test_inventory_add_delete_empty_and_output_safety(self):
        spec = importlib.util.spec_from_file_location("cux_inventory", Path(guard.__file__).with_name("cux_inventory.py"))
        inv = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(inv)
        before, after = self.tasks / "before", self.tasks / "after"
        before.mkdir()
        after.mkdir()
        for name, data in (("removed", b"old\n"), ("removed-empty", b"")):
            (before / name).write_bytes(data)
        for name, data in (("added", b"new\n"), ("added-empty", b"")):
            (after / name).write_bytes(data)
        diff = inv.full_diff(inv.snapshot(before), inv.snapshot(after))
        for name in ("removed", "removed-empty", "added", "added-empty"):
            self.assertIn(f"diff --git a/{name} b/{name}\n", diff)
        script = str(Path(inv.__file__))
        existing = self.tasks / "existing"
        existing.write_bytes(b"preserve")
        for output in (existing, before / "new", before / "removed"):
            result = subprocess.run([sys.executable, "-I", "-B", script, "diff", str(before), str(after),
                                     "--output", str(output)], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
        self.assertEqual(existing.read_bytes(), b"preserve")
        self.assertEqual((before / "removed").read_bytes(), b"old\n")
        for name in ("x.", "x ", "CON.txt", "dir/Lpt¹.log", "bad?.txt"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                inv.relative(name)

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
        self.assertNotIn("CB-4", self.codes(self.check("plan")))
        self.assertEqual(self.check("plan")["warnings"][0]["code"], "CB-4_DEV_PREP_ONLY")
        self.card["stream"] = "E"
        self.assertTrue(self.check("plan")["ok"])
        self.card["base"] = "origin/develop"
        self.assertIn("BASE", self.codes(self.check("plan")))
        for base in ("origin/release/../develop", "origin/release/foo..bar", "origin/release/x/", "origin/release/.hidden"):
            self.card["base"] = base
            self.assertIn("BASE", self.codes(self.check("plan")))
        self.card["base"] = "origin/release/train-1"
        self.assertNotIn("BASE", self.codes(self.check("plan")))

    def overlay_diff(self, files):
        self.card["changed_files"] = list(files)
        return "".join(
            f"diff --git a/{path} b/{path}\nnew file mode 100644\n--- /dev/null\n+++ b/{path}\n"
            f"@@ -0,0 +1,{len(lines)} @@\n" + "".join("+" + line + "\n" for line in lines)
            for path, lines in files.items()
        )

    def test_g3_layered_release_sources(self):
        unit = "etc/systemd/system/app.service"
        drop = "etc/systemd/system/app.service.d/zz-overlay.conf"
        cases = [
            {unit: ['BindReadOnlyPaths="/srv/app/releases/v1/a:/etc/a" "/srv/app/releases/v2/b:/etc/b"']},
            {unit: ["BindPaths=/srv/app/versions/abc1234/a \\", "  /srv/app/versions/def5678/b"]},
            {unit: ["BindPaths=/srv/app/releases/v1/a"], drop: ["BindReadOnlyPaths=/srv/app/releases/v2/b"]},
            {"overlay/zz-app.conf": ["BindReadOnlyPaths=/srv/app/releases/v1/config:/etc/a",
                                     "BindReadOnlyPaths=/srv/app/releases/v2/config:/etc/b"]},
            {"overlay/zz-files.conf": ["/srv/app/releases/v1/config", "/srv/app/releases/v2/config"]},
            {"overlay/zz-overlay.conf": ["BindReadOnlyPaths=/hotfix/a:/opt/app/a /hotfix/b:/opt/app/b"]},
            {drop: ["BindReadOnlyPaths=/patch/a:/usr/lib/app/a /patch/b:/usr/lib/app/b"]},
            {"etc/systemd/system/app.service.d/90-overlay.conf": ["BindPaths=/patch/a:/custom/runtime/a /patch/b:/custom/runtime/b"]},
            {"etc/systemd/system/app.service.d/90-overlay.conf": ["BindPaths=/hotfix/a:/opt/app/a /hotfix/b:/opt/app/b"]},
            {"etc/systemd/system/app.service.d/zz-patch.conf": ["BindPaths=/hotfix/a:/opt/app/a /hotfix/b:/opt/app/b"]},
            {"etc/systemd/system/app.service.d/10-custom.conf": ["BindPaths=/hotfix/a:/opt/app/a /hotfix/b:/opt/app/b"]},
            {"etc/systemd/system/app.service.d/10-custom.conf": ["BindPaths=/srv/app/releases/v1/a /srv/app/releases/v2/b"]},
        ]
        for files in cases:
            diff = self.overlay_diff(files)
            for stage in ("pre-install", "release"):
                with self.subTest(files=files, stage=stage):
                    self.assertIn("G3", self.codes(self.check(stage, diff)))
            self.assertNotIn("G3", self.codes(self.check("plan", diff)))

    def test_g3_single_release_destinations_and_independent_units(self):
        files = {
            "etc/systemd/system/app.service": [
                "BindReadOnlyPaths=/srv/app/releases/v1/a:/srv/app/releases/v2/a",
                'BindPaths="/srv/app/releases/v1/b:/etc/b"',
                "BindPaths=/etc/ordinary:/etc/target",
            ],
            "etc/systemd/system/other.service": ["BindPaths=/srv/app/releases/v2/c:/etc/c"],
            "etc/systemd/system/app.service.d/zz-single.conf": ["BindPaths=/srv/app/releases/v1/d"],
            "etc/systemd/system/app.service.d/90-single-version.conf": ["BindPaths=/srv/app/releases/v1/a /srv/app/releases/v1/b"],
            "overlay/zz-overlay.conf": ["BindPaths=/srv/v1/app/releases/r1/a:/etc/a /srv/v1/app/releases/r1/b:/etc/b"],
            "docs/example.md": ["BindPaths=/srv/releases/v1/a /srv/releases/v2/b"],
            "etc/systemd/system/mounts.service": ["BindPaths=/etc/a:/etc/b /etc/c:/etc/d"],
        }
        self.assertNotIn("G3", self.codes(self.check(diff=self.overlay_diff(files))))

    def test_g3_neutral_data_dropin(self):
        diff = self.overlay_diff({"etc/systemd/system/app.service.d/10-custom.conf": [
            "BindPaths=/data/a:/custom/runtime/a /data/b:/custom/runtime/b",
        ]})
        for stage in ("pre-install", "release"):
            self.assertNotIn("G3", self.codes(self.check(stage, diff)))
        for name in ("10-data.conf", "zz-data.conf", "90-overlay.conf"):
            path = f"etc/systemd/system/app.service.d/{name}"
            for line in ("BindPaths=/var/lib/app /var/log/app",
                         "BindPaths=/data/a:/var/lib/app /data/b:/var/log/app",
                         "BindPaths=/data/a:/var/lib/app/cache /data/b:/var/log/app/archive",
                         "BindReadOnlyPaths=/opt/app/a:/opt/app/a /opt/app/b:/opt/app/b"):
                diff = self.overlay_diff({path: [line]})
                for stage in ("pre-install", "release"):
                    with self.subTest(name=name, line=line, stage=stage):
                        self.assertNotIn("G3", self.codes(self.check(stage, diff)))

    def test_g3_deploy_generator_bare_directives(self):
        self.card["stream"] = "A"
        for command in ("echo", "printf '%s\\n'"):
            for directive in ("BindPaths", "BindReadOnlyPaths"):
                diff = self.overlay_diff({"deploy/generate.sh": [
                    f"{command} {directive}=/srv/releases/v1/a:/opt/app/a >> app.service",
                    f"{command} {directive}=/srv/releases/v2/b:/opt/app/b >> app.service",
                ]})
                for stage in ("pre-install", "release"):
                    with self.subTest(command=command, directive=directive, stage=stage):
                        self.assertIn("G3", self.codes(self.check(stage, diff)))

    def test_g3_deploy_generator_directives(self):
        self.card["stream"] = "A"
        diff = self.overlay_diff({"deploy/generate.sh": [
            "echo 'BindReadOnlyPaths=/srv/releases/v1/a:/etc/a' >> app.service",
            "echo 'BindPaths=/srv/releases/v2/b:/etc/b' >> app.service",
        ]})
        self.assertIn("G3", self.codes(self.check(diff=diff)))

    def test_g3_deploy_generator_quoted_directives_and_comments(self):
        self.card["stream"] = "A"
        cases = [
            ["echo BindPaths=/srv/releases/v1/a /srv/releases/v2/b >> app.service"],
            ["printf '%s\\n' BindPaths=/srv/releases/v1/a BindReadOnlyPaths=/srv/releases/v2/b"],
            ["printf '%s\\n' 'BindPaths=/srv/releases/v1/a /srv/releases/v2/b'"],
            ["directives = ['BindPaths=/srv/releases/v1/a', 'BindPaths=/srv/releases/v2/b']"],
        ]
        for lines in cases:
            diff = self.overlay_diff({"deploy/generate.sh": lines})
            for stage in ("pre-install", "release"):
                with self.subTest(lines=lines, stage=stage):
                    self.assertIn("G3", self.codes(self.check(stage, diff)))
        diff = self.overlay_diff({"deploy/generate.sh": [
            "# printf '%s\\n' 'BindPaths=/srv/releases/v1/a /srv/releases/v2/b'",
            "echo 'BindPaths=/srv/releases/v1/a' # 'BindPaths=/srv/releases/v2/b'",
            "echo BindPaths=/srv/releases/v1/a # echo BindPaths=/srv/releases/v2/b",
            "printf '%s\\n' BindPaths=/srv/releases/v1/a >> /srv/releases/v2/app.service",
        ]})
        for stage in ("pre-install", "release"):
            self.assertNotIn("G3", self.codes(self.check(stage, diff)))

    def test_g3_ignores_removed_and_context_lines(self):
        self.card["changed_files"] = ["app.service"]
        diff = ("diff --git a/app.service b/app.service\n--- a/app.service\n+++ b/app.service\n"
                "@@ -1,2 +1,2 @@\n BindPaths=/srv/releases/v1/a\n"
                "-BindPaths=/srv/releases/v2/b\n+BindPaths=/srv/releases/v1/b\n")
        self.assertNotIn("G3", self.codes(self.check(diff=diff)))

    def test_g3_emergency_exception_requires_unique_open_stream_a_task(self):
        diff = self.overlay_diff({"app.service": ["BindPaths=/srv/releases/v1/a /srv/releases/v2/b"]})
        task = {"id": "CONSOLIDATE", "module": "app", "stream": "A", "status": "PLANNED",
                "updated_at": self.now.isoformat()}
        path = self.tasks / "consolidate.json"
        path.write_text(json.dumps(task), encoding="utf-8")
        for reason in ("SEV-1", "P0", "approved_urgent_window"):
            self.card["emergency_overlay_exception"] = {
                "reason": reason, "consolidation_task_id": "CONSOLIDATE", "approval_ref": "decision-1"}
            result = self.check(diff=diff)
            self.assertTrue(result["ok"], result)
            self.assertIn("G3", {item["code"] for item in result["warnings"]})
        for exception in ({}, None, {"reason": "other", "consolidation_task_id": "CONSOLIDATE"},
                          {"reason": "P0", "consolidation_task_id": "T1"},
                          {"reason": "P0", "consolidation_task_id": "missing"},
                          {"reason": "approved_urgent_window", "consolidation_task_id": "CONSOLIDATE"}):
            self.card["emergency_overlay_exception"] = exception
            self.assertIn("G3", self.codes(self.check(diff=diff)))
        self.card["emergency_overlay_exception"] = {"reason": "P0", "consolidation_task_id": "CONSOLIDATE"}
        for changes in ({"status": "DONE"}, {"status": "PARKED"}, {"stream": "B"}):
            path.write_text(json.dumps({**task, **changes}), encoding="utf-8")
            self.assertIn("G3", self.codes(self.check(diff=diff)))
        path.write_text(json.dumps({**task, "status": "WIP"}), encoding="utf-8")
        self.assertTrue(self.check(diff=diff)["ok"])
        (self.tasks / "duplicate.json").write_text(json.dumps(task), encoding="utf-8")
        self.assertIn("G3", self.codes(self.check(diff=diff)))

    def test_g3_exception_does_not_allow_hardcoded_sha(self):
        diff = self.overlay_diff({"deploy/app.service": ["BindPaths=/srv/releases/v1/a /srv/releases/v2/b",
                                                       "# " + "a" * 40]})
        (self.tasks / "open.json").write_text(json.dumps({"id": "A1", "module": "app", "stream": "A",
            "status": "PLANNED", "updated_at": self.now.isoformat()}), encoding="utf-8")
        self.card.update(stream="A", emergency_overlay_exception={"reason": "P0", "consolidation_task_id": "A1"})
        result = self.check(diff=diff)
        self.assertTrue(any("hardcoded SHA" in item["message"] for item in result["errors"]))
        self.assertIn("G3", {item["code"] for item in result["warnings"]})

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

    def cli_check(self, card, stage):
        card_path, diff_path = self.tasks / "card.txt", self.tasks / "change.diff"
        card_path.write_text(json.dumps({**card, "updated_at": datetime.now(timezone.utc).isoformat()}), encoding="utf-8")
        diff_path.write_text(self.diff, encoding="utf-8")
        result = subprocess.run([sys.executable, "-I", "-B", str(Path(guard.__file__)),
                                 "--stage", stage, "--tasks-dir", str(self.tasks),
                                 "--card", str(card_path), "--diff", str(diff_path)],
                                cwd=self.tasks, capture_output=True, text=True)
        self.assertEqual(result.stderr, "")
        return result.returncode, json.loads(result.stdout)

    def test_tracking_parity_all_stages_cli(self):
        for stream in ("A", "B", "C", "D", "E"):
            for stage in ("plan", "pre-install", "release"):
                for parity in (True, False, None, "missing"):
                    with self.subTest(stream=stream, stage=stage, parity=parity):
                        card = {**self.card, "stream": stream}
                        if parity == "missing":
                            card.pop("tracking_parity")
                        else:
                            card["tracking_parity"] = parity
                        code, result = self.cli_check(card, stage)
                        prep = stage == "plan" and stream in ("A", "B", "C") and parity is not True
                        blocked = parity is not True and not (stage == "plan" and stream in ("A", "B", "C", "E"))
                        self.assertEqual(code, int(blocked))
                        self.assertEqual(result["ok"], not blocked)
                        self.assertEqual("CB-4" in self.codes(result), blocked)
                        warnings = [w for w in result["warnings"] if w["code"] == "CB-4_DEV_PREP_ONLY"]
                        self.assertEqual(warnings, [{"code": "CB-4_DEV_PREP_ONLY", "message": "DEV preparation only; pre-install and release remain blocked by CB-4 until tracking_parity is true"}] if prep else [])

    def test_parallel_prep_incidents_and_production_gates(self):
        for stream in ("A", "B", "C"):
            for incident in ({"rollback": True}, {"runtime_sha": "b" * 40}):
                with self.subTest(stream=stream, incident=incident):
                    self.card.update(stream=stream, tracking_parity=False, **incident)
                    result = self.check("plan")
                    self.assertTrue(result["ok"], result)
                    self.assertEqual(self.codes(result), set())
                    self.assertEqual([w["code"] for w in result["warnings"]], ["CB-4_DEV_PREP_ONLY"])
                    self.card.update(rollback=False, runtime_sha=self.card["main_sha"])
        self.card.update(tracking_parity=True)
        for stage in ("pre-install", "release"):
            self.card.update(migrations=False, backup_verified=True)
            for stream in ("C", "D"):
                for incident in ({"rollback": True}, {"runtime_sha": "b" * 40}):
                    with self.subTest(stage=stage, stream=stream, incident=incident):
                        self.card.update(stream=stream, **incident)
                        self.assertIn("CB-1", self.codes(self.check(stage)))
                        self.card.update(rollback=False, runtime_sha=self.card["main_sha"])
            for stream in ("A", "B", "C", "D", "E"):
                with self.subTest(stage=stage, stream=stream):
                    self.card.update(stream=stream, migrations=True, backup_verified=False)
                    self.assertIn("CB-3", self.codes(self.check(stage)))
        self.card.update(stream="C", migrations=False, tracking_parity=False)
        task = {"id": "T2", "module": self.card["module"], "status": "WIP",
                "updated_at": (self.now - timedelta(hours=25)).isoformat()}
        (self.tasks / "task.json").write_text(json.dumps(task), encoding="utf-8")
        result = self.check("plan")
        self.assertIn("WIP_TTL", self.codes(result))
        self.assertFalse(result["ok"])
        self.assertIn("CB-4_DEV_PREP_ONLY", {w["code"] for w in result["warnings"]})

    def test_plan_prep_requires_main_cli(self):
        for stream in ("A", "B", "C"):
            with self.subTest(stream=stream):
                card = {**self.card, "stream": stream, "base": "origin/release/train-1", "tracking_parity": False}
                code, result = self.cli_check(card, "plan")
                self.assertEqual(code, 1)
                self.assertIn("CB-4", self.codes(result))
                self.assertFalse(result["warnings"])

    def test_feature_plan_incidents_cli(self):
        cases = (
            ({"rollback": True}, {"CB-1"}),
            ({"runtime_sha": "b" * 40}, {"CB-1"}),
            ({"runtime_sha": "A" * 40}, set()),
            ({"resource_incident": True}, {"CB-2"}),
            ({"resource_incident": None}, {"CB-2"}),
            ({"tracking_parity": False, "rollback": True, "resource_incident": True}, {"CB-1", "CB-2", "CB-4"}),
        )
        for facts, expected in cases:
            with self.subTest(facts=facts):
                code, result = self.cli_check({**self.card, "stream": "D", **facts}, "plan")
                self.assertEqual(self.codes(result), expected)
                self.assertEqual(code, int(bool(expected)))
        card = {**self.card, "stream": "D"}
        for field in ("rollback", "runtime_sha", "main_sha"):
            card.pop(field)
        code, result = self.cli_check(card, "plan")
        self.assertEqual(code, 0)
        self.assertNotIn("CB-1", self.codes(result))
        for stage in ("pre-install", "release"):
            with self.subTest(stage=stage):
                code, result = self.cli_check(card, stage)
                self.assertEqual(code, 1)
                self.assertIn("CB-1", self.codes(result))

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
            result = subprocess.run([sys.executable, "-I", "-B", script, "--stage", "plan", "--tasks-dir", str(self.tasks), "--card", str(card)], cwd=self.tasks, capture_output=True, text=True)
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


# Optional zone stage cases are in test_cux_stream_guard_zones.py.
class TangleTests(unittest.TestCase):
    def test_missing_git_blob_size(self):
        for case, name in (("unchanged_data", "missing.dat"), ("changed_data", "missing.dat"),
                           ("unchanged_script", "missing.py"), ("unchanged_script", "worker.PS1")):
            with self.subTest(case=case, name=name), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                def git(*args):
                    return subprocess.run(["git", "-C", tmp, "-c", "core.hooksPath=" + str(repo / "no-hooks"),
                        "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
                        capture_output=True, text=True, check=True).stdout.strip()
                git("init")
                (repo / name).write_text("base content\n", encoding="utf-8")
                git("add", ".")
                git("commit", "-m", "base")
                base = git("rev-parse", "HEAD")
                oid = git("rev-parse", "HEAD:" + name)
                if case == "changed_data":
                    (repo / name).write_text("changed content\n", encoding="utf-8")
                (repo / "other.py").write_text("pass\n", encoding="utf-8")
                git("add", ".")
                git("commit", "-m", "target")
                target = git("rev-parse", "HEAD")
                (repo / ".git" / "objects" / oid[:2] / oid[2:]).unlink()
                if case == "unchanged_data":
                    self.assertTrue(guard.tangle_report(repo, base, target)["ok"])
                else:
                    with self.assertRaisesRegex(ValueError, "BAD"):
                        guard.tangle_report(repo, base, target)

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
            write("large.py", "# line\n" * 2501)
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
            self.assertEqual(report["growing_files_over_2500"][0]["target_lines"], 2501)
            self.assertEqual(report["delta"]["files_over_2500"], 1)
            self.assertNotIn("growing_files_over_800", report)
            self.assertNotIn("files_over_800", report["delta"])
            self.assertIn(["copy.sh", "other.sh"], report["new_duplicate_groups"])
            self.assertEqual(report["loc"]["net"], report["loc"]["added"] - report["loc"]["removed"])
            self.assertEqual(report["delta"]["cyclic_edges"], 5)

    def test_inventory_tangle_uses_the_same_2500_line_fields(self):
        base = {"large.py": b"# line\n" * 2500}
        target = {"large.py": b"# line\n" * 2501}
        report = guard.inventory_tangle((base, target))
        self.assertEqual(report["growing_files_over_2500"], [
            {"path": "large.py", "base_lines": 2500, "target_lines": 2501}])
        self.assertEqual(report["delta"]["files_over_2500"], 1)
        self.assertNotIn("growing_files_over_800", report)
        self.assertNotIn("files_over_800", report["delta"])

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
