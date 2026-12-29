"""Exercise the PowerShell installer in an isolated CODEX_HOME."""

import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import test_cux_artifacts_project as project_tests
import cux_artifacts_install as install


ROOT = Path(__file__).resolve().parents[1]


class PowerShellInstallTests(unittest.TestCase):
    def test_prepare_install_restart_update_verify_and_rollback(self):
        with project_tests.ProjectArtifactTests().bound_context() as (ctx, _, _):
            base = ctx.project_root.parent
            home = Path(os.environ["CODEX_HOME"])
            machine = base / "machine"
            machine.mkdir()
            kit = base / "portable"
            shutil.copytree(ROOT, kit, ignore=shutil.ignore_patterns(".git", ".cux", "__pycache__", "public-overrides"))
            # Only the OS account setting is isolated. Resolve the actual host,
            # project and ownership in every new installer process.
            setting = kit / "cux-v3/tools/cux_artifacts_machine.py"
            with setting.open("a", encoding="utf-8") as file:
                file.write(f"\ndef _setting():\n    return {str(machine)!r}\n")
            subprocess.run(["pwsh", "-NoProfile", "-File", str(kit / "scripts/build-manifest.ps1"), "-Apply"],
                           capture_output=True, check=True, timeout=120)
            config = home / "config.toml"
            fixture = (ROOT / "tests/fixtures/config.toml").read_bytes()
            config.write_bytes(fixture)
            foreign = home / "agents" / "existing.toml"
            foreign.parent.mkdir()
            foreign.write_bytes(b"untouched")
            if os.name != "nt":
                config.chmod(0o640)
            mode = stat.S_IMODE(config.stat().st_mode)
            before = {"hooks": {
                "PostToolUse": [{"hooks": [{"type": "command", "command": "foreign post"}]}],
                "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "foreign pre"}]}],
            }}
            hooks_path = home / "hooks.json"
            hooks_path.write_text(json.dumps(before), encoding="utf-8")
            original = hooks_path.read_bytes()
            env = dict(os.environ, CODEX_HOME=str(home))

            def invoke(script, *arguments):
                result = subprocess.run(
                    ["pwsh", "-NoProfile", "-File", str(kit / "scripts" / script), *map(str, arguments)],
                    env=env, text=True, capture_output=True, timeout=180,
                )
                if result.returncode:
                    error = subprocess.CalledProcessError(result.returncode, result.args, result.stdout, result.stderr)
                    error.add_note(result.stderr[-1400:])
                    raise error
                return json.loads(result.stdout)

            plan = base / "first-plan.json"
            with self.assertRaises(subprocess.CalledProcessError):
                invoke("prepare-install.ps1", "-Output", plan)
            self.assertFalse(plan.exists())
            self.assertEqual(config.read_bytes(), fixture)
            self.assertFalse(list(machine.iterdir()))
            original_config = b"\xef\xbb\xbf" + b"".join(
                line for line in fixture.splitlines(keepends=True) if not line.startswith(b"developer_instructions"))
            config.write_bytes(original_config)
            prepared = invoke("prepare-install.ps1", "-Output", plan)
            if os.name != "nt" and os.geteuid() != 0:
                # The last skill's parent is readable but not writable. The
                # installer must leave enough evidence to undo earlier files.
                denied = home / "skills" / "gemini-routing"
                denied.mkdir(parents=True, mode=0o500)
                try:
                    with self.assertRaises(subprocess.CalledProcessError):
                        invoke("install.ps1", "-Plan", plan, "-ApprovedPlanSha256", prepared["plan_sha256"])
                finally:
                    denied.chmod(0o700)
                partial, = (machine / ctx.host_id / "backups/windows").iterdir()
                self.assertTrue((home / "cux-v3/registry.json").exists())
                invoke("rollback.ps1", "-BackupPath", partial, "-Apply")
                self.assertFalse((home / "cux-v3/registry.json").exists())
                self.assertEqual(config.read_bytes(), original_config)
            installed = invoke("install.ps1", "-Plan", plan, "-ApprovedPlanSha256", prepared["plan_sha256"])
            backup = Path(installed["backup"])
            self.assertEqual(backup.parent, machine / ctx.host_id / "backups/windows")
            self.assertEqual(list(backup.parent.iterdir()), [backup])
            self.assertEqual({f.relative_to(backup).as_posix() for f in backup.rglob("*") if f.is_file()},
                             {"hooks.json"})
            journal = Path(installed["journal"])
            self.assertTrue(journal.is_relative_to(ctx.project_root / ".cux"))
            self.assertNotIn(b"foreign post", (backup / "hooks.json").read_bytes())
            self.assertNotIn(b"preserve-me", journal.read_bytes())
            self.assertEqual(foreign.read_bytes(), b"untouched")
            self.assertFalse((home / "cux-v3-backups").exists())
            self.assertEqual(stat.S_IMODE(config.stat().st_mode), mode)
            self.assertTrue(config.read_bytes().startswith(b"\xef\xbb\xbfdeveloper_instructions"))
            self.assertTrue(config.read_bytes().endswith(original_config[3:]))
            hooks = json.loads(hooks_path.read_text(encoding="utf-8"))["hooks"]
            self.assertEqual(hooks["PostToolUse"], before["hooks"]["PostToolUse"])
            self.assertEqual(hooks["PreToolUse"][0], before["hooks"]["PreToolUse"][0])
            self.assertEqual(hooks["PreToolUse"][1]["matcher"], "*")
            handler = hooks["PreToolUse"][1]["hooks"][0]
            self.assertTrue(handler["command"].endswith(" --auto-mode"))
            self.assertEqual((handler["async"], handler["onFailure"]), (False, "continue"))
            verified = invoke("verify.ps1")
            self.assertEqual(verified["status"], "PASS")
            self.assertTrue(verified["hook_review_required"])
            installed_hooks = hooks_path.read_bytes()
            installed_config = config.read_bytes()
            config.write_bytes(installed_config + b"# later\n")
            with self.assertRaises(subprocess.CalledProcessError):
                invoke("rollback.ps1", "-BackupPath", backup, "-Apply")
            self.assertEqual(hooks_path.read_bytes(), installed_hooks)
            config.write_bytes(installed_config)
            stored = backup / "hooks.json"
            stored_bytes = stored.read_bytes()
            stored.write_bytes(stored_bytes + b" ")
            with self.assertRaises(subprocess.CalledProcessError):
                invoke("rollback.ps1", "-BackupPath", backup, "-Apply")
            self.assertEqual(config.read_bytes(), installed_config)
            stored.write_bytes(stored_bytes)
            for _ in range(2):
                invoke("rollback.ps1", "-BackupPath", backup, "-Apply")
                self.assertEqual(config.read_bytes(), original_config)
                self.assertEqual(hooks_path.read_bytes(), original)
                self.assertEqual(stat.S_IMODE(config.stat().st_mode), mode)
            installed = invoke("install.ps1", "-Plan", plan, "-ApprovedPlanSha256", prepared["plan_sha256"])
            self.assertFalse(backup.exists())
            config_stat = config.stat()
            drift = json.loads(installed_hooks)
            drift["hooks"]["PreToolUse"][1]["hooks"][0]["onFailure"] = "block"
            hooks_path.write_text(json.dumps(drift), encoding="utf-8")
            drift_bytes = hooks_path.read_bytes()
            with self.assertRaises(subprocess.CalledProcessError):
                invoke("verify.ps1")
            with self.assertRaises(subprocess.CalledProcessError):
                invoke("prepare-install.ps1", "-Output", base / "drift-plan.json")
            self.assertEqual(hooks_path.read_bytes(), drift_bytes)
            legacy = json.loads(installed_hooks)
            legacy_handler = legacy["hooks"]["PreToolUse"][1]["hooks"][0]
            legacy_handler["command"] = legacy_handler["command"].removesuffix(" --auto-mode") + " --mode enforce"
            legacy_handler["onFailure"] = "block"
            legacy["hooks"]["PreToolUse"].append(json.loads(json.dumps(legacy["hooks"]["PreToolUse"][1])))
            hooks_path.write_text(json.dumps(legacy), encoding="utf-8")
            legacy_bytes = hooks_path.read_bytes()
            second_plan = base / "second-plan.json"
            second_prepared = invoke("prepare-install.ps1", "-Output", second_plan)
            second = invoke("install.ps1", "-Plan", second_plan, "-ApprovedPlanSha256", second_prepared["plan_sha256"])
            self.assertEqual(invoke("verify.ps1")["status"], "PASS")
            self.assertEqual(len(json.loads(hooks_path.read_text(encoding="utf-8"))["hooks"]["PreToolUse"]), 2)
            self.assertEqual(invoke("rollback.ps1", "-BackupPath", second["backup"], "-Apply")["status"], "ROLLED_BACK")
            self.assertEqual(hooks_path.read_bytes(), legacy_bytes)
            self.assertFalse(Path(installed["backup"]).exists())
            with self.assertRaises(subprocess.CalledProcessError):
                invoke("rollback.ps1", "-BackupPath", installed["backup"], "-Apply")
            self.assertEqual(config.stat().st_ino, config_stat.st_ino)
            self.assertEqual(config.stat().st_mtime_ns, config_stat.st_mtime_ns)
            self.assertFalse(list(home.rglob(".cux-*.tmp")))
            self.assertFalse(list(machine.rglob("*.tmp")))

    def test_atomic_replacement_reads_back_failure_and_cleans_neighbor(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary).resolve() / "config.toml"
            path.write_bytes(b"before")
            expected = install.state(path)
            with patch.object(install.os, "replace", side_effect=PermissionError), \
                    patch.object(install, "state", wraps=install.state) as readback:
                with self.assertRaises(PermissionError):
                    install.replace(path, expected, b"after", expected[1])
                self.assertEqual(readback.call_args.args, (path,))
            self.assertEqual(path.read_bytes(), b"before")
            self.assertEqual(list(path.parent.iterdir()), [path])
