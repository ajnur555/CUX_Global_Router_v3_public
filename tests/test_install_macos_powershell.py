"""Exercise the PowerShell installer in an isolated CODEX_HOME."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class PowerShellInstallTests(unittest.TestCase):
    def test_prepare_install_restart_update_verify_and_rollback(self):
        with tempfile.TemporaryDirectory(prefix="cux-ps-install-") as temporary:
            base = Path(temporary)
            home = base / "codex home"
            home.mkdir()
            (home / "config.toml").write_bytes((ROOT / "tests/fixtures/config.toml").read_bytes())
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
                    ["pwsh", "-NoProfile", "-File", str(ROOT / "scripts" / script), *map(str, arguments)],
                    env=env, text=True, capture_output=True, check=True,
                )
                return json.loads(result.stdout)

            plan = base / "first-plan.json"
            prepared = invoke("prepare-install.ps1", "-Output", plan)
            installed = invoke("install.ps1", "-Plan", plan, "-ApprovedPlanSha256", prepared["plan_sha256"])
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
            hooks_path.write_bytes(installed_hooks)
            self.assertEqual(invoke("rollback.ps1", "-BackupPath", installed["backup"], "-Apply")["status"], "ROLLED_BACK")
            self.assertEqual(hooks_path.read_bytes(), original)
