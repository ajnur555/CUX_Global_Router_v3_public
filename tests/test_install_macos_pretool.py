"""PreToolUse registration against the real installer implementation."""

import importlib.util
import json
import shlex
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("installer_pretool", ROOT / "scripts/install-macos.py")
INSTALLER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(INSTALLER)


class PreToolInstallTests(unittest.TestCase):
    def test_registration_update_and_drift(self):
        with tempfile.TemporaryDirectory() as temp:
            kit = Path(temp)
            command = INSTALLER._hook_command(kit / "home with spaces", "/usr/bin/python3")
            prompt = [{"hooks": [{"type": "command", "command": "foreign prompt"}]}]
            foreign = {"type": "command", "command": "foreign pre"}
            post = [{"hooks": [{"type": "command", "command": "foreign post"}]}]
            initial = {"hooks": {"UserPromptSubmit": prompt, "PreToolUse": [
                {"matcher": "Bash", "hooks": [foreign]}], "PostToolUse": post}}
            result = INSTALLER._patch_hooks(json.dumps(initial).encode(), command, kit)
            hooks = json.loads(result)["hooks"]
            self.assertEqual(hooks["UserPromptSubmit"][0], prompt[0])
            self.assertEqual(hooks["PostToolUse"], post)
            self.assertEqual(hooks["PreToolUse"][0], initial["hooks"]["PreToolUse"][0])
            group = hooks["PreToolUse"][1]
            handler = group["hooks"][0]
            tokens = shlex.split(command)
            target = str(Path(tokens[-1]).with_name("cux_zones_pretool_hook.py"))
            self.assertEqual(group["matcher"], "*")
            self.assertEqual(shlex.split(handler["command"]), [tokens[0], "-I", "-B", target, "--auto-mode"])
            self.assertEqual((handler["timeout"], handler["async"], handler["onFailure"]), (30, False, "continue"))
            self.assertEqual(INSTALLER._patch_hooks(result, command, kit), result)
            for mode, failure in (("enforce", "block"), ("warn", "continue")):
                legacy = json.loads(result)
                old = legacy["hooks"]["PreToolUse"][1]["hooks"][0]
                old["command"] = shlex.join([tokens[0], "-I", "-B", target, "--mode", mode])
                old["onFailure"] = failure
                legacy["hooks"]["PreToolUse"][1]["hooks"].append(foreign)
                legacy["hooks"]["PreToolUse"].append({"matcher": "*", "hooks": [dict(old)]})
                updated = json.loads(INSTALLER._patch_hooks(json.dumps(legacy).encode(), command, kit))["hooks"]
                self.assertEqual(updated["PreToolUse"][-1], group)
                self.assertEqual(updated["PreToolUse"][1]["hooks"], [foreign])
                self.assertEqual(updated["PostToolUse"], post)
            for key, value in (("async", 0), ("timeout", 30.0),
                               ("command", handler["command"] + " --extra"), ("onFailure", "block")):
                changed = json.loads(result)
                changed["hooks"]["PreToolUse"][1]["hooks"][0][key] = value
                with self.assertRaises(INSTALLER.InstallError):
                    INSTALLER._patch_hooks(json.dumps(changed).encode(), command, kit)
