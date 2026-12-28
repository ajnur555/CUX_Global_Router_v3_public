"""Portable install workflow checks using the real manifest and isolated DEV roots."""

import importlib.util
import json
import shlex
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "scripts" / "install-macos.py"
SPEC = importlib.util.spec_from_file_location("cux_install_macos", INSTALLER)
INSTALLER_MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(INSTALLER_MODULE)


class MacInstallWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="CUX install — Проверка ")
        self.addCleanup(self.temporary.cleanup)
        self.code_home = Path(self.temporary.name) / "Codex home с пробелами"
        self.code_home.mkdir()
        self.agents_path = self.code_home / "AGENTS.md"
        self.config_path = self.code_home / "config.toml"
        self.hooks_path = self.code_home / "hooks.json"
        self.projects_path = self.code_home / "projects" / "Мой проект"
        self.projects_path.mkdir(parents=True)
        self.projects_agents = self.projects_path / "AGENTS.md"
        self.projects_agents.write_text("Project-specific DEV rules stay here.\n", encoding="utf-8")
        self.user_profile = self.code_home / "agents" / "user_profile.toml"
        self.user_profile.parent.mkdir()
        self.user_profile.write_text('name = "user_profile"\n', encoding="utf-8")
        self.agents_path.write_text("Personal global instruction.\n", encoding="utf-8")

        self.personal_developer_text = (
            "PERSONAL DEVELOPER TEXT BEFORE\n"
            "CUX_V3_DEVELOPER_BEGIN\nold managed CUX developer text\nCUX_V3_DEVELOPER_END\n"
            "PERSONAL DEVELOPER TEXT AFTER"
        )
        self.config_before = (
            "# Existing Codex preferences\n"
            f"developer_instructions = {json.dumps(self.personal_developer_text, ensure_ascii=False)}\n"
            'model = "gpt-6.3-astra"\n'
            'model_reasoning_effort = "high"\n'
            "project_doc_max_bytes = 32768\n"
            "\n[projects.\"/Users/Пример/Проекты\"]\n"
            'trust_level = "trusted"\n'
        )
        self.config_path.write_text(self.config_before, encoding="utf-8")
        self.hooks_before = {
            "description": "User hook collection",
            "user_setting": {"keep": True},
            "hooks": {
                "SessionStart": [
                    {"matcher": "startup", "hooks": [{"type": "command", "command": "python3 /tmp/user-session.py"}]}
                ],
                "UserPromptSubmit": [
                    {"matcher": "user matcher", "hooks": [{"type": "command", "command": "python3 /tmp/user-prompt.py"}]}
                ],
            },
        }
        self.hooks_path.write_text(json.dumps(self.hooks_before, ensure_ascii=False, indent=4) + "\n", encoding="utf-8")
        self.original_hooks_bytes = self.hooks_path.read_bytes()

    def prepare(self):
        plan = INSTALLER_MODULE.prepare_plan(ROOT, self.code_home, python_executable=sys.executable)
        digest = INSTALLER_MODULE.sha256(INSTALLER_MODULE.plan_bytes(plan))
        return plan, digest

    def test_hook_preserves_user_command_and_rejects_interpreter_drift(self):
        command = INSTALLER_MODULE._hook_command(self.code_home, "/usr/bin/python3")
        target = shlex.split(command)[-1]
        user_handler = {"type": "command", "command": shlex.join(["echo", target])}
        document = {"hooks": {"UserPromptSubmit": [{"hooks": [user_handler]}]}}
        first = INSTALLER_MODULE._patch_hooks(json.dumps(document).encode(), command)
        groups = json.loads(first)["hooks"]["UserPromptSubmit"]
        self.assertEqual(groups[0]["hooks"][0], user_handler)
        updated_command = INSTALLER_MODULE._hook_command(self.code_home, "/opt/bin/python3.11")
        with self.assertRaises(INSTALLER_MODULE.InstallError):
            INSTALLER_MODULE._patch_hooks(first, updated_command)
        self.assertEqual(INSTALLER_MODULE._patch_hooks(first, command), first)

    def test_hook_conflicts_stop_prepare_without_writing(self):
        command = INSTALLER_MODULE._hook_command(self.code_home, sys.executable)
        handler = {"type": "command", "command": command}
        for group in (
            {"matcher": "filtered", "hooks": [handler]},
            {"hooks": [{**handler, "async": True}]},
            {"hooks": [{**handler, "command": shlex.join([sys.executable, shlex.split(command)[-1]])}]},
            {"hooks": [handler, handler]},
        ):
            with self.subTest(group=group):
                original = json.dumps({"hooks": {"UserPromptSubmit": [group]}}).encode()
                self.hooks_path.write_bytes(original)
                with self.assertRaises(INSTALLER_MODULE.InstallError):
                    self.prepare()
                self.assertEqual(self.hooks_path.read_bytes(), original)
                self.assertFalse((self.code_home / "cux-v3").exists())

    def apply(self, action="apply"):
        plan, digest = self.prepare()
        return INSTALLER_MODULE.apply_plan(plan, digest, ROOT, self.code_home, action=action)

    def test_manifest_install_repeat_verify_rollback_and_preservation(self):
        initial_agents = self.agents_path.read_bytes()
        initial_config = self.config_path.read_bytes()
        initial_projects = self.projects_agents.read_bytes()
        initial_profile = self.user_profile.read_bytes()

        first = self.apply()
        self.assertEqual(first["status"], "APPLIED")
        verified_first = INSTALLER_MODULE.verify_transaction(first["transaction"], self.code_home)
        self.assertEqual(verified_first["status"], "VERIFIED")
        self.assertTrue(verified_first["hook_review_required"])

        manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
        expected_profile_paths = sorted(
            entry["path"] for entry in manifest["files"]
            if entry["path"].startswith("agents/cux_v3_") and entry["path"].endswith(".toml")
        )
        profile_sources = sorted((ROOT / "agents").glob("cux_v3_*.toml"))
        installed_profiles = sorted((self.code_home / "agents").glob("cux_v3_*.toml"))
        self.assertGreaterEqual(len(profile_sources), 28)
        self.assertEqual([path.relative_to(ROOT).as_posix() for path in profile_sources], expected_profile_paths)
        self.assertEqual(len(installed_profiles), len(profile_sources))
        self.assertEqual([path.name for path in installed_profiles], [path.name for path in profile_sources])
        self.assertTrue((self.code_home / "cux-v3" / "tools" / "cux_prompt_hook.py").is_file())
        self.assertTrue((self.code_home / "skills" / "antigravity-route" / "SKILL.md").is_file())

        installed_config = tomllib.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(installed_config["model"], "gpt-6.3-astra")
        self.assertEqual(installed_config["model_reasoning_effort"], "high")
        self.assertEqual(installed_config["project_doc_max_bytes"], 32768)
        self.assertEqual(installed_config["projects"]["/Users/Пример/Проекты"]["trust_level"], "trusted")
        merged_developer = installed_config["developer_instructions"]
        self.assertTrue(merged_developer.startswith("PERSONAL DEVELOPER TEXT BEFORE\n"))
        self.assertTrue(merged_developer.endswith("\nPERSONAL DEVELOPER TEXT AFTER"))
        self.assertIn("CUX_V3_DEVELOPER_BEGIN", merged_developer)
        self.assertNotIn("old managed CUX developer text", merged_developer)

        installed_agents = self.agents_path.read_text(encoding="utf-8")
        self.assertTrue(installed_agents.startswith("Personal global instruction.\n"))
        self.assertEqual(installed_agents.count("<!-- BEGIN CUX_GLOBAL_POLICY_V3 -->"), 1)
        hook_document = json.loads(self.hooks_path.read_text(encoding="utf-8"))
        self.assertEqual(hook_document["description"], self.hooks_before["description"])
        self.assertEqual(hook_document["user_setting"], self.hooks_before["user_setting"])
        self.assertEqual(hook_document["hooks"]["SessionStart"], self.hooks_before["hooks"]["SessionStart"])
        prompt_groups = hook_document["hooks"]["UserPromptSubmit"]
        user_groups = [group for group in prompt_groups if any(
            handler.get("command") == "python3 /tmp/user-prompt.py"
            for handler in group.get("hooks", [])
        )]
        cux_handlers = [handler for group in prompt_groups for handler in group.get("hooks", [])
                        if handler.get("statusMessage") == "CUX rotation"]
        self.assertEqual(len(user_groups), 1)
        self.assertEqual(len(cux_handlers), 1)
        self.assertEqual(cux_handlers[0]["timeout"], 30)
        expected_command = shlex.join([
            sys.executable, "-I", "-B",
            str(self.code_home / "cux-v3" / "tools" / "cux_prompt_hook.py"),
        ])
        self.assertEqual(cux_handlers[0]["command"], expected_command)
        pretool = hook_document["hooks"]["PreToolUse"]
        self.assertEqual(len(pretool), 1)
        self.assertEqual(pretool[0]["matcher"], "*")
        self.assertEqual(pretool[0]["hooks"][0], {
            "type": "command", "command": shlex.join([
                sys.executable, "-I", "-B", str(self.code_home / "cux-v3" / "tools" / "cux_zones_pretool_hook.py"),
                "--auto-mode"]),
            "timeout": 30, "async": False, "onFailure": "continue",
        })
        self.assertNotIn("bypass-hook-trust", cux_handlers[0]["command"])
        self.assertEqual(self.projects_agents.read_bytes(), initial_projects)
        self.assertEqual(self.user_profile.read_bytes(), initial_profile)

        canonical_hooks = self.hooks_path.read_bytes()
        legacy = json.loads(canonical_hooks)
        legacy_handler = legacy["hooks"]["PreToolUse"][0]["hooks"][0]
        legacy_handler["command"] = legacy_handler["command"].removesuffix(" --auto-mode") + " --mode enforce"
        legacy_handler["onFailure"] = "block"
        legacy["hooks"]["PreToolUse"].append(json.loads(json.dumps(legacy["hooks"]["PreToolUse"][0])))
        self.hooks_path.write_text(json.dumps(legacy), encoding="utf-8")
        legacy_bytes = self.hooks_path.read_bytes()
        migration = self.apply(action="update")
        self.assertEqual(migration["status"], "UPDATED")
        self.assertTrue(INSTALLER_MODULE.verify_transaction(migration["transaction"], self.code_home)["hook_review_required"])
        migrated = json.loads(self.hooks_path.read_bytes())["hooks"]["PreToolUse"]
        self.assertEqual(len(migrated), 1)
        self.assertTrue(migrated[0]["hooks"][0]["command"].endswith(" --auto-mode"))
        self.assertEqual(migrated[0]["hooks"][0]["onFailure"], "continue")
        INSTALLER_MODULE.rollback_transaction(migration["transaction"], migration["transaction_sha256"], self.code_home)
        self.assertEqual(self.hooks_path.read_bytes(), legacy_bytes)
        self.hooks_path.write_bytes(canonical_hooks)

        # A fresh interpreter loads the installer and continues from the on-disk transaction.
        restart = """
import importlib.util, json, pathlib, sys
root, home, transaction = map(pathlib.Path, sys.argv[1:])
spec = importlib.util.spec_from_file_location('resumed_installer', root / 'scripts/install-macos.py')
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)
installer.verify_transaction(transaction, home)
plan = installer.prepare_plan(root, home, python_executable=sys.executable)
digest = installer.sha256(installer.plan_bytes(plan))
print(json.dumps(installer.apply_plan(plan, digest, root, home, action='update')))
"""
        resumed = subprocess.run(
            [sys.executable, "-I", "-B", "-c", restart, str(ROOT), str(self.code_home), first["transaction"]],
            check=True, text=True, capture_output=True,
        )
        resumed_transaction = json.loads(resumed.stdout)
        self.assertEqual(resumed_transaction["status"], "UPDATED")
        self.assertEqual(resumed_transaction["changed_files"], 0)
        INSTALLER_MODULE.verify_transaction(resumed_transaction["transaction"], self.code_home)
        INSTALLER_MODULE.rollback_transaction(
            resumed_transaction["transaction"], resumed_transaction["transaction_sha256"], self.code_home
        )

        source_registry = json.loads((ROOT / "cux-v3" / "registry.json").read_text(encoding="utf-8"))
        installed_registry = json.loads((self.code_home / "cux-v3" / "registry.json").read_text(encoding="utf-8"))
        machine_id = INSTALLER_MODULE._machine_id(self.code_home)
        for route_name, source_route in source_registry["external_routes"].items():
            if source_route.get("enabled") is True and source_route.get("verified_machine_id") != machine_id:
                installed_route = installed_registry["external_routes"][route_name]
                self.assertFalse(installed_route["enabled"])
                self.assertEqual(installed_route["status"], "verified_other_machine_pending_local_recheck")

        second = self.apply(action="update")
        self.assertEqual(second["status"], "UPDATED")
        self.assertEqual(second["changed_files"], 0)
        self.assertEqual(len([
            handler for group in json.loads(self.hooks_path.read_text(encoding="utf-8"))["hooks"]["UserPromptSubmit"]
            for handler in group.get("hooks", []) if handler.get("statusMessage") == "CUX rotation"
        ]), 1)
        INSTALLER_MODULE.verify_transaction(second["transaction"], self.code_home)
        INSTALLER_MODULE.rollback_transaction(
            second["transaction"], second["transaction_sha256"], self.code_home
        )
        INSTALLER_MODULE.verify_transaction(first["transaction"], self.code_home)
        rolled_back = INSTALLER_MODULE.rollback_transaction(
            first["transaction"], first["transaction_sha256"], self.code_home
        )
        self.assertEqual(rolled_back["status"], "ROLLED_BACK")
        self.assertEqual(self.agents_path.read_bytes(), initial_agents)
        self.assertEqual(self.config_path.read_bytes(), initial_config)
        self.assertEqual(self.hooks_path.read_bytes(), self.original_hooks_bytes)
        self.assertEqual(self.projects_agents.read_bytes(), initial_projects)
        self.assertEqual(self.user_profile.read_bytes(), initial_profile)
        self.assertFalse(installed_profiles[0].exists())
        with self.assertRaises(INSTALLER_MODULE.InstallError):
            INSTALLER_MODULE.verify_transaction(first["transaction"], self.code_home)

    def test_apply_refuses_target_changed_after_prepare(self):
        plan, digest = self.prepare()
        self.config_path.write_text(self.config_before + "# changed after prepare\n", encoding="utf-8")
        with self.assertRaisesRegex(INSTALLER_MODULE.InstallError, "entries no longer match"):
            INSTALLER_MODULE.apply_plan(plan, digest, ROOT, self.code_home)
        self.assertFalse((self.code_home / "cux-v3").exists())
        self.assertEqual(list((self.code_home / "agents").glob("cux_v3_*.toml")), [])

    def test_new_global_instructions_preserve_existing_model_and_effort(self):
        clean_config = (
            'model = "gpt-6.3-astra"\n'
            'model_reasoning_effort = "high"\n'
            "\n[features]\n"
            "hooks = true\n"
        )
        self.config_path.write_text(clean_config, encoding="utf-8")
        result = self.apply()
        installed = tomllib.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(installed["model"], "gpt-6.3-astra")
        self.assertEqual(installed["model_reasoning_effort"], "high")
        self.assertEqual(installed["features"]["hooks"], True)
        self.assertIn("CUX_V3_DEVELOPER_BEGIN", installed["developer_instructions"])
        self.assertEqual(INSTALLER_MODULE.verify_transaction(result["transaction"], self.code_home)["status"], "VERIFIED")

    def test_rollback_refuses_changed_installed_state_before_writing(self):
        result = self.apply()
        existing_profile = self.code_home / "agents" / "cux_v3_astra_xhigh_coordinator.toml"
        installed_profile = existing_profile.read_bytes()
        changed_hooks = self.hooks_path.read_text(encoding="utf-8") + "\n"
        self.hooks_path.write_text(changed_hooks, encoding="utf-8")
        with self.assertRaisesRegex(INSTALLER_MODULE.InstallError, "Target changed after install"):
            INSTALLER_MODULE.rollback_transaction(
                result["transaction"], result["transaction_sha256"], self.code_home
            )
        self.assertEqual(existing_profile.read_bytes(), installed_profile)
        self.assertTrue((self.code_home / "cux-v3" / "registry.json").is_file())

    def test_tampered_plan_sha_and_plan_settings_are_rejected(self):
        plan, digest = self.prepare()
        with self.assertRaisesRegex(INSTALLER_MODULE.InstallError, "Approved plan SHA-256 mismatch"):
            INSTALLER_MODULE.apply_plan(plan, "0" * 64, ROOT, self.code_home)
        plan["hook_status_message"] = "Other hook"
        tampered_digest = INSTALLER_MODULE.sha256(INSTALLER_MODULE.plan_bytes(plan))
        with self.assertRaisesRegex(INSTALLER_MODULE.InstallError, "hook settings are invalid"):
            INSTALLER_MODULE.apply_plan(plan, tampered_digest, ROOT, self.code_home)
        self.assertFalse((self.code_home / "cux-v3").exists())

    def test_prepare_refuses_global_agents_override(self):
        (self.code_home / "AGENTS.override.md").write_text("Existing global override.\n", encoding="utf-8")
        with self.assertRaisesRegex(INSTALLER_MODULE.InstallError, "AGENTS.override.md blocks"):
            self.prepare()
        self.assertFalse((self.code_home / "cux-v3").exists())

    def test_prepare_refuses_reversed_agents_markers_without_writing(self):
        for version in ("2", "3"):
            with self.subTest(version=version):
                original = (
                    f"Personal instructions before.\n<!-- END CUX_GLOBAL_POLICY_V{version} -->\n"
                    f"Old managed text.\n<!-- BEGIN CUX_GLOBAL_POLICY_V{version} -->\n"
                    "Personal instructions after.\n"
                ).encode("utf-8")
                self.agents_path.write_bytes(original)
                with self.assertRaisesRegex(INSTALLER_MODULE.InstallError, f"CUX v{version} markers"):
                    self.prepare()
                self.assertEqual(self.agents_path.read_bytes(), original)
                self.assertFalse((self.code_home / "cux-v3").exists())


if __name__ == "__main__":
    unittest.main()
