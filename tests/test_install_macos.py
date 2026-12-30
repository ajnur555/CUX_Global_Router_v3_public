"""Portable install workflow checks using the real manifest and isolated DEV roots."""

import importlib.util
import json
import os
import stat
import runpy
import shlex
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "scripts" / "install-macos.py"
SPEC = importlib.util.spec_from_file_location("cux_install_macos", INSTALLER)
INSTALLER_MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(INSTALLER_MODULE)


class MacInstallWorkflowTests(unittest.TestCase):
    def test_config_unchanged_block_keeps_original_quoting_and_line_endings(self):
        candidate = "CUX_V3_DEVELOPER_BEGIN same CUX_V3_DEVELOPER_END"
        current = "developer_instructions = '" + candidate + "' # keep\r\nmodel = \"x\"\r\n"
        self.assertEqual(INSTALLER_MODULE._patch_config(current, candidate), current)
        with self.assertRaisesRegex(INSTALLER_MODULE.InstallError, "cannot be reversibly replaced"):
            INSTALLER_MODULE._patch_config(current, candidate.replace("same", "changed"))

    def test_config_insertion_restores_exact_personal_bytes(self):
        module = runpy.run_path(str(ROOT / "scripts" / "install-macos-config.py"))
        candidate = "CUX_V3_DEVELOPER_BEGIN\nновое\nCUX_V3_DEVELOPER_END"
        before = '# личные настройки\r\nmodel = "x"\r\n'.encode("utf-8")
        after = INSTALLER_MODULE._patch_config(before.decode("utf-8"), candidate).encode("utf-8")
        change = module["insertion"](before, after, INSTALLER_MODULE.InstallError)
        self.assertEqual(module["restore"](after, change, INSTALLER_MODULE.sha256(before),
                                           INSTALLER_MODULE.sha256, INSTALLER_MODULE.InstallError), before)
        with self.assertRaises(INSTALLER_MODULE.InstallError):
            module["restore"](after + b"changed", change, INSTALLER_MODULE.sha256(before),
                              INSTALLER_MODULE.sha256, INSTALLER_MODULE.InstallError)

    def test_inventory_does_not_enter_cux_and_manifest_rejects_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "asset.txt").write_bytes(b"asset")
            (root / ".cux").symlink_to(root / "missing", target_is_directory=True)
            (root / "nested").mkdir()
            (root / "nested" / ".cux").mkdir()
            (root / "nested" / ".cux" / "private.txt").write_bytes(b"private")
            (root / "other" / ".CUX").mkdir(parents=True)
            (root / "other" / ".CUX" / "private.txt").write_bytes(b"private")
            self.assertEqual(INSTALLER_MODULE._portable_inventory(root), {"asset.txt"})
            manifest = {"schema_version": 1, "files": [
                {"path": ".cux/private.txt", "sha256": "0" * 64, "size": 0},
            ]}
            (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(INSTALLER_MODULE.InstallError, "Unsafe portable path"):
                INSTALLER_MODULE._load_and_verify_manifest(root)
            manifest["files"][0]["path"] = "other/.CUX/private.txt"
            (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(INSTALLER_MODULE.InstallError, "Unsafe portable path"):
                INSTALLER_MODULE._load_and_verify_manifest(root)

    def setUp(self):
        self.previous_kit = os.environ.get("CUX_MACOS_PREVIOUS_KIT")
        self.temporary = tempfile.TemporaryDirectory(prefix="CUX install — Проверка ")
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name).resolve()
        project_environment = runpy.run_path(str(Path(__file__).with_name("test_cux_artifacts_environment.py")))["project_environment"]
        env, _ = project_environment(root)
        self.enterContext(patch.dict(os.environ, env, clear=True))
        self.machine = root / "machine"
        self.machine.mkdir(mode=0o700)
        self.enterContext(patch.object(INSTALLER_MODULE._transaction["machine"], "_setting", return_value=str(self.machine)))
        self.code_home = root / "Codex home с пробелами"
        self.code_home.mkdir(mode=0o700)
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
            + INSTALLER_MODULE._developer_payload(ROOT) + "\n"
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
        self.user_hooks = (json.dumps(self.hooks_before, ensure_ascii=False, indent=4) + "\n").encode()
        self.command = INSTALLER_MODULE._hook_command(self.code_home, sys.executable)
        self.original_hooks_bytes = self.user_hooks
        self.hooks_path.write_bytes(self.original_hooks_bytes)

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

    def authentic_previous_assets(self):
        if not self.previous_kit:
            self.skipTest("Set CUX_MACOS_PREVIOUS_KIT to the v3.5.34 kit root.")
        previous_root = Path(self.previous_kit)
        manifest = json.loads((previous_root / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest.get("schema_version"), 1)
        files = manifest.get("files")
        self.assertIsInstance(files, list)
        indexed = {entry.get("path"): entry for entry in files if isinstance(entry, dict)}
        previous = {}
        shared = INSTALLER_MODULE._transaction["shared"]
        for skill in ("antigravity-route", "gemini-routing"):
            source = f"portable-skills/{skill}/SKILL.md"
            self.assertIn(source, indexed)
            raw = (previous_root / source).read_bytes()
            record = indexed[source]
            self.assertEqual(len(raw), record.get("size"))
            digest = INSTALLER_MODULE.sha256(raw)
            self.assertEqual(digest, record.get("sha256"))
            target = f"skills/{skill}/SKILL.md"
            self.assertIn(digest, shared.PREVIOUS.get(target, ()))
            previous[target] = raw
        return previous

    def write_previous_assets(self, previous):
        for target, raw in previous.items():
            path = self.code_home / target
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            path.chmod(0o644)

    def test_plan_rejects_changed_asset_source_and_target_mapping(self):
        changes = (
            ("source", "portable-skills/gemini-routing/SKILL.md"),
            ("target", "skills/unlisted/SKILL.md"),
        )
        for field, value in changes:
            with self.subTest(field=field):
                plan, _ = self.prepare()
                entry = next(item for item in plan["entries"]
                             if item["target"] == "skills/antigravity-route/SKILL.md")
                entry[field] = value
                digest = INSTALLER_MODULE.sha256(INSTALLER_MODULE.plan_bytes(plan))
                with self.assertRaisesRegex(
                    INSTALLER_MODULE.InstallError,
                    "Install plan entries no longer match current source and target state",
                ):
                    INSTALLER_MODULE.apply_plan(plan, digest, ROOT, self.code_home)
                self.assertFalse((self.code_home / "skills").exists())
                self.assertEqual(list(self.machine.iterdir()), [])

    def test_authentic_v3_5_34_assets_update_and_rollback(self):
        previous = self.authentic_previous_assets()
        self.write_previous_assets(previous)
        plan, digest = self.prepare()
        entries = {entry["target"]: entry for entry in plan["entries"]}
        for target, raw in previous.items():
            self.assertEqual(entries[target]["before_sha256"], INSTALLER_MODULE.sha256(raw))
            self.assertEqual(entries[target]["source"], "portable-" + target)
            self.assertNotEqual(raw, (ROOT / ("portable-" + target)).read_bytes())
            self.assertEqual(stat.S_IMODE((self.code_home / target).stat().st_mode), 0o644)

        updated = INSTALLER_MODULE.apply_plan(
            plan, digest, ROOT, self.code_home, action="update"
        )
        self.assertEqual(updated["status"], "UPDATED")
        for target in previous:
            self.assertEqual(stat.S_IMODE((self.code_home / target).stat().st_mode), 0o644)
        self.assertEqual(
            INSTALLER_MODULE.verify_transaction(updated["transaction"], self.code_home)["status"],
            "VERIFIED",
        )
        for target in previous:
            source = ROOT / ("portable-" + target)
            self.assertEqual((self.code_home / target).read_bytes(), source.read_bytes())

        rolled_back = INSTALLER_MODULE.rollback_transaction(
            updated["transaction"], updated["transaction_sha256"], self.code_home
        )
        self.assertEqual(rolled_back["status"], "ROLLED_BACK")
        for target, raw in previous.items():
            path = self.code_home / target
            self.assertEqual(path.read_bytes(), raw)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)

    def test_authentic_v3_5_34_assets_reject_changes_and_crossed_targets(self):
        previous = self.authentic_previous_assets()
        for target, raw in previous.items():
            self.write_previous_assets(previous)
            changed = raw + b"\nunknown bytes\n"
            (self.code_home / target).write_bytes(changed)
            with self.assertRaisesRegex(
                INSTALLER_MODULE.InstallError, "Unconfirmed prior CUX asset"
            ):
                self.prepare()
            for checked_target, expected in previous.items():
                path = self.code_home / checked_target
                self.assertEqual(path.read_bytes(), changed if checked_target == target else expected)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
            self.assertEqual(list(self.machine.iterdir()), [])

        for target in previous:
            crossed = dict(previous)
            crossed[target] = next(
                other_raw for other_target, other_raw in previous.items() if other_target != target
            )
            self.write_previous_assets(crossed)
            with self.assertRaisesRegex(
                INSTALLER_MODULE.InstallError, "Unconfirmed prior CUX asset"
            ):
                self.prepare()
            for checked_target, raw in crossed.items():
                path = self.code_home / checked_target
                self.assertEqual(path.read_bytes(), raw)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
            self.assertEqual(list(self.machine.iterdir()), [])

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

        self.assertEqual(self.config_path.read_bytes(), initial_config)
        self.assertNotEqual(self.hooks_path.read_bytes(), self.original_hooks_bytes)
        self.assertFalse((self.code_home / "cux-v3-backups").exists())
        self.assertTrue(Path(first["transaction"]).is_relative_to(self.machine))
        self.assertEqual(len(list(Path(first["backup"]).glob("snapshot-*"))), 1)
        journal = Path(first["transaction"]).read_bytes()
        for saved in Path(first["backup"]).iterdir():
            self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o600)
            for personal in (b"PERSONAL DEVELOPER TEXT", b"Personal global instruction", b"user-session.py",
                             b"user_setting", b"user-prompt.py", b"User hook collection"):
                self.assertNotIn(personal, saved.read_bytes())

        # A fresh interpreter loads the installer and continues from the on-disk transaction.
        restart = """
import importlib.util, json, pathlib, sys
from unittest.mock import patch
root, home, transaction, machine = map(pathlib.Path, sys.argv[1:])
spec = importlib.util.spec_from_file_location('resumed_installer', root / 'scripts/install-macos.py')
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)
with patch.object(installer._transaction['machine'], '_setting', return_value=str(machine)):
    installer.verify_transaction(transaction, home)
    plan = installer.prepare_plan(root, home, python_executable=sys.executable)
    digest = installer.sha256(installer.plan_bytes(plan))
    print(json.dumps(installer.apply_plan(plan, digest, root, home, action='update')))
"""
        resumed = subprocess.run(
            [sys.executable, "-I", "-B", "-c", restart, str(ROOT), str(self.code_home), first["transaction"], str(self.machine)],
            check=True, text=True, capture_output=True, timeout=60,
        )
        resumed_transaction = json.loads(resumed.stdout)
        self.assertEqual(resumed_transaction["status"], "UPDATED")
        self.assertEqual(resumed_transaction["changed_files"], 0)
        INSTALLER_MODULE.verify_transaction(resumed_transaction["transaction"], self.code_home)
        self.assertEqual(resumed_transaction["transaction_sha256"], first["transaction_sha256"])
        self.assertEqual(Path(first["transaction"]).read_bytes(), journal)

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
        self.assertEqual(second["transaction_sha256"], first["transaction_sha256"])
        INSTALLER_MODULE.verify_transaction(first["transaction"], self.code_home)
        rolled_back = INSTALLER_MODULE.rollback_transaction(
            first["transaction"], first["transaction_sha256"], self.code_home
        )
        self.assertEqual(rolled_back["status"], "ROLLED_BACK")
        repeated = INSTALLER_MODULE.rollback_transaction(
            second["transaction"], second["transaction_sha256"], self.code_home
        )
        self.assertEqual(repeated["restored_files"], 0)
        self.assertEqual(self.agents_path.read_bytes(), initial_agents)
        self.assertEqual(self.config_path.read_bytes(), initial_config)
        self.assertEqual(self.hooks_path.read_bytes(), self.original_hooks_bytes)
        self.assertEqual(self.projects_agents.read_bytes(), initial_projects)
        self.assertEqual(self.user_profile.read_bytes(), initial_profile)
        self.assertFalse(installed_profiles[0].exists())
        with self.assertRaises(INSTALLER_MODULE.InstallError):
            INSTALLER_MODULE.verify_transaction(first["transaction"], self.code_home)

    def test_managed_legacy_pretool_migration_replaces_only_previous_backup(self):
        self.hooks_path.write_bytes(b"{}\n")
        first = self.apply()
        self.assertTrue((Path(first["backup"]) / ("snapshot-" + INSTALLER_MODULE.sha256(b"{}\n"))).is_file())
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
        snapshots = list(Path(migration["backup"]).glob("snapshot-*"))
        self.assertEqual(len(snapshots), 1)
        self.assertNotEqual(snapshots[0].read_bytes(), b"{}\n")
        self.assertNotIn(b"cux_zones_pretool_hook.py", snapshots[0].read_bytes())
        with self.assertRaisesRegex(INSTALLER_MODULE.InstallError, "transaction SHA-256 mismatch"):
            INSTALLER_MODULE.rollback_transaction(first["transaction"], first["transaction_sha256"], self.code_home)

    def test_unconfirmed_files_stop_before_creating_a_backup(self):
        old = self.config_before.replace(
            json.dumps(INSTALLER_MODULE._developer_payload(ROOT), ensure_ascii=False)[1:-1],
            r"CUX_V3_DEVELOPER_BEGIN\nold managed CUX developer text\nCUX_V3_DEVELOPER_END")
        self.config_path.write_bytes(old.encode())
        with self.assertRaisesRegex(INSTALLER_MODULE.InstallError, "cannot be reversibly replaced"):
            self.prepare()
        self.assertEqual(self.config_path.read_bytes(), old.encode())
        self.config_path.write_bytes(self.config_before.encode())
        profile = self.code_home / "agents" / "cux_v3_astra_xhigh_coordinator.toml"
        profile.write_bytes(b'personal = "do not copy"\n')
        with self.assertRaisesRegex(INSTALLER_MODULE.InstallError, "Unconfirmed prior CUX asset"):
            self.prepare()
        self.assertEqual(profile.read_bytes(), b'personal = "do not copy"\n')
        self.assertEqual(list(self.machine.iterdir()), [])
        self.assertFalse((self.code_home / "cux-v3").exists())

    def test_original_modes_and_rollback_refuse_corrupt_snapshot_or_mode_drift(self):
        config = b"# unchanged user preference\r\nmodel = 'my model'\r\n"
        self.config_path.write_bytes(config)
        self.config_path.chmod(0o640)
        self.hooks_path.chmod(0o600)
        registry = self.code_home / "cux-v3" / "registry.json"
        registry.parent.mkdir(mode=0o700)
        original_registry = (ROOT / "cux-v3" / "registry.json").read_bytes()
        registry.write_bytes(original_registry)
        registry.chmod(0o640)
        neighbour = registry.with_name("personal.txt")
        neighbour.write_bytes(b"not in the kit\n")
        result = self.apply()
        args = result["transaction"], result["transaction_sha256"], self.code_home
        backup = Path(result["backup"])
        for saved in backup.iterdir():
            self.assertNotIn(b"unchanged user preference", saved.read_bytes())
            self.assertNotIn(neighbour.read_bytes(), saved.read_bytes())
        installed = self.agents_path.read_bytes()
        self.config_path.chmod(0o600)
        with self.assertRaisesRegex(INSTALLER_MODULE.InstallError, "Target changed after install"):
            INSTALLER_MODULE.rollback_transaction(*args)
        self.assertEqual(self.agents_path.read_bytes(), installed)
        self.config_path.chmod(0o640)
        snapshot = next(backup.glob("snapshot-*"))
        original = snapshot.read_bytes()
        snapshot.write_bytes(original + b"changed")
        with self.assertRaisesRegex(INSTALLER_MODULE.InstallError, "Backup is missing or changed"):
            INSTALLER_MODULE.rollback_transaction(*args)
        self.assertEqual(self.agents_path.read_bytes(), installed)
        snapshot.write_bytes(original)
        INSTALLER_MODULE.rollback_transaction(*args)
        self.assertEqual(self.config_path.read_bytes(), config)
        self.assertEqual(registry.read_bytes(), original_registry)
        self.assertEqual(neighbour.read_bytes(), b"not in the kit\n")
        for path, mode in ((self.config_path, 0o640), (self.hooks_path, 0o600), (registry, 0o640)):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)
        self.assertEqual(list(self.code_home.rglob(".cux-*.tmp")), [])
        self.assertEqual(list(self.machine.rglob(".cux-*.tmp")), [])

    def test_partial_apply_can_be_reversed_without_touching_unwritten_targets(self):
        blocked = self.code_home / "cux-v3"
        blocked.mkdir(mode=0o500)
        plan, digest = self.prepare()
        try:
            with self.assertRaisesRegex(INSTALLER_MODULE.InstallError, "Apply failed"):
                INSTALLER_MODULE.apply_plan(plan, digest, ROOT, self.code_home)
        finally:
            blocked.chmod(0o700)
        transaction = Path(plan["backup_directory"]) / "transaction.json"
        record = json.loads(transaction.read_bytes())
        self.assertEqual(record["status"], "partial_failure")
        self.assertGreater(len(record["written"]), 0)
        self.assertEqual(self.config_path.read_bytes(), self.config_before.encode())
        args = transaction, INSTALLER_MODULE.sha256(transaction.read_bytes()), self.code_home
        result = INSTALLER_MODULE.rollback_transaction(*args)
        self.assertEqual(result["restored_files"], len(record["written"]))
        self.assertEqual(list(self.user_profile.parent.glob("cux_v3_*.toml")), [])
        self.assertEqual(self.hooks_path.read_bytes(), self.original_hooks_bytes)
        self.assertEqual(INSTALLER_MODULE.rollback_transaction(*args)["restored_files"], 0)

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

    def test_rollback_write_failure_cleans_neighbour_and_resumes(self):
        import resource
        import signal

        result = self.apply()
        args = result["transaction"], result["transaction_sha256"], self.code_home
        installed = self.agents_path.read_bytes()
        original_limit = resource.getrlimit(resource.RLIMIT_FSIZE)
        handler = signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        try:
            # Exercise the actual failing write after earlier file removals.
            resource.setrlimit(resource.RLIMIT_FSIZE, (1, original_limit[1]))
            with self.assertRaises(OSError):
                INSTALLER_MODULE.rollback_transaction(*args)
        finally:
            resource.setrlimit(resource.RLIMIT_FSIZE, original_limit)
            signal.signal(signal.SIGXFSZ, handler)
        self.assertEqual(self.agents_path.read_bytes(), installed)
        self.assertEqual(list(self.code_home.rglob(".cux-*.tmp")), [])
        self.assertEqual(list(self.machine.rglob(".cux-*.tmp")), [])
        self.assertEqual(list(self.user_profile.parent.glob("cux_v3_*.toml")), [])
        self.assertEqual(INSTALLER_MODULE.rollback_transaction(*args)["status"], "ROLLED_BACK")
        self.assertEqual(self.hooks_path.read_bytes(), self.original_hooks_bytes)
        self.assertEqual(INSTALLER_MODULE.rollback_transaction(*args)["restored_files"], 0)


if __name__ == "__main__":
    unittest.main()
