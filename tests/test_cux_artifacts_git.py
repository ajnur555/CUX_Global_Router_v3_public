"""Project-local Git exclusion and tracked-artifact tests."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1] / "cux-v3" / "tools"
sys.path.insert(0, str(TOOLS))

import cux_artifacts_binding as binding
import cux_artifacts_git as git_policy
import cux_artifacts_project as artifacts


class ProjectArtifactGitTests(unittest.TestCase):
    def git(self, root: Path, *arguments: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["git", "-C", str(root), *arguments],
            capture_output=True,
            check=True,
            timeout=30,
        )

    def init_repo(self, root: Path) -> None:
        root.mkdir(parents=True)
        self.git(root, "init", "--quiet")

    def binding_request(self, root: Path, base: Path) -> tuple[str, Path, dict]:
        home = base / "codex"
        sessions = home / "sessions" / "2026" / "01" / "01"
        sessions.mkdir(parents=True)
        thread_id = "00000000-0000-4000-8000-000000000001"
        project_id = "00000000-0000-4000-8000-000000000002"
        transcript = sessions / ("rollout-test-" + thread_id + ".jsonl")
        header = {"type": "session_meta", "payload": {
            "id": thread_id,
            "session_id": thread_id,
            "cwd": str(root),
            "runtime_workspace_roots": [str(root)],
        }}
        transcript.write_text(json.dumps(header) + "\n", encoding="utf-8")
        request = {
            "thread": {"id": thread_id, "hostId": "native-host", "cwd": str(root)},
            "project": {"projectId": project_id, "hostId": "native-host", "path": str(root),
                        "rootPaths": [str(root)], "catalog_complete": True},
            "membership": {"id": thread_id, "projectId": project_id, "hostId": "native-host",
                           "cwd": str(root), "history_complete": True},
            "native_ref": "test:native-readback",
            "connection": "not_connected",
            "device_id": None,
            "device_ref": None,
            "owners": [],
            "registration_operator": None,
        }
        return thread_id, home, request

    def bind(self, thread_id: str, home: Path, request: dict):
        with patch.dict(os.environ, {"CODEX_THREAD_ID": thread_id, "CODEX_HOME": str(home)}):
            return binding.bind(request)

    def status(self, root: Path) -> bytes:
        return self.git(root, "status", "--short", "--untracked-files=all").stdout

    def test_bind_excludes_root_cux_preserves_rules_and_repeat_is_stable(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            root = base / "project"
            self.init_repo(root)
            ignore = root / ".gitignore"
            original = b"# existing project rules\nbuild/\n"
            ignore.write_bytes(original)
            thread_id, home, request = self.binding_request(root, base)

            self.bind(thread_id, home, request)
            first = ignore.read_bytes()
            self.assertEqual(first, original + b"/.cux/\n")
            self.assertNotIn(b".cux", self.status(root))

            self.bind(thread_id, home, request)
            self.assertEqual(ignore.read_bytes(), first)
            self.assertNotIn(b".cux", self.status(root))

    def test_active_project_exclusion_is_not_duplicated(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            root = base / "project"
            self.init_repo(root)
            ignore = root / ".gitignore"
            original = b"# existing project rules\n/.cux/\n"
            ignore.write_bytes(original)
            thread_id, home, request = self.binding_request(root, base)

            self.bind(thread_id, home, request)

            self.assertEqual(ignore.read_bytes(), original)
            self.assertNotIn(b".cux", self.status(root))

    def test_negated_rule_is_repaired_and_existing_rules_are_preserved(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            root = base / "project"
            self.init_repo(root)
            ignore = root / ".gitignore"
            original = b"/.cux/\n!/.cux/\n"
            ignore.write_bytes(original)
            thread_id, home, request = self.binding_request(root, base)

            self.bind(thread_id, home, request)

            self.assertEqual(ignore.read_bytes(), original + b"/.cux/\n")
            self.assertNotIn(b".cux", self.status(root))

    def test_conflicting_binding_does_not_repair_removed_rule(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            root = base / "project"
            self.init_repo(root)
            thread_id, home, request = self.binding_request(root, base)
            self.bind(thread_id, home, request)
            ignore = root / ".gitignore"
            ignore.write_bytes(b"# user rules\n")
            request["native_ref"] = "test:conflicting-readback"

            with self.assertRaises(binding.BindingError):
                self.bind(thread_id, home, request)

            self.assertEqual(ignore.read_bytes(), b"# user rules\n")

    def test_cux_link_is_rejected_before_ignore_is_written(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            root = base / "project"
            self.init_repo(root)
            outside = base / "outside"
            outside.mkdir()
            try:
                (root / ".cux").symlink_to(outside, target_is_directory=True)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"directory symlinks are unavailable: {exc}")
            thread_id, home, request = self.binding_request(root, base)

            with self.assertRaises(binding.BindingError):
                self.bind(thread_id, home, request)

            self.assertFalse((root / ".gitignore").exists())
            self.assertEqual(list(outside.iterdir()), [])

    def test_tracked_after_bind_blocks_writes_and_repeat_binding(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            root = base / "project"
            self.init_repo(root)
            thread_id, home, request = self.binding_request(root, base)
            ctx = self.bind(thread_id, home, request)
            cux_root = root / ".cux"
            before = {
                path.relative_to(root).as_posix(): path.read_bytes()
                for path in cux_root.rglob("*") if path.is_file()
            }

            self.git(root, "add", "-f", "--", ".cux")
            staged = self.status(root)
            self.assertIn(b".cux/", staged)
            target = f"telemetry/{ctx.host_id}/tracked-after-bind.json"
            with self.assertRaises(artifacts.ProjectArtifactPathError):
                artifacts.atomic_write_project_artifact(ctx, target, b"must not write")
            with self.assertRaises(binding.BindingError):
                self.bind(thread_id, home, request)

            after = {
                path.relative_to(root).as_posix(): path.read_bytes()
                for path in cux_root.rglob("*") if path.is_file()
            }
            self.assertEqual(after, before)
            self.assertFalse((cux_root / target).exists())
            self.assertEqual(self.status(root), staged)

    def test_ordinary_write_refuses_lost_rule_without_reediting_gitignore(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            root = base / "project"
            self.init_repo(root)
            thread_id, home, request = self.binding_request(root, base)
            ctx = self.bind(thread_id, home, request)
            ignore = root / ".gitignore"
            changed = b"# user removed the project-local exclusion\nbuild/\n"
            ignore.write_bytes(changed)
            target = f"telemetry/{ctx.host_id}/blocked.json"

            with self.assertRaises(artifacts.ProjectArtifactPathError):
                artifacts.atomic_write_project_artifact(ctx, target, b"must not write")

            self.assertEqual(ignore.read_bytes(), changed)
            self.assertFalse((root / ".cux" / target).exists())
            self.assertIn(b".cux/", self.status(root))

    def test_worktree_writes_ignore_only_inside_confirmed_worktree(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            repository = base / "repository"
            self.init_repo(repository)
            (repository / "tracked.txt").write_text("base\n", encoding="utf-8")
            self.git(repository, "add", "--", "tracked.txt")
            self.git(repository, "-c", "user.name=CUX test", "-c", "user.email=cux@example.invalid",
                     "commit", "--quiet", "-m", "base")
            worktree = base / "worktree"
            self.git(repository, "worktree", "add", "--quiet", "--detach", str(worktree), "HEAD")
            thread_id, home, request = self.binding_request(worktree, base)

            self.bind(thread_id, home, request)

            self.assertTrue((worktree / ".git").is_file())
            self.assertTrue((worktree / ".gitignore").is_file())
            self.assertFalse((repository / ".gitignore").exists())
            self.assertNotIn(b".cux", self.status(worktree))

    def test_non_git_project_is_unchanged(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve() / "project"
            root.mkdir()

            self.assertFalse(git_policy.ensure_project_cux_excluded(root, repair=True))
            self.assertFalse((root / ".gitignore").exists())
            self.assertFalse((root / ".cux").exists())

    def test_gitignore_link_is_rejected_before_binding_writes(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            root = base / "project"
            self.init_repo(root)
            outside = base / "existing-rules"
            original = b"# outside project\n"
            outside.write_bytes(original)
            try:
                (root / ".gitignore").symlink_to(outside)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"file symlinks are unavailable: {exc}")
            thread_id, home, request = self.binding_request(root, base)

            with self.assertRaises(binding.BindingError):
                self.bind(thread_id, home, request)

            self.assertEqual(outside.read_bytes(), original)
            self.assertFalse((root / ".cux").exists())


if __name__ == "__main__":
    unittest.main()
