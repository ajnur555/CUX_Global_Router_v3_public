#!/usr/bin/env python3
"""Install the portable CUX kit into the current macOS Codex home."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import runpy
import shlex
import stat
import sys
from types import SimpleNamespace
from pathlib import Path, PurePosixPath


if sys.version_info < (3, 11):
    raise SystemExit("CUX macOS installer requires Python 3.11 or newer (tomllib is required).")

try:
    import tomllib
except ImportError as exc:  # pragma: no cover - guarded by the version check above
    raise SystemExit("CUX macOS installer requires Python 3.11 or newer (tomllib is required).") from exc


class InstallError(RuntimeError):
    """An install plan or target state is invalid."""


SCHEMA_VERSION = 2
MIN_AGENT_PROFILES = 28
AGENTS_BEGIN = "<!-- BEGIN CUX_GLOBAL_POLICY_V3 -->"
AGENTS_END = "<!-- END CUX_GLOBAL_POLICY_V3 -->"
DEVELOPER_BEGIN = "CUX_V3_DEVELOPER_BEGIN"
DEVELOPER_END = "CUX_V3_DEVELOPER_END"
HOOK_EVENT = "UserPromptSubmit"
HOOK_STATUS = "CUX rotation"
HOOK_TIMEOUT = 30
HOOK_NAME = "cux_prompt_hook.py"
MANAGED_AGENT_MARKERS = (
    "<!-- BEGIN CUX_GLOBAL_POLICY_V2 -->",
    "<!-- END CUX_GLOBAL_POLICY_V2 -->",
    AGENTS_BEGIN,
    AGENTS_END,
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _absolute(path: os.PathLike[str] | str) -> Path:
    return Path(os.path.abspath(os.path.expanduser(os.fspath(path))))


def _relative(value: object, *, field: str) -> str:
    if not isinstance(value, str) or not value or "\\" in value or ":" in value:
        raise InstallError(f"Invalid portable path in {field}")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in ("", ".", "..") or part.casefold() == ".cux" for part in path.parts):
        raise InstallError(f"Unsafe portable path in {field}: {value}")
    if path.as_posix() != value:
        raise InstallError(f"Non-canonical portable path in {field}: {value}")
    return value


def _path_below(path: Path, root: Path) -> bool:
    try:
        return os.path.commonpath((str(path), str(root))) == str(root)
    except ValueError:
        return False


def _assert_below(path: Path, root: Path, *, label: str) -> Path:
    path = _absolute(path)
    root = _absolute(root)
    if path == root or not _path_below(path, root):
        raise InstallError(f"{label} is outside the expected root")
    return path


def _assert_no_symlink(path: Path) -> None:
    """Reject symlinks in existing path components before reading or writing."""
    path = _absolute(path)
    for candidate in reversed((path, *path.parents)):
        try:
            mode = candidate.lstat().st_mode
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise InstallError(f"Cannot inspect path: {candidate}") from exc
        if stat.S_ISLNK(mode):
            raise InstallError(f"Symlink path is not allowed: {candidate}")


def _owned_file(path: Path):
    _assert_no_symlink(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
            or info.st_mode & 0o7000 or not info.st_mode & stat.S_IRUSR):
        raise InstallError(f"Unsafe owner, type, links or mode: {path}")
    return info


def _file_state(path: Path) -> tuple[str | None, int | None]:
    info = _owned_file(path)
    if info is None:
        return None, None
    return sha256(path.read_bytes()), stat.S_IMODE(info.st_mode)


def _read_optional(path: Path) -> bytes | None:
    return path.read_bytes() if _owned_file(path) is not None else None


def _source_path(root: Path, relative: str) -> Path:
    relative = _relative(relative, field="source")
    path = _assert_below(root.joinpath(*PurePosixPath(relative).parts), root, label="Manifest source")
    _assert_no_symlink(path)
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise InstallError(f"Manifest asset is missing: {relative}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise InstallError(f"Manifest asset is not a regular file: {relative}")
    return path


def _target_path(code_home: Path, relative: str) -> Path:
    relative = _relative(relative, field="target")
    path = _assert_below(code_home.joinpath(*PurePosixPath(relative).parts), code_home, label="Install target")
    _assert_no_symlink(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return path
    if not stat.S_ISREG(info.st_mode):
        raise InstallError(f"Install target is not a regular file: {relative}")
    return path


def _check_global_override(code_home: Path) -> None:
    override = code_home / "AGENTS.override.md"
    _assert_no_symlink(override)
    try:
        info = override.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(info.st_mode):
        raise InstallError("CODEX_HOME/AGENTS.override.md is not a regular file")
    raise InstallError("CODEX_HOME/AGENTS.override.md blocks reliable global CUX integration; review it manually")


def _skip_portable_file(relative: str) -> bool:
    if any(part.casefold() == ".cux" for part in PurePosixPath(relative).parts) or relative in {".git", "manifest.json", "AGENTS.before.md", "AGENTS.override.md", "config.before.toml"}:
        return True
    if re.search(r"(^|/)__pycache__(/|$)|\.(pyc|pyo)$", relative):
        return True
    if re.search(r"(^|/)quality-log\.txt$|(^|/)\.quality-log\.archive/", relative):
        return True
    if re.search(r"(^|/)AGENTS\.md\.backup-", relative):
        return True
    if relative.startswith(("backups/", "orchestration-kit/", ".git/", "public-overrides/")):
        return True
    if relative.startswith("shared-state/") and not relative.endswith("/") and relative != "shared-state/README.md":
        return True
    return False


def _portable_inventory(root: Path) -> set[str]:
    found: set[str] = set()
    for current, directories, filenames in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        rel_dir = current_path.relative_to(root).as_posix()
        retained = []
        for directory in directories:
            relative = f"{rel_dir}/{directory}" if rel_dir != "." else directory
            child = current_path / directory
            if _skip_portable_file(relative + "/"):
                continue
            _assert_no_symlink(child)
            retained.append(directory)
        directories[:] = retained
        for filename in filenames:
            relative = f"{rel_dir}/{filename}" if rel_dir != "." else filename
            if _skip_portable_file(relative):
                continue
            path = current_path / filename
            _assert_no_symlink(path)
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise InstallError(f"Portable source is not a regular file: {relative}")
            found.add(relative)
    return found


def _load_and_verify_manifest(kit_root: Path) -> tuple[dict, dict[str, dict]]:
    kit_root = _absolute(kit_root)
    _assert_no_symlink(kit_root)
    manifest_path = _source_path(kit_root, "manifest.json")
    manifest_bytes = manifest_path.read_bytes()
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InstallError("manifest.json is not valid UTF-8 JSON") from exc
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise InstallError("Unsupported portable manifest schema")
    entries = manifest.get("files")
    if not isinstance(entries, list) or not entries:
        raise InstallError("manifest.json has no file inventory")

    indexed: dict[str, dict] = {}
    folded: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise InstallError("Invalid manifest entry")
        relative = _relative(entry.get("path"), field="manifest")
        digest = entry.get("sha256")
        size = entry.get("size")
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise InstallError(f"Invalid manifest SHA-256: {relative}")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise InstallError(f"Invalid manifest size: {relative}")
        folded_path = relative.casefold()
        if folded_path in folded:
            raise InstallError(f"Duplicate or case-colliding manifest path: {relative}")
        folded.add(folded_path)
        source = _source_path(kit_root, relative)
        data = source.read_bytes()
        if len(data) != size or sha256(data) != digest:
            raise InstallError(f"Manifest SHA-256 or size mismatch: {relative}")
        indexed[relative] = entry

    inventory = _portable_inventory(kit_root)
    if inventory != set(indexed):
        missing = sorted(inventory - set(indexed))
        stale = sorted(set(indexed) - inventory)
        details = []
        if missing:
            details.append("unmanifested=" + ",".join(missing[:5]))
        if stale:
            details.append("missing=" + ",".join(stale[:5]))
        raise InstallError("Portable manifest inventory mismatch: " + "; ".join(details))
    return manifest, indexed


def _managed_profiles(kit_root: Path, indexed: dict[str, dict]) -> list[str]:
    paths = sorted(
        path for path in indexed
        if path.startswith("agents/cux_v3_") and path.endswith(".toml")
    )
    if len(paths) < MIN_AGENT_PROFILES:
        raise InstallError(f"Expected at least {MIN_AGENT_PROFILES} CUX profiles, found {len(paths)}")
    registry_path = _source_path(kit_root, "cux-v3/registry.json")
    try:
        registry = json.loads(registry_path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InstallError("cux-v3/registry.json is invalid") from exc
    registered = registry.get("profiles") if isinstance(registry, dict) else None
    if not isinstance(registered, dict):
        raise InstallError("Registry has no profile map")
    names = {PurePosixPath(path).stem for path in paths}
    if len(names) != len(paths) or set(registered) != names:
        raise InstallError("CUX profile assets do not match registry profile names")
    for relative in paths:
        profile_path = _source_path(kit_root, relative)
        try:
            profile = tomllib.loads(profile_path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            raise InstallError(f"Invalid agent profile TOML: {relative}") from exc
        name = PurePosixPath(relative).stem
        profile_model = profile.get("model")
        profile_effort = profile.get("model_reasoning_effort")
        registered_profile = registered[name]
        if not isinstance(registered_profile, dict):
            raise InstallError(f"Invalid registry profile: {name}")
        if profile.get("name") != name:
            raise InstallError(f"Profile name does not match filename: {relative}")
        if profile_model != registered_profile.get("model") or profile_effort != registered_profile.get("effort"):
            raise InstallError(f"Profile model/effort does not match registry: {relative}")
    return paths


def _candidate_text(kit_root: Path, relative: str) -> str:
    data = _source_path(kit_root, relative).read_bytes()
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InstallError(f"Expected UTF-8 source: {relative}") from exc


def _patch_agents(current: str, candidate: str) -> str:
    if candidate.count(AGENTS_BEGIN) != 1 or candidate.count(AGENTS_END) != 1:
        raise InstallError("Source AGENTS.md must contain exactly one CUX v3 block")
    if candidate.index(AGENTS_BEGIN) >= candidate.index(AGENTS_END):
        raise InstallError("Source AGENTS.md CUX v3 markers are unbalanced")

    present = []
    for version, begin, end in (
        ("2", MANAGED_AGENT_MARKERS[0], MANAGED_AGENT_MARKERS[1]),
        ("3", AGENTS_BEGIN, AGENTS_END),
    ):
        begin_count = current.count(begin)
        end_count = current.count(end)
        if begin_count != end_count or begin_count > 1:
            raise InstallError(f"AGENTS.md has unbalanced or duplicate CUX v{version} markers")
        if begin_count:
            if current.index(begin) >= current.index(end):
                raise InstallError(f"AGENTS.md has unbalanced CUX v{version} markers")
            present.append((version, begin, end))
    if len(present) > 1:
        raise InstallError("AGENTS.md contains both CUX v2 and v3 blocks")

    candidate = candidate.rstrip("\r\n")
    if present:
        _, begin, end = present[0]
        pattern = re.compile(re.escape(begin) + r".*?" + re.escape(end), re.DOTALL)
        return pattern.sub(lambda _: candidate, current, count=1)
    if not current:
        return candidate + "\n"
    separator = "" if current.endswith(("\n\n", "\r\n\r\n")) else ("\n" if current.endswith(("\n", "\r")) else "\n\n")
    return current + separator + candidate + "\n"


def _developer_payload(kit_root: Path) -> str:
    candidate = _candidate_text(kit_root, "developer-instructions.txt").strip()
    if candidate.count(DEVELOPER_BEGIN) != 1 or candidate.count(DEVELOPER_END) != 1:
        raise InstallError("developer-instructions.txt must contain one CUX v3 marker pair")
    if candidate.index(DEVELOPER_BEGIN) >= candidate.index(DEVELOPER_END):
        raise InstallError("developer-instructions.txt markers are unbalanced")
    return candidate


def _parse_toml(text: str, *, label: str) -> dict:
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise InstallError(f"{label} is invalid TOML: {exc}") from exc


def _patch_config(current: str, developer_text: str) -> str:
    module = __import__("runpy").run_path(str(Path(__file__).with_name("install-macos-config.py")))
    return module["patch"](current, developer_text, _parse_toml, _merge_developer_text, InstallError)

def _merge_developer_text(current: object, candidate: str) -> str:
    if not isinstance(current, str):
        raise InstallError("Existing developer_instructions is not a string")
    markers = (
        ("CUX_V2_DEVELOPER_BEGIN", "CUX_V2_DEVELOPER_END"),
        (DEVELOPER_BEGIN, DEVELOPER_END),
    )
    present = []
    for begin, end in markers:
        if current.count(begin) != current.count(end) or current.count(begin) > 1:
            raise InstallError("Existing developer_instructions has unbalanced CUX markers")
        if current.count(begin):
            if current.index(begin) > current.index(end):
                raise InstallError("Existing developer_instructions CUX markers are reversed")
            present.append((begin, end))
    if len(present) != 1:
        raise InstallError("Existing developer_instructions is not a single CUX-managed block")
    begin, end = present[0]
    pattern = re.compile(re.escape(begin) + r".*?" + re.escape(end), re.DOTALL)
    return pattern.sub(lambda _: candidate, current, count=1)


def _machine_id(code_home: Path) -> str:
    seed = f"{platform.node()}|{os.getuid()}|{_absolute(code_home)}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]


def _project_registry(source: bytes, machine_id: str) -> bytes:
    try:
        registry = json.loads(source.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InstallError("cux-v3/registry.json is invalid JSON") from exc
    routes = registry.get("external_routes") if isinstance(registry, dict) else None
    if not isinstance(routes, dict):
        raise InstallError("Registry has no external_routes map")
    changed = False
    for route in routes.values():
        if not isinstance(route, dict):
            raise InstallError("Registry external route is invalid")
        if route.get("enabled") is True and route.get("verified_machine_id") != machine_id:
            route["enabled"] = False
            route["status"] = "verified_other_machine_pending_local_recheck"
            changed = True
    if not changed:
        return source
    return (json.dumps(registry, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def _hook_command(code_home: Path, python_executable: str) -> str:
    target_tools = _absolute(code_home / "cux-v3" / "tools")
    target = target_tools / HOOK_NAME
    return shlex.join([python_executable, "-I", "-B", str(target)])


def _parse_command(command: object) -> list[str] | None:
    if not isinstance(command, str):
        return None
    try:
        return shlex.split(command)
    except ValueError:
        return None


def _patch_hooks(current_bytes: bytes | None, command: str, kit_root: Path | None = None) -> bytes:
    module = __import__("runpy").run_path(str(Path(__file__).with_name("install-macos-hooks.py")))
    return module["patch_hooks"](current_bytes, command, kit_root or Path(__file__).resolve().parents[1], InstallError)

def _selected_assets(kit_root: Path, indexed: dict[str, dict], code_home: Path, machine_id: str) -> list[dict]:
    profiles = _managed_profiles(kit_root, indexed)
    required = {
        "AGENTS.md", "developer-instructions.txt", "cux-v3/registry.json", f"cux-v3/tools/{HOOK_NAME}",
        "cux-v3/tools/cux_zones_pretool_hook.py",
        "cux-v3/policies/TASK_SEPARATION.md", "cux-v3/templates/TASK_CARD.md",
        "cux-v3/templates/FEATURE_FLAGS_AND_SHADOW.md", "cux-v3/tools/cux_stream_guard.py",
    }
    absent = sorted(required - set(indexed))
    if absent:
        raise InstallError("Required CUX assets are absent from manifest: " + ", ".join(absent))

    selected = sorted(
        path for path in indexed
        if path.startswith("cux-v3/") or path.startswith("portable-skills/") or path in profiles
    )
    if not selected:
        raise InstallError("No installable CUX assets found in manifest")

    result = []
    for relative in selected:
        source = _source_path(kit_root, relative)
        data = source.read_bytes()
        transform = "copy"
        if relative == "cux-v3/registry.json":
            data = _project_registry(data, machine_id)
            transform = "machine_registry_projection_v1"
        if relative.startswith("agents/"):
            target_relative = relative
        elif relative.startswith("cux-v3/"):
            target_relative = relative
        else:
            target_relative = "skills/" + relative[len("portable-skills/"):]
        target = _target_path(code_home, target_relative)
        before, _ = _file_state(target)
        result.append({
            "kind": "asset",
            "source": relative,
            "target": target_relative,
            "transform": transform,
            "source_sha256": indexed[relative]["sha256"],
            "before_sha256": before,
            "after_sha256": sha256(data),
        })
    return result


def _integration_entries(
    kit_root: Path,
    code_home: Path,
    machine_id: str,
    python_executable: str,
) -> tuple[list[dict], dict[str, bytes]]:
    agents_source = _source_path(kit_root, "AGENTS.md").read_bytes()
    developer_source = _source_path(kit_root, "developer-instructions.txt").read_bytes()
    agents_text = _candidate_text(kit_root, "AGENTS.md")
    developer_text = _developer_payload(kit_root)

    agents_path = _target_path(code_home, "AGENTS.md")
    config_path = _target_path(code_home, "config.toml")
    hooks_path = _target_path(code_home, "hooks.json")
    agents_before = _read_optional(agents_path)
    config_before = _read_optional(config_path)
    hooks_before = _read_optional(hooks_path)

    if agents_before is None:
        agents_current = ""
    else:
        try:
            agents_current = agents_before.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InstallError("CODEX_HOME/AGENTS.md is not UTF-8") from exc
    if config_before is None:
        config_current = ""
    else:
        try:
            config_current = config_before.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InstallError("CODEX_HOME/config.toml is not UTF-8") from exc

    agents_after = _patch_agents(agents_current, agents_text).encode("utf-8")
    config_after = _patch_config(config_current, developer_text).encode("utf-8")
    hook_command = _hook_command(code_home, python_executable)
    hook_after = _patch_hooks(hooks_before, hook_command, kit_root)
    outputs = {"AGENTS.md": agents_after, "config.toml": config_after, "hooks.json": hook_after}
    sources = {
        "AGENTS.md": sha256(agents_source),
        "config.toml": sha256(developer_source),
        "hooks.json": None,
    }
    entries = []
    for relative in ("AGENTS.md", "config.toml", "hooks.json"):
        target = _target_path(code_home, relative)
        before, _ = _file_state(target)
        entries.append({
            "kind": "integration",
            "source": relative if relative != "hooks.json" else None,
            "target": relative,
            "transform": "managed_agents_v1" if relative == "AGENTS.md" else "managed_developer_instructions_v1" if relative == "config.toml" else "merge_user_prompt_submit_v1",
            "source_sha256": sources[relative],
            "before_sha256": before,
            "after_sha256": sha256(outputs[relative]),
        })
    return entries, outputs


def prepare_plan(
    kit_root: os.PathLike[str] | str,
    code_home: os.PathLike[str] | str,
    *,
    python_executable: str | None = None,
) -> dict:
    """Build the exact write set. This function is platform-neutral for DEV checks."""
    kit_root = _absolute(kit_root)
    code_home = _absolute(code_home)
    if not code_home.is_dir():
        raise InstallError("CODEX_HOME directory is missing")
    _assert_no_symlink(code_home)
    _check_global_override(code_home)
    manifest, indexed = _load_and_verify_manifest(kit_root)
    machine_id = _machine_id(code_home)
    executable = python_executable or sys.executable
    entries = _selected_assets(kit_root, indexed, code_home, machine_id)
    integrations, outputs = _integration_entries(kit_root, code_home, machine_id, executable)
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    return _transaction["finish_plan"]({
        "schema_version": SCHEMA_VERSION,
        "kit_version": manifest.get("kit_version"),
        "prepared_at": now,
        "kit_root": str(kit_root),
        "codex_home": str(code_home),
        "source_manifest_sha256": sha256(_source_path(kit_root, "manifest.json").read_bytes()),
        "machine_id": machine_id,
        "python_executable": executable,
        "hook_command": _hook_command(code_home, executable),
        "hook_timeout": HOOK_TIMEOUT,
        "hook_status_message": HOOK_STATUS,
        "entries": entries + integrations,
        "new_session_required": True,
        "hook_review_required": True,
    }, outputs)


def plan_bytes(plan: dict) -> bytes:
    return (json.dumps(plan, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _verify_plan(plan: dict, approved_sha256: str, kit_root: Path, code_home: Path) -> tuple[list[dict], dict[str, bytes]]:
    data = plan_bytes(plan)
    if not re.fullmatch(r"[a-f0-9]{64}", approved_sha256) or sha256(data) != approved_sha256:
        raise InstallError("Approved plan SHA-256 mismatch")
    if not isinstance(plan, dict) or plan.get("schema_version") != SCHEMA_VERSION:
        raise InstallError("Unsupported install plan")
    kit_root = _absolute(kit_root)
    code_home = _absolute(code_home)
    if plan.get("kit_root") != str(kit_root) or plan.get("codex_home") != str(code_home):
        raise InstallError("Install plan belongs to a different kit root or CODEX_HOME")
    _check_global_override(code_home)
    manifest, indexed = _load_and_verify_manifest(kit_root)
    manifest_hash = sha256(_source_path(kit_root, "manifest.json").read_bytes())
    if plan.get("source_manifest_sha256") != manifest_hash or plan.get("kit_version") != manifest.get("kit_version"):
        raise InstallError("Portable manifest changed after prepare")
    machine_id = _machine_id(code_home)
    if plan.get("machine_id") != machine_id:
        raise InstallError("Install plan machine identity mismatch")
    executable = plan.get("python_executable")
    if not isinstance(executable, str) or not executable or plan.get("hook_command") != _hook_command(code_home, executable):
        raise InstallError("Install plan hook command is invalid")
    if plan.get("hook_timeout") != HOOK_TIMEOUT or plan.get("hook_status_message") != HOOK_STATUS:
        raise InstallError("Install plan hook settings are invalid")

    expected_assets = _selected_assets(kit_root, indexed, code_home, machine_id)
    expected_integrations, outputs = _integration_entries(kit_root, code_home, machine_id, executable)
    expected = _transaction["finish_plan"]({**plan, "entries": expected_assets + expected_integrations}, outputs)
    if plan_bytes(plan) != plan_bytes(expected):
        raise InstallError("Install plan entries no longer match current source and target state")
    return expected["entries"], outputs


_transaction = runpy.run_path(str(Path(__file__).with_name("install-macos-transaction.py")),
                              init_globals={"api": SimpleNamespace(**globals())})
apply_plan = _transaction["apply_plan"]
verify_transaction = _transaction["verify_transaction"]
rollback_transaction = _transaction["rollback_transaction"]
_atomic_write = _transaction["_atomic_write"]
_load_transaction = _transaction["_load_transaction"]


def _default_code_home(value: str | None) -> Path:
    if value:
        return _absolute(value)
    configured = os.environ.get("CODEX_HOME")
    return _absolute(configured if configured else Path.home() / ".codex")


def _require_macos_arm64() -> None:
    if sys.platform != "darwin" or platform.machine().lower() not in {"arm64", "aarch64"}:
        raise InstallError("This installer command requires native macOS arm64 Python")


def _print_result(result: dict) -> None:
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))


def _cli() -> int:
    parser = argparse.ArgumentParser(description="Prepare and manage the CUX macOS Codex installation.")
    subparsers = parser.add_subparsers(dest="action", required=True)

    prepare_parser = subparsers.add_parser("prepare", help="Create a reviewable installation plan.")
    prepare_parser.add_argument("--output", required=True, help="New plan file path.")
    prepare_parser.add_argument("--code-home", help="CODEX_HOME; defaults to $CODEX_HOME or ~/.codex.")

    for name in ("apply", "update"):
        apply_parser = subparsers.add_parser(name, help="Apply a plan approved by its SHA-256.")
        apply_parser.add_argument("--plan", required=True)
        apply_parser.add_argument("--approved-plan-sha256", required=True)
        apply_parser.add_argument("--code-home", help="CODEX_HOME; defaults to $CODEX_HOME or ~/.codex.")

    verify_parser = subparsers.add_parser("verify", help="Verify an installed transaction.")
    verify_parser.add_argument("--transaction", required=True)
    verify_parser.add_argument("--code-home", help="CODEX_HOME; defaults to $CODEX_HOME or ~/.codex.")

    rollback_parser = subparsers.add_parser("rollback", help="Restore the pre-install snapshot if state is unchanged.")
    rollback_parser.add_argument("--transaction", required=True)
    rollback_parser.add_argument("--approved-transaction-sha256", required=True)
    rollback_parser.add_argument("--code-home", help="CODEX_HOME; defaults to $CODEX_HOME or ~/.codex.")

    args = parser.parse_args()
    try:
        _require_macos_arm64()
        code_home = _default_code_home(getattr(args, "code_home", None))
        kit_root = Path(__file__).resolve().parent.parent
        if args.action == "prepare":
            output = _absolute(args.output)
            if output.exists():
                raise InstallError("Plan output already exists; choose a new path")
            if not output.parent.is_dir():
                raise InstallError("Plan output directory is missing")
            plan = prepare_plan(kit_root, code_home)
            data = plan_bytes(plan)
            _transaction["write_new"](output, data)
            _print_result({
                "status": "PREPARED",
                "plan": str(output),
                "plan_sha256": sha256(data),
                "source_manifest_sha256": plan["source_manifest_sha256"],
                "assets": sum(1 for entry in plan["entries"] if entry["kind"] == "asset"),
                "changes": sum(1 for entry in plan["entries"] if entry["before_sha256"] != entry["after_sha256"]),
                "codex_home": str(code_home),
            })
        elif args.action in ("apply", "update"):
            plan_path = _absolute(args.plan)
            plan_data = _read_optional(plan_path)
            if plan_data is None:
                raise InstallError("Install plan is missing")
            digest = sha256(plan_data)
            if not re.fullmatch(r"[a-f0-9]{64}", args.approved_plan_sha256) or digest != args.approved_plan_sha256:
                raise InstallError("Approved plan SHA-256 mismatch")
            try:
                plan = json.loads(plan_data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise InstallError("Install plan is invalid UTF-8 JSON") from exc
            _print_result(apply_plan(plan, digest, kit_root, code_home, action=args.action))
        elif args.action == "verify":
            _print_result(verify_transaction(args.transaction, code_home))
        elif args.action == "rollback":
            _print_result(rollback_transaction(args.transaction, args.approved_transaction_sha256, code_home))
        return 0
    except (InstallError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(_cli())
