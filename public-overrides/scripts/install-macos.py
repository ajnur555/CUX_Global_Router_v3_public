#!/usr/bin/env python3
"""Install the portable CUX kit into the current macOS Codex home."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import io
import json
import os
import platform
import re
import shlex
import stat
import sys
import tempfile
import uuid
from pathlib import Path, PurePosixPath


if sys.version_info < (3, 11):
    raise SystemExit("CUX macOS installer requires Python 3.11 or newer (tomllib is required).")

try:
    import tomllib
except ImportError as exc:  # pragma: no cover - guarded by the version check above
    raise SystemExit("CUX macOS installer requires Python 3.11 or newer (tomllib is required).") from exc


class InstallError(RuntimeError):
    """An install plan or target state is invalid."""


SCHEMA_VERSION = 1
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
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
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


def _file_state(path: Path) -> tuple[str | None, int | None]:
    _assert_no_symlink(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None, None
    if not stat.S_ISREG(info.st_mode):
        raise InstallError(f"Expected a regular file: {path}")
    data = path.read_bytes()
    return sha256(data), stat.S_IMODE(info.st_mode)


def _read_optional(path: Path) -> bytes | None:
    _assert_no_symlink(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise InstallError(f"Expected a regular file: {path}")
    return path.read_bytes()


def _atomic_write(path: Path, data: bytes, *, mode: int = 0o644) -> None:
    path = _absolute(path)
    _assert_no_symlink(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    _assert_no_symlink(path.parent)
    existing_mode = None
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise InstallError(f"Expected a regular file: {path}")
        existing_mode = stat.S_IMODE(info.st_mode)
    except FileNotFoundError:
        pass

    descriptor, temporary_name = tempfile.mkstemp(prefix=".cux-", suffix=".tmp", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, existing_mode if existing_mode is not None else mode)
        with io.BufferedWriter(io.FileIO(descriptor, mode="w", closefd=True)) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise


def _atomic_json(path: Path, value: object, *, mode: int = 0o600) -> bytes:
    data = (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write(path, data, mode=mode)
    return data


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
    if relative in {".git", "manifest.json", "AGENTS.before.md", "AGENTS.override.md", "config.before.toml"}:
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
    parsed_before = _parse_toml(current, label="CODEX_HOME/config.toml")
    key_pattern = re.compile(
        r"^(?P<prefix>[ \t]*developer_instructions[ \t]*=[ \t]*)"
        r"(?P<value>\"(?:[^\"\\]|\\.)*\"|'[^'\r\n]*')"
        r"(?P<suffix>[ \t]*(?:\#.*)?)(?P<ending>\r?\n|\r|$)",
        re.MULTILINE,
    )
    lines = current.splitlines(keepends=True)
    root_end = len(current)
    offset = 0
    for line in lines:
        if re.match(r"^[ \t]*\[[^\r\n]*\][ \t]*(?:\#.*)?(?:\r?\n|\r|$)", line):
            root_end = offset
            break
        offset += len(line)
    root_text = current[:root_end]
    matches = list(key_pattern.finditer(root_text))
    exists = "developer_instructions" in parsed_before
    if len(matches) > 1:
        raise InstallError("Multiple top-level developer_instructions assignments")
    if exists and len(matches) != 1:
        raise InstallError("Existing developer_instructions format needs manual review")
    if matches:
        match = matches[0]
        try:
            current_value = tomllib.loads("developer_instructions = " + match.group("value"))["developer_instructions"]
        except (tomllib.TOMLDecodeError, KeyError) as exc:
            raise InstallError("Cannot read existing developer_instructions value") from exc
        merged_developer_text = _merge_developer_text(current_value, developer_text)
        replacement = match.group("prefix") + json.dumps(merged_developer_text, ensure_ascii=False) + match.group("suffix") + match.group("ending")
        patched = current[:match.start()] + replacement + current[match.end():]
    else:
        merged_developer_text = developer_text
        line_ending = "\r\n" if "\r\n" in current else "\n"
        patched = "developer_instructions = " + json.dumps(merged_developer_text, ensure_ascii=False) + line_ending + current
    parsed_after = _parse_toml(patched, label="updated config.toml")
    for setting in ("model", "model_reasoning_effort"):
        if parsed_after.get(setting) != parsed_before.get(setting):
            raise InstallError(f"Installer changed the existing {setting} setting")
    if parsed_after.get("developer_instructions") != merged_developer_text:
        raise InstallError("Updated developer_instructions did not round-trip")
    return patched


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


def _patch_hooks(current_bytes: bytes | None, command: str) -> bytes:
    if current_bytes is None:
        document = {}
    else:
        try:
            document = json.loads(current_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise InstallError("CODEX_HOME/hooks.json is invalid UTF-8 JSON") from exc
    if not isinstance(document, dict):
        raise InstallError("CODEX_HOME/hooks.json root must be an object")
    hooks = document.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise InstallError("hooks.json hooks property must be an object")
    event = hooks.setdefault(HOOK_EVENT, [])
    if not isinstance(event, list):
        raise InstallError("hooks.json UserPromptSubmit property must be an array")

    # shlex handles paths with spaces and non-ASCII characters.
    intended_tokens = _parse_command(command)
    if not intended_tokens or not intended_tokens[-1].endswith("/" + HOOK_NAME):
        raise InstallError("Generated CUX hook command is invalid")
    intended_path = intended_tokens[-1]
    matches = []
    for group_index, group in enumerate(event):
        if not isinstance(group, dict):
            continue
        handlers = group.get("hooks", [])
        if not isinstance(handlers, list):
            raise InstallError("UserPromptSubmit hook group has an invalid hooks array")
        for handler_index, handler in enumerate(handlers):
            if not isinstance(handler, dict):
                continue
            tokens = _parse_command(handler.get("command"))
            if handler.get("type") != "command" or not tokens:
                if handler.get("statusMessage") == HOOK_STATUS:
                    raise InstallError("Ambiguous CUX prompt hook command")
                continue
            if not tokens or tokens[-1] != intended_path:
                continue
            executable = tokens[0].rsplit("/", 1)[-1]
            managed = (len(tokens) == 4 and tokens[1:3] == ["-I", "-B"]
                       and (tokens[0] == intended_tokens[0]
                            or re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", executable)))
            if not managed:
                if (handler.get("statusMessage") == HOOK_STATUS
                        or tokens[0] == intended_tokens[0]
                        or re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", executable)):
                    raise InstallError("Ambiguous CUX prompt hook command")
                continue
            if (set(group) != {"hooks"}
                    or set(handler) - {"type", "command", "timeout", "statusMessage", "async"}
                    or handler.get("async", False) is not False):
                raise InstallError("CUX prompt hook must be global and synchronous")
            matches.append((group_index, handler_index))
    if len(matches) > 1:
        raise InstallError("Multiple CUX prompt hooks already target the managed script")
    new_handler = {"type": "command", "command": command, "timeout": HOOK_TIMEOUT, "statusMessage": HOOK_STATUS}
    if matches:
        group_index, handler_index = matches[0]
        group = event[group_index]
        handlers = group["hooks"]
        handlers[handler_index].update(new_handler)
    else:
        event.append({"hooks": [new_handler]})
    return (json.dumps(document, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def _selected_assets(kit_root: Path, indexed: dict[str, dict], code_home: Path, machine_id: str) -> list[dict]:
    profiles = _managed_profiles(kit_root, indexed)
    required = {
        "AGENTS.md", "developer-instructions.txt", "cux-v3/registry.json", f"cux-v3/tools/{HOOK_NAME}",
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
    hook_after = _patch_hooks(hooks_before, hook_command)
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
    integrations, _ = _integration_entries(kit_root, code_home, machine_id, executable)
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    return {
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
    }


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
    expected = expected_assets + expected_integrations
    planned = plan.get("entries")
    if not isinstance(planned, list) or planned != expected:
        raise InstallError("Install plan entries no longer match current source and target state")
    return expected, outputs


def _backup_root(code_home: Path) -> Path:
    parent = code_home / "cux-v3-backups"
    macos = parent / "macos"
    for directory in (parent, macos):
        _assert_no_symlink(directory)
        try:
            info = directory.lstat()
        except FileNotFoundError:
            directory.mkdir(mode=0o700)
            info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise InstallError(f"Backup path is not a directory: {directory}")
    return macos


def apply_plan(
    plan: dict,
    approved_sha256: str,
    kit_root: os.PathLike[str] | str,
    code_home: os.PathLike[str] | str,
    *,
    action: str = "apply",
) -> dict:
    """Apply an approved plan and retain only the copies needed for rollback."""
    kit_root = _absolute(kit_root)
    code_home = _absolute(code_home)
    if action not in ("apply", "update"):
        raise InstallError("Action must be apply or update")
    if not code_home.is_dir():
        raise InstallError("CODEX_HOME directory is missing")
    entries, outputs = _verify_plan(plan, approved_sha256, kit_root, code_home)

    current_by_target = {}
    for entry in entries:
        target = _target_path(code_home, entry["target"])
        current_bytes = _read_optional(target)
        current_hash = sha256(current_bytes) if current_bytes is not None else None
        if current_hash != entry["before_sha256"]:
            raise InstallError(f"Target changed after prepare: {entry['target']}")
        current_by_target[entry["target"]] = (target, current_bytes, current_hash)

    backup_parent = _backup_root(code_home)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    transaction_root = backup_parent / f"{stamp}-{uuid.uuid4().hex[:8]}"
    transaction_root.mkdir(mode=0o700)
    snapshot_root = transaction_root / "snapshot"
    snapshot_root.mkdir(mode=0o700)

    transaction_entries = []
    for entry in entries:
        target, current_bytes, current_hash = current_by_target[entry["target"]]
        before_mode = None
        snapshot_relative = None
        if current_bytes is not None and current_hash != entry["after_sha256"]:
            _, before_mode = _file_state(target)
            snapshot_relative = "snapshot/" + entry["target"]
            snapshot_path = _assert_below(transaction_root / snapshot_relative, transaction_root, label="Snapshot path")
            _atomic_write(snapshot_path, current_bytes, mode=0o600 if before_mode is None else before_mode)
            if sha256(snapshot_path.read_bytes()) != current_hash:
                raise InstallError(f"Backup verification failed: {entry['target']}")
        transaction_entries.append({
            **entry,
            "before_existed": current_bytes is not None,
            "before_mode": before_mode,
            "snapshot": snapshot_relative,
        })

    transaction = {
        "schema_version": SCHEMA_VERSION,
        "status": "applying",
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "kit_version": plan["kit_version"],
        "kit_root": str(kit_root),
        "codex_home": str(code_home),
        "source_manifest_sha256": plan["source_manifest_sha256"],
        "approved_plan_sha256": approved_sha256,
        "machine_id": plan["machine_id"],
        "hook_command": plan["hook_command"],
        "hook_review_required": True,
        "entries": transaction_entries,
    }
    transaction_path = transaction_root / "transaction.json"
    _atomic_json(transaction_path, transaction)

    try:
        for entry in entries:
            if entry["kind"] == "asset":
                source = _source_path(kit_root, entry["source"])
                source_bytes = source.read_bytes()
                if entry["transform"] == "machine_registry_projection_v1":
                    source_bytes = _project_registry(source_bytes, plan["machine_id"])
                elif entry["transform"] != "copy":
                    raise InstallError(f"Unsupported asset transform: {entry['transform']}")
                payload = source_bytes
            else:
                payload = outputs[entry["target"]]
            if sha256(payload) != entry["after_sha256"]:
                raise InstallError(f"Prepared output changed: {entry['target']}")
            target = _target_path(code_home, entry["target"])
            current = _read_optional(target)
            current_hash = sha256(current) if current is not None else None
            if current_hash == entry["after_sha256"]:
                continue
            if current_hash != entry["before_sha256"]:
                raise InstallError(f"Target changed during apply: {entry['target']}")
            default_mode = 0o600 if entry["target"] in ("config.toml", "hooks.json") else 0o644
            _atomic_write(target, payload, mode=default_mode)
            if sha256(target.read_bytes()) != entry["after_sha256"]:
                raise InstallError(f"Post-write SHA-256 mismatch: {entry['target']}")
        for entry in entries:
            target = _target_path(code_home, entry["target"])
            current, _ = _file_state(target)
            if current != entry["after_sha256"]:
                raise InstallError(f"Install verification failed: {entry['target']}")
    except Exception as exc:
        transaction["status"] = "partial_failure"
        state_bytes = _atomic_json(transaction_path, transaction)
        raise InstallError(
            f"Apply failed; rollback state is {transaction_path} "
            f"(sha256 {sha256(state_bytes)}): {exc}"
        ) from exc

    transaction["status"] = "applied"
    transaction["completed_at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    state_bytes = _atomic_json(transaction_path, transaction)
    return {
        "status": "APPLIED" if action == "apply" else "UPDATED",
        "transaction": str(transaction_path),
        "transaction_sha256": sha256(state_bytes),
        "backup": str(snapshot_root),
        "assets": sum(1 for entry in entries if entry["kind"] == "asset"),
        "changed_files": sum(1 for entry in entries if entry["before_sha256"] != entry["after_sha256"]),
        "hook_review_required": True,
        "new_session_required": True,
    }


def _load_transaction(path: os.PathLike[str] | str, approved_sha256: str | None = None) -> tuple[dict, bytes, Path]:
    transaction_path = _absolute(path)
    _assert_no_symlink(transaction_path)
    data = _read_optional(transaction_path)
    if data is None:
        raise InstallError("Transaction file is missing")
    digest = sha256(data)
    if approved_sha256 is not None and (not re.fullmatch(r"[a-f0-9]{64}", approved_sha256) or digest != approved_sha256):
        raise InstallError("Approved transaction SHA-256 mismatch")
    try:
        transaction = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InstallError("Transaction file is invalid UTF-8 JSON") from exc
    if not isinstance(transaction, dict) or transaction.get("schema_version") != SCHEMA_VERSION:
        raise InstallError("Unsupported transaction file")
    transaction_home = transaction.get("codex_home")
    if not isinstance(transaction_home, str):
        raise InstallError("Transaction CODEX_HOME is invalid")
    if not _path_below(transaction_path, _absolute(transaction_home)):
        raise InstallError("Transaction is outside its CODEX_HOME")
    return transaction, data, transaction_path


def verify_transaction(
    transaction_path: os.PathLike[str] | str,
    code_home: os.PathLike[str] | str,
) -> dict:
    transaction, data, path = _load_transaction(transaction_path)
    code_home = _absolute(code_home)
    if transaction.get("codex_home") != str(code_home):
        raise InstallError("Transaction belongs to another CODEX_HOME")
    _check_global_override(code_home)
    if transaction.get("status") != "applied":
        raise InstallError(f"Transaction is not complete: {transaction.get('status')}")
    entries = transaction.get("entries")
    if not isinstance(entries, list):
        raise InstallError("Transaction entries are invalid")
    for entry in entries:
        if not isinstance(entry, dict):
            raise InstallError("Transaction entry is invalid")
        target = _target_path(code_home, entry.get("target"))
        current, _ = _file_state(target)
        if current != entry.get("after_sha256"):
            raise InstallError(f"Installed file changed: {entry.get('target')}")
    return {
        "status": "VERIFIED",
        "transaction": str(path),
        "transaction_sha256": sha256(data),
        "verified_files": len(entries),
        "hook_review_required": bool(transaction.get("hook_review_required", True)),
    }


def rollback_transaction(
    transaction_path: os.PathLike[str] | str,
    approved_sha256: str,
    code_home: os.PathLike[str] | str,
) -> dict:
    transaction, data, path = _load_transaction(transaction_path, approved_sha256)
    code_home = _absolute(code_home)
    if transaction.get("codex_home") != str(code_home):
        raise InstallError("Transaction belongs to another CODEX_HOME")
    if transaction.get("status") not in ("applying", "partial_failure", "applied"):
        raise InstallError(f"Transaction cannot be rolled back: {transaction.get('status')}")
    entries = transaction.get("entries")
    if not isinstance(entries, list):
        raise InstallError("Transaction entries are invalid")

    transaction_root = path.parent
    restore_actions = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise InstallError("Transaction entry is invalid")
        target_relative = _relative(entry.get("target"), field="transaction target")
        target = _target_path(code_home, target_relative)
        current, _ = _file_state(target)
        allowed = {entry.get("before_sha256"), entry.get("after_sha256")}
        if current not in allowed:
            raise InstallError(f"Target changed after install; rollback refused: {target_relative}")
        before_hash = entry.get("before_sha256")
        after_hash = entry.get("after_sha256")
        if current == before_hash or before_hash == after_hash:
            continue
        if entry.get("before_existed") is True:
            snapshot_relative = _relative(entry.get("snapshot"), field="snapshot")
            snapshot = _assert_below(transaction_root.joinpath(*PurePosixPath(snapshot_relative).parts), transaction_root, label="Snapshot")
            snapshot_data = _read_optional(snapshot)
            if snapshot_data is None or sha256(snapshot_data) != before_hash:
                raise InstallError(f"Backup is missing or changed: {snapshot_relative}")
            before_mode = entry.get("before_mode")
            if not isinstance(before_mode, int):
                raise InstallError(f"Backup mode is invalid: {snapshot_relative}")
            restore_actions.append((target, snapshot_data, before_mode, current))
        elif current == after_hash:
            restore_actions.append((target, None, None, current))

    for target, snapshot_data, before_mode, expected_current in restore_actions:
        actual_current, _ = _file_state(target)
        if actual_current != expected_current:
            raise InstallError("Target changed during rollback; rollback stopped")
        if snapshot_data is not None:
            _atomic_write(target, snapshot_data, mode=before_mode)
        else:
            target.unlink()

    for entry in entries:
        target = _target_path(code_home, entry["target"])
        current, _ = _file_state(target)
        if current != entry.get("before_sha256"):
            raise InstallError(f"Rollback verification failed: {entry['target']}")
    return {
        "status": "ROLLED_BACK",
        "transaction": str(path),
        "transaction_sha256": sha256(data),
        "restored_files": sum(1 for entry in entries if entry.get("before_sha256") != entry.get("after_sha256")),
    }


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
            _atomic_write(output, data, mode=0o600)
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
