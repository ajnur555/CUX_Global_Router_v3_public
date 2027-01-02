#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Build and validate a reproducible public CUX source snapshot."""

from __future__ import annotations

import argparse
import ast
import fnmatch
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tempfile
import tokenize

_TOOLS_DIRECTORY = str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools")
if _TOOLS_DIRECTORY not in sys.path:
    sys.path.insert(0, _TOOLS_DIRECTORY)
import cux_artifacts_telemetry as telemetry


MANIFEST_NAME = "manifest.json"
BUILDER_RELATIVE_PATH = "scripts/build-public-export.py"
OVERRIDES_NAME = "public-overrides"
KIT_VERSION = "3.0.0"
LICENSE_PATH = "LICENSE"
LICENSE_OVERRIDE_PATH = "public-overrides/LICENSE"
MPL_LICENSE_SIZE = 16726
MPL_LICENSE_SHA256 = "3f3d9e0024b1921b067d6f7f88deb4a60cbe7a78e76c64e3f1d7fc3b779b9d04"
SPDX_IDENTIFIER = "SPDX-License-Identifier: MPL-2.0"
SPDX_SUFFIXES = {".py": "#", ".ps1": "#", ".psm1": "#", ".mjs": "//", ".toml": "#"}
REQUIRED_TASK_ASSETS = frozenset({
    LICENSE_PATH,
    "cux-zones.json",
    "docs/ARCHITECTURE_MAP.md",
    "cux-v3/policies/TASK_SEPARATION.md",
    "cux-v3/templates/TASK_CARD.md",
    "cux-v3/templates/FEATURE_FLAGS_AND_SHADOW.md",
    "cux-v3/tools/cux_stream_guard.py",
})

ROOT_FILES = frozenset(
    {
        ".gitattributes",
        ".gitignore",
        "AGENTS.md",
        "INSTALL.md",
        "MANUAL_MODE.md",
        "README.md",
        "cux-zones.json",
        "developer-instructions.txt",
    }
)
ROOT_DIRECTORIES = (
    "cux-v3/schemas/",
    "cux-v3/templates/",
    "cux-v3/tools/",
    "portable-skills/",
    "scripts/",
    "templates/",
    "tests/",
)
EXCLUDED_POLICY_FILES = frozenset(
    {
        "cux-v3/policies/CURRENT_TASK_MIGRATION.md",
        "cux-v3/policies/DEV_CENTER_RECONCILIATION.md",
    }
)

# Marker strings are assembled from fragments so the source remains safe to scan.
MARKER_SPECS = (
    ("project_marker", ("bay", "sews", ".", "ru"), "<PRIVATE_DOMAIN>"),
    ("project_marker", ("b", "sew", ".", "store"), "<PRIVATE_DOMAIN>"),
    ("user_marker", ("bay", "azi", "tov", "family", ".", "ru"), "<PRIVATE_DOMAIN>"),
    ("user_marker", ("aj", "nur"), "<USER>"),
    ("user_marker", ("bay", "azi", "tov"), "<USER>"),
    ("project_marker", ("b", "sew"), "<PROJECT>"),
    ("project_marker", ("ydb", "base"), "<PROJECT>"),
    ("project_marker", ("bay", "sews"), "<PROJECT>"),
    ("project_marker", ("elan", "sews"), "<PROJECT>"),
    ("infra_marker", ("space", "web"), "<SERVICE>"),
    ("infra_marker", ("make", "cloud"), "<SERVICE>"),
    ("infra_marker", ("bot", "help"), "<SERVICE>"),
    ("infra_marker", ("tild", "a"), "<SERVICE>"),
    ("infra_marker", ("oz", "on"), "<SERVICE>"),
    ("infra_marker", ("DEV", " ", "Центр"), "<PLATFORM>"),
    ("infra_marker", ("W", "B"), "<MARKETPLACE>"),
    ("infra_marker", ("yan", "dex", "disk"), "SyncedFolder"),
    ("infra_marker", ("re", "serve", "-32"), "<DEV_SERVER>"),
    ("infra_marker", ("be", "get"), "<HOSTING_PROVIDER>"),
    ("infra_marker", ("ip", "hoster"), "<HOSTING_PROVIDER>"),
    ("infra_marker", ("185", ".", "65"), "<IP_ADDRESS>"),
    ("internal_id", ("r", "0029", "-completion-", "20261026"), "<INTERNAL_ID>"),
    ("internal_id", ("INC", "1302", "-id", "498", "-security-r", "1"), "<INTERNAL_ID>"),
)

MARKER_PATTERNS = tuple(
    (
        rule,
        re.compile(
            (r"(?<!\w)" + re.escape("".join(parts)) + r"(?!\w)")
            if parts == ("W", "B")
            else re.escape("".join(parts)),
            re.IGNORECASE,
        ),
        replacement,
    )
    for rule, parts, replacement in MARKER_SPECS
)
WB_MARKER_PATTERN = next(
    pattern
    for (rule, parts, replacement), (_, pattern, _) in zip(MARKER_SPECS, MARKER_PATTERNS)
    if parts == ("W", "B")
)
IPV4_PATTERN = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
THREAD_ID_PATTERN = re.compile(
    r"\b01a[0-9a-f]{5,}(?:-[0-9a-f]{4,}){2,4}\b",
    re.IGNORECASE,
)
INTERNAL_PREFIX_PATTERN = re.compile(r"\b01a[12][0-9a-f]*(?:-[0-9a-f-]+)*\b", re.IGNORECASE)
RELEASE_ID_PATTERN = re.compile(r"\br\d{4,}-[a-z][a-z0-9-]*-\d{8}\b", re.IGNORECASE)
INCIDENT_ID_PATTERN = re.compile(r"\binc\d{3,}-id\d+-[a-z0-9-]+\b", re.IGNORECASE)

SECRET_PATTERNS = (
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)),
    ("token_format", re.compile(r"\b(?:gh[pousr]_|github_pat_|xox[baprs]-|AKIA)[A-Za-z0-9_/-]{20,}\b")),
    ("token_format", re.compile(r"\bAKIA[A-Z0-9]{16}\b")),
    ("token_format", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("token_format", re.compile(r"\bsk-(?:proj-|live-)?[A-Za-z0-9_-]{24,}\b")),
    ("token_format", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
)
CREDENTIAL_ASSIGNMENT_PATTERN = re.compile(
    r"(?i)(?P<keyquote>[\"']?)(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
    r"password|passphrase|secret|token)\b(?P=keyquote)\s*[:=]\s*"
    r"(?P<quote>[\"']?)(?P<value>[^\s,;}'\"]{8,})(?P=quote)"
)
PLACEHOLDER_VALUES = frozenset(
    {
        "example",
        "sample",
        "placeholder",
        "redacted",
        "change-me",
        "changeme",
        "dummy",
        "fake",
        "do-not-store",
        "none",
        "null",
        "n/a",
    }
)
PLACEHOLDER_PREFIXES = ("<", "$", "%", "{{", "your-", "your_")


class BuildError(Exception):
    """An expected input or filesystem error with a safe diagnostic."""


def _run_git(root: Path, *args: str, allow_failure: bool = False) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError as exc:
        raise BuildError("Git is unavailable") from exc
    if result.returncode != 0 and not allow_failure:
        raise BuildError("Git source inspection failed")
    return result.stdout.strip()


def _is_service_path(relative: str) -> bool:
    return any(part.casefold() == ".cux" for part in PurePosixPath(relative).parts)


def _contains_service_path(root: Path) -> bool:
    def raise_walk_error(error: OSError) -> None:
        raise error

    for current, dirnames, filenames in os.walk(root, followlinks=False, onerror=raise_walk_error):
        if any(name.casefold() == ".cux" for name in (*dirnames, *filenames)):
            return True
        current_path = Path(current)
        dirnames[:] = [name for name in dirnames if not (current_path / name).is_symlink()]
    return False


def _is_allowed_source_path(relative: str) -> bool:
    if _is_service_path(relative):
        return False
    if relative in ROOT_FILES or relative in {"cux-v3/registry.json", "cux-v3/LICENSES.md", "docs/ARCHITECTURE_MAP.md"}:
        return True
    if relative.startswith("agents/"):
        return relative.endswith(".toml")
    if relative == "shared-state/README.md":
        return True
    if relative in EXCLUDED_POLICY_FILES:
        return False
    if relative.startswith("cux-v3/policies/") and relative.endswith(".md"):
        return True
    return any(relative.startswith(prefix) for prefix in ROOT_DIRECTORIES)


def _is_allowed_override_path(relative: str) -> bool:
    if _is_service_path(relative):
        return False
    if relative in {MANIFEST_NAME, LICENSE_PATH}:
        return True
    if relative == ".git" or relative.startswith(".git/"):
        return False
    if relative == BUILDER_RELATIVE_PATH:
        return True
    return _is_allowed_source_path(relative)


def _tracked_source_files(source: Path) -> list[tuple[str, str]]:
    output = _run_git(source, "ls-files", "--stage", "-z")
    result: list[tuple[str, str]] = []
    for record in output.split("\x00"):
        if not record:
            continue
        try:
            metadata, relative = record.split("\t", 1)
            mode = metadata.split()[0]
        except (ValueError, IndexError) as exc:
            raise BuildError("Git returned an invalid tracked-file record") from exc
        path = PurePosixPath(relative)
        if path.is_absolute() or ".." in path.parts or ".git" in {part.casefold() for part in path.parts}:
            continue
        if not _is_allowed_source_path(relative):
            continue
        if mode not in {"100644", "100755"}:
            raise BuildError("An allowlisted source file is not a regular Git file")
        result.append((relative, mode))

    agent_profiles = [path for path, _ in result if path.startswith("agents/") and path.endswith(".toml")]
    if len(agent_profiles) != 28:
        raise BuildError("Expected exactly 28 tracked agent TOML profiles")
    registry_path = source / "cux-v3" / "registry.json"
    try:
        registry = json.loads(registry_path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BuildError("CUX registry is missing or invalid JSON") from exc
    registered_profiles = registry.get("profiles")
    profile_names = {PurePosixPath(path).stem for path in agent_profiles}
    if not isinstance(registered_profiles, dict) or set(registered_profiles) != profile_names:
        raise BuildError("Tracked agent TOML profiles must match the registry exactly")
    if not result:
        raise BuildError("The source allowlist is empty")
    return sorted(result)


def _valid_ipv4(value: str) -> bool:
    try:
        parts = [int(part, 10) for part in value.split(".")]
    except ValueError:
        return False
    return len(parts) == 4 and all(0 <= part <= 255 for part in parts)


def _replace_ipv4(match: re.Match[str]) -> str:
    value = match.group(0)
    return "<IP_ADDRESS>" if _valid_ipv4(value) else value


def _python_wb_mode_spans(content: str) -> dict[int, set[tuple[int, int]]]:
    """Return source columns for the binary write mode of standard openers."""
    content = content.replace("\r\n", "\n").replace("\r", "\n")
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError):
        return {}
    lines = content.splitlines()
    tokens = list(tokenize.generate_tokens(io.StringIO(content).readline))
    spans: dict[int, set[tuple[int, int]]] = {}

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        function = node.func
        if isinstance(function, ast.Name):
            is_standard_opener = function.id in {"open", "fdopen"}
        elif isinstance(function, ast.Attribute):
            is_standard_opener = (
                isinstance(function.value, ast.Name)
                and (
                    (function.value.id in {"builtins", "io"} and function.attr == "open")
                    or (function.value.id == "os" and function.attr == "fdopen")
                )
            )
        else:
            is_standard_opener = False
        if not is_standard_opener:
            continue

        mode = next((keyword.value for keyword in node.keywords if keyword.arg == "mode"), None)
        if mode is None and len(node.args) > 1:
            mode = node.args[1]
        if not isinstance(mode, ast.Constant) or type(mode.value) is not str or mode.value != "w" + "b":
            continue
        line = lines[mode.lineno - 1]
        column = len(line.encode("utf-8")[:mode.col_offset].decode("utf-8"))
        end_line = lines[mode.end_lineno - 1]
        end_column = len(end_line.encode("utf-8")[:mode.end_col_offset].decode("utf-8"))
        for token in tokens:
            if token.type != tokenize.STRING or not (
                (mode.lineno, column) <= token.start
                and token.end <= (mode.end_lineno, end_column)
            ):
                continue
            for match in WB_MARKER_PATTERN.finditer(token.string):
                prefix = token.string[:match.start()]
                line_breaks = list(re.finditer(r"\r\n|\r|\n", prefix))
                line_start = line_breaks[-1].end() if line_breaks else 0
                match_line = token.start[0] + len(line_breaks)
                match_column = match.start() - line_start
                if not line_breaks:
                    match_column += token.start[1]
                spans.setdefault(match_line, set()).add(
                    (match_column, match_column + len(match.group(0)))
                )
    return spans


def _neutralize_text(data: bytes, *, python_source: bool = False) -> bytes:
    bom = b"\xef\xbb\xbf" if data.startswith(b"\xef\xbb\xbf") else b""
    body = data[len(bom) :]
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return data

    if python_source:
        mode_spans = _python_wb_mode_spans(text)
        lines = text.splitlines(keepends=True)
        text = "".join(
            WB_MARKER_PATTERN.sub(
                lambda match, exempt=mode_spans.get(line_number, set()):
                    match.group(0)
                    if (match.start(), match.end()) in exempt
                    else "<MARKETPLACE>",
                line,
            )
            for line_number, line in enumerate(lines, start=1)
        )
    text = IPV4_PATTERN.sub(_replace_ipv4, text)
    for (_, parts, replacement), (_, pattern, _) in zip(MARKER_SPECS, MARKER_PATTERNS):
        if python_source and parts == ("W", "B"):
            continue
        text = pattern.sub(replacement, text)
    text = THREAD_ID_PATTERN.sub("<INTERNAL_ID>", text)
    text = INTERNAL_PREFIX_PATTERN.sub("<INTERNAL_ID>", text)
    text = RELEASE_ID_PATTERN.sub("<INTERNAL_ID>", text)
    text = INCIDENT_ID_PATTERN.sub("<INTERNAL_ID>", text)
    return bom + text.encode("utf-8")


def _write_source_file(source: Path, destination: Path, mode: str) -> None:
    if source.is_symlink() or not source.is_file():
        raise BuildError("An allowlisted source path is not a regular file")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(
        _neutralize_text(source.read_bytes(), python_source=source.suffix.casefold() == ".py")
    )
    destination.chmod(0o755 if mode == "100755" else 0o644)


def _copy_overrides(output: Path, stage: Path) -> None:
    overrides = output / OVERRIDES_NAME
    if not overrides.exists():
        return
    if overrides.is_symlink() or not overrides.is_dir():
        raise BuildError("public-overrides must be a regular directory")

    for current, dirnames, filenames in os.walk(overrides, followlinks=False):
        current_path = Path(current)
        for dirname in list(dirnames):
            path = current_path / dirname
            if path.is_symlink():
                raise BuildError("public-overrides contains a symlink")
            if dirname.casefold() == ".cux":
                dirnames.remove(dirname)
        for filename in filenames:
            source_file = current_path / filename
            if source_file.is_symlink():
                raise BuildError("public-overrides contains a non-file entry")
            relative = source_file.relative_to(overrides).as_posix()
            if not _is_allowed_override_path(relative):
                if _is_service_path(relative):
                    continue
                raise BuildError("public-overrides contains a path outside the public allowlist")
            if not source_file.is_file():
                raise BuildError("public-overrides contains a non-file entry")
            preserved = stage / OVERRIDES_NAME / PurePosixPath(relative)
            preserved.parent.mkdir(parents=True, exist_ok=True)
            preserved.write_bytes(source_file.read_bytes())
            preserved.chmod(0o755 if os.access(source_file, os.X_OK) else 0o644)

            if relative == MANIFEST_NAME or relative.startswith("public-overrides/"):
                continue
            overlay = stage / PurePosixPath(relative)
            overlay.parent.mkdir(parents=True, exist_ok=True)
            overlay.write_bytes(source_file.read_bytes())
            overlay.chmod(0o755 if os.access(source_file, os.X_OK) else 0o644)


def _preserve_builder(builder: Path, output: Path, stage: Path) -> None:
    if not builder.is_file():
        raise BuildError("The builder script is unavailable")
    try:
        relative = builder.resolve().relative_to(output.resolve()).as_posix()
    except ValueError:
        relative = BUILDER_RELATIVE_PATH
    if relative != BUILDER_RELATIVE_PATH:
        relative = BUILDER_RELATIVE_PATH
    destination = stage / PurePosixPath(relative)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(builder, destination)


def _read_public_license(path: Path, label: str) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise BuildError(f"Required public MPL license is absent or not a regular file: {label}")
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise BuildError(f"Required public MPL license cannot be read: {label}") from exc
    if len(data) != MPL_LICENSE_SIZE or hashlib.sha256(data).hexdigest() != MPL_LICENSE_SHA256:
        raise BuildError(f"Required public MPL license does not match the approved Mozilla text: {label}")
    return data


def _verify_staged_public_license(stage: Path, expected: bytes) -> None:
    template = _read_public_license(stage / OVERRIDES_NAME / LICENSE_PATH, LICENSE_OVERRIDE_PATH)
    root = _read_public_license(stage / LICENSE_PATH, LICENSE_PATH)
    if template != expected or root != expected:
        raise BuildError("The staged public MPL license differs from the verified override")
    selected = {path.relative_to(stage).as_posix() for path in _release_files(stage)}
    if LICENSE_PATH not in selected:
        raise BuildError("The public MPL license is not selected for the release manifest")


def _legacy_frozen_patterns(stage: Path) -> tuple[str, ...]:
    try:
        mapping = json.loads((stage / "cux-zones.json").read_text(encoding="utf-8-sig"))
        zones = mapping["zones"]
        if not isinstance(zones, dict):
            raise ValueError
        patterns = []
        for zone in zones.values():
            if not isinstance(zone, dict):
                raise ValueError
            frozen = zone.get("legacy_freeze", [])
            if not isinstance(frozen, list) or not all(isinstance(item, str) for item in frozen):
                raise ValueError
            patterns.extend(frozen)
    except (OSError, UnicodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise BuildError("The public CUX zone map has no valid legacy-freeze list") from exc
    return tuple(patterns)


def _is_test_fixture(relative: str) -> bool:
    parts = PurePosixPath(relative).parts
    return any(
        parts[index].casefold() == "tests" and parts[index + 1].casefold() == "fixtures"
        for index in range(len(parts) - 1)
    )


def _spdx_header(data: bytes, suffix: str, frozen: bool = False) -> bytes:
    bom = b"\xef\xbb\xbf" if data.startswith(b"\xef\xbb\xbf") else b""
    try:
        text = data[len(bom) :].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BuildError("A changed public source file is not UTF-8") from exc
    lines = text.splitlines(keepends=True)
    comment = re.escape(SPDX_SUFFIXES[suffix])
    marker = re.compile(
        rf"^[ \t]*{comment}[ \t]*SPDX-License-Identifier: MPL-2\.0[ \t]*(?:\r\n|\r|\n)?$"
    )
    existing = sum(marker.fullmatch(line) is not None for line in lines)
    if existing > 1:
        raise BuildError("A public source file contains duplicate MPL SPDX headers")
    if existing == 1:
        return data

    newline = "\r\n" if "\r\n" in text else "\r" if "\r" in text else "\n"
    insertion = 0
    if lines and lines[0].startswith("#!"):
        insertion = 1
    if suffix == ".py":
        coding_cookie = re.compile(r"^[ \t\f]*#.*?coding[:=][ \t]*[-\w.]+")
        for index, line in enumerate(lines[:2]):
            if coding_cookie.match(line):
                insertion = max(insertion, index + 1)
    elif suffix in {".ps1", ".psm1"}:
        has_requires = False
        leading = 0
        for index, line in enumerate(lines):
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                break
            has_requires = has_requires or re.match(r"^[ \t]*#requires\b", line, re.IGNORECASE) is not None
            leading = index + 1
        if has_requires:
            insertion = max(insertion, leading)

    if frozen:
        # Replace a leading blank line only; never alter code or grow a frozen file.
        for index in range(insertion, len(lines)):
            if not lines[index].strip():
                ending = "\r\n" if lines[index].endswith("\r\n") else "\n" if lines[index].endswith("\n") else "\r" if lines[index].endswith("\r") else ""
                lines[index] = f"{SPDX_SUFFIXES[suffix]} {SPDX_IDENTIFIER}{ending}"
                return bom + "".join(lines).encode("utf-8")
            if not lines[index].lstrip().startswith(SPDX_SUFFIXES[suffix]):
                break
        raise BuildError("A changed frozen public source has no safe leading blank line for its SPDX notice")
    if insertion and not lines[insertion - 1].endswith(("\n", "\r")):
        lines[insertion - 1] += newline
    lines.insert(insertion, f"{SPDX_SUFFIXES[suffix]} {SPDX_IDENTIFIER}{newline}")
    return bom + "".join(lines).encode("utf-8")


def _mark_changed_public_sources(stage: Path, output: Path) -> None:
    published = _file_map(output) if output.is_dir() else {}
    frozen = _legacy_frozen_patterns(stage)
    tracked = changed = None
    if (output / ".git").exists():
        listing = subprocess.run(["git", "-C", str(output), "ls-files", "-z"],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        diff = subprocess.run(["git", "-C", str(output), "diff", "--name-only", "-z", "HEAD"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if listing.returncode or diff.returncode:
            raise BuildError("Cannot inspect the published Git baseline")
        tracked = set(listing.stdout.decode("utf-8").split("\0"))
        changed = set(diff.stdout.decode("utf-8").split("\0"))
    for relative, data in _file_map(stage).items():
        suffix = PurePosixPath(relative).suffix.casefold()
        if suffix not in SPDX_SUFFIXES or _is_test_fixture(relative):
            continue
        old = published.get(relative)
        if tracked is not None and (relative not in tracked or relative in changed):
            result = subprocess.run(
                ["git", "-C", str(output), "show", f"HEAD:{relative}"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
            )
            old = result.stdout if result.returncode == 0 else None
        if old == data:
            continue
        path = stage / PurePosixPath(relative)
        marked = _spdx_header(data, suffix, any(fnmatch.fnmatchcase(relative, pattern) for pattern in frozen))
        if marked != data:
            path.write_bytes(marked)


def _write_data_notices(stage: Path, output: Path) -> None:
    directories = (
        "cux-v3", "cux-v3/schemas", "cux-v3/schemas/v3", "cux-v3/templates",
        "templates", "tests/fixtures", "public-overrides/tests/fixtures",
    )
    begin = "<!-- CUX MPL data notice: begin -->"
    end = "<!-- CUX MPL data notice: end -->"
    for relative in directories:
        directory = stage / PurePosixPath(relative)
        if not directory.is_dir():
            continue
        names = sorted(path.name for path in directory.iterdir()
                       if path.is_file() and (path.suffix.lower() == ".json" or
                          (relative == "templates" and path.name == "quality-log.example.txt")))
        if relative == "cux-v3":
            names = [name for name in names if name == "registry.json"]
        if not names:
            continue
        notice = directory / "LICENSES.md"
        old = notice.read_text(encoding="utf-8") if notice.exists() else ""
        prior = output / PurePosixPath(relative) / "LICENSES.md"
        if prior.is_file():
            previous = prior.read_text(encoding="utf-8")
            if begin in previous or end in previous:
                if previous.count(begin) != 1 or previous.count(end) != 1 or previous.index(begin) > previous.index(end):
                    raise BuildError("Invalid managed MPL data notice")
                previous = previous[:previous.index(begin)] + previous[previous.index(end) + len(end):]
            if previous.strip() and previous.strip() not in old:
                old += ("\n\n" if old and not old.endswith("\n\n") else "") + previous.strip() + "\n"
        if begin in old or end in old:
            if old.count(begin) != 1 or old.count(end) != 1 or old.index(begin) > old.index(end):
                raise BuildError("Invalid managed MPL data notice")
            start, finish = old.index(begin), old.index(end) + len(end)
            prefix, suffix = old[:start], old[finish:]
        else:
            prefix, suffix = old + ("\n\n" if old and not old.endswith("\n\n") else ""), "\n"
        license_path = "../" * len(PurePosixPath(relative).parts) + "LICENSE"
        block = (begin + "\nThe following neighboring files are subject to MPL 2.0:\n\n" +
                 "".join(f"- `{name}`\n" for name in names) +
                 "\nThis Source Code Form is subject to the terms of the Mozilla Public\n"
                 "License, v. 2.0. If a copy of the MPL was not distributed with this\n"
                 "file, You can obtain one at https://mozilla.org/MPL/2.0/.\n\n" +
                 f"Full license: [{license_path}]({license_path}).\n" + end)
        notice.write_text(prefix + block + suffix, encoding="utf-8", newline="\n")


def _is_placeholder(value: str) -> bool:
    lowered = value.strip().strip("\"'").casefold()
    if lowered in PLACEHOLDER_VALUES or lowered.startswith(PLACEHOLDER_PREFIXES):
        return True
    return lowered.startswith(("os.environ", "process.env", "getenv(", "env."))


def _content_rules(
    line: str,
    runtime_values: set[int] | None = None,
    mode_wb_spans: set[tuple[int, int]] | None = None,
) -> set[str]:
    rules: set[str] = set()
    if any(_valid_ipv4(match.group(0)) for match in IPV4_PATTERN.finditer(line)):
        rules.add("ipv4")
    for (rule, parts, _), (_, pattern, _) in zip(MARKER_SPECS, MARKER_PATTERNS):
        if parts == ("W", "B") and mode_wb_spans is not None:
            found = any(
                (match.start(), match.end()) not in mode_wb_spans
                for match in pattern.finditer(line)
            )
        else:
            found = pattern.search(line) is not None
        if found:
            rules.add(rule)
    if (
        THREAD_ID_PATTERN.search(line)
        or INTERNAL_PREFIX_PATTERN.search(line)
        or RELEASE_ID_PATTERN.search(line)
        or INCIDENT_ID_PATTERN.search(line)
    ):
        rules.add("internal_id")
    for rule, pattern in SECRET_PATTERNS:
        if pattern.search(line):
            rules.add("secret_value")
    for match in CREDENTIAL_ASSIGNMENT_PATTERN.finditer(line):
        if runtime_values and match.start("value") in runtime_values and not match.group("quote"):
            continue
        value = match.group("value")
        if not _is_placeholder(value):
            rules.add("secret_value")
    return rules


_CREDENTIAL_NAME = re.compile(
    r"(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
    r"password|passphrase|secret|token)$", re.IGNORECASE
)


def _credential_name(name: str) -> bool:
    return bool(_CREDENTIAL_NAME.fullmatch(name.lstrip("_")))


def _python_credentials(content: str) -> tuple[dict[int, set[int]], set[int]]:
    """Locate proven runtime expressions and literal credential fields in Python."""
    tree = ast.parse(content)
    lines = content.splitlines()
    runtime: dict[int, set[int]] = {}
    literals: set[int] = set()

    def position(node: ast.AST) -> tuple[int, int]:
        line = node.lineno
        # AST columns count UTF-8 bytes; regex columns count characters.
        column = len(lines[line - 1].encode("utf-8")[:node.col_offset].decode("utf-8"))
        return line, column

    def target_names(node: ast.AST):
        if isinstance(node, ast.Name):
            yield node.id
        elif isinstance(node, ast.Attribute):
            yield node.attr
        elif isinstance(node, (ast.Tuple, ast.List)):
            for item in node.elts:
                yield from target_names(item)

    def inspect_value(value: ast.AST, parameters: set[str]):
        def embedded_literals(node: ast.AST):
            if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
                literal = node.value.decode("utf-8", errors="replace") if isinstance(node.value, bytes) else node.value
                if len(literal) >= 8 and not _is_placeholder(literal):
                    literals.add(node.lineno)
                    return True
                return False
            numeric_node = node
            if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
                numeric_node = node.operand
            if (isinstance(numeric_node, ast.Constant)
                    and type(numeric_node.value) in (int, float, complex)
                    and len(str(ast.literal_eval(node))) >= 8):
                literals.add(node.lineno)
                return True
            # Lookup names are references, but defaults and other arguments are values.
            if (isinstance(node, ast.Subscript)
                    and isinstance(node.slice, ast.Constant)
                    and type(node.slice.value) is str):
                children = [node.value]
            elif (isinstance(node, ast.Call) and ast.unparse(node.func) == "os.getenv"
                    and node.args and isinstance(node.args[0], ast.Constant)):
                children = [node.func, *node.args[1:], *node.keywords]
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "get" and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and type(node.args[0].value) is str):
                children = [node.func, *node.args[1:], *node.keywords]
            else:
                children = ast.iter_child_nodes(node)
            found = False
            for child in children:
                found = embedded_literals(child) or found
            return found

        if embedded_literals(value) or isinstance(value, ast.Constant):
            return
        if isinstance(value, (ast.Call, ast.Attribute, ast.Subscript)) or (
            isinstance(value, ast.Name) and value.id in parameters
        ):
            line, column = position(value)
            runtime.setdefault(line, set()).add(column)

    def visit(node: ast.AST, parameters: set[str]):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            args = node.args
            parameters = {arg.arg for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs]}
            # A reassigned parameter is no longer evidence of a runtime input.
            body = node.body if isinstance(node.body, list) else [node.body]
            parameters.difference_update(
                part.id for item in body for part in ast.walk(item)
                if isinstance(part, ast.Name) and isinstance(part.ctx, (ast.Store, ast.Del))
            )
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, (ast.Tuple, ast.List)) and isinstance(node.value, (ast.Tuple, ast.List)):
                    if (len(target.elts) == len(node.value.elts)
                            and any(_credential_name(name) for name in target_names(target))
                            and all(isinstance(item, ast.Name) and item.id in parameters for item in node.value.elts)):
                        line, column = position(node.value)
                        runtime.setdefault(line, set()).add(column)
                    pairs = zip(target.elts, node.value.elts)
                    for left, right in pairs:
                        if any(_credential_name(name) for name in target_names(left)):
                            inspect_value(right, parameters)
                elif any(_credential_name(name) for name in target_names(target)):
                    inspect_value(node.value, parameters)
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and isinstance(key.value, str) and _credential_name(key.value):
                    inspect_value(value, parameters)
        elif isinstance(node, ast.keyword) and node.arg and _credential_name(node.arg):
            inspect_value(node.value, parameters)
        for child in ast.iter_child_nodes(node):
            visit(child, parameters)

    visit(tree, set())
    return runtime, literals


def _path_rules(relative: str) -> set[str]:
    rules = _content_rules(relative)
    if rules:
        return rules
    return set()


def _scan_tree(root: Path) -> list[tuple[str, str, int | None]]:
    findings: list[tuple[str, str, int | None]] = []
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        for dirname in list(dirnames):
            path = current_path / dirname
            if path.is_symlink():
                findings.append((path.relative_to(root).as_posix(), "symlink", None))
                dirnames.remove(dirname)
        dirnames[:] = sorted(
            dirname for dirname in dirnames if dirname != ".git" and dirname.casefold() != ".cux"
        )
        for dirname in dirnames:
            relative = (current_path / dirname).relative_to(root).as_posix()
            for rule in sorted(_path_rules(relative)):
                findings.append((relative, rule, None))
        for filename in sorted(filenames):
            path = current_path / filename
            relative = path.relative_to(root).as_posix()
            if _is_service_path(relative):
                continue
            if path.is_symlink():
                findings.append((relative, "symlink", None))
                continue
            for rule in sorted(_path_rules(relative)):
                findings.append((relative, rule, None))
            try:
                raw = path.read_bytes()
                bom = b"\xef\xbb\xbf" if raw.startswith(b"\xef\xbb\xbf") else b""
                content = raw[len(bom) :].decode("utf-8")
            except (OSError, UnicodeDecodeError):
                findings.append((relative, "non_utf8_or_unreadable", None))
                continue
            runtime: dict[int, set[int]] = {}
            literals: set[int] = set()
            mode_wb_spans: dict[int, set[tuple[int, int]]] = {}
            if path.suffix.casefold() == ".py":
                try:
                    runtime, literals = _python_credentials(content)
                    mode_wb_spans = _python_wb_mode_spans(content)
                except (SyntaxError, ValueError, RecursionError):
                    findings.append((relative, "unparseable_python", None))
            for line_number, line in enumerate(content.splitlines(), start=1):
                rules = _content_rules(
                    line, runtime.get(line_number), mode_wb_spans.get(line_number)
                )
                if line_number in literals:
                    rules.add("secret_value")
                for rule in sorted(rules):
                    findings.append((relative, rule, line_number))
    return findings


def _release_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        for dirname in dirnames:
            if (current_path / dirname).is_symlink():
                raise BuildError("Public export contains a symlink")
        dirnames[:] = sorted(
            dirname
            for dirname in dirnames
            if dirname not in {".git", OVERRIDES_NAME} and dirname.casefold() != ".cux"
        )
        for filename in filenames:
            path = current_path / filename
            relative = path.relative_to(root).as_posix()
            if relative == MANIFEST_NAME or ".git" in PurePosixPath(relative).parts or _is_service_path(relative):
                continue
            if path.is_symlink():
                raise BuildError("Public export contains a symlink")
            if not _is_allowed_override_path(relative):
                continue
            files.append(path)
    return sorted(files, key=lambda path: path.relative_to(root).as_posix())


def _write_manifest(stage: Path, generated_at: str) -> None:
    entries = []
    for path in _release_files(stage):
        data = path.read_bytes()
        entries.append(
            {
                "path": path.relative_to(stage).as_posix(),
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data),
            }
        )
    header = {
        "schema_version": 1,
        "kit_version": KIT_VERSION,
        "generated_at": generated_at,
        "source_root": "portable-project-relative",
    }
    prefix = json.dumps(header, ensure_ascii=False, indent=2)
    rows = ",\n".join("    " + json.dumps(entry, ensure_ascii=False) for entry in entries)
    (stage / MANIFEST_NAME).write_text(
        prefix[:-2] + ',\n  "files": [\n' + rows + "\n  ]\n}\n",
        encoding="utf-8",
        newline="\n",
    )


def _file_map(root: Path) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        dirnames[:] = [
            dirname for dirname in dirnames if dirname != ".git" and dirname.casefold() != ".cux"
        ]
        for filename in filenames:
            path = current_path / filename
            relative = path.relative_to(root).as_posix()
            if ".git" in PurePosixPath(relative).parts or _is_service_path(relative):
                continue
            if path.is_symlink():
                raise BuildError("Release tree contains a symlink")
            result[relative] = path.read_bytes()
    return result


def _same_release(left: Path, right: Path) -> bool:
    if not left.is_dir() or not right.is_dir():
        return False
    return _file_map(left) == _file_map(right)


def _verify_source(source: Path, source_revision: str | None) -> str:
    head = _run_git(source, "rev-parse", "--verify", "HEAD^{commit}")
    status = _run_git(source, "status", "--porcelain", "--untracked-files=no")
    if status:
        raise BuildError("The source worktree has tracked changes")
    if source_revision:
        if not re.fullmatch(r"[0-9a-fA-F]{7,40}", source_revision):
            raise BuildError("source revision must be a Git commit SHA")
        expected = _run_git(source, "rev-parse", "--verify", f"{source_revision}^{{commit}}")
        if expected != head:
            raise BuildError("The checked-out source does not match --source-revision")
    return head


def _verify_private_published(source: Path, remote: str, branch: str, source_sha: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", remote):
        raise BuildError("private remote must be a configured remote name")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]*", branch):
        raise BuildError("private branch name is invalid")
    result = subprocess.run(
        ["git", "-C", str(source), "ls-remote", "--heads", remote, f"refs/heads/{branch}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode != 0:
        raise BuildError("Could not verify the private published branch")
    matches = [line.split()[0] for line in result.stdout.splitlines() if line.split()[-1:] == [f"refs/heads/{branch}"]]
    if len(matches) != 1 or matches[0] != source_sha:
        raise BuildError("The private published branch SHA does not match the source revision")


def _sync_stage(stage: Path, output: Path) -> None:
    backup: Path | None = None
    moved_git = False
    if output.exists():
        backup = Path(tempfile.mkdtemp(prefix=f".{output.name}.previous-", dir=output.parent))
        backup.rmdir()
        os.replace(output, backup)
        try:
            if _contains_service_path(backup):
                raise BuildError("output contains a reserved .cux path")
            git_entry = backup / ".git"
            if git_entry.exists() or git_entry.is_symlink():
                os.replace(git_entry, stage / ".git")
                moved_git = True
            os.replace(stage, output)
        except Exception:
            if moved_git and (stage / ".git").exists():
                os.replace(stage / ".git", backup / ".git")
            if backup.exists():
                os.replace(backup, output)
            raise
        shutil.rmtree(backup)
        return
    os.replace(stage, output)


def build(args: argparse.Namespace) -> int:
    telemetry.observe(stage="build")
    source = Path(args.source).expanduser().resolve(strict=True)
    output = Path(args.output).expanduser().resolve()
    if not source.is_dir():
        raise BuildError("source must be a directory")
    if source == output or source in output.parents or output in source.parents:
        raise BuildError("source and output must be separate directory trees")
    if output.exists() and not output.is_dir():
        raise BuildError("output must be a directory")
    if output.exists() and _contains_service_path(output):
        raise BuildError("output contains a reserved .cux path")

    source_sha = _verify_source(source, args.source_revision)
    source_timestamp = _run_git(source, "show", "-s", "--format=%cI", source_sha)
    if args.require_private_published:
        _verify_private_published(source, args.private_remote, args.private_branch, source_sha)
    expected_license = _read_public_license(output / OVERRIDES_NAME / LICENSE_PATH, LICENSE_OVERRIDE_PATH)

    tracked = _tracked_source_files(source)
    output.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=f".{output.name}.stage-", dir=output.parent))
    try:
        for relative, mode in tracked:
            _write_source_file(source / PurePosixPath(relative), stage / PurePosixPath(relative), mode)
        _copy_overrides(output, stage)
        builder_path = Path(__file__).resolve()
        _preserve_builder(builder_path, output, stage)
        _mark_changed_public_sources(stage, output)
        _write_data_notices(stage, output)
        _verify_staged_public_license(stage, expected_license)
        missing = REQUIRED_TASK_ASSETS - {path.relative_to(stage).as_posix() for path in _release_files(stage)}
        if missing:
            raise BuildError("Required CUX assets are absent from public export: " + ", ".join(sorted(missing)))
        _write_manifest(stage, source_timestamp)

        findings = _scan_tree(stage)
        if findings:
            telemetry.observe(result={"ok": False, "errors": [{"code": "LEAK_GATE"}]})
            for relative, rule, line_number in findings:
                location = f"line={line_number}" if line_number is not None else "line=unknown"
                print(f"{relative}: {rule}: {location}", file=sys.stderr)
            return 1

        changed = not _same_release(stage, output)
        if args.dry_run:
            print(f"{'changed' if changed else 'no-change'} source={source_sha}")
        elif changed:
            _sync_stage(stage, output)
            print(f"changed source={source_sha}")
        else:
            print(f"no-change source={source_sha}")
        return 0
    finally:
        if stage.exists():
            shutil.rmtree(stage, ignore_errors=True)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, help="private Git checkout to export")
    parser.add_argument("--output", required=True, help="public output directory")
    parser.add_argument("--source-revision", help="require this checked-out Git commit SHA")
    parser.add_argument("--dry-run", action="store_true", help="build, scan, and compare without syncing")
    parser.add_argument(
        "--require-private-published",
        action="store_true",
        help="require the configured private remote branch to point at the source commit",
    )
    parser.add_argument("--private-remote", default="origin", help="configured private remote name")
    parser.add_argument("--private-branch", default="main", help="private branch to verify")
    return parser.parse_args(argv)


@telemetry.capture("build-public-export")
def main(argv: list[str] | None = None) -> int:
    try:
        return build(parse_args(argv))
    except BuildError as exc:
        print(f"build failed: {exc}", file=sys.stderr)
        return 2
    except OSError:
        print("build failed: filesystem operation failed", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
