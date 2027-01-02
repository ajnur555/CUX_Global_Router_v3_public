#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Build portable Windows and macOS archives from a public CUX export."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat
import sys
import tarfile
import zipfile


REQUIRED = {
    "LICENSE",
    "cux-zones.json",
    "docs/ARCHITECTURE_MAP.md",
    "cux-v3/policies/TASK_SEPARATION.md",
    "cux-v3/templates/TASK_CARD.md",
    "cux-v3/templates/FEATURE_FLAGS_AND_SHADOW.md",
    "cux-v3/tools/cux_stream_guard.py",
}
ARCHIVES = ("CUX-Windows.zip", "CUX-macOS.tar.gz")
LICENSE_PATH = "LICENSE"
MPL_LICENSE_SIZE = 16726
MPL_LICENSE_SHA256 = "3f3d9e0024b1921b067d6f7f88deb4a60cbe7a78e76c64e3f1d7fc3b779b9d04"


def portable_path(value: object) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        raise ValueError("Invalid portable path")
    path = PurePosixPath(value)
    if path.is_absolute() or path.as_posix() != value or any(
        part in {".", ".."} or part.endswith((" ", ".")) or ":" in part
        or PureWindowsPath(part).is_reserved() for part in path.parts
    ):
        raise ValueError(f"Invalid portable path: {value}")
    parts = {part.casefold() for part in path.parts}
    if parts & {".git", ".cux", "private", "public-overrides", "backups", "__pycache__"} or (
        path.name.casefold() in {"manifest.json", "auth.json", ".env"}
        or (path.name.casefold() == "config.toml" and value != "tests/fixtures/config.toml")
        or path.name.casefold().startswith(".env.")
    ):
        raise ValueError(f"Non-portable path: {value}")
    return value


def source_bytes(root: Path, relative: str) -> bytes:
    path = root
    for part in PurePosixPath(relative).parts:
        path = path / part
        if path.is_symlink():
            raise ValueError(f"Symlink in source: {relative}")
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError(f"Not a regular file: {relative}")
    return path.read_bytes()


def load_export(root: Path) -> dict[str, bytes]:
    manifest_bytes = source_bytes(root, "manifest.json")
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise ValueError("Unsupported manifest schema")
    entries = manifest.get("files")
    if not isinstance(entries, list) or not entries:
        raise ValueError("Manifest has no file inventory")
    files = {"manifest.json": manifest_bytes}
    folded = {"manifest.json"}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("Invalid manifest entry")
        relative = portable_path(entry.get("path"))
        digest, size = entry.get("sha256"), entry.get("size")
        if relative.casefold() in folded:
            raise ValueError(f"Duplicate manifest path: {relative}")
        folded.add(relative.casefold())
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ValueError(f"Invalid SHA-256: {relative}")
        if type(size) is not int or size < 0:
            raise ValueError(f"Invalid size: {relative}")
        data = source_bytes(root, relative)
        if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"Manifest size or SHA-256 mismatch: {relative}")
        files[relative] = data
    if LICENSE_PATH not in REQUIRED:
        raise ValueError("The public MPL license is not required by the distribution builder")
    license_data = files.get(LICENSE_PATH)
    if license_data is None:
        raise ValueError("Required public MPL license is absent from the export manifest")
    if len(license_data) != MPL_LICENSE_SIZE or hashlib.sha256(license_data).hexdigest() != MPL_LICENSE_SHA256:
        raise ValueError("Required public MPL license does not match the approved Mozilla text")
    missing = REQUIRED - files.keys()
    if missing:
        raise ValueError("Required CUX assets absent: " + ", ".join(sorted(missing)))
    return files


def build(source: Path, output: Path) -> None:
    source, output = source.resolve(strict=True), output.resolve()
    if not source.is_dir() or source == output or source in output.parents or output in source.parents:
        raise ValueError("Source and output must be separate directory trees")
    files = load_export(source)
    output.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output / ARCHIVES[0], "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in sorted(files.items()):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | (0o755 if name.endswith(".sh") else 0o644)) << 16
            archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    with (output / ARCHIVES[1]).open("w+b") as raw:
        with gzip.GzipFile(filename="", mode="w", fileobj=raw, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
                for name, data in sorted(files.items()):
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    info.mode = 0o755 if name.endswith(".sh") else 0o644
                    info.mtime = 0
                    archive.addfile(info, io.BytesIO(data))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="public export directory with manifest.json")
    parser.add_argument("--output", required=True, type=Path, help="separate archive output directory")
    args = parser.parse_args()
    try:
        build(args.source, args.output)
    except (OSError, ValueError, UnicodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
