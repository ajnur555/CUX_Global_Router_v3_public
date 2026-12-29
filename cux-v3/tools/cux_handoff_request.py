"""Compatibility entry points for confirmed project task requests."""

from __future__ import annotations

from pathlib import Path
import sys

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)

from cux_artifacts_request import RequestFileError, _legacy_request, _read_bounded, read_request_file
