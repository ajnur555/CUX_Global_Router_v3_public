"""Shared operation context, errors and value checks for the handoff lifecycle."""
from __future__ import annotations

from contextvars import ContextVar
import os
import re
import sys
import uuid

_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_current = ContextVar("handoff_operation", default=None)


class HandoffError(ValueError):
    """Invalid input or an unsafe lifecycle transition."""


def _uuid(value: object, field: str) -> str:
    if not isinstance(value, str) or not _UUID.fullmatch(value):
        raise HandoffError(f"{field} must be a UUID")
    return str(uuid.UUID(value))


def _epoch_ms(value: object, field: str) -> int:
    if type(value) is not int or value <= 0:
        raise HandoffError(f"{field} must be positive Unix milliseconds")
    return value


def active():
    return _current.get() is not None


def _private_fs(path):
    if active():
        return None
    if os.name != "nt" and sys.platform == "darwin":
        import cux_macos_fs
        return cux_macos_fs
    if os.name != "nt" and sys.platform == "linux":
        import cux_linux_fs as linux
        return linux if linux.managed(path) else None
    return None
