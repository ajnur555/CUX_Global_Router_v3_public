"""OS-protected keys and immutable request records for device grants."""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import sys
from dataclasses import dataclass

import cux_routine_client_device_grants as wire


@dataclass(frozen=True)
class DeviceSlot:
    thread_id: str
    binding: str
    label: str

    def account(self, operation):
        wire._uuid(self.thread_id)
        wire._uuid(operation)
        if not self.label or not self.binding:
            raise wire.RoutineError("incomplete device-grant storage binding")
        return hashlib.sha256(wire._encode(dict(purpose="device-grant", operation=operation,
                                                actor=self.thread_id, binding=self.binding, label=self.label))).hexdigest()


def primary_account(identity, operation, core):

    if (not isinstance(identity, core.PrimaryPreGrantBinding) or operation is not None
            or identity.profile not in ("author", "reader", "coordinator", "designer", "security")
            or any(type(v) is not str or not v.strip() for v in core.asdict(identity).values())):
        raise core.RoutineError("invalid primary pre-grant binding")
    core._uuid(identity.thread_id)
    core._uuid(identity.native_project_id)
    return core._document_hash(dict(purpose="primary-pregrant", identity=core.asdict(identity)))


class DeviceStorage:
    @classmethod
    def device_key(cls, owner, operation_id, label):
        """One key per independently identified owner and operation-local label."""
        core = cls._core

        wire._fields(owner, wire._B)
        wire._identity(owner, wire._B)
        wire._text(label)
        if core.handoff._current_thread_id() != owner["thread_id"]:
            raise core.RoutineError("actual credential owner required")
        return cls._device_slot(owner, operation_id, "key:" + label)

    @classmethod
    def _device_slot(cls, owner, operation_id, label):
        core = cls._core
        slot = DeviceSlot(owner["thread_id"], core._document_hash(owner), label)
        account = slot.account(operation_id)
        path = None
        if sys.platform != "darwin":
            path = core._recipient_path(slot.thread_id, operation_id)
            path = path.with_name(account + path.suffix)
        return cls(slot, "device-grant", operation=operation_id, path=path)

    def prepare_device_key(self):
        """Create once, then return only the SHA-256 of the exact stored ASCII bytes."""
        core = self._core
        if (self._purpose != "device-grant" or not self._identity.label.startswith("key:")
                or core.handoff._current_thread_id() != self._identity.thread_id):
            raise core.RoutineError("actual device-grant key owner required")
        core._ensure_recipient_directory(self._path)
        if not self.exists():
            self.create(secrets.token_urlsafe(32).encode("ascii"))
        raw = self.read()
        if type(raw) is not bytes or not core.re.fullmatch(rb"[A-Za-z0-9_-]{43}", raw):
            raise core.RoutineError("invalid prepared device-grant key")
        return hashlib.sha256(raw).hexdigest()


class DeviceJournal:
    """Immutable records. Publish the digest only once every OS item is readable."""

    def __init__(self, core, owner, operation):
        self.core = core
        self.owner = owner
        self.operation = operation

    def _slot(self, name):
        core = self.core

        return core.ProtectedStorage._device_slot(self.owner, self.operation, "record:" + name)

    def _save(self, slot, value):
        core = self.core

        core._ensure_recipient_directory(slot._path)
        if not slot.exists():
            slot.create(value)
        if slot.read() != value:
            raise core.RoutineError("protected device-grant record changed")

    def save(self, name, raw):
        core = self.core

        if (core.handoff._current_thread_id() != self.owner["thread_id"]
                or type(raw) is not bytes or not 0 < len(raw) <= 65536):
            raise core.RoutineError("invalid protected device-grant record")
        encoded = base64.b64encode(raw)
        for offset in range(0, len(encoded), 2048):
            self._save(self._slot(f"{name}:{offset}"), encoded[offset:offset + 2048])
        marker = json.dumps([len(encoded), hashlib.sha256(raw).hexdigest()]).encode("ascii")
        self._save(self._slot(name), marker)
        if self.load(name) != raw:
            raise core.RoutineError("protected device-grant readback mismatch")

    def load(self, name):
        core = self.core

        slot = self._slot(name)
        if slot._path is not None and not slot._path.parent.exists():
            return None
        if not slot.exists():
            return None
        try:
            size, digest = json.loads(slot.read())
            if type(size) is not int or not 0 < size <= 87384:
                raise ValueError
            encoded = b"".join(self._slot(f"{name}:{offset}").read()
                               for offset in range(0, size, 2048))
            raw = base64.b64decode(encoded, validate=True)
            if len(encoded) != size or hashlib.sha256(raw).hexdigest() != digest:
                raise ValueError
            return raw
        except (ValueError, TypeError, OSError):
            raise core.RoutineError("protected device-grant record is unreadable") from None
