"""OS-protected keys and immutable request records for device grants."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import sys
import tempfile
from dataclasses import dataclass

import cux_routine_client_device_grants as wire


@dataclass(frozen=True)
class DeviceSlot:
    thread_id: str
    binding: str
    label: str
    device_id: str
    native_project_id: str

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
    core._native_project_id(identity.native_project_id)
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
        core.project_storage.context(owner, actor=owner["thread_id"], error=core.RoutineError)
        slot = DeviceSlot(owner["thread_id"], core._document_hash(owner), label, owner["device_id"], owner["native_project_id"])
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


def save_device_key_once(slot, value, operation):
    """Publish one exact protected key without replacing a prior device slot."""
    core = slot._core
    identity = slot._identity
    if (type(slot) is not core.ProtectedStorage or slot._purpose != "device-grant"
            or not identity.label.startswith("key:")
            or core.handoff._current_thread_id() != identity.thread_id
            or type(value) is not bytes or not wire._KEY_FORMAT.fullmatch(value.decode("ascii", errors="replace"))):
        raise core.RoutineError("actual protected device-key owner required")
    if slot._account != identity.account(operation):
        raise core.RoutineError("protected device-key operation changed")
    if sys.platform == "darwin":
        if slot._path is not None:
            raise core.RoutineError("Keychain device-key slot has a file path")
        if not slot.exists():
            try:
                slot.create(value)
            except core.RoutineError:
                if not slot.exists():
                    raise
        if not secrets.compare_digest(slot.read(), value):
            raise core.RoutineError("protected device-key slot conflicts with the confirmed key")
        return

    expected = core._recipient_path(identity.thread_id, operation)
    expected = expected.with_name(slot._account + expected.suffix)
    if slot._path != expected:
        raise core.RoutineError("protected device-key path changed")
    core._ensure_recipient_directory(slot._path)
    if slot.exists():
        if not secrets.compare_digest(slot.read(), value):
            raise core.RoutineError("protected device-key slot conflicts with the confirmed key")
        return
    temporary_path = slot._path.with_name("." + slot._path.name + "." + secrets.token_hex(16) + ".tmp")
    record = json.dumps({"account": slot._account, "secret": value.decode("ascii")},
                        sort_keys=True, separators=(",", ":")).encode("utf-8")
    if sys.platform.startswith("linux"):
        _publish_linux_device_key(slot, temporary_path.name, record)
    else:
        core.project_storage.publish_slot(slot, core._dpapi(record, protect=True))
    if not slot.exists() or not secrets.compare_digest(slot.read(), value):
        raise core.RoutineError("protected device-key slot conflicts with the confirmed key")


def _publish_windows_device_key(slot, protected):
    core = slot._core
    fd = None
    temporary_created = False
    temporary_path = None
    try:
        fd, name = tempfile.mkstemp(prefix=".cux-device-key-", suffix=".tmp",
                                    dir=slot._path.parent)
        temporary_path = core.Path(name)
        temporary_created = True
        with os.fdopen(fd, "bw") as stream:
            fd = None
            stream.write(protected)
            stream.flush()
            os.fsync(stream.fileno())
        core._guard_path(temporary_path)
        core._guard_path(slot._path, missing=True)
        os.rename(temporary_path, slot._path)
        temporary_created = False
    except core.RoutineError:
        raise
    except FileExistsError:
        pass
    except OSError:
        raise core.RoutineError("protected device-key slot cannot be created") from None
    finally:
        if fd is not None:
            os.close(fd)
        if temporary_created and temporary_path is not None:
            try:
                if core._guard_path(temporary_path, missing=True):
                    temporary_path.unlink()
            except (OSError, core.RoutineError):
                raise core.RoutineError("protected device-key temporary file cleanup failed") from None


def _publish_linux_device_key(slot, temporary_name, record):
    core = slot._core
    path = slot._path
    directory = None
    fd = None
    temporary_created = False
    try:
        directory = core.linux_credentials._directory(path.parent, create=True)
        fd = core.linux_credentials._open(path.parent / temporary_name,
                                          os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        temporary_created = True
        with os.fdopen(fd, "bw") as stream:
            fd = None
            stream.write(record)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary_name, path.name, src_dir_fd=directory,
                    dst_dir_fd=directory, follow_symlinks=False)
        except FileExistsError:
            pass
        os.unlink(temporary_name, dir_fd=directory)
        temporary_created = False
        os.fsync(directory)
    except (OSError, ValueError):
        raise core.RoutineError("protected Linux device-key slot cannot be created") from None
    finally:
        if fd is not None:
            os.close(fd)
        cleanup_error = False
        if temporary_created and directory is not None:
            try:
                os.unlink(temporary_name, dir_fd=directory)
                os.fsync(directory)
            except FileNotFoundError:
                pass
            except OSError:
                cleanup_error = True
        if directory is not None:
            os.close(directory)
        if cleanup_error:
            raise core.RoutineError("protected Linux device-key temporary file cleanup failed")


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
