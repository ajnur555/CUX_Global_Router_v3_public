"""Linux XDG coverage for both protected routine slot types."""
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_cux_routine_client_device_grants import bind_actor

import cux_routine_client as core
import cux_routine_client_device_grants_storage as device_storage


_CREATE_IN_CHILD = r'''
import hashlib, json, os, secrets, stat, sys
from pathlib import Path
request = json.load(sys.stdin)
sys.path.insert(0, str(Path(request["tools_dir"]).resolve()))
import cux_routine_client as core
import cux_routine_client_device_grants_storage as device_storage
project = Path(request["project_root"]).resolve()
identity = core.AssignmentIdentity(**request["identity"])
operation = request["operation"]
owner = {
    "project_id": request["identity"]["project_id"],
    "native_project_id": request["identity"]["native_project_id"],
    "device_id": request["identity"]["device_id"],
    "direction_id": request["identity"]["direction_id"],
    "principal_user_id": request["identity"]["principal_user_id"],
    "thread_id": request["identity"]["thread_id"],
}
normal = core.ProtectedStorage(identity, "recipient", operation=operation)
device = core.ProtectedStorage.device_key(owner, operation, request["device_label"])

normal_value = secrets.token_urlsafe(32).encode("ascii")
device_value = secrets.token_urlsafe(32).encode("ascii")
normal.create(normal_value)
device_storage.save_device_key_once(device, device_value, operation)

xdg = Path(os.environ["XDG_DATA_HOME"]).resolve()
root = core.linux_credentials.root().resolve()
if root.is_relative_to(project) or xdg.is_relative_to(project):
    raise AssertionError("XDG slot data entered the project tree")
for slot in (normal, device):
    if not slot._path.is_relative_to(root):
        raise AssertionError("slot escaped XDG")
    info = slot._path.stat(follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise AssertionError("slot owner or mode differs")
    current = xdg
    while True:
        directory = current.stat(follow_symlinks=False)
        if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.getuid()
                or stat.S_IMODE(directory.st_mode) != 0o700):
            raise AssertionError("private XDG directory owner or mode differs")
        if current == slot._path.parent:
            break
        current = current / ("cux" if current == xdg else
                             "routine-credentials" if current == xdg / "cux" else
                             identity.thread_id)
if any(path.name.endswith(".tmp") for path in normal._path.parent.iterdir()):
    raise AssertionError("temporary device-grant file remained after publication")
print(json.dumps({
    "normal": hashlib.sha256(normal_value).hexdigest(),
    "device": hashlib.sha256(device_value).hexdigest(),
}, sort_keys=True))
'''


_READ_IN_CHILD = r'''
import hashlib, json, sys, uuid
from pathlib import Path
request = json.load(sys.stdin)
sys.path.insert(0, str(Path(request["tools_dir"]).resolve()))
import cux_routine_client as core
import cux_routine_client_device_grants_storage as device_storage

owner = {
    "project_id": request["identity"]["project_id"],
    "native_project_id": request["identity"]["native_project_id"],
    "device_id": request["identity"]["device_id"],
    "direction_id": request["identity"]["direction_id"],
    "principal_user_id": request["identity"]["principal_user_id"],
    "thread_id": request["identity"]["thread_id"],
}
identity = core.AssignmentIdentity(**request["identity"])
operation = request["operation"]
normal = core.ProtectedStorage(identity, "recipient", operation=operation)
device = core.ProtectedStorage.device_key(owner, operation, request["device_label"])
normal_value = normal.read()
device_value = device.read()

changes = {
    "project_id": "other-test-project",
    "native_project_id": str(uuid.uuid4()),
    "thread_id": str(uuid.uuid4()),
    "device_id": "other-test-device",
    "direction_id": "other-test-direction",
    "principal_user_id": "other-test-user",
    "profile": "reader",
    "api_only": False,
}
for field, value in changes.items():
    wrong_identity_data = dict(request["identity"], **{field: value})
    if field == "api_only":
        wrong_identity_data["courier_continuity"] = True
    try:
        wrong_normal = core.ProtectedStorage(
            core.AssignmentIdentity(**wrong_identity_data), "recipient",
            operation=operation, path=normal._path)
        wrong_normal.read()
    except core.RoutineError:
        pass
    else:
        raise AssertionError("ordinary slot accepted a different " + field)
try:
    wrong_operation = core.ProtectedStorage(
        identity, "recipient", operation=str(uuid.uuid4()), path=normal._path)
    wrong_operation.read()
except core.RoutineError:
    pass
else:
    raise AssertionError("ordinary slot accepted a different operation")

try:
    wrong_device_identity = device_storage.DeviceSlot(
        identity.thread_id, "0" * 64, "key:" + request["device_label"],
        identity.device_id, identity.native_project_id)
    wrong_device = core.ProtectedStorage(
        wrong_device_identity, "device-grant", operation=operation, path=device._path)
    wrong_device.read()
except core.RoutineError:
    pass
else:
    raise AssertionError("device-grant slot accepted a different binding")
print(json.dumps({
    "normal": hashlib.sha256(normal_value).hexdigest(),
    "device": hashlib.sha256(device_value).hexdigest(),
    "normal_binding_rejected": True,
    "device_binding_rejected": True,
}, sort_keys=True))
'''


class LinuxRoutineSlotTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "native Linux filesystem semantics required")
    def test_both_xdg_slot_types_round_trip_from_a_new_process(self):
        self.assertNotEqual(os.geteuid(), 0, "Linux slot checks require an unprivileged user")
        identity = {
            "project_id": "xdg-slot-test-project",
            "native_project_id": str(uuid.uuid4()),
            "thread_id": str(uuid.uuid4()),
            "device_id": "xdg-slot-test-device",
            "direction_id": "xdg-slot-test-direction",
            "principal_user_id": "xdg-slot-test-user",
            "token_id": "xdg-slot-test-token",
            "profile": "author",
            "created_epoch": 1,
            "api_only": True,
            "courier_continuity": False,
            "previous_known": True,
            "previous": None,
            "issuer_grant_id": None,
        }
        temporary_root = None
        with tempfile.TemporaryDirectory() as temporary_root:
            root = Path(temporary_root)
            codex_home = root / "codex"
            project_root = root / "project"
            xdg = root / "xdg-data"
            request = {
                "identity": identity,
                "operation": str(uuid.uuid4()),
                "device_label": "linux-slot-test",
                "project_root": str(project_root),
                "tools_dir": str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"),
                "codex_home": str(codex_home),
            }
            with patch.dict(os.environ, CODEX_HOME=str(codex_home)):
                bind_actor(root, identity["native_project_id"], identity["thread_id"],
                           identity["thread_id"], identity["device_id"])
                self.assertFalse(xdg.resolve().is_relative_to(project_root.resolve()))
                created = self._run_child(_CREATE_IN_CHILD, request, xdg)
                readback = self._run_child(_READ_IN_CHILD, request, xdg)
                self.assertEqual(readback["normal"], created["normal"])
                self.assertEqual(readback["device"], created["device"])
                self.assertTrue(readback["normal_binding_rejected"])
                self.assertTrue(readback["device_binding_rejected"])
        self.assertFalse(Path(temporary_root).exists(), "test-owned XDG data was not removed")

    @unittest.skipUnless(sys.platform.startswith("linux"), "native Linux filesystem semantics required")
    def test_bad_path_symlinks_modes_and_exact_slot_removal_fail_closed(self):
        self.assertNotEqual(os.geteuid(), 0, "Linux slot checks require an unprivileged user")
        temporary_root = None
        with tempfile.TemporaryDirectory() as temporary_root:
            root = Path(temporary_root)
            xdg = root / "xdg-data"
            identity = core.PrimaryPreGrantBinding(
                "xdg-slot-test-project", str(uuid.uuid4()), str(uuid.uuid4()),
                "xdg-slot-test-device", "author")
            secret = uuid.uuid4().hex.encode("ascii")
            with patch.dict(os.environ, XDG_DATA_HOME=str(xdg),
                            CODEX_HOME=str(root / "codex"),
                            CODEX_THREAD_ID=identity.thread_id):
                bind_actor(root, identity.native_project_id, identity.thread_id,
                           identity.thread_id, identity.device_id)
                slot = core.ProtectedStorage(identity, "primary-pregrant")
                slot.create(secret)
                self.assertTrue(slot._path.is_relative_to(core.linux_credentials.root()))

                outside = core.ProtectedStorage(
                    identity, "primary-pregrant", path=root / "outside.json")
                with self.assertRaises(core.RoutineError):
                    outside.read()

                slot._path.chmod(0o644)
                with self.assertRaises(core.RoutineError):
                    slot.read()
                slot._path.chmod(0o600)

                slot._path.parent.chmod(0o755)
                with self.assertRaises(core.RoutineError):
                    slot.read()
                slot._path.parent.chmod(0o700)

                target = root / "symlink-target"
                target.write_bytes(b"not a credential")
                slot._path.unlink()
                slot._path.symlink_to(target)
                with self.assertRaises(core.RoutineError):
                    slot.read()
                slot._path.unlink()
                slot.create(secret)

                other_identity = core.PrimaryPreGrantBinding(
                    identity.project_id, identity.native_project_id, str(uuid.uuid4()),
                    identity.device_id, identity.profile)
                other_secret = b"second-one-off-pregrant-value"
                with patch.dict(os.environ, CODEX_THREAD_ID=other_identity.thread_id):
                    bind_actor(root, other_identity.native_project_id, other_identity.thread_id,
                               other_identity.thread_id, other_identity.device_id)
                    other = core.ProtectedStorage(other_identity, "primary-pregrant")
                    other.create(other_secret)
                slot.remove_pregrant(secret)
                self.assertFalse(slot.exists())
                with patch.dict(os.environ, CODEX_THREAD_ID=other_identity.thread_id):
                    self.assertTrue(other.exists())
                self.assertFalse(any(path.name.endswith(".tmp") for path in slot._path.parent.iterdir()))

            linked_xdg = root / "linked-xdg"
            linked_xdg.mkdir(mode=0o700)
            linked_target = root / "linked-target"
            linked_target.mkdir(mode=0o700)
            (linked_xdg / "cux").symlink_to(linked_target, target_is_directory=True)
            with patch.dict(os.environ, XDG_DATA_HOME=str(linked_xdg),
                            CODEX_HOME=str(root / "codex"),
                            CODEX_THREAD_ID=identity.thread_id):
                linked_slot = core.ProtectedStorage(identity, "primary-pregrant")
                with self.assertRaises(core.RoutineError):
                    linked_slot.create(secret)
        self.assertFalse(Path(temporary_root).exists(), "test-owned XDG data was not removed")

    @unittest.skipUnless(sys.platform.startswith("linux"), "native Linux filesystem semantics required")
    def test_foreign_owned_xdg_home_is_refused_without_reading_or_writing_it(self):
        self.assertNotEqual(os.geteuid(), 0, "Linux slot checks require an unprivileged user")
        configured_xdg = os.environ.get("CUX_TEST_FOREIGN_XDG")
        if not configured_xdg:
            self.skipTest("main did not provide the isolated foreign-owner XDG path")
        xdg = Path(configured_xdg).resolve()
        project_root = Path(__file__).resolve().parents[1]
        xdg_info = xdg.stat(follow_symlinks=False)
        foreign_cux = xdg / "cux"
        cux_info = foreign_cux.stat(follow_symlinks=False)
        self.assertFalse(xdg.is_relative_to(project_root.resolve()))
        self.assertEqual(xdg_info.st_uid, os.getuid())
        self.assertEqual(stat.S_IMODE(xdg_info.st_mode), 0o700)
        self.assertTrue(stat.S_ISDIR(cux_info.st_mode))
        self.assertEqual(cux_info.st_uid, 0)
        self.assertEqual(stat.S_IMODE(cux_info.st_mode), 0o700)
        identity = core.PrimaryPreGrantBinding(
            "xdg-slot-test-project", str(uuid.uuid4()), str(uuid.uuid4()),
            "xdg-slot-test-device", "author")
        temporary_root = None
        with tempfile.TemporaryDirectory() as temporary_root:
            root = Path(temporary_root)
            codex_home = root / "codex"
            self.assertFalse(xdg.is_relative_to((root / "project").resolve()))
            with patch.dict(os.environ, CODEX_HOME=str(codex_home),
                            CODEX_THREAD_ID=identity.thread_id):
                bind_actor(root, identity.native_project_id, identity.thread_id,
                           identity.thread_id, identity.device_id)
                with patch.dict(os.environ, XDG_DATA_HOME=str(xdg)):
                    slot = core.ProtectedStorage(identity, "primary-pregrant")
                    with self.assertRaises(core.RoutineError):
                        slot.create(b"one-off-owner-refusal-test")
                    self.assertFalse(os.path.lexists(slot._path), "foreign-owned XDG slot was created")
        self.assertFalse(Path(temporary_root).exists(), "test-owned binding data was not removed")

    @unittest.skipUnless(sys.platform.startswith("linux"), "native Linux filesystem semantics required")
    def test_device_grant_temp_file_is_removed_after_publish_conflict(self):
        self.assertNotEqual(os.geteuid(), 0, "Linux slot checks require an unprivileged user")
        temporary_root = None
        with tempfile.TemporaryDirectory() as temporary_root:
            root = Path(temporary_root)
            xdg = root / "xdg-data"
            thread_id = str(uuid.uuid4())
            operation = str(uuid.uuid4())
            owner = {
                "project_id": "xdg-slot-test-project",
                "native_project_id": str(uuid.uuid4()),
                "device_id": "xdg-slot-test-device",
                "direction_id": "xdg-slot-test-direction",
                "principal_user_id": "xdg-slot-test-user",
                "thread_id": thread_id,
            }
            with patch.dict(os.environ, CODEX_HOME=str(root / "codex"),
                            XDG_DATA_HOME=str(xdg), CODEX_THREAD_ID=thread_id):
                bind_actor(root, owner["native_project_id"], thread_id, thread_id,
                           owner["device_id"])
                slot = core.ProtectedStorage.device_key(owner, operation, "linux-slot-failure")
                device_storage.save_device_key_once(slot, b"A" * 43, operation)
                device_storage._publish_linux_device_key(slot, ".conflict-test.tmp", b"conflict")
                self.assertEqual(slot.read(), b"A" * 43)
                with self.assertRaises(core.RoutineError):
                    device_storage.save_device_key_once(slot, b"B" * 43, operation)
                invalid_path_slot = core.ProtectedStorage(
                    slot._identity, "device-grant", operation=operation,
                    path=slot._path.with_name("x" * (os.pathconf(slot._path.parent, "PC_NAME_MAX") + 1)))
                with self.assertRaises(core.RoutineError):
                    device_storage._publish_linux_device_key(
                        invalid_path_slot, ".error-test.tmp", b"test")
                self.assertFalse(any(path.name.endswith(".tmp") for path in slot._path.parent.iterdir()))
        self.assertFalse(Path(temporary_root).exists(), "test-owned XDG data was not removed")

    @staticmethod
    def _run_child(code, request, xdg):
        environment = {
            key: os.environ[key]
            for key in ("PATH", "HOME", "LANG", "LC_ALL", "LD_LIBRARY_PATH")
            if key in os.environ
        }
        environment["XDG_DATA_HOME"] = str(xdg)
        environment["CODEX_HOME"] = request["codex_home"]
        environment["CODEX_THREAD_ID"] = request["identity"]["thread_id"]
        xdg.mkdir(mode=0o700, parents=True, exist_ok=True)
        completed = subprocess.run(
            [sys.executable, "-I", "-B", "-c", code],
            cwd=str(xdg),
            env=environment,
            input=json.dumps(request),
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
        if completed.returncode != 0:
            raise AssertionError(
                f"Linux slot child exited {completed.returncode}: {completed.stderr.strip()}")
        return json.loads(completed.stdout)


if __name__ == "__main__":
    unittest.main()
