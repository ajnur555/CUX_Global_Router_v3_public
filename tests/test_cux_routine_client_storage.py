"""Bound first-use evidence for Routine project slots."""
import json
import os
import sys
import tempfile
import unittest
import uuid
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_routine_client as routine
import test_cux_routine_client_device_grants as projects


@contextmanager
def patch_keychain(core, source=None):
    if source is None:
        source = Mock(return_value=None)
    def lower_level(account, *, error):
        if error is not core.RoutineError:
            raise AssertionError("Routine Keychain reader must pass its error type")
        return source(account)
    with patch.object(core, "_keychain", new=source), \
         patch.object(core.project_storage.macos_keychain, "keychain", side_effect=lower_level):
        yield source


def create_linux_source(core, identity, value):
    slot = core.ProtectedStorage(identity, "source")
    record = json.dumps({"account": slot._account, "secret": value.decode("ascii")},
                        sort_keys=True, separators=(",", ":")).encode("utf-8")
    core.linux_credentials.prepare(slot._path)
    core.linux_credentials.create(slot._path, record)
    return slot._path


def attest_primary(core, actor, token_id=None):
    ctx = core.project_storage.context(actor=actor, error=core.RoutineError)
    unit = f"routine-primary/{ctx.device_id}/{ctx.thread_id}"
    evidence = dict(kind="new", evidence_ref="isolated-test-first-use", revision="initial",
                    members=core.project_storage.primary_members(ctx, token_id))
    with patch.dict(os.environ, CODEX_THREAD_ID=ctx.thread_id):
        core.project_storage.attest_unit(ctx, unit, evidence)
    return ctx


def attest_credential_name(core, identity, name):
    ctx = core.project_storage.context(identity, error=core.RoutineError)
    unit = f"credentials/{ctx.device_id}/{ctx.thread_id}/{name}"
    evidence = dict(kind="new", evidence_ref="isolated-test-first-use", revision="initial",
                    members={".": None})
    with patch.dict(os.environ, CODEX_THREAD_ID=ctx.thread_id):
        core.project_storage.attest_unit(ctx, unit, evidence)


def attest_slot(core, identity, purpose, *, operation=None, path=None):
    slot = core.ProtectedStorage(identity, purpose, operation=operation, path=path)
    if core.sys.platform == "darwin":
        attest_credential_name(core, identity, slot._account + ".keychain")
    elif core.sys.platform == "win32" and purpose != "source":
        attest_credential_name(core, identity, slot._path.name)
    return slot


def bind_actor(case, base, identity, *, source=None, core=routine):
    ctx = bind_project_actor(case, base, identity.native_project_id, identity.thread_id,
                             identity.device_id, source=source)
    attest_primary(core, identity.thread_id, identity.token_id)
    return ctx


def bind_project_actor(case, base, native_project_id, actor, device_id, *, source=None):
    base = Path(base).resolve()
    env = patch.dict(os.environ, CODEX_THREAD_ID=actor,
                     CODEX_HOME=str(base / "codex"), XDG_DATA_HOME=str(base / "xdg-data"),
                     XDG_STATE_HOME=str(base / "xdg-state"))
    env.start()
    case.addCleanup(env.stop)
    return projects.bind_actor(base, native_project_id, actor, source or actor, device_id)


@unittest.skipUnless(sys.platform.startswith("linux"), "native Linux XDG storage")
class RoutineProjectBindingTests(unittest.TestCase):
    def test_replaced_b_does_not_fall_back_to_a(self):
        with tempfile.TemporaryDirectory() as directory:
            source, successor, project = (str(uuid.uuid4()) for _ in range(3))
            item = routine.AssignmentIdentity(
                uuid.uuid4().hex, project, successor, "device", uuid.uuid4().hex,
                uuid.uuid4().hex, uuid.uuid4().hex, "author", 123, True, False, True,
                None, uuid.uuid4().hex)
            bind_actor(self, directory, item, source=source)
            slot = routine.ProtectedStorage(item, "primary")
            slot.create(b"b" * 43)
            self.assertEqual(slot.read(), b"b" * 43)

            replacement = str(uuid.uuid4())
            for actor, previous in ((replacement, successor), (source, source)):
                with self.subTest(actor=actor), patch.dict(os.environ, CODEX_THREAD_ID=actor):
                    projects.bind_actor(Path(directory), project, actor, previous, "device")
                    with self.assertRaises(routine.RoutineError):
                        slot.read()
                    for change in (dict(native_project_id=str(uuid.uuid4())),
                                   dict(device_id="replacement-device")):
                        with self.assertRaises(routine.RoutineError):
                            routine.project_storage.context(replace(item, **change),
                                                            error=routine.RoutineError)
