"""Native Windows regression checks for the two historical source encodings."""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from contextlib import ExitStack
from dataclasses import asdict
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit
from unittest.mock import patch


_TESTS = Path(__file__).resolve().parent
_PRIVATE = _TESTS.parent
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_PRIVATE / "cux-v3" / "tools"))

import cux_routine_client as core
import cux_routine_client_device_grants as grants
import cux_routine_evidence as evidence
from cux_routine_evidence_legacy import LEGACY_DCS1_ENTROPY_CONTEXT_PREFIX
from test_cux_routine_client_device_grants import bind_actor, machine_root


class _OpenedJson:
    def __init__(self, request, status, payload):
        self.status = status
        self._url = request.full_url
        self._payload = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.headers = {"Cache-Control": "no-store"}

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def geturl(self):
        return self._url

    def read(self, _limit):
        return self._payload


class _OpenBoundary:
    """Replies only at urllib's open boundary while the real request method runs."""
    def __init__(self):
        self.replies = []
        self.calls = []

    def opener(self, *_args, **_kwargs):
        return self

    def open(self, request, timeout=15):
        self.calls.append((request, timeout))
        if not self.replies:
            raise AssertionError("unexpected device-grant request")
        status, payload = self.replies.pop(0)
        return _OpenedJson(request, status, payload)


def _synthetic_identity(profile):
    return core.AssignmentIdentity(
        str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4()),
        "direction-" + uuid.uuid4().hex, str(uuid.uuid4()), "fixture-" + uuid.uuid4().hex,
        profile, 1, True, False, True, None, "fixture-" + uuid.uuid4().hex)


def _synthetic_assignment(item):
    owner = {key: getattr(item, key) for key in grants._B}
    binding = {
        "token_id": item.token_id,
        "profile": item.profile,
        "scope": sorted(core._NAMED_SCOPES[item.profile]),
        "restrictions": {
            "project_id": item.project_id,
            "native_project_id": item.native_project_id,
            "device_id": item.device_id,
            "approval_ref": "fixture-" + uuid.uuid4().hex,
            "deny": [],
            "not_before": None,
            "expires_at": None,
            "conditions": {"synthetic_fixture": True},
        },
    }
    return owner, binding, {"assignment": dict(owner, grant_id="fixture-" + uuid.uuid4().hex,
                                                 bindings=[binding]),
                            "current": True, "confirmed": True}


def _synthetic_source_key(source_kind):
    if source_kind == "designer-dcs1-v1":
        return "dcs1." + hashlib.sha256(("fixture:" + uuid.uuid4().hex).encode("ascii")).hexdigest()
    return "fixture-" + uuid.uuid4().hex + uuid.uuid4().hex


def _powershell_secure_string(source_key):
    script = (
        "$ErrorActionPreference = 'Stop'; "
        "$plain = [Console]::In.ReadToEnd().TrimEnd([char]13, [char]10); "
        "$secure = ConvertTo-SecureString -String $plain -AsPlainText -Force; "
        "$protected = ConvertFrom-SecureString -SecureString $secure; "
        "[Console]::Out.Write($protected)"
    )
    completed = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        input=(source_key + "\n").encode("ascii"),
        capture_output=True,
        check=False,
        timeout=30,
    )
    if completed.returncode != 0:
        raise AssertionError("Windows PowerShell DPAPI conversion failed")
    protected = completed.stdout.decode("ascii").strip()
    if re.fullmatch(r"[0-9A-Fa-f]+", protected) is None or len(protected) % 2:
        raise AssertionError("Windows PowerShell returned an invalid protected string")
    return protected.encode("ascii")


def _long_path(path):
    value = str(path)
    if value.startswith("\\\\"):
        return "\\\\?\\UNC\\" + value[2:]
    return "\\\\?\\" + value


@unittest.skipUnless(os.name == "nt", "real Windows CurrentUser DPAPI required")
class WindowsHistoricalSourceTests(unittest.TestCase):
    def _new_root(self):
        root = Path(tempfile.mkdtemp(prefix="legacy-source-"))
        self.addCleanup(self._cleanup_root, root)
        return root

    def _cleanup_root(self, root):
        extended = _long_path(root)
        shutil.rmtree(extended)
        with self.assertRaises(FileNotFoundError):
            os.stat(extended)

    def _exercise_source(self, source_kind, *, bad_owner=None, bad_clear=None, expected_failure=False):
        root = self._new_root()
        profile = "designer" if source_kind == "designer-dcs1-v1" else "author"
        item = _synthetic_identity(profile)
        owner, binding, assignment = _synthetic_assignment(item)
        source_key = _synthetic_source_key(source_kind)
        appointment_id = str(uuid.uuid4())
        workspace_id = str(uuid.uuid4())
        source_path = root / "historical.dpapi"
        if source_kind == "designer-dcs1-v1":
            entropy_context = "{}{}/{}/{}".format(
                LEGACY_DCS1_ENTROPY_CONTEXT_PREFIX,
                appointment_id, item.thread_id, workspace_id)
            entropy = hashlib.sha256(entropy_context.encode("ascii")).digest()
            clear = (bad_clear if bad_clear is not None else source_key).encode("ascii")
            protected_source = core.windows_dpapi.dpapi(
                clear, protect=True, error=core.RoutineError, entropy=entropy)
        else:
            protected_source = _powershell_secure_string(source_key)
        owner_evidence = {
            "thread_id": item.thread_id,
            "device_id": item.device_id,
            "profile": profile,
            "path": str(source_path),
            "confirmed": True,
            "source_kind": source_kind,
            "appointment_id": appointment_id,
            "workspace_id": workspace_id,
        }
        if bad_owner:
            owner_evidence.update(bad_owner)
        operation = str(uuid.uuid4())
        digest = hashlib.sha256(b"synthetic checkpoint input").hexdigest()
        receipt = {
            "checkpoint_revisions": [],
            "creation_attempts": [],
            "creation_reconciliations": [],
            "orphan_duplicates": [],
            "succession_readback_confirmed": False,
        }
        replies = _OpenBoundary()
        replies.replies = [(200, dict(owner, grant_id=assignment["assignment"]["grant_id"],
                                      bindings=[binding], current=True, confirmed=True))]
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.dict(os.environ, {
            "CODEX_HOME": str(root / "codex"),
            "XDG_DATA_HOME": str(root / "xdg"),
            "XDG_STATE_HOME": str(root / "state"),
        }))
        machine_root(stack, root)
        stack.enter_context(patch.dict(os.environ, CODEX_THREAD_ID=item.thread_id))
        ctx = bind_actor(root, item.native_project_id, item.thread_id, item.thread_id, item.device_id)
        previous_cwd = Path.cwd()
        stack.callback(os.chdir, previous_cwd)
        os.chdir(ctx.project_root)
        source_path.write_bytes(protected_source)
        binding_path = core.project_storage.credential_path(
            item.thread_id, "legacy-" + profile + "-binding.dpapi",
            identity=item, error=core.RoutineError)
        unit = f"credentials/{ctx.device_id}/{ctx.thread_id}/{binding_path.name}"
        core.project_storage.attest_unit(ctx, unit, dict(
            kind="new", evidence_ref="synthetic Windows test", revision="initial", members={".": None}))
        stack.enter_context(patch.object(core.handoff, "_create_lock_path", return_value=root / "create.lock"))
        stack.enter_context(patch.object(core.handoff, "_open_create_lock_file", return_value=None))
        stack.enter_context(patch.object(core, "prepared_source", return_value={
            "operation_id": operation, "handoff_sha256": digest}))
        stack.enter_context(patch.object(core.creation, "load_checkpoint", return_value=(root, receipt)))
        stack.enter_context(patch.object(grants, "build_opener", side_effect=replies.opener))
        try:
            ready = evidence.materialize_legacy_binding(
                item, assignment, asdict(item), owner_evidence, str(source_path),
                expected_operation=operation, expected_sha256=digest, expected_revision=0, core=core)
        except core.RoutineError:
            if not expected_failure:
                raise
            self.assertEqual(replies.calls, [])
            self.assertFalse(binding_path.exists())
            return None
        self.assertEqual(ready, {"status": "ready"})
        self.assertEqual(len(replies.calls), 1)
        request, timeout = replies.calls[0]
        self.assertEqual(timeout, 15)
        self.assertEqual(request.get_method(), "GET")
        parsed = urlsplit(request.full_url)
        self.assertTrue(parsed.path.endswith("/me"))
        query = dict(parse_qsl(parsed.query, keep_blank_values=True))
        for field in grants._KEYS:
            self.assertEqual(query[field], owner[field])
        header = {key.lower(): value for key, value in request.header_items()}["x-panel-grant-keys"]
        supplied = json.loads(header)
        self.assertEqual(len(supplied), 1)
        self.assertEqual(hashlib.sha256(supplied[0].encode("ascii")).digest(),
                         hashlib.sha256(source_key.encode("ascii")).digest())
        self.assertEqual(binding["scope"], sorted(core._NAMED_SCOPES[profile]))
        self.assertEqual(len(binding["scope"]), 16)
        slot = core.ProtectedStorage(item, "source", require_legacy_binding=True)
        self.assertEqual(hashlib.sha256(slot.read()).digest(),
                         hashlib.sha256(source_key.encode("ascii")).digest())
        saved = evidence.legacy_source_context(slot, assignment["assignment"], core=core)
        self.assertEqual(saved["source_kind"], source_kind)
        return replies

    def test_designer_and_mcp_historical_formats_use_native_currentuser_dpapi(self):
        for source_kind in ("designer-dcs1-v1", "mcp-v1.3-securestring"):
            with self.subTest(source_kind=source_kind):
                replies = self._exercise_source(source_kind)
                self.assertEqual(len(replies.calls), 1)

    def test_historical_owner_and_designer_entropy_mismatches_fail_closed(self):
        replies = self._exercise_source(
            "designer-dcs1-v1", bad_owner={"appointment_id": str(uuid.uuid4())}, expected_failure=True)
        self.assertIsNone(replies)
        replies = self._exercise_source(
            "mcp-v1.3-securestring",
            bad_owner={"source_kind": "designer-dcs1-v1", "profile": "designer"}, expected_failure=True)
        self.assertIsNone(replies)
        replies = self._exercise_source(
            "designer-dcs1-v1", bad_clear="dcs1." + "0" * 64 + "x", expected_failure=True)
        self.assertIsNone(replies)


if __name__ == "__main__":
    unittest.main()
