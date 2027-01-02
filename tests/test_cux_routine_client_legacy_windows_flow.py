"""Native Windows historical A -> accepted B -> fresh-process C regression."""
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import traceback
import unittest
import uuid
from dataclasses import asdict
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit
from urllib.request import OpenerDirector
from unittest.mock import patch

_TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_TESTS.parent / "cux-v3" / "tools"))

from test_cux_routine_client_legacy_continuation import _N2Context
from test_cux_routine_client_legacy_windows import (
    _OpenedJson, _long_path, _powershell_secure_string, _synthetic_source_key,
)
from test_cux_routine_client_device_grants import bind_actor
import cux_artifacts as artifacts
import cux_routine_client as core
import cux_routine_client_device_grants as grants
import cux_routine_evidence as evidence
from cux_routine_evidence_legacy import LEGACY_DCS1_ENTROPY_CONTEXT_PREFIX


def digest(value):
    return hashlib.sha256(value.encode("ascii") if isinstance(value, str) else value).hexdigest()


class Boundary:
    def __init__(self, check):
        self.check = check
        self.expected = []
        self.count = 0

    def expect(self, method, path, identity, key_hash, status, reply, body=None):
        self.expected.append((method, path, identity, key_hash, status, reply, body))

    def open(self, request, timeout=15):
        self.check.assertTrue(self.expected, "unexpected transport call")
        method, path, identity, key_hash, status, reply, body = self.expected.pop(0)
        self.count += 1
        self.check.assertEqual(timeout, 15)
        self.check.assertEqual(request.get_method(), method)
        parsed = urlsplit(request.full_url)
        self.check.assertEqual(parsed.path, grants._PATH + path)
        self.check.assertEqual(parse_qsl(parsed.query, keep_blank_values=True),
                               [(k, identity[k]) for k in grants._KEYS] if identity else [])
        actual_keys = json.loads(dict((k.lower(), v) for k, v in request.header_items())["x-panel-grant-keys"])
        self.check.assertEqual([digest(k) for k in actual_keys], [key_hash])
        self.check.assertEqual(request.data, body)
        return _OpenedJson(request, status, reply)

    def done(self, count):
        self.check.assertEqual(self.expected, [])
        self.check.assertEqual(self.count, count)


class Context(_N2Context):
    def __init__(self, root):
        super().__init__(root)
        # Leave discovery and validation of both empty legacy roots intact.
        local = self.root / "local"
        local.mkdir(exist_ok=True)
        self.stack.enter_context(patch.dict(os.environ, LOCALAPPDATA=str(local)))
        self.stack.enter_context(patch.object(artifacts._CtypesWindowsApi, "known_local_app_data",
                                              return_value=str(local)))
        self.stack.enter_context(patch.object(core.windows_dpapi, "local_appdata", return_value=str(local)))
        self.boundary = Boundary(self)
        self.stack.enter_context(patch.object(OpenerDirector, "open", side_effect=self.boundary.open))

    def attest_new(self, ctx, path):
        unit = path.relative_to(self.root / "project" / ".cux").as_posix()
        core.project_storage.attest_unit(ctx, unit, dict(kind="new", evidence_ref="isolated test",
                                                        revision="initial", members={".": None}))

    def prepare(self, source, successor_id, title):
        receipt = self._create_pair(source["thread_id"], successor_id, title)
        owner = dict(self._owner(source), thread_id=successor_id)
        with patch.dict(os.environ, CODEX_THREAD_ID=successor_id):
            slot = core.ProtectedStorage.device_key(owner, receipt["operation_id"],
                                                    source["bindings"][0]["token_id"])
            self.attest_new(core.project_storage.context(owner), slot._path)
            return core.RecipientClient.prepare_device_grants(source)

    def attest_journal(self, client, pending, completed, route, body):
        # DeviceJournal stores the marker and each 2048-byte base64 block separately.
        ctx = core.project_storage.context(client.owner)
        journal = client.journal
        self.attest_new(ctx, journal._slot("denied")._path)
        for name, raw in (("T", client.raw), ("source", grants._encode(client.source)),
                          ("pending", grants._encode(pending)), ("confirmed", grants._encode(completed)),
                          (route, body)):
            self.attest_new(ctx, journal._slot(name)._path)
            for offset in range(0, len(base64.b64encode(raw)), 2048):
                self.attest_new(ctx, journal._slot(f"{name}:{offset}")._path)

    def rotate(self, source, targets, slot, source_hash, successor_id):
        source_id = source["thread_id"]
        with patch.dict(os.environ, CODEX_THREAD_ID=source_id):
            sender = core.SourceClient.device_grants(source, targets, [slot], g8=None, g9=None)
        pending = self._pending(sender)
        confirmed = dict(pending, status="confirmed", old_credential_revoked=True, event_id="confirm",
                         bindings=[dict(pending["bindings"][0], token_id="token-" + str(uuid.uuid4()))])
        successor_source = dict(source, thread_id=successor_id,
                                bindings=[{k: v for k, v in confirmed["bindings"][0].items()
                                           if k != "source_token_id"}])
        revoked = dict(confirmed)
        revoked.pop("principal_user_id")
        revoked["bindings"] = [{k: binding[k] for k in ("source_token_id", "token_id")}
                               for binding in confirmed["bindings"]]
        target_hash = targets[0]["new_token_hash"]
        self.assertNotEqual(source_hash, target_hash)
        route = "/rotations/" + sender.document["operation_id"]
        identity = sender.document
        b = self.boundary
        start = b.count
        b.expect("GET", route, identity, source_hash, 404, {"code": "rotation_absent"})
        b.expect("GET", "/me", source, source_hash, *self._me(source, source["bindings"][0]))
        b.expect("POST", "/rotate-stage", None, source_hash, 201, pending, sender.raw)
        b.expect("GET", route, identity, source_hash, 200, pending)
        with patch.dict(os.environ, CODEX_THREAD_ID=source_id):
            self.attest_journal(sender, pending, revoked, "rotate-stage", sender.raw)
            self.assertEqual(sender.stage_once(), pending)
        with patch.dict(os.environ, CODEX_THREAD_ID=successor_id):
            recipient = core.RecipientClient.device_grants(source, targets)
        b.expect("GET", route, identity, target_hash, 200, pending)
        confirmation = grants.rotation_confirmation(recipient.raw, pending, source["bindings"],
                                                    source["principal_user_id"])
        b.expect("POST", "/rotate-confirm", None, target_hash, 200, confirmed, confirmation)
        b.expect("GET", route, identity, target_hash, 200, confirmed)
        b.expect("GET", "/me", successor_source, target_hash,
                 *self._me(successor_source, successor_source["bindings"][0]))
        with patch.dict(os.environ, CODEX_THREAD_ID=successor_id):
            self.attest_journal(recipient, pending, confirmed, "rotate-confirm", confirmation)
            self.assertEqual(recipient.confirm_once(), confirmed)
        b.expect("GET", route, identity, source_hash, 200, revoked)
        with patch.dict(os.environ, CODEX_THREAD_ID=source_id):
            self.assertEqual(sender.readback(), revoked)
            readback_ref = sender.readback_ref()
            stage = grants._saved(sender.origin.load("T"), grants.stage_bytes)
            self.assertEqual(sender.journal.load("confirmed"), grants._encode(revoked))
        with patch.dict(os.environ, CODEX_THREAD_ID=successor_id):
            self.assertEqual(recipient.journal.load("confirmed"), grants._encode(confirmed))
        self.assertEqual(stage["bindings"], targets)
        self.assertEqual(stage["source_thread_id"], source_id)
        self.assertEqual(stage["successor_thread_id"], successor_id)
        self.assertEqual(confirmed["bindings"][0]["source_token_id"], source["bindings"][0]["token_id"])
        for field in ("profile", "scope", "restrictions"):
            self.assertEqual(successor_source["bindings"][0][field], source["bindings"][0][field])
        self.assertEqual(source["bindings"][0]["scope"], sorted(core._NAMED_SCOPES[source["bindings"][0]["profile"]]))
        self.assertEqual(len(source["bindings"][0]["scope"]), 16)
        accepted, receipt = self._release_accept(source_id, successor_id, readback_ref)
        self.assertTrue(accepted["ownership_accepted"])
        self.assertTrue(receipt["ownership_release"])
        self.assertEqual(receipt["operation_id"], stage["operation_id"])
        with patch.dict(os.environ, CODEX_THREAD_ID=source_id):
            with self.assertRaises(core.RoutineError):
                stale = core.SourceClient.device_grants(source, targets, [slot], g8=None, g9=None)
                stale.stage_once()
        b.done(start + 9)
        return successor_source, stage["operation_id"], target_hash


def first(root, kind):
    c = Context(root)
    try:
        source_id, successor_id = str(uuid.uuid4()), str(uuid.uuid4())
        native_project_id = ("local-" + uuid.uuid4().hex
                             if kind == "designer-dcs1-v1" else str(uuid.uuid4()))
        c.project_id, c.direction_id = native_project_id, "issuer.rotate"
        profile = "designer" if kind == "designer-dcs1-v1" else "author"
        api, device, principal = str(uuid.uuid4()), "test-device", str(uuid.uuid4())
        token, grant = "token-" + str(uuid.uuid4()), "grant-" + str(uuid.uuid4())
        identity = core.AssignmentIdentity(api, c.project_id, source_id, device, c.direction_id,
                                           principal, token, profile, 1, True, False, True, None, grant)
        owner = {key: getattr(identity, key) for key in grants._B}
        binding = dict(token_id=token, profile=profile, scope=sorted(core._NAMED_SCOPES[profile]),
                       restrictions=dict(project_id=api, native_project_id=c.project_id, device_id=device,
                                         approval_ref="test-approval", deny=[], not_before=None,
                                         expires_at=None, conditions={"issuer_generation": True}))
        source = dict(owner, grant_id=grant, bindings=[binding])
        assignment = dict(assignment=source, current=True, confirmed=True)
        appointment, workspace = str(uuid.uuid4()), str(uuid.uuid4())
        key = _synthetic_source_key(kind)
        source_path = c.root / "historical.dpapi"
        if kind == "designer-dcs1-v1":
            context = "{}{}/{}/{}".format(
                LEGACY_DCS1_ENTROPY_CONTEXT_PREFIX, appointment, source_id, workspace)
            entropy = hashlib.sha256(context.encode("ascii")).digest()
            protected = core.windows_dpapi.dpapi(key.encode("ascii"), protect=True,
                                                 error=core.RoutineError, entropy=entropy)
        else:
            protected = _powershell_secure_string(key)
        source_path.write_bytes(protected)

        def materialize():
            receipt = c._receipt(source_id)
            ctx = bind_actor(c.root, c.project_id, source_id, source_id, device)
            with patch.dict(os.environ, CODEX_THREAD_ID=source_id):
                path = core.project_storage.credential_path(source_id, "legacy-" + profile + "-binding.dpapi",
                                                            identity=identity, error=core.RoutineError)
                c.attest_new(ctx, path)
                c.boundary.expect("GET", "/me", source, digest(key), *c._me(source, binding))
                result = evidence.materialize_legacy_binding(
                    identity, assignment, asdict(identity),
                    dict(thread_id=source_id, device_id=device, profile=profile, path=str(source_path),
                         confirmed=True, source_kind=kind, appointment_id=appointment, workspace_id=workspace),
                    str(source_path), expected_operation=receipt["operation_id"],
                    expected_sha256=receipt["handoff_sha256"],
                    expected_revision=len(receipt["checkpoint_revisions"]), core=core)
                c.assertEqual(result, {"status": "ready"})
                c.boundary.done(1)
        c._before_pending = materialize
        targets = c.prepare(source, successor_id, "Historical Windows A to B")
        with patch.dict(os.environ, CODEX_THREAD_ID=source_id):
            slot = core.ProtectedStorage(identity, "source", require_legacy_binding=True)
        successor, operation, key_hash = c.rotate(source, targets, slot, digest(key), successor_id)
        with patch.dict(os.environ, CODEX_THREAD_ID=successor_id):
            accepted_slot = core.ProtectedStorage.device_key(c._owner(successor), operation, token)
            c.assertEqual(digest(accepted_slot.read()), key_hash)
        data = dict(source=source, successor=successor, operation=operation, key_hash=key_hash,
                    slot_path=str(accepted_slot._path), source_id=source_id, successor_id=successor_id,
                    project_id=c.project_id, direction_id=c.direction_id, accepted_pid=os.getpid())
        (c.root / "metadata.json").write_text(json.dumps(data), encoding="utf-8")
    finally:
        c.doCleanups()


def second(root, case):
    c = Context(root)
    try:
        data = json.loads((c.root / "metadata.json").read_text(encoding="utf-8"))
        c.project_id, c.direction_id = data["project_id"], data["direction_id"]
        source, successor = data["source"], data["successor"]
        b, final = data["successor_id"], str(uuid.uuid4())
        c.assertNotEqual(data["accepted_pid"], os.getpid())
        with patch.dict(os.environ, CODEX_THREAD_ID=b):
            slot = core.ProtectedStorage.device_key(c._owner(successor), data["operation"],
                                                    source["bindings"][0]["token_id"])
        c.assertEqual(str(slot._path), data["slot_path"])
        if case != "positive":
            targets = c.prepare(successor, final, "Historical Windows B to C")
            with patch.dict(os.environ, CODEX_THREAD_ID=b):
                with c.assertRaises(core.RoutineError) as slot_failure:
                    slot.read()
                try:
                    core.SourceClient.device_grants(successor, targets, [slot], g8=None, g9=None)
                except core.RoutineError as exc:
                    c.assertTrue(any(frame.f_code is core.ProtectedStorage.read.__code__
                                     and frame.f_locals["self"] is slot
                                     for frame, _ in traceback.walk_tb(exc.__traceback__)))
                    c.assertEqual(str(exc), str(slot_failure.exception))
                else:
                    c.fail("lost or corrupt accepted B was usable")
            c.boundary.done(0)
            return
        with patch.dict(os.environ, CODEX_THREAD_ID=b):
            binding = successor["bindings"][0]
            identity = core.AssignmentIdentity(
                **c._owner(successor), token_id=binding["token_id"], profile=binding["profile"],
                created_epoch=1, api_only=True, courier_continuity=False, previous_known=True,
                previous=core.PreviousAssignment(data["operation"], data["source_id"],
                                                 source["device_id"], source["bindings"][0]["token_id"]),
                issuer_grant_id=successor["grant_id"])
            key = slot.read().decode("ascii")
            c.assertEqual(digest(key), data["key_hash"])
            evidence.check_r2_device_journal(identity, successor, binding, slot, key, data["operation"],
                                             core=core, wire=grants)
            c.boundary.expect("GET", "/me", successor, data["key_hash"], *c._me(successor, binding))
            evidence.check_r2_current(identity, successor, binding, key, wire=grants)
            c.boundary.done(1)
        targets = c.prepare(successor, final, "Historical Windows B to C")
        final_source, operation, key_hash = c.rotate(successor, targets, slot, data["key_hash"], final)
        c.assertNotEqual(operation, data["operation"])
        with patch.dict(os.environ, CODEX_THREAD_ID=final):
            final_slot = core.ProtectedStorage.device_key(c._owner(final_source), operation,
                                                          successor["bindings"][0]["token_id"])
            c.assertEqual(digest(final_slot.read()), key_hash)
        for field in ("project_id", "native_project_id", "device_id", "direction_id", "principal_user_id", "grant_id"):
            c.assertEqual(final_source[field], source[field])
    finally:
        c.doCleanups()


@unittest.skipUnless(os.name == "nt", "real Windows CurrentUser DPAPI required")
class WindowsLegacyContinuationTests(unittest.TestCase):
    def test_native_two_generation_continuation_designer_positive(self):
        self.run_case("designer-dcs1-v1", "positive")

    def test_native_two_generation_continuation_designer_missing(self):
        self.run_case("designer-dcs1-v1", "missing")

    def test_native_two_generation_continuation_designer_corrupt(self):
        self.run_case("designer-dcs1-v1", "corrupt")

    def test_native_two_generation_continuation_mcp_positive(self):
        self.run_case("mcp-v1.3-securestring", "positive")

    def test_native_two_generation_continuation_mcp_missing(self):
        self.run_case("mcp-v1.3-securestring", "missing")

    def test_native_two_generation_continuation_mcp_corrupt(self):
        self.run_case("mcp-v1.3-securestring", "corrupt")

    def run_case(self, kind, case):
        root = Path(tempfile.mkdtemp(prefix="legacy-flow-", dir=os.environ["TMPDIR"]))
        try:
            self.run_worker("first", root, kind)
            data = json.loads((root / "metadata.json").read_text(encoding="utf-8"))
            slot = Path(data["slot_path"])
            project = (root / "project").resolve(strict=True)
            relative = slot.relative_to(root / "project")
            current = root / "project"
            self.assertFalse(current.is_symlink())
            for part in relative.parts:
                current = current / part
                self.assertFalse(current.is_symlink())
            self.assertEqual(slot.resolve(strict=True), project / relative)
            if case == "missing":
                Path(_long_path(slot)).unlink()
            elif case == "corrupt":
                Path(_long_path(slot)).write_bytes(b"corrupt protected slot")
            self.run_worker("second", root, case)
        finally:
            shutil.rmtree(_long_path(root))
            self.assertFalse(os.path.exists(_long_path(root)))

    def run_worker(self, phase, root, value):
        completed = subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).resolve()),
                                    "--worker", phase, str(root), value],
                                   cwd=root, capture_output=True,
                                   check=False, timeout=240)
        if completed.returncode:
            try:
                safe = json.loads(completed.stderr.decode("ascii"))
                detail = " <- ".join(item["type"] + " " + ", ".join(item["frames"]) for item in safe)
            except (ValueError, KeyError, TypeError, UnicodeError):
                detail = "diagnostic unavailable"
            self.fail("isolated Windows worker failed: " + detail)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--worker":
        try:
            {"first": first, "second": second}[sys.argv[2]](Path(sys.argv[3]), sys.argv[4])
        except Exception as exc:
            chain, seen = [], set()
            while exc is not None and id(exc) not in seen:
                seen.add(id(exc))
                frames = [f"{Path(frame.f_code.co_filename).name}:{line}"
                          for frame, line in traceback.walk_tb(exc.__traceback__)]
                chain.append({"type": type(exc).__name__, "frames": frames})
                exc = exc.__cause__ if exc.__cause__ is not None else exc.__context__
            sys.stderr.write(json.dumps(chain))
            raise SystemExit(1)
    else:
        unittest.main()
