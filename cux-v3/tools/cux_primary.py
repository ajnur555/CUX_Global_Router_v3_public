"""First grant for this native thread and device, without a predecessor handoff.

The owner supplies independent registration and native readbacks. The recipient
does not call an issuer endpoint or take a credential from its caller.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sys
from copy import deepcopy
from dataclasses import asdict, dataclass
from pathlib import Path

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)

import cux_routine_client as core
import cux_routine_evidence as evidence

PrimaryPreGrantBinding = core.PrimaryPreGrantBinding
RoutineError = core.RoutineError


def _check(condition):
    if not condition:
        raise RoutineError("primary registration or grant does not match the recipient")


def _exact(value, expected):
    # JSON booleans and integers are distinct on the wire.
    _check(type(value) is dict and value == expected
           and core._document_hash(value) == core._document_hash(expected))


def _native(binding, native):
    """Match the two owner-verified local projections to this running thread."""
    _check(type(binding) is PrimaryPreGrantBinding)
    core._storage_account(binding, "primary-pregrant")
    _check(binding.thread_id == core.handoff._current_thread_id()
           and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}", binding.project_id)
           and binding.device_id == binding.device_id.strip()
           and type(native) is dict and set(native) == {"list_projects", "read_thread"})
    project, thread = native["list_projects"], native["read_thread"]
    _check(type(project) is dict and type(thread) is dict)
    cwd, title = project.get("cwd"), thread.get("title")
    _check(type(cwd) is str and Path(cwd).is_absolute() and ".." not in Path(cwd).parts
           and Path(cwd).resolve(strict=True) == Path.cwd().resolve(strict=True)
           and type(title) is str and 0 < len(title) <= 240 and title.strip() == title)
    _exact(project, dict(host_id="local", project_id=binding.native_project_id, cwd=cwd))
    epoch = core._native_epoch(binding.thread_id)
    _exact(thread, dict(project, thread_id=binding.thread_id, title=title, created_epoch=epoch))
    return thread


def _exists(path):
    try:
        if core.sys.platform.startswith("linux"):
            return core.linux_credentials.exists(path)
        if core.sys.platform == "darwin":
            import cux_macos_fs as mac
            mac.child("tasks", path, file=True)
        return core._guard_path(path, missing=True)
    except (OSError, ValueError):
        raise RoutineError("primary record path is inaccessible") from None


def _save(path, record, *, idempotent=False):
    """Use the same private file contract as the source reader, with exclusive creation."""
    if idempotent and _exists(path):
        _exact(evidence.read_primary_record(path, core), record)
        return
    raw = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    _check(len(raw) <= 4096)
    try:
        if core.sys.platform.startswith("linux"):
            core.linux_credentials.create(path, raw)
        elif core.sys.platform == "darwin":
            import cux_macos_fs as mac
            mac.child("tasks", path, file=True)
            # Equivalent binary mode compatible with public export.
            with os.fdopen(mac.create_file(path), "bw") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
        else:
            core._write_record(path, record)
    except (OSError, ValueError):
        raise RoutineError("primary record already exists or is inaccessible; read back the assignment") from None
    _exact(evidence.read_primary_record(path, core), record)


def _secret(slot, verifier):
    raw = slot.read()
    _check(type(raw) is bytes and re.fullmatch(rb"[A-Za-z0-9_-]{43}", raw)
           and secrets.compare_digest(hashlib.sha256(raw).hexdigest(), verifier))
    return raw


class _Local:
    """One registration per thread, independent of the device-specific Keychain account."""

    def __init__(self, binding, native, *, prepare=False):
        _native(binding, native)
        self.binding, self.native = binding, native
        path = evidence.primary_pregrant_path(binding, core)
        if path is None:
            import cux_macos_fs as mac
            self.root = mac.root("tasks", create=prepare)
        else:
            self.root = path.parent
            if prepare:
                core._ensure_recipient_directory(path)
        self.slot = core.ProtectedStorage(binding, "primary-pregrant", path=path)
        self.pin = dict(account=self.slot._account, native_sha256=core._document_hash(native))

    def path(self, event):
        return self.root / ("primary-" + self.binding.thread_id + "-" + event + ".json")

    def verifier(self):
        _native(self.binding, self.native)
        record = evidence.read_primary_record(self.path("local"), core)
        verifier = record.get("project_token_hash")
        _check(core._hex_id(verifier, 64))
        _exact(record, dict(self.pin, project_token_hash=verifier))
        return verifier


@dataclass(frozen=True)
class PrimaryPreGrant:
    """Only the independently registered project, native thread, device and profile are known."""
    binding: PrimaryPreGrantBinding

    def prepare_verifier(self, *, native):
        local = _Local(self.binding, deepcopy(native), prepare=True)
        _check(not _exists(local.path("binding")))
        path = local.path("local")
        if not _exists(path):
            _check(not local.slot.exists())
            raw = secrets.token_urlsafe(32).encode("ascii")
            _save(path, dict(local.pin, project_token_hash=hashlib.sha256(raw).hexdigest()))
            local.slot.create(raw)
        verifier = local.verifier()
        _secret(local.slot, verifier)
        return verifier


def _approved_name_issuer(identity, thread, request, entry, pin, verifier, approval_record):
    """Expand one independently supplied first-assignment approval like the R4 issuer."""
    required = {"approval_id", "name", "thread_id", "native_project_id", "host_id",
                "direction_id", "profile", "created_epoch", "human_request"}
    _check(identity.api_only is True and identity.courier_continuity is False
           and type(approval_record) is dict
           and set(approval_record) == {"version", "approval", "principal_user", "created_at",
                                       "previous_approval_id"}
           and type(approval_record["version"]) is int and approval_record["version"] == 1
           and type(approval_record["created_at"]) is str and approval_record["created_at"].strip()
           and approval_record["previous_approval_id"] is None)
    approved = approval_record["approval"]
    _check(type(approved) is dict
           and set(approved) in (required, required | {"workspace_id"})
           and core._hex_id(approved["approval_id"])
           and type(approved["name"]) is str and 0 < len(approved["name"]) <= 240
           and approved["name"].strip()
           and approved["thread_id"] == identity.thread_id
           and approved["native_project_id"] == identity.native_project_id
           and approved["host_id"] == identity.device_id
           and approved["profile"] == identity.profile
           and type(approved["created_epoch"]) is int
           and approved["created_epoch"] == identity.created_epoch
           and type(approved["human_request"]) is dict
           and set(approved["human_request"]) == {"actor", "source", "quote", "at"}
           and approved["human_request"]["actor"] == "human"
           and all(type(value) is str and value.strip() for value in approved["human_request"].values()))
    if "workspace_id" in approved:
        _check(identity.profile == "author" and type(approved["workspace_id"]) is str
               and approved["workspace_id"] == identity.project_id)
    direction = approved["direction_id"]
    principal = approval_record["principal_user"]
    if direction is None:
        _check(principal is None)
        direction = hashlib.sha256(("issuer-named-approval-v1:direction:" +
                                    approved["approval_id"]).encode("ascii")).hexdigest()[:32]
    else:
        _check(core._hex_id(direction) and core._hex_id(principal)
               and principal == identity.principal_user_id)
    client = hashlib.sha256(("issuer-named-approval-v1:grant:" +
                             approved["approval_id"]).encode("ascii")).hexdigest()[:32]
    issued = entry["receipt"]
    grant, stamp = issued.get("grant_id"), issued.get("created_at")
    _check(core._hex_id(client) and core._hex_id(grant) and grant != identity.token_id
           and core._uuid(entry.get("issuer_thread"))
           and entry["issuer_thread"] != identity.thread_id
           and grant == identity.issuer_grant_id and core._hex_id(identity.principal_user_id)
           and direction == identity.direction_id
           and type(request) is dict
           and {"mode", "name", "project_token_hash"} <= set(request)
           and set(request) <= {"mode", "name", "project_token_hash", "native_project_id",
                               "courier_transport"}
           and request["mode"] == "approved_name"
           and request["name"] == approved["name"]
           and request["project_token_hash"] == verifier
           and ("native_project_id" not in request
                or request["native_project_id"] == approved["native_project_id"])
           and ("courier_transport" not in request
                or type(request["courier_transport"]) is bool
                and request["courier_transport"] is False)
           and type(stamp) is str and stamp.strip())
    _check(type(thread) is dict
           and thread.get("title") == " ".join(approved["name"].split()))
    raw_request = dict(mode="approved_name", name=approved["name"],
                       project_token_hash=verifier)
    if "native_project_id" in request:
        raw_request["native_project_id"] = approved["native_project_id"]
    if "courier_transport" in request:
        raw_request["courier_transport"] = False
    _exact(request, raw_request)
    shared = dict(native_project_id=identity.native_project_id, thread_id=identity.thread_id,
                  host_id=identity.device_id, profile=identity.profile,
                  human_request=approved["human_request"])
    body = dict(**shared, title=" ".join(approved["name"].split()),
                created_epoch=identity.created_epoch, project_token_hash=verifier,
                mode="approved_name", direction_id=direction)
    if approved["direction_id"] is not None:
        body["principal_user"] = principal
    receipt = dict(**shared, version=1, client_id=client, grant_id=grant,
                   principal_user=identity.principal_user_id, token_id=identity.token_id,
                   direction_id=direction, created_at=stamp,
                   confirmation_required=True, mode="approved_name",
                   approval_id=approved["approval_id"])
    if "workspace_id" in approved:
        receipt.update(project_id=approved["workspace_id"], api_only=True,
                       courier_continuity=False)
    namespace_receipt = issued.get("namespace_receipt_sha256")
    _check(namespace_receipt is not None
           or approved["direction_id"] is not None and "workspace_id" not in approved)
    if namespace_receipt is not None:
        _check(core._hex_id(namespace_receipt, 64))
        receipt["namespace_receipt_sha256"] = namespace_receipt
    _check(core._hex_id(pin, 64) and core._document_hash(issued) == pin)
    _exact(issued, receipt)
    _exact(entry, dict(client_id=client, request_hash=core._document_hash(body),
                       issuer_thread=entry["issuer_thread"], target_thread=identity.thread_id,
                       native_project_id=identity.native_project_id, host_id=identity.device_id,
                       direction_id=direction, project_token_id=identity.token_id,
                       profile=identity.profile, created_at=stamp, receipt=receipt))


def _issuer(identity, thread, request, entry, pin, scopes, verifier, *, approved_name_approval=None):
    """Check one owner-supplied /issuer/grants row and the original non-secret request."""
    _check(type(request) is dict and type(entry) is dict and type(entry.get("receipt")) is dict
           and type(scopes) in (list, tuple) and tuple(scopes) == core._NAMED_SCOPES[identity.profile])
    issued = entry["receipt"]
    if issued.get("mode") == "approved_name":
        _approved_name_issuer(identity, thread, request, entry, pin, verifier,
                              approved_name_approval)
        return
    _check(approved_name_approval is None)
    _check(core._hex_id(pin, 64) and core._document_hash(issued) == pin
           and core._uuid(entry.get("issuer_thread")) != identity.thread_id)
    client, grant = issued.get("client_id"), issued.get("grant_id")
    _check(all(core._hex_id(value) for value in (client, grant, identity.token_id,
           identity.direction_id, identity.principal_user_id)) and grant != identity.token_id)
    human, stamp = issued.get("human_request"), issued.get("created_at")
    _check(type(human) is dict and set(human) == {"actor", "source", "at", "quote"}
           and human["actor"] == "human" and all(type(v) is str and v.strip() for v in human.values())
           and type(stamp) is str and stamp.strip())
    shared = dict(native_project_id=identity.native_project_id, thread_id=identity.thread_id,
                  host_id=identity.device_id, profile=identity.profile, human_request=human)
    body = dict(**shared, title=thread["title"], created_epoch=identity.created_epoch,
                project_token_hash=verifier)
    receipt = dict(**shared, version=1, client_id=client, grant_id=grant, token_id=identity.token_id,
                   direction_id=identity.direction_id, created_at=stamp, confirmation_required=True)
    original = dict(request)
    if identity.api_only:
        mode = issued.get("mode")
        _check(mode in ("existing_direction", "registered_direction") and grant == identity.issuer_grant_id)
        receipt.update(mode=mode, principal_user=identity.principal_user_id)
        body.update(mode="existing_direction", direction_id=identity.direction_id)
        if "principal_user" in original:
            body["principal_user"] = identity.principal_user_id
        if mode == "registered_direction":
            receipt["project_id"] = identity.project_id
            # The queue sends a request_id. Its issuer derives the stable client_id
            # and normalizes the unrotated item before computing request_hash.
            if "request_id" in original:
                request_id = original.pop("request_id")
                _check(core._hex_id(request_id) and "client_id" not in original and "mode" not in original)
                original.update(mode="existing_direction", client_id=hashlib.sha256(
                    ("issuer-queue-v1:" + request_id).encode("ascii")).hexdigest()[:32])
        elif "courier_transport" in original:
            body["courier_transport"] = False
    if not identity.api_only or "namespace_receipt_sha256" in issued:
        digest = issued.get("namespace_receipt_sha256")
        _check(core._hex_id(digest, 64) and issued.get("mode") != "existing_direction")
        receipt["namespace_receipt_sha256"] = digest
    _exact(original, dict(body, client_id=client))
    _exact(issued, receipt)
    _exact(entry, dict(client_id=client, request_hash=core._document_hash(body),
                       issuer_thread=entry["issuer_thread"], target_thread=identity.thread_id,
                       native_project_id=identity.native_project_id, host_id=identity.device_id,
                       direction_id=identity.direction_id, project_token_id=identity.token_id,
                       profile=identity.profile, created_at=stamp, receipt=receipt))


def _endpoint(identity):
    result = {k: getattr(identity, k) for k in ("native_project_id", "thread_id", "device_id",
              "direction_id", "token_id", "created_epoch", "api_only", "courier_continuity")}
    if identity.api_only:
        result["issuer_grant_id"] = identity.issuer_grant_id
    return dict(result, current=1, confirmed=1)


class PrimaryRecipient:
    """Bind the owner-verified assignment, confirm once, then verify its own project."""

    def __init__(self, identity, *, native, issuer_request, entry, issuer_receipt_sha256, scopes,
                 approved_name_approval=None):
        _check(type(identity) is core.AssignmentIdentity and identity.previous is None)
        core._storage_account(identity, "primary")
        binding = PrimaryPreGrantBinding(identity.project_id, identity.native_project_id,
                                         identity.thread_id, identity.device_id, identity.profile)
        self._local = _Local(binding, deepcopy(native))
        thread = self._local.native["read_thread"]
        _check(identity.created_epoch == thread["created_epoch"])
        self._verifier = self._local.verifier()
        _issuer(identity, thread, issuer_request, entry, issuer_receipt_sha256, scopes, self._verifier,
                approved_name_approval=approved_name_approval)
        self._identity = identity
        path, self._proof_path = evidence.primary_paths(identity, core)
        self._final = core.ProtectedStorage(identity, "primary", path=path)
        self._binding = dict(assignment_sha256=core._document_hash(asdict(identity)),
                             issuer_receipt_sha256=issuer_receipt_sha256, project_token_hash=self._verifier)

    def bind_pregrant(self):
        """Resume only the same local transfer if interrupted before confirmation."""
        local = self._local
        _check(local.verifier() == self._verifier and not _exists(local.path("intent"))
               and not _exists(self._proof_path))
        claim = local.path("binding")
        if _exists(claim):
            _exact(evidence.read_primary_record(claim, core), self._binding)
        else:
            _check(not self._final.exists())
            _secret(local.slot, self._verifier)
            _save(claim, self._binding)
        if not self._final.exists():
            self._final.create(_secret(local.slot, self._verifier))
        raw = _secret(self._final, self._verifier)
        _check(local.verifier() == self._verifier)
        if local.slot.exists():
            local.slot.remove_pregrant(raw)

    def _transport(self):
        local = self._local
        _check(local.verifier() == self._verifier and not local.slot.exists())
        _exact(evidence.read_primary_record(local.path("binding"), core), self._binding)
        raw = _secret(self._final, self._verifier)
        return core._Transport(self._identity.project_id, raw.decode("ascii"))

    def confirm_once(self):
        """Never replay a POST. Use readback() after an uncertain result."""
        self.bind_pregrant()
        transport = self._transport()
        _save(self._local.path("intent"), self._binding)
        status, response = transport._request("named-confirm", body={})
        if status is None or status >= 500 or status == 200 and response is None:
            raise RoutineError("primary confirmation uncertain; read back the same assignment")
        try:
            _check(status == 200)
            if self._identity.api_only:
                _exact(response, dict(confirmed=True, grant_id=self._identity.issuer_grant_id))
            else:
                _exact(response, dict(endpoint=_endpoint(self._identity)))
        except RoutineError:
            _save(self._local.path("denied"), self._binding)
            raise
        return self.readback()

    def readback(self):
        """Persist only a current, confirmed, exact grant in the SourceClient proof format."""
        local, identity = self._local, self._identity
        _exact(evidence.read_primary_record(local.path("intent"), core), self._binding)
        _check(not _exists(local.path("denied")))
        status, data = self._transport()._request("context")
        _check(status == 200)
        core.compare_project_context(data, identity)
        expected = dict(project_id=identity.project_id, author_thread=identity.thread_id,
                        profile=identity.profile, routing=dict(host_id=identity.device_id),
                        native_binding=_endpoint(identity))
        if identity.api_only:
            expected["issuer_grant_id"] = identity.issuer_grant_id
        _exact(data, expected)
        _check(local.verifier() == self._verifier and not _exists(local.path("denied")))
        _secret(self._final, self._verifier)
        proof = dict(version=1, kind="primary", identity=asdict(identity), confirmed=True,
                     issuer_receipt_sha256=self._binding["issuer_receipt_sha256"],
                     project_token_hash=self._verifier)
        _save(self._proof_path, proof, idempotent=True)
        return proof
