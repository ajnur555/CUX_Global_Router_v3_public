"""Own-project API. Identity is independent registration evidence, never a key."""
import hashlib
import http.client
import json
import re
import sys
from copy import deepcopy
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request

if sys.flags.isolated:
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import cux_project_routes as routes
import cux_project_routes_registration as registration
import cux_project_routes_registration_state as registration_state
import cux_routine_client as core
import cux_routine_evidence as evidence
import cux_routine_client_device_grants as grants


class OwnProjectError(ValueError):
    pass


class WriteUncertain(OwnProjectError):
    """The write may have reached the server. Reconcile before another write."""


def _contains(value, secret):
    if isinstance(value, str):
        return secret in value
    if isinstance(value, dict):
        return any(_contains(k, secret) or _contains(v, secret) for k, v in value.items())
    if isinstance(value, list):
        return any(_contains(v, secret) for v in value)
    return False


def _designer_record(record, workspace):
    return (type(record) is dict and record.get("workspace_project_id") == workspace
            and core._hex_id(record.get("id")) and type(record.get("revision")) is int
            and record["revision"] > 0)


def _designer_decision(data, body):
    decision = body.get("decision")
    target = body.get("target_id") or None
    return (set(data) == {"decision_id", "decision", "target_id", "draft_hash", "expires_at",
                          "creation_allowed", "append_to_current", "execution_started"}
            and decision in ("new", "related", "reuse") and data["decision"] == decision
            and data["target_id"] == target and (target is None or core._hex_id(target))
            and core._hex_id(data["decision_id"]) and core._hex_id(data["draft_hash"], 64)
            and type(data["expires_at"]) is str and bool(data["expires_at"])
            and data["creation_allowed"] is (decision in ("new", "related"))
            and data["append_to_current"] is (decision == "reuse")
            and data["execution_started"] is False)


class _OwnTransport(core._Transport):
    """Use the existing fixed-origin opener and credential binding."""

    def __init__(self, project_id, secret):
        origin = urlsplit(core._ORIGIN)
        if (origin.scheme != "https" or not re.fullmatch(r"[a-z0-9.-]+\.[a-z]+", origin.netloc)
                or origin.path or origin.query or origin.fragment):
            raise OwnProjectError("private project origin is unavailable")
        super().__init__(project_id, secret)

    def route(self, method, path, profile, body=None, *, q=routes.NO_QUERY, project_id=None):
        if not routes.allowed(method, path, profile, q=q):
            raise OwnProjectError("route is not permitted")
        if q is not routes.NO_QUERY and _contains(q, self._secret):
            raise OwnProjectError("credential cannot be sent in a request query")
        if method in ("GET", "DELETE") and body is not None:
            raise OwnProjectError("request body is not permitted")
        if _contains(body, self._secret):
            raise OwnProjectError("credential cannot be sent in a request body")
        try:
            data = None if body is None else json.dumps(
                body, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
        except (ValueError, TypeError, UnicodeError):
            raise OwnProjectError("invalid request body") from None
        selected = project_id is not None
        if project_id is None:
            project_id = self._project_id
        if type(project_id) is not str or not project_id.strip():
            raise OwnProjectError("project workspace is invalid")
        headers = {"X-Panel-Project-ID": project_id, "X-Panel-Project-Key": self._secret}
        if data is not None:
            headers["Content-Type"] = "application/json"
        query = "" if q is routes.NO_QUERY else "?" + urlencode({"q": q}, encoding="utf-8", errors="strict")
        request = Request(core._ORIGIN + path + query, data=data, headers=headers, method=method)
        try:
            with self._opener.open(request, timeout=15) as response:
                status = response.status
                raw = response.read(65537)
                if status == 204 and not raw:
                    return status, None, True
                if len(raw) > 65536:
                    return status, None, False
                if selected and method == "GET" and path.startswith("/api/attachments/"):
                    if status != 200 or not raw or self._secret.encode("ascii") in raw:
                        return status, None, False
                    return status, raw, True
                value = json.loads(raw, object_pairs_hook=core._unique_fields)
                if _contains(value, self._secret):
                    return status, None, False
                return status, value, True
        except HTTPError as exc:
            if path == registration.PATH or path.startswith(registration.PATH + "/"):
                try:
                    raw = exc.read(65537)
                    if len(raw) > 65536:
                        return exc.code, None, False
                    value = json.loads(raw, object_pairs_hook=core._unique_fields)
                    if _contains(value, self._secret):
                        return exc.code, None, False
                    return exc.code, value, True
                except (OSError, ValueError, UnicodeError, http.client.HTTPException):
                    return exc.code, None, False
            return exc.code, None, False
        except (URLError, TimeoutError, OSError, http.client.HTTPException, ValueError, UnicodeError):
            return None, None, False


class OwnProjectClient:
    """Resolve one own slot and verify it against the server before each action."""

    _write_uncertain = False

    def __init__(self, identity, direction, *, kind, predecessor=None, operation=None,
                 legacy_path=None, roles=None, assignment=None, credential_slot=None,
                 slot_kind=None, prior_kind=None, assignment_operation=None,
                 migration=None, designer_workspace=None):
        if not isinstance(identity, core.AssignmentIdentity):
            raise OwnProjectError("independent assignment required")
        self._identity = identity
        self._direction = direction
        self._options = dict(kind=kind, predecessor=predecessor, operation=operation,
                             legacy_path=legacy_path, core=core)
        self._roles = roles
        self._v7_prior = None
        self._r2_assignment = None
        self._r2_binding = None
        self._r2_slot = None
        self._r2_secret = None
        self._r2_slot_kind = None
        self._r2_prior_kind = prior_kind
        self._r2_assignment_operation = assignment_operation
        self._r2_verifier = None
        self._r2_proof = None
        self._r2_migration = None
        self._designer_workspace = None
        self._check_actor()
        if kind == "r2":
            if roles is not None or legacy_path is not None or assignment is None:
                raise OwnProjectError("independent full R2 assignment required")
            if slot_kind not in ("device-grant", "primary", "routine", "named"):
                raise OwnProjectError("explicit protected R2 slot kind required")
            if (migration is None) != (slot_kind == "device-grant"):
                raise OwnProjectError("migration evidence is required only for transferred R2 slots")
            self._r2_migration = deepcopy(migration)
            if not identity.api_only and (identity.previous is not None or prior_kind is not None):
                raise OwnProjectError("unexpected prior protected slot for this R2 assignment")
            if slot_kind in ("routine", "named"):
                if (prior_kind is not None or predecessor is None or operation is None
                        or assignment_operation is not None):
                    raise OwnProjectError("exact prior operation is required")
                storage, self._r2_verifier, self._r2_proof = evidence.resolve_source(
                    identity, direction, kind=slot_kind, predecessor=predecessor,
                    operation=operation, core=core)
            elif slot_kind == "primary":
                if (predecessor is not None or operation is not None or prior_kind is not None
                        or assignment_operation is not None):
                    raise OwnProjectError("unexpected prior operation for the primary slot")
                storage, self._r2_verifier, self._r2_proof = evidence.resolve_source(
                    identity, direction, kind="primary", core=core)
            else:
                if credential_slot is None or assignment_operation is None:
                    raise OwnProjectError("exact device-grant slot is required")
                try:
                    core._uuid(assignment_operation)
                except core.RoutineError:
                    raise OwnProjectError("confirmed device-grant operation is required") from None
                if identity.previous is None:
                    if any(value is not None for value in (prior_kind, predecessor, operation)):
                        raise OwnProjectError("unexpected prior operation for this R2 assignment")
                elif (prior_kind is not None or predecessor is not None or operation is not None
                      or assignment_operation != identity.previous.id):
                    raise OwnProjectError("exact confirmed R2 rotation operation is required")
                storage = credential_slot
            self._r2_slot_kind = slot_kind
            try:
                checked, binding, secret = evidence.resolve_r2_assignment(
                    identity, direction, assignment, storage, core=core, wire=grants)
            except core.RoutineError as exc:
                raise OwnProjectError(str(exc)) from None
            self._r2_assignment, self._r2_binding = checked, binding
            self._r2_slot, self._r2_secret = storage, secret
            if designer_workspace is not None:
                self._designer_workspace = deepcopy(designer_workspace)
                self._check_designer_workspace()
            if (self._r2_verifier is not None
                    and hashlib.sha256(secret.encode("ascii")).hexdigest() != self._r2_verifier):
                raise OwnProjectError("protected R2 slot does not match the confirmed verifier")
            verifier = None
        elif any(value is not None for value in (
                assignment, credential_slot, slot_kind, prior_kind, assignment_operation,
                migration, designer_workspace)):
            raise OwnProjectError("R2 assignment arguments require kind='r2'")
        elif kind == "v7":
            if (not isinstance(roles, core.OrdinaryRoles) or identity.profile not in ("reader", "author")
                    or getattr(roles, identity.profile) != identity
                    or predecessor is not None or operation is not None):
                raise OwnProjectError("independent V7 role required")
            if identity.previous is None:
                self._proof = None
                storage = core.ProtectedStorage(identity, "source", path=legacy_path)
                verifier = None
            else:
                if legacy_path is not None:
                    raise OwnProjectError("V7 uses its confirmed slot")
                self._v7_prior = core._accepted_roles(roles)
                self._proof = self._v7_prior[0]
                op = identity.previous.id
                path = None if core.sys.platform == "darwin" else core._role_path(identity.thread_id, op, identity.profile)
                storage = core.ProtectedStorage(identity, "recipient", operation=op, path=path)
                verifier = self._v7_prior[1]["targets"][identity.profile]["project_token_hash"]
        elif kind != "r2":
            if roles is not None:
                raise OwnProjectError("unexpected role set")
            storage, verifier, self._proof = evidence.resolve_source(identity, direction, **self._options)
        try:
            raw = storage.read()
            secret = raw.decode("ascii")
            if not secret or any(ord(c) < 33 or ord(c) > 126 for c in secret):
                raise ValueError
            if kind not in ("legacy", "v7", "r2") and (len(secret) != 43 or
                    (verifier is not None and hashlib.sha256(raw).hexdigest() != verifier)):
                raise ValueError
            if kind == "v7" and (not 40 <= len(secret) <= 200 or
                    (verifier is not None and hashlib.sha256(raw).hexdigest() != verifier)):
                raise ValueError
        except (OSError, UnicodeError, ValueError, AttributeError):
            raise OwnProjectError("own credential unavailable or invalid") from None
        self._transport = _OwnTransport(identity.project_id, secret)
        self._verify()

    def _check_actor(self):
        if core.handoff._current_thread_id() != self._identity.thread_id:
            raise OwnProjectError("actual own thread required")
        if self._identity.direction_id != self._direction:
            raise OwnProjectError("direction does not match assignment")

    def _check_designer_workspace(self):
        """Bind one independently authorized workspace to the original designer anchor."""
        identity = self._identity
        approval = self._designer_workspace
        if (identity.profile != "designer" or identity.api_only is not True
                or identity.courier_continuity is not False or type(approval) is not dict):
            raise OwnProjectError("independent global designer workspace required")
        workspace = approval.get("workspace_project_id")
        expected = {key: self._r2_assignment[key] for key in grants._B | {"grant_id"}}
        expected.update(token_id=identity.token_id, created_epoch=identity.created_epoch,
                        issuer_grant_id=identity.issuer_grant_id, workspace_project_id=workspace)
        if (type(workspace) is not str or not re.fullmatch(routes.ID, workspace)
                or not grants._same(approval, expected)):
            raise OwnProjectError("designer workspace approval does not match the anchor")
        return workspace

    def _check_designer_request(self, method, path, body, workspace):
        if self._check_designer_workspace() != workspace:
            raise OwnProjectError("selected workspace is not independently authorized")
        if method == "GET":
            if body is not None:
                raise OwnProjectError("request body is not permitted")
            return
        if type(body) is not dict:
            raise OwnProjectError("designer request body required")
        draft = body if path == "/api/records" else body.get("draft")
        if type(draft) is not dict:
            raise OwnProjectError("designer draft required")
        anchor = self._identity
        for fields in (body, draft):
            for key, expected in (("native_project_id", anchor.native_project_id),
                                  ("direction_id", anchor.direction_id),
                                  ("scope_host_id", anchor.device_id), ("project_key", "<PROJECT>")):
                if fields.get(key) not in (None, "", expected):
                    raise OwnProjectError("designer request conflicts with the original scope")
            if fields.get("workspace_project_id") not in (None, workspace):
                raise OwnProjectError("designer request conflicts with the selected workspace")
        if path == "/api/records":
            if not core._hex_id(body.get("client_id")) or not core._hex_id(body.get("intake_decision_id")):
                raise OwnProjectError("designer creation requires the client and decision identifiers")
            return
        if body.get("module_id") and not core._hex_id(body["module_id"]):
            raise OwnProjectError("invalid designer module identifier")
        if path.endswith("/decisions") and not core._hex_id(body.get("client_id")):
            raise OwnProjectError("designer decision requires the client identifier")

    def _designer_result(self, method, path, body, workspace, status, data):
        if path.startswith("/api/attachments/"):
            # The download carries no workspace metadata. The server checks its parent record.
            return status == 200 and type(data) is bytes and bool(data)
        if type(data) is not dict:
            return False
        if path == "/api/project/work-hygiene/preflight":
            identity = self._identity
            scope = dict(project_key="<PROJECT>", native_project_id=identity.native_project_id,
                         direction_id=identity.direction_id, scope_host_id=identity.device_id,
                         workspace_project_id=workspace, module_id=body.get("module_id") or "",
                         actor=identity.principal_user_id, token=identity.token_id,
                         thread=identity.thread_id, host=identity.device_id,
                         profile=identity.profile, global_designer=True)
            return (status == 200 and set(data) == {"scope", "query", "basis", "matches", "total",
                                                    "ranking", "includes_finished_and_archived",
                                                    "draft_hash", "next_action"}
                    and grants._same(data["scope"], scope)
                    and core._hex_id(data["draft_hash"], 64) and core._hex_id(data["basis"], 64)
                    and type(data["query"]) is str and bool(data["query"])
                    and type(data["matches"]) is list and type(data["total"]) is int
                    and len(data["matches"]) == min(data["total"], 100)
                    and all(type(item) is dict and core._hex_id(item.get("id"))
                            and core._hex_id(item.get("canonical_id"))
                            and type(item.get("revision")) is int and item["revision"] > 0
                            and type(item.get("canonical_revision")) is int and item["canonical_revision"] > 0
                            for item in data["matches"])
                    and data["includes_finished_and_archived"] is True)
        if path == "/api/project/work-hygiene/decisions":
            # The server binds the decision to the selected workspace under lock.
            return status == 201 and _designer_decision(data, body)
        if method == "GET" and path == "/api/records":
            return (status == 200 and set(data) == {"records"} and type(data["records"]) is list
                    and all(_designer_record(record, workspace) for record in data["records"]))
        record = data.get("record")
        if not _designer_record(record, workspace):
            return False
        if method == "POST":
            return (set(data) == {"record", "reused"} and status in (200, 201)
                    and data["reused"] is (status == 200))
        parts = path.split("/")
        if status != 200 or record["id"] != parts[3]:
            return False
        if len(parts) == 6:
            return set(data) == {"record"} and str(record["revision"]) == parts[5]
        return (set(data) == {"record", "comments", "attachments", "revisions"}
                and all(type(data[key]) is list for key in ("comments", "attachments", "revisions"))
                and all(type(item) is dict and item.get("record_id") == record["id"]
                        for key in ("comments", "attachments") for item in data[key]))

    def _verify(self):
        self._check_actor()
        if self._r2_assignment is not None:
            try:
                current, binding, secret = evidence.resolve_r2_assignment(
                    self._identity, self._direction, self._r2_assignment,
                    self._r2_slot, core=core, wire=grants)
                if (current != self._r2_assignment or binding != self._r2_binding
                        or secret != self._r2_secret):
                    raise OwnProjectError("R2 assignment or protected slot changed")
                if self._r2_slot_kind != "device-grant":
                    _, verifier, prior = evidence.resolve_source(
                        self._identity, self._direction, kind=self._r2_slot_kind,
                        predecessor=self._options["predecessor"], operation=self._options["operation"],
                        core=core)
                    if verifier != self._r2_verifier or prior != self._r2_proof:
                        raise OwnProjectError("protected R2 assignment evidence changed")
                    evidence.check_r2_migration(
                        self._identity, current, self._r2_migration, core=core, wire=grants)
                else:
                    if self._r2_proof is not None:
                        _, _, prior = evidence.resolve_source(
                            self._identity, self._direction, kind=self._r2_prior_kind,
                            predecessor=self._options["predecessor"], operation=self._options["operation"],
                            core=core)
                        if prior != self._r2_proof:
                            raise OwnProjectError("previous R2 assignment evidence changed")
                    evidence.check_r2_device_journal(
                        self._identity, current, binding, self._r2_slot, secret,
                        self._r2_assignment_operation, core=core, wire=grants)
                evidence.check_r2_current(self._identity, current, binding, secret, wire=grants)
                if binding["restrictions"]["conditions"]:
                    raise OwnProjectError("R2 conditions do not allow project-context verification")
                status, data = self._transport._request("context")
                if status != 200:
                    raise OwnProjectError("own project context unavailable")
                evidence.compare_r2_project_context(data, self._identity, current, binding, core=core)
            except core.RoutineError as exc:
                raise OwnProjectError(str(exc)) from None
        elif self._v7_prior is not None:
            prior = core._accepted_roles(self._roles)
            if prior != self._v7_prior:
                raise OwnProjectError("V7 evidence changed")
            digest = core._role_project(self._transport, self._identity, prior[0]["proof"])
            if digest != prior[0]["receipt_sha256"]:
                raise OwnProjectError("V7 receipt changed")
        else:
            if self._options["kind"] != "v7":
                _, _, proof = evidence.resolve_source(self._identity, self._direction, **self._options)
                if proof != self._proof:
                    raise OwnProjectError("source evidence changed")
            status, data = self._transport._request("context")
            if status != 200:
                raise OwnProjectError("own project context unavailable")
            core.compare_project_context(data, self._identity)
        self._check_actor()

    def request(self, method, path, body=None, *, q=routes.NO_QUERY, workspace=None, decision_id=None):
        if not routes.allowed(method, path, self._identity.profile, q=q):
            raise OwnProjectError("route is not permitted")
        is_registration = path == registration.PATH or path.startswith(registration.PATH + "/")
        if is_registration and (self._r2_assignment is None or workspace is not None):
            raise OwnProjectError("registration requires the operator's own R2 assignment")
        if not is_registration and decision_id is not None:
            raise OwnProjectError("decision id is only accepted for registration")
        if self._r2_assignment is not None:
            if workspace is not None and (type(workspace) is not str
                    or not re.fullmatch(r"[0-9a-f]{32}", workspace, re.ASCII)):
                raise OwnProjectError("selected workspace is invalid")
            try:
                evidence.check_r2_route(
                    self._identity, self._r2_binding, method, path,
                    has_query=q is not routes.NO_QUERY, workspace=workspace, core=core)
            except core.RoutineError as exc:
                raise OwnProjectError(str(exc)) from None
            if workspace is not None:
                body = deepcopy(body)
                self._check_designer_request(method, path, body, workspace)
        elif workspace is not None:
            raise OwnProjectError("selected workspace requires the R2 client")
        if method != "GET" and self._write_uncertain:
            raise WriteUncertain("previous write outcome unknown; reconcile using a read")
        self._verify()
        if is_registration:
            if method == "POST":
                if _contains(body, self._transport._secret):
                    raise OwnProjectError("credential cannot be sent in a registration")
                if decision_id is not None:
                    raise OwnProjectError("registration POST uses the decision from its body")
                body = registration_state.prepare(self._identity, body)
                decision_id = body["decision_id"]
                operation = body["operation_id"]
            else:
                if body is not None:
                    raise OwnProjectError("registration GET has no body")
                operation = path.rsplit("/", 1)[-1]
            saved = registration_state.lookup(decision_id, self._identity, operation)
            # Recheck the live assignment and the independently bound operator after
            # any state I/O, immediately before sending either registration route.
            self._verify()
            try:
                evidence.check_r2_route(
                    self._identity, self._r2_binding, method, path,
                    has_query=q is not routes.NO_QUERY, workspace=workspace, core=core)
            except core.RoutineError as exc:
                raise OwnProjectError(str(exc)) from None
        if q is routes.NO_QUERY:
            status, data, valid = self._transport.route(
                method, path, self._identity.profile, body, project_id=workspace)
        else:
            status, data, valid = self._transport.route(
                method, path, self._identity.profile, body, q=q, project_id=workspace)
        if is_registration:
            outcome = registration.outcome(method, status, data, valid, saved)
            if outcome == "error":
                return {"status": status, **data}
            if outcome == "receipt":
                try:
                    registration_state.confirm(decision_id, self._identity, operation, data)
                except (ValueError, OSError):
                    outcome = "unknown"
            if outcome == "unknown":
                if method == "POST":
                    self._write_uncertain = True
                    raise WriteUncertain("registration outcome unknown; reconcile the same operation by GET")
                raise OwnProjectError("registration outcome remains unknown")
            return data
        if workspace is not None and valid and status is not None and 200 <= status < 300:
            valid = self._designer_result(method, path, body, workspace, status, data)
        if method != "GET" and (status is None or status >= 500 or status == 408
                                 or 300 <= status < 400 or (200 <= status < 300 and not valid)):
            self._write_uncertain = True
            raise WriteUncertain("write outcome unknown; reconcile using a read before any new write")
        if status is None or not 200 <= status < 300 or not valid:
            raise OwnProjectError("project request refused or response unavailable")
        return data
