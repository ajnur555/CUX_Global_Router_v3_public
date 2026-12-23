"""Own-project API. Identity is independent registration evidence, never a key."""
import hashlib
import http.client
import json
import re
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request

if sys.flags.isolated:
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import cux_project_routes as routes
import cux_routine_client as core
import cux_routine_evidence as evidence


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


class _OwnTransport(core._Transport):
    """Use the existing fixed-origin opener and credential binding."""

    def __init__(self, project_id, secret):
        origin = urlsplit(core._ORIGIN)
        if (origin.scheme != "https" or not re.fullmatch(r"[a-z0-9.-]+\.[a-z]+", origin.netloc)
                or origin.path or origin.query or origin.fragment):
            raise OwnProjectError("private project origin is unavailable")
        super().__init__(project_id, secret)

    def route(self, method, path, profile, body=None, *, q=routes.NO_QUERY):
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
        headers = {"X-Panel-Project-ID": self._project_id, "X-Panel-Project-Key": self._secret}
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
                value = json.loads(raw, object_pairs_hook=core._unique_fields)
                if _contains(value, self._secret):
                    return status, None, False
                return status, value, True
        except HTTPError as exc:
            return exc.code, None, False
        except (URLError, TimeoutError, OSError, http.client.HTTPException, ValueError, UnicodeError):
            return None, None, False


class OwnProjectClient:
    """Resolve one own slot and verify it against the server before each action."""

    _write_uncertain = False

    def __init__(self, identity, direction, *, kind, predecessor=None, operation=None,
                 legacy_path=None, roles=None):
        if not isinstance(identity, core.AssignmentIdentity):
            raise OwnProjectError("independent assignment required")
        self._identity = identity
        self._direction = direction
        self._options = dict(kind=kind, predecessor=predecessor, operation=operation,
                             legacy_path=legacy_path, core=core)
        self._roles = roles
        self._v7_prior = None
        self._check_actor()
        if kind == "v7":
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
        else:
            if roles is not None:
                raise OwnProjectError("unexpected role set")
            storage, verifier, self._proof = evidence.resolve_source(identity, direction, **self._options)
        try:
            raw = storage.read()
            secret = raw.decode("ascii")
            if not secret or any(ord(c) < 33 or ord(c) > 126 for c in secret):
                raise ValueError
            if kind not in ("legacy", "v7") and (len(secret) != 43 or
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

    def _verify(self):
        self._check_actor()
        if self._v7_prior is not None:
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

    def request(self, method, path, body=None, *, q=routes.NO_QUERY):
        if not routes.allowed(method, path, self._identity.profile, q=q):
            raise OwnProjectError("route is not permitted")
        if method != "GET" and self._write_uncertain:
            raise WriteUncertain("previous write outcome unknown; reconcile using a read")
        self._verify()
        if q is routes.NO_QUERY:
            status, data, valid = self._transport.route(method, path, self._identity.profile, body)
        else:
            status, data, valid = self._transport.route(method, path, self._identity.profile, body, q=q)
        if method != "GET" and (status is None or status >= 500 or status == 408
                                 or 300 <= status < 400 or (200 <= status < 300 and not valid)):
            self._write_uncertain = True
            raise WriteUncertain("write outcome unknown; reconcile using a read before any new write")
        if status is None or not 200 <= status < 300 or not valid:
            raise OwnProjectError("project request refused or response unavailable")
        return data
