"""0028 device-grant wire primitives. Callers must reconcile every write."""
from __future__ import annotations

import hashlib
import json
import re
import ssl
import uuid
from http.client import HTTPException
from datetime import datetime
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

class RoutineError(ValueError):
    pass


def _uuid(value):
    if not isinstance(value, str):
        raise RoutineError("invalid UUID")
    try:
        if str(uuid.UUID(value)) != value:
            raise ValueError
    except ValueError:
        raise RoutineError("invalid UUID") from None
    return value


def _native_project_id(value):
    if type(value) is str and re.fullmatch(r"local-[0-9a-f]{32}", value, re.ASCII):
        return value
    return _uuid(value)


def _unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON field")
    return result


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_ORIGIN = "https://dev.<PRIVATE_DOMAIN>"
_PATH = "/api/project/device-grants"
_KEYS = ("project_id", "direction_id", "device_id")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_KEY_FORMAT = re.compile(r"[A-Za-z0-9_-]{32,256}\Z")
_PROFILES = frozenset(("author", "reader", "coordinator", "security", "designer", "issuer"))
_B = set(_KEYS) | {"native_project_id", "thread_id", "principal_user_id"}
_R = set(_KEYS) | {"native_project_id", "grant_id", "source_thread_id", "successor_thread_id",
                   "operation_id", "creation_attempt"}

# APP v4 named profiles. Server map: project_access.scopes(profile).
_COORDINATOR_SCOPES = (
    "records.read", "records.write", "records.archive", "records.restore", "responsibility.read",
    "handoffs.read", "revisions.read", "comments.write", "attachments.read", "attachments.write",
    "publication_evidence.write", "project_audit.read", "workflow.read", "workflow.write",
    "coverage.close", "responsibility.assign", "handoffs.accept", "handoffs.stage", "handoffs.disposition",
)
_READER_SCOPES = ("records.read", "revisions.read", "attachments.read", "project_audit.read",
                  "workflow.read", "responsibility.read", "handoffs.read")
_CONTRIBUTOR_SCOPES = _READER_SCOPES + (
    "own_records.write", "own_records.archive", "own_comments.write", "own_attachments.write",
    "own_workflow.write", "assigned_records.write", "handoffs.ready", "handoffs.send",
    "own_publication_request.register",
)
_NAMED_SCOPES = {"coordinator": _COORDINATOR_SCOPES, "author": _CONTRIBUTOR_SCOPES,
                 "designer": _CONTRIBUTOR_SCOPES, "security": _CONTRIBUTOR_SCOPES,
                 "reader": _READER_SCOPES}


def _document_hash(document):
    raw = json.dumps(document, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _fields(value, fields):
    if type(value) is not dict or set(value) != set(fields):
        raise RoutineError("invalid device-grant fields")


def _text(value):
    if type(value) is not str or not value or value != value.strip():
        raise RoutineError("invalid device-grant identifier")


def _same(left, right):
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return (all(type(key) is str for key in left) and left.keys() == right.keys()
                and all(_same(left[key], right[key]) for key in left))
    if type(left) is list:
        return len(left) == len(right) and all(_same(a, b) for a, b in zip(left, right))
    return left == right


def _digest(value):
    if type(value) is not str or not _HASH.fullmatch(value):
        raise RoutineError("invalid device-grant digest")


def _sorted_strings(value):
    if (type(value) is not list or any(type(v) is not str or not v for v in value)
            or value != sorted(set(value))):
        raise RoutineError("invalid device-grant string set")


def _restriction(value, binding):
    _fields(value, {"project_id", "device_id", "native_project_id", "approval_ref", "deny",
                    "not_before", "expires_at", "conditions"})
    for key in ("project_id", "device_id", "native_project_id"):
        if not _same(value[key], binding[key]):
            raise RoutineError("device-grant restriction identity mismatch")
    _text(value["approval_ref"])
    _sorted_strings(value["deny"])
    if type(value["conditions"]) is not dict:
        raise RoutineError("invalid device-grant conditions")
    for key in ("not_before", "expires_at"):
        if value[key] is not None:
            try:
                if type(value[key]) is not str or not re.fullmatch(
                        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)",
                        value[key], re.ASCII):
                    raise ValueError
                datetime.fromisoformat(value[key].replace("Z", "+00:00"))
            except ValueError:
                raise RoutineError("invalid device-grant time") from None
    if value["not_before"] is not None and value["expires_at"] is not None:
        if (datetime.fromisoformat(value["not_before"].replace("Z", "+00:00")) >=
                datetime.fromisoformat(value["expires_at"].replace("Z", "+00:00"))):
            raise RoutineError("invalid device-grant time range")


def _identity(value, fields):
    for key in fields - {"creation_attempt"}:
        _text(value[key])
    if "creation_attempt" in fields and (type(value["creation_attempt"]) is not int
                                          or value["creation_attempt"] < 1):
        raise RoutineError("invalid creation attempt")
    if "native_project_id" in fields:
        _native_project_id(value["native_project_id"])
    for key in ("request_id", "operation_id"):
        if key in fields:
            _uuid(value[key])


def _legacy_source_key_valid(key, evidence):
    fields = {"source_kind", "appointment_id", "workspace_id", "assignment_sha256", "profile"}
    profiles = {"designer-dcs1-v1": "designer", "mcp-v1.3-securestring": "author"}
    if (type(evidence) is not dict or set(evidence) != fields
            or evidence.get("source_kind") not in profiles
            or evidence.get("profile") != profiles[evidence.get("source_kind")]
            or type(evidence.get("appointment_id")) is not str or not evidence["appointment_id"]
            or evidence["appointment_id"] != evidence["appointment_id"].strip()
            or type(evidence.get("workspace_id")) is not str or not evidence["workspace_id"]
            or evidence["workspace_id"] != evidence["workspace_id"].strip()
            or not _HASH.fullmatch(evidence.get("assignment_sha256", ""))
            or type(key) is not str):
        return False
    try:
        raw = key.encode("ascii")
    except UnicodeError:
        return False
    if evidence["source_kind"] == "designer-dcs1-v1":
        return re.fullmatch(rb"dcs1\.[0-9a-f]{64}", raw) is not None
    return bool(raw) and len(raw) <= 4096 and all(0x21 <= byte <= 0x7e for byte in raw)


def _bindings(value, fields, order, binding):
    if type(value) is not list or not value:
        raise RoutineError("empty device-grant bindings")
    order_values = []
    for item in value:
        _fields(item, fields)
        for key in ("verifier_hash", "new_token_hash"):
            if key in item:
                _digest(item[key])
        if "source_token_id" in item:
            _text(item["source_token_id"])
        if "profile" in item:
            if type(item["profile"]) is not str or item["profile"] not in _PROFILES:
                raise RoutineError("invalid device-grant profile")
            _sorted_strings(item["scope"])
            _restriction(item["restrictions"], binding)
        order_values.append(item[order])
    if order_values != sorted(set(order_values)):
        raise RoutineError("device-grant bindings must have unique ordered keys")


def registration_bytes(document):
    """Validate I and produce its canonical bytes before durable storage and sending."""
    _fields(document, _B | {"request_id", "approval_ref", "bindings"})
    _identity(document, _B | {"request_id", "approval_ref"})
    _bindings(document["bindings"], {"profile", "scope", "restrictions", "verifier_hash"},
              "verifier_hash", document)
    if any(b["restrictions"]["approval_ref"] != document["approval_ref"] for b in document["bindings"]):
        raise RoutineError("registration approval mismatch")
    return _encode(document)


def stage_bytes(document):
    """Validate T and produce its canonical bytes before durable storage and sending."""
    _fields(document, _R | {"handoff_sha256", "bindings"})
    _identity(document, _R)
    _digest(document["handoff_sha256"])
    if document["source_thread_id"] == document["successor_thread_id"]:
        raise RoutineError("rotation participants must differ")
    _bindings(document["bindings"], {"source_token_id", "new_token_hash"}, "source_token_id", document)
    if len({item["new_token_hash"] for item in document["bindings"]}) != len(document["bindings"]):
        raise RoutineError("duplicate successor key")
    return _encode(document)


def _encode(document):
    try:
        return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError):
        raise RoutineError("invalid device-grant document") from None


def request_digest(raw):
    if type(raw) is not bytes or not raw or len(raw) > 65536:
        raise RoutineError("invalid saved device-grant request")
    return hashlib.sha256(raw).hexdigest()


def _saved(raw, encoder):
    try:
        value = json.loads(raw, object_pairs_hook=_unique_fields)
    except (ValueError, UnicodeError, TypeError):
        raise RoutineError("invalid saved device-grant request") from None
    if encoder(value) != raw:
        raise RoutineError("saved device-grant bytes changed")
    return value


def check_new_keys(raw, keys, *, rotation):
    """Verify the complete ordered secret set against the saved request hashes."""
    request = _saved(raw, stage_bytes if rotation else registration_bytes)
    field = "new_token_hash" if rotation else "verifier_hash"
    if (type(keys) not in (tuple, list) or len(keys) != len(request["bindings"])
            or any(type(key) is not str or not _KEY_FORMAT.fullmatch(key) for key in keys)
            or len(set(keys)) != len(keys)):
        raise RoutineError("invalid device-grant successor proof set")
    if any(hashlib.sha256(key.encode("ascii")).hexdigest() != item[field]
           for key, item in zip(keys, request["bindings"])):
        raise RoutineError("device-grant successor proof does not match request")


def registration_confirmation(raw, pending):
    check_registration(pending, raw, status="pending")
    request = _saved(raw, registration_bytes)
    return _encode({**{key: request[key] for key in _KEYS}, "request_id": request["request_id"],
                    "grant_id": pending["grant_id"]})


def rotation_confirmation(raw, pending, source_bindings, principal):
    check_rotation(pending, raw, source_bindings, principal, status="pending")
    request = _saved(raw, stage_bytes)
    return _encode({**{key: request[key] for key in _R},
                    "stage_handoff_sha256": request["handoff_sha256"],
                    "stage_digest": request_digest(raw)})


def check_me(response, expected, binding):
    """Verify the individual current key against an independent confirmed assignment."""
    _fields(response, _B | {"grant_id", "bindings", "current", "confirmed"})
    _fields(expected, _B | {"grant_id"})
    _fields(binding, {"token_id", "profile", "scope", "restrictions"})
    if (response["current"] is not True or response["confirmed"] is not True
            or any(not _same(response[key], value) for key, value in expected.items())
            or not _same(response["bindings"], [binding])):
        raise RoutineError("current device-grant assignment mismatch")
    return response


def check_registration(response, raw, *, status, previous=None):
    """Check registration against saved I; return the verified server snapshot."""
    request = _saved(raw, registration_bytes)
    _fields(response, _B | {"grant_id", "bindings", "request_id", "registration_digest", "status", "event_id"})
    if status not in ("pending", "confirmed") or response["status"] != status:
        raise RoutineError("registration status mismatch")
    if (response["request_id"] != request["request_id"]
            or response["registration_digest"] != request_digest(raw)
            or any(not _same(response[key], request[key]) for key in _B)):
        raise RoutineError("registration identity or digest mismatch")
    _text(response["grant_id"])
    _text(response["event_id"])
    bindings = response["bindings"]
    if type(bindings) is not list or len(bindings) != len(request["bindings"]):
        raise RoutineError("registration binding count mismatch")
    ids = []
    for actual, expected in zip(bindings, request["bindings"]):
        _fields(actual, {"token_id", "profile", "scope", "restrictions"})
        _text(actual["token_id"])
        ids.append(actual["token_id"])
        if any(not _same(actual[key], expected[key]) for key in ("profile", "scope", "restrictions")):
            raise RoutineError("registration binding mismatch")
    if len(set(ids)) != len(ids):
        raise RoutineError("duplicate registered token")
    if previous is not None:
        _fields(previous, response.keys())
        if any(not _same(previous[key], response[key]) for key in _B | {"grant_id", "bindings", "request_id", "registration_digest"}):
            raise RoutineError("registration changed since pending")
    return response


def check_rotation(response, raw, source_bindings, principal, *, status, revoked_source=False,
                   previous=None):
    """Check E or the restricted D using saved T and independently verified source bindings."""
    request = _saved(raw, stage_bytes)
    _text(principal)
    if status not in ("pending", "confirmed") or (revoked_source and status != "confirmed"):
        raise RoutineError("invalid expected rotation state")
    common = _R | {"stage_handoff_sha256", "stage_digest", "status", "event_id",
                   "old_credential_revoked", "bindings"}
    _fields(response, common if revoked_source else common | {"principal_user_id"})
    if (response["status"] != status or response["old_credential_revoked"] is not (status == "confirmed")
            or response["stage_digest"] != request_digest(raw)
            or response["stage_handoff_sha256"] != request["handoff_sha256"]
            or any(not _same(response[key], request[key]) for key in _R)
            or (not revoked_source and response["principal_user_id"] != principal)):
        raise RoutineError("rotation identity, digest or state mismatch")
    _text(response["event_id"])
    if type(source_bindings) is not list or len(source_bindings) != len(request["bindings"]):
        raise RoutineError("source binding count mismatch")
    actual_bindings = response["bindings"]
    if type(actual_bindings) is not list or len(actual_bindings) != len(source_bindings):
        raise RoutineError("rotation binding count mismatch")
    new_ids = []
    for actual, original, item in zip(actual_bindings, source_bindings, request["bindings"]):
        _fields(original, {"token_id", "profile", "scope", "restrictions"})
        _text(original["token_id"])
        if original["token_id"] != item["source_token_id"]:
            raise RoutineError("source bindings do not match stage")
        _fields(actual, {"source_token_id", "token_id"} if revoked_source else
                {"source_token_id", "token_id", "profile", "scope", "restrictions"})
        if actual["source_token_id"] != original["token_id"]:
            raise RoutineError("rotation source token mismatch")
        if status == "pending":
            if actual["token_id"] is not None:
                raise RoutineError("pending rotation exposes a token id")
        else:
            _text(actual["token_id"])
            new_ids.append(actual["token_id"])
        if not revoked_source and any(not _same(actual[key], original[key]) for key in ("profile", "scope", "restrictions")):
            raise RoutineError("rotation changed binding rights")
    if len(set(new_ids)) != len(new_ids) or set(new_ids) & {b["token_id"] for b in source_bindings}:
        raise RoutineError("duplicate successor token")
    if previous is not None:
        for key in _R | {"stage_handoff_sha256", "stage_digest"}:
            if previous.get(key) != response[key]:
                raise RoutineError("rotation changed since pending")
        if [b.get("source_token_id") for b in previous.get("bindings", [])] != [b["source_token_id"] for b in actual_bindings]:
            raise RoutineError("rotation sources changed since pending")
    return response


def _historical_key(route, keys, identity, body, legacy_source, current):
    if (route not in ("me", "rotation", "rotate-stage") or type(keys) not in (tuple, list)
            or len(keys) != 1 or not _legacy_source_key_valid(keys[0], legacy_source)):
        raise RoutineError("invalid historical source proof")
    if (legacy_source["assignment_sha256"] != _document_hash(current)
            or len(current["bindings"]) != 1
            or current["bindings"][0]["profile"] != legacy_source["profile"]
            or current["bindings"][0]["scope"] != sorted(_NAMED_SCOPES[legacy_source["profile"]])
            or len(current["bindings"][0]["scope"]) != 16
            or (identity is not None and not _same(identity, {k: current[k] for k in _KEYS}))):
        raise RoutineError("historical source assignment mismatch")
    if route == "rotate-stage":
        staged = _saved(body, stage_bytes)
        if (any(not _same(staged[k], current[k]) for k in _KEYS + ("native_project_id", "grant_id"))
                or staged["source_thread_id"] != current["thread_id"]
                or [b["source_token_id"] for b in staged["bindings"]]
                != [b["token_id"] for b in current["bindings"]]):
            raise RoutineError("historical rotation source mismatch")
    return keys[0]


class DeviceGrantTransport:
    """Fixed-origin wire transport; no automatic retries or interpretation of absence."""

    def __init__(self):
        self._opener = build_opener(ProxyHandler({}), _NoRedirect(),
                                    HTTPSHandler(context=ssl.create_default_context()))

    def request(self, route, keys, *, identity=None, request_id=None, operation_id=None, body=None,
                legacy_source=None, source_slot=None, assignment=None):
        if (legacy_source is not None or source_slot is not None or assignment is not None
                or type(keys) not in (tuple, list) or not keys or len(set(keys)) != len(keys)
                or (route in ("me", "register") and len(keys) != 1)
                or any(type(key) is not str or not _KEY_FORMAT.fullmatch(key) for key in keys)):
            raise RoutineError("invalid device-grant proof set")
        request = _prepare_grant_request(route, identity, request_id, operation_id, body)
        request.add_header("X-Panel-Grant-Keys", json.dumps(keys, separators=(",", ":")))
        return _exchange(self._opener, request)


def _prepare_grant_request(route, identity, request_id, operation_id, body):
    routes = {"register": ("POST", "/register"), "confirm": ("POST", "/confirm"),
              "rotate-stage": ("POST", "/rotate-stage"),
              "rotate-confirm": ("POST", "/rotate-confirm"), "me": ("GET", "/me")}
    if route == "registration":
        verb, path = "GET", "/registrations/" + _uuid(request_id)
    elif route == "rotation":
        verb, path = "GET", "/rotations/" + _uuid(operation_id)
    elif route in routes:
        verb, path = routes[route]
    else:
        raise RoutineError("unsupported device-grant route")
    if verb == "GET":
        _fields(identity, _KEYS)
        _identity(identity, set(_KEYS))
        if body is not None:
            raise RoutineError("GET cannot carry a device-grant body")
        path += "?" + urlencode([(key, identity[key]) for key in _KEYS])
    elif type(body) is not bytes or not body or len(body) > 65536 or identity is not None:
        raise RoutineError("saved device-grant body required")
    headers = {"Content-Type": "application/json"} if body is not None else {}
    return Request(_ORIGIN + _PATH + path, data=body, headers=headers, method=verb)


def _exchange(opener, request):
    try:
        with opener.open(request, timeout=15) as response:
            if response.geturl() != request.full_url or 300 <= response.status < 400:
                raise RoutineError("device-grant redirect refused")
            if response.headers.get("Cache-Control") != "no-store":
                return None, None
            raw = response.read(65537)
            if len(raw) > 65536:
                raise ValueError
            parsed = json.loads(raw, object_pairs_hook=_unique_fields)
            if type(parsed) is not dict:
                raise ValueError
            return response.status, parsed
    except HTTPError as exc:
        try:
            if 300 <= exc.code < 400:
                raise RoutineError("device-grant redirect refused")
            raw = exc.read(65537)
            parsed = json.loads(raw, object_pairs_hook=_unique_fields)
            if (len(raw) > 65536 or type(parsed) is not dict or not isinstance(parsed.get("code"), str)
                    or set(parsed) - {"code", "correlation_id"}
                    or ("correlation_id" in parsed and not isinstance(parsed["correlation_id"], str))):
                return None, None
            return exc.code, parsed
        except RoutineError:
            raise
        except (OSError, ValueError, UnicodeError, HTTPException):
            return None, None
        finally:
            exc.close()
    except RoutineError:
        raise
    except (URLError, ssl.SSLError) as exc:
        if isinstance(exc, ssl.SSLError) or isinstance(exc.reason, ssl.SSLError):
            raise RoutineError("device-grant TLS verification failed") from None
        return None, None
    except (TimeoutError, OSError, ValueError, UnicodeError, HTTPException):
        return None, None
