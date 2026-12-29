"""Wire contract for the two workspace registration routes."""
import re
from datetime import datetime

import cux_project_routes as routes
import cux_routine_client_device_grants as grants

PATH = "/api/project/workspace-registrations"
FIELDS = frozenset(("operation_id", "action", "decision_id", "human_approval_ref",
                    "workspace_id", "device_id", "native_project_id", "evidence_ref"))


def request(value):
    if type(value) is not dict or set(value) != FIELDS or any(type(v) is not str for v in value.values()):
        raise ValueError("registration requires exactly eight string fields")
    grants._uuid(value["operation_id"])
    if (value["action"] not in ("create_bind", "bind")
            or not re.fullmatch(routes.ID, value["decision_id"], re.ASCII)
            or not re.fullmatch(routes.ID, value["workspace_id"], re.ASCII)):
        raise ValueError("invalid registration decision")
    match = re.fullmatch(r"human:(" + routes.UUID + r")/(" + routes.UUID + r")", value["human_approval_ref"], re.ASCII)
    if not match:
        raise ValueError("invalid human approval reference")
    grants._uuid(match.group(1))
    grants._uuid(match.group(2))
    grants._text(value["device_id"])
    grants._text(value["native_project_id"])
    if not value["evidence_ref"].strip() or len(value["evidence_ref"]) > 1000:
        raise ValueError("invalid registration evidence reference")
    for item in value.values():
        item.encode("utf-8", errors="strict")
    return dict(value)


def receipt(value, expected, actor):
    if type(value) is not dict or set(value) != {"receipt", "binding_current"} or type(value["binding_current"]) is not bool:
        return False
    result = value["receipt"]
    if (type(result) is not dict or set(result) != FIELDS | {"actor_thread_id", "created_workspace", "consumed", "registered_at"}
            or any(type(result[k]) is not str or result[k] != expected[k] for k in FIELDS)
            or result["actor_thread_id"] != actor or type(result["created_workspace"]) is not bool
            or (expected["action"] == "bind" and result["created_workspace"])
            or result["consumed"] is not True):
        return False
    try:
        grants._uuid(result["actor_thread_id"])
        stamp = result["registered_at"]
        if type(stamp) is not str or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z", stamp, re.ASCII):
            return False
        datetime.fromisoformat(stamp[:-1] + "+00:00")
    except (ValueError, TypeError):
        return False
    return True


def error(status, value):
    if (type(value) is not dict or set(value) != {"error", "code"}
            or any(type(value[k]) is not str or not value[k] for k in value)):
        return False
    if status == 400:
        return value["code"] == "invalid_request"
    if status == 401:
        return True
    if status == 403:
        return True
    if status == 404:
        return value["code"] == "registration_absent"
    if status == 409:
        return value["code"] in ("idempotency_conflict", "binding_conflict")
    return False


def outcome(method, status, value, valid, saved):
    """Classify one response without turning an unknown outcome into a retry."""
    if valid and ((method == "POST" and status in (200, 201)) or (method == "GET" and status == 200)):
        if receipt(value, saved["request"], saved["actor_thread_id"]):
            return "receipt"
    elif valid and error(status, value):
        return "error"
    return "unknown"
