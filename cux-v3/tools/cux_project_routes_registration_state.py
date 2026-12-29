"""Durable registration intent, shared across processes of one project task."""
import json
import re

import cux_artifacts_migration as migration
import cux_artifacts_project as project
import cux_project_routes_registration as wire
import cux_routine_client_device_grants as grants


def _unit(decision_id, identity):
    if type(decision_id) is not str or not re.fullmatch(r"[0-9a-f]{32}", decision_id):
        raise ValueError("registration decision id required")
    ctx = project.resolve_project_context()
    if (ctx.thread_id != identity.thread_id or ctx.project_id != identity.native_project_id
            or ctx.device_id != identity.device_id):
        raise ValueError("registration task does not belong to the current operator")
    return ctx, "tasks/workspace-registration-" + decision_id


def _owner(identity):
    return {key: getattr(identity, key) for key in ("project_id", "direction_id", "principal_user_id")}


def _load(ctx, unit, decision_id, *, allow_new=False):
    revision = migration.read_unit(ctx, unit, allow_new=allow_new)
    if revision is None:
        return None, {}
    if (type(revision) is not dict or set(revision) != {"journal.json"}
            or type(revision["journal.json"]) is not bytes):
        raise ValueError("registration journal composition is invalid")
    data = json.loads(revision["journal.json"], object_pairs_hook=grants._unique_fields)
    if type(data) is not dict or not data:
        raise ValueError("registration journal is invalid")
    positions = set()
    for operation, item in data.items():
        if type(item) is not dict or set(item) != {"request", "owner", "actor_thread_id", "receipt"}:
            raise ValueError("registration journal is invalid")
        prior = wire.request(item["request"])
        grants._uuid(item["actor_thread_id"])
        if (type(item["owner"]) is not dict
                or set(item["owner"]) != {"project_id", "direction_id", "principal_user_id"}
                or any(type(value) is not str or not value for value in item["owner"].values())
                or operation != prior["operation_id"] or prior["decision_id"] != decision_id
                or (item["receipt"] is not None and not wire.receipt(
                    {"receipt": item["receipt"], "binding_current": True}, prior, item["actor_thread_id"]))):
            raise ValueError("registration journal is invalid")
        position = (prior["device_id"], prior["native_project_id"])
        if position in positions:
            raise ValueError("registration position appears more than once")
        positions.add(position)
    return revision, data


def _save(ctx, unit, revision, data):
    raw = json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
    target = {"journal.json": raw}
    migration.write_unit(ctx, unit, target, expected=revision)
    if migration.read_unit(ctx, unit) != target:
        raise ValueError("registration journal readback failed")


def prepare(identity, body):
    body = wire.request(body)
    owner = _owner(identity)
    ctx, unit = _unit(body["decision_id"], identity)
    revision, data = _load(ctx, unit, body["decision_id"], allow_new=True)
    position = tuple(body[k] for k in ("device_id", "native_project_id"))
    existing = data.get(body["operation_id"])
    if existing is not None:
        if (existing["request"] == body and existing["owner"] == owner
                and existing["actor_thread_id"] == identity.thread_id
                and existing["receipt"] is not None):
            return body
        raise ValueError("registration already recorded; reconcile its existing operation by GET")
    for operation, item in data.items():
        prior = item["request"]
        if position == tuple(prior[k] for k in ("device_id", "native_project_id")):
            raise ValueError("registration already recorded; reconcile its existing operation by GET")
    data[body["operation_id"]] = {"request": body, "owner": owner,
                                  "actor_thread_id": identity.thread_id, "receipt": None}
    _save(ctx, unit, revision, data)
    return body


def lookup(decision_id, identity, operation):
    grants._uuid(operation)
    ctx, unit = _unit(decision_id, identity)
    _, data = _load(ctx, unit, decision_id)
    item = data.get(operation)
    if item is None or item["owner"] != _owner(identity):
        raise ValueError("own registration operation not found")
    return item


def confirm(decision_id, identity, operation, result):
    grants._uuid(operation)
    ctx, unit = _unit(decision_id, identity)
    revision, data = _load(ctx, unit, decision_id)
    item = data.get(operation)
    if (item is None or item["owner"] != _owner(identity)
            or not wire.receipt(result, item["request"], item["actor_thread_id"])
            or (item["receipt"] is not None and item["receipt"] != result["receipt"])):
        raise ValueError("registration receipt does not match the saved operation")
    if item["receipt"] is None:
        item["receipt"] = result["receipt"]
        _save(ctx, unit, revision, data)
