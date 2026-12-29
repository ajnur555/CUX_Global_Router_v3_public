"""Declarative own-project CLI. One JSON request on stdin, no credentials."""
import json
import sys
from pathlib import Path

if sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import cux_own_project as own
import cux_project_routes as routes
import cux_routine_client as core


def _identity(data):
    if type(data) is not dict:
        raise ValueError
    data = dict(data)
    if data.get("previous") is not None:
        data["previous"] = core.PreviousAssignment(**data["previous"])
    return core.AssignmentIdentity(**data)


def execute(document):
    if (type(document) is not dict or not {"action", "path", "binding"} <= set(document)
            or set(document) - {"action", "path", "binding", "body", "q", "decision_id"}):
        raise ValueError
    action = document["action"]
    if action not in ("get", "post", "put", "patch", "delete"):
        raise ValueError
    binding = document["binding"]
    if type(binding) is not dict or not {"identity", "direction", "kind"} <= set(binding):
        raise ValueError
    if set(binding) - {"identity", "direction", "kind", "predecessor", "operation", "roles",
                       "assignment", "slot_kind", "prior_kind", "assignment_operation", "migration",
                       "device_key_label"}:
        raise ValueError
    options = dict(binding)
    identity = _identity(options.pop("identity"))
    label = options.pop("device_key_label", None)
    if label is not None:
        if options.get("kind") != "r2" or options.get("slot_kind") != "device-grant":
            raise ValueError
        owner = {key: getattr(identity, key) for key in (
            "project_id", "direction_id", "device_id", "native_project_id", "thread_id", "principal_user_id")}
        options["credential_slot"] = core.ProtectedStorage.device_key(owner, options.get("assignment_operation"), label)
    q = document.get("q", routes.NO_QUERY)
    if (q is not routes.NO_QUERY or document["path"] == "/api/project/intake") and not routes.allowed(
            action.upper(), document["path"], identity.profile, q=q):
        raise ValueError
    if options.get("roles") is not None:
        pair = options["roles"]
        if type(pair) is not dict or set(pair) - {"reader", "author", "registered_reader_token_id"}:
            raise ValueError
        options["roles"] = core.OrdinaryRoles(
            _identity(pair["reader"]), _identity(pair["author"]), pair.get("registered_reader_token_id"))
    client = own.OwnProjectClient(identity, **options)
    options = {} if "decision_id" not in document else {"decision_id": document["decision_id"]}
    if q is routes.NO_QUERY:
        return client.request(action.upper(), document["path"], document.get("body"), **options)
    return client.request(action.upper(), document["path"], document.get("body"), q=q, **options)


def main():
    if len(sys.argv) != 1:
        print('{"error":"arguments are not accepted"}')
        return 2
    try:
        document = json.load(sys.stdin, object_pairs_hook=core._unique_fields)
        result = execute(document)
        print(json.dumps({"result": result}, ensure_ascii=False, allow_nan=False))
        return 0
    except own.WriteUncertain:
        print('{"error":"write outcome unknown; reconcile with GET"}')
        return 3
    except (ValueError, TypeError, KeyError, OSError, UnicodeError, RecursionError):
        print('{"error":"request refused or unavailable"}')
        return 1


if __name__ == "__main__":
    sys.exit(main())
