"""Validation for a same-project local handoff working-directory move."""

import ntpath
import os
import posixpath

from cux_handoff_context import HandoffError


_FIELDS = {
    "source_cwd", "successor_cwd", "host_id", "project_id", "operation_id",
    "project_list_tool_ref",
}


def _key(path):
    parts = path.replace("/", "\\").split("\\")
    if any(part in {".", ".."} for part in parts):
        raise HandoffError("cwd migration roots cannot contain dot segments")
    drive, _ = ntpath.splitdrive(path)
    if drive and ntpath.isabs(path):
        return "windows", ntpath.normcase(ntpath.normpath(path))
    if not drive and posixpath.isabs(path):
        return "posix", posixpath.normpath(path)
    raise HandoffError("cwd migration roots must be absolute paths")


def _roots(value, text, field):
    if not isinstance(value, (list, tuple)) or not value or len(value) > 100:
        raise HandoffError(f"{field} must contain the complete bounded project root list")
    roots = [text(item, f"{field}[{index}]", 1024) for index, item in enumerate(value)]
    keys = [_key(item) for item in roots]
    if len(set(keys)) != len(keys):
        raise HandoffError(f"{field} contains duplicate roots")
    return sorted(roots, key=_key)


def normalize(value, text, uuid):
    candidate = isinstance(value, dict) and "successor_thread_id" in value
    roots = isinstance(value, dict) and "project_roots" in value
    fields = _FIELDS | ({"successor_thread_id"} if candidate else set()) | ({"project_roots"} if roots else set())
    if not isinstance(value, dict) or set(value) != fields:
        raise HandoffError("cwd_migration must contain exact paths, host, project, operation and list_projects fields")
    result = {
        "source_cwd": text(value["source_cwd"], "cwd_migration.source_cwd", 1024),
        "successor_cwd": text(value["successor_cwd"], "cwd_migration.successor_cwd", 1024),
        "host_id": text(value["host_id"], "cwd_migration.host_id", 256),
        "project_id": text(value["project_id"], "cwd_migration.project_id", 256),
        "operation_id": uuid(value["operation_id"], "cwd_migration.operation_id"),
        "project_list_tool_ref": text(value["project_list_tool_ref"], "cwd_migration.project_list_tool_ref", 512),
    }
    if candidate:
        result["successor_thread_id"] = uuid(value["successor_thread_id"], "cwd_migration.successor_thread_id")
    if roots:
        result["project_roots"] = _roots(value["project_roots"], text, "cwd_migration.project_roots")
    if "list_projects" not in result["project_list_tool_ref"].lower():
        raise HandoffError("cwd_migration project reference must identify a native list_projects readback")
    return result


def _require_paths(migration, source_id, project_id, identity, operation_id, *, candidate):
    if migration["source_cwd"] != identity.get("cwd"):
        raise HandoffError("cwd_migration source_cwd does not exactly match the confirmed source identity")
    if migration["host_id"] != identity.get("host_id"):
        raise HandoffError("cwd_migration host does not match the confirmed source identity")
    source_drive, _ = ntpath.splitdrive(migration["source_cwd"])
    successor_drive, _ = ntpath.splitdrive(migration["successor_cwd"])
    if (migration["host_id"] != "local"
            or not ntpath.isabs(migration["source_cwd"])
            or not ntpath.isabs(migration["successor_cwd"])
            or source_drive.upper() not in {"D:", "E:"}
            or successor_drive.upper() != "F:"
            or ntpath.normcase(ntpath.normpath(migration["successor_cwd"]))
            == ntpath.normcase(ntpath.normpath(migration["source_cwd"]))):
        raise HandoffError("cwd_migration is limited to distinct local Windows absolute D:/E: to F: project paths")
    if migration["project_id"] != project_id or migration["project_id"] != identity.get("project_id"):
        raise HandoffError("cwd_migration project does not match the checkpoint project")
    if migration["operation_id"] != operation_id:
        raise HandoffError("cwd_migration operation does not match the active creation attempt")
    if candidate and migration["successor_thread_id"] == source_id:
        raise HandoffError("cwd_migration candidate must be a distinct thread")


def _require_binding(migration, source_id, project_id, context_reader, text, *, require_source):
    context = context_reader()
    if context.project_id != project_id or require_source and context.thread_id != source_id:
        raise HandoffError("cwd migration binding must match the current project and source when called by source")
    roots = _roots(getattr(context, "project_roots", ()), text, "verified project_roots")
    if {_key(item) for item in roots} != {_key(item) for item in migration["project_roots"]}:
        raise HandoffError("cwd migration project_roots do not match the current confirmed binding")
    main_root = os.fspath(context.project_root)
    root_keys = {_key(item) for item in roots}
    if ( _key(main_root) not in root_keys
            or _key(migration["source_cwd"]) not in root_keys
            or _key(migration["successor_cwd"]) not in root_keys):
        raise HandoffError("cwd migration roots and the confirmed main project root must share one binding")


def _intent_matches(current, saved):
    if not isinstance(saved, dict) or "project_roots" not in current or "project_roots" not in saved:
        return False
    keys = set(current) - {"project_roots"}
    return (keys == set(saved) - {"project_roots"}
            and all(current[key] == saved[key] for key in keys)
            and {_key(item) for item in current["project_roots"]}
            == {_key(item) for item in saved["project_roots"]})


def same_intent(current, saved):
    return _intent_matches(current, saved)


def intent(value, *, source_id, project_id, identity, operation_id, text, uuid, context_reader):
    migration = normalize(value, text, uuid)
    if "successor_thread_id" in migration or "project_roots" not in migration:
        raise HandoffError("first-attempt cwd migration intent requires complete project_roots and no successor ID")
    _require_paths(migration, source_id, project_id, identity, operation_id, candidate=False)
    _require_binding(migration, source_id, project_id, context_reader, text, require_source=True)
    return migration


def validate(value, *, source_id, project_id, identity, attempt, expected_intent,
             text, uuid, context_reader, require_source=True):
    migration = normalize(value, text, uuid)
    if "successor_thread_id" not in migration:
        raise HandoffError("cwd migration candidate ID must be confirmed after creation")
    number = attempt.get("creation_attempt")
    if type(number) is not int or number not in {1, 2}:
        raise HandoffError("cwd migration is limited to the first attempt or the existing strict retry")
    _require_paths(migration, source_id, project_id, identity, attempt.get("operation_id"), candidate=True)
    if number == 1:
        intent = {key: value for key, value in migration.items() if key != "successor_thread_id"}
        if not _intent_matches(intent, expected_intent):
            raise HandoffError("first-attempt cwd migration must match the intent saved before creation")
    if "project_roots" in migration:
        _require_binding(migration, source_id, project_id, context_reader, text, require_source=require_source)
    return migration


def current(receipt, *, validate_migration):
    reconciliations = receipt.get("creation_reconciliations")
    latest = reconciliations[-1] if isinstance(reconciliations, list) and reconciliations else None
    if not isinstance(latest, dict) or "cwd_migration" not in latest:
        return None
    attempts = receipt.get("creation_attempts")
    number = receipt.get("creation_attempt")
    identity = receipt.get("native_identity")
    if (type(number) is not int or number not in {1, 2}
            or not isinstance(attempts, list) or len(attempts) != number
            or not isinstance(identity, dict)):
        raise HandoffError("cwd migration reconciliation has no valid creation-attempt identity")
    migration = validate_migration(
        latest["cwd_migration"], source_id=receipt.get("source_thread_id", ""),
        project_id=receipt.get("project_id", ""), identity=identity, attempt=attempts[-1],
        expected_intent=receipt.get("cwd_migration_intent"), require_source=False,
    )
    native, local = latest.get("native"), latest.get("local")
    if (latest.get("result") != "successor_found" or latest.get("creation_attempt") != number
            or latest.get("operation_id") != attempts[-1].get("operation_id")
            or migration["successor_thread_id"] != receipt.get("successor_thread_id")
            or not isinstance(native, dict) or not isinstance(local, dict)
            or migration["successor_thread_id"] not in native.get("candidate_thread_ids", [])
            or migration["successor_thread_id"] not in local.get("candidate_thread_ids", [])
            or native.get("complete") is not True or local.get("complete") is not True):
        raise HandoffError("cwd migration reconciliation no longer matches the durable successor")
    return migration
