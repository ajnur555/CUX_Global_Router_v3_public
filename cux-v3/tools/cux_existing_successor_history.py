"""Read the addressed project handoff receipts before reserving a UI chat."""

import json
import os
from pathlib import Path
import re
import stat
import sys
from uuid import UUID

import cux_artifacts_migration as migration
import cux_artifacts_project as project


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate receipt field")
        result[key] = value
    return result


def _canonical_uuid(value):
    if not isinstance(value, str):
        return False
    try:
        return str(UUID(value)) == value
    except ValueError:
        return False


def _receipt(raw, source, project_id):
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
    if (not isinstance(value, dict) or value.get("source_thread_id") != source
            or value.get("project_id") != project_id):
        raise ValueError("addressed receipt source or project differs")
    required = {"schema_version", "state", "operation_id", "handoff_sha256", "creation_attempt",
                "creation_attempts", "superseded_operation_ids", "creation_reconciliations",
                "orphan_duplicates", "successor_thread_id", "successor_client_thread_id",
                "ownership_release", "successor_acceptance"}
    if (not required <= value.keys() or value["schema_version"] != 2
            or not isinstance(value["state"], str)
            or value["state"] not in {"prepared", "pending_creation", "creation_unknown", "creation_error",
                                      "created", "archived", "navigated"}
            or type(value["creation_attempt"]) is not int or value["creation_attempt"] not in (0, 1, 2)
            or not isinstance(value["creation_attempts"], list)
            or len(value["creation_attempts"]) != value["creation_attempt"]
            or not isinstance(value["superseded_operation_ids"], list)
            or not isinstance(value["creation_reconciliations"], list)
            or not isinstance(value["orphan_duplicates"], list)
            or not isinstance(value["handoff_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", value["handoff_sha256"])):
        raise ValueError("addressed receipt is incomplete")
    try:
        ids = [value["operation_id"], *value["superseded_operation_ids"]]
        if (any(not isinstance(item, str) or str(UUID(item)) != item for item in ids)
                or len(set(value["superseded_operation_ids"])) != len(value["superseded_operation_ids"])):
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise ValueError("addressed receipt operation history is invalid") from None
    if value["state"] in {"pending_creation", "creation_unknown", "creation_error"}:
        raise ValueError("another handoff creation is unresolved")
    for index, attempt in enumerate(value["creation_attempts"], 1):
        if (not isinstance(attempt, dict) or type(attempt.get("creation_attempt")) is not int
                or attempt["creation_attempt"] != index
                or not isinstance(attempt.get("operation_id"), str)
                or not isinstance(attempt.get("result"), str) or not attempt["result"]):
            raise ValueError("addressed creation attempt is incomplete")
        try:
            if str(UUID(attempt["operation_id"])) != attempt["operation_id"]:
                raise ValueError
        except ValueError:
            raise ValueError("addressed creation attempt operation is invalid") from None
        if attempt["result"] == "created" and not attempt.get("successor_thread_id"):
            raise ValueError("created attempt has no successor")
    if (value["state"] in {"created", "archived", "navigated"}
            and not value["successor_thread_id"]):
        raise ValueError("created handoff has no successor")
    aborted = value.get("aborted_timeout_attempts", [])
    if (not isinstance(aborted, list) or any(not isinstance(item, dict)
            or type(item.get("creation_attempt")) is not int or item["creation_attempt"] not in (1, 2)
            or item.get("operation_id") not in value["superseded_operation_ids"]
            or not isinstance(item.get("result"), str) or not item["result"]
            or type(item.get("started_at_epoch_ms")) is not int for item in aborted)):
        raise ValueError("previous attempt history is incomplete")
    if any(not isinstance(item, dict) or not isinstance(item.get("operation_id"), str)
           or not isinstance(item.get("result"), str) or not isinstance(item.get("native"), dict)
           or not isinstance(item.get("local"), dict) for item in value["creation_reconciliations"]):
        raise ValueError("creation reconciliation history is incomplete")
    if any(not isinstance(item, dict) or not isinstance(item.get("thread_id"), str)
           or not isinstance(item.get("operation_id"), str) for item in value["orphan_duplicates"]):
        raise ValueError("orphan history is incomplete")
    return value


def _check_receipt(value, source, link, confirming):
    target = link["successor_thread_id"]
    if source == target:
        raise ValueError("target has its own handoff")
    for key in ("creation_attempts", "aborted_timeout_attempts", "creation_reconciliations"):
        if key in value and (not isinstance(value[key], list)
                             or any(not isinstance(item, dict) for item in value[key])):
            raise ValueError("invalid handoff attempt history")
    for key in ("existing_successor_binding", "ownership_release", "successor_acceptance"):
        if value.get(key) is not None and not isinstance(value[key], dict):
            raise ValueError("invalid handoff reservation or ownership record")
    binding = value.get("existing_successor_binding")
    if binding is not None:
        status = binding.get("status") if isinstance(binding, dict) else None
        common = {"source_thread_id", "successor_thread_id", "project_id", "operation_id",
                  "handoff_sha256", "status", "created_at_epoch_ms", "reserved_at_epoch_ms"}
        fields = (common if status == "awaiting_confirmation" else
                  common | {"confirmed_by", "confirmed_at_epoch_ms"} if status == "confirmed" else None)
        identifiers = (binding.get("source_thread_id"), binding.get("successor_thread_id"),
                       binding.get("project_id"), binding.get("operation_id")) if isinstance(binding, dict) else ()
        if (fields is None or set(binding) != fields
                or not all(_canonical_uuid(item) for item in identifiers)
                or not isinstance(binding["handoff_sha256"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", binding["handoff_sha256"])
                or type(binding["created_at_epoch_ms"]) is not int
                or type(binding["reserved_at_epoch_ms"]) is not int
                or binding["created_at_epoch_ms"] < 0
                or binding["reserved_at_epoch_ms"] < binding["created_at_epoch_ms"]
                or binding["source_thread_id"] != source
                or any(binding[key] != value.get(key) for key in
                       ("source_thread_id", "project_id", "operation_id", "handoff_sha256"))
                or binding["successor_thread_id"] == source):
            raise ValueError("existing successor binding is incomplete, noncanonical or inconsistent")
        attempts = value.get("creation_attempts")
        if status == "awaiting_confirmation":
            if (value.get("state") != "prepared" or type(value.get("creation_attempt")) is not int
                    or value.get("creation_attempt") != 0
                    or attempts != [] or value.get("successor_thread_id") is not None
                    or value.get("successor_client_thread_id") is not None
                    or value.get("ownership_release") is not None
                    or value.get("successor_acceptance") is not None):
                raise ValueError("awaiting successor binding disagrees with its receipt")
        else:
            attempt = attempts[0] if isinstance(attempts, list) and len(attempts) == 1 else None
            if (value.get("state") not in {"created", "archived", "navigated"}
                    or type(value.get("creation_attempt")) is not int or value.get("creation_attempt") != 1
                    or value.get("successor_thread_id") != binding["successor_thread_id"]
                    or binding.get("confirmed_by") != binding["successor_thread_id"]
                    or type(binding.get("confirmed_at_epoch_ms")) is not int
                    or binding["confirmed_at_epoch_ms"] < binding["reserved_at_epoch_ms"]
                    or not isinstance(attempt, dict)
                    or attempt.get("origin") != "existing_ui"
                    or type(attempt.get("creation_attempt")) is not int or attempt.get("creation_attempt") != 1
                    or attempt.get("operation_id") != binding["operation_id"]
                    or attempt.get("result") != "created"
                    or attempt.get("successor_thread_id") != binding["successor_thread_id"]
                    or type(attempt.get("started_at_epoch_ms")) is not int
                    or attempt.get("started_at_epoch_ms") != binding["created_at_epoch_ms"]
                    or type(attempt.get("confirmed_at_epoch_ms")) is not int
                    or attempt.get("confirmed_at_epoch_ms") != binding["confirmed_at_epoch_ms"]):
                raise ValueError("confirmed successor binding disagrees with its receipt")
    allowed = binding if confirming and source == link["source_thread_id"] else None
    if allowed is not None and (allowed.get("status") != "awaiting_confirmation"
            or any(allowed.get(key) != link[key] for key in link)):
        raise ValueError("conflicting successor reservation")

    def visit(item):
        if isinstance(item, dict):
            for child in item.values():
                visit(child)
        elif isinstance(item, list):
            for child in item:
                visit(child)
        elif item == target:
            raise ValueError("target already belongs to a handoff")

    for key, item in value.items():
        if key != "existing_successor_binding" or item is not allowed:
            visit(item)


def _legacy_roots(source):
    unit = "handoffs/" + source
    if os.name == "nt":
        import cux_artifacts as artifacts
        keys = [key for key in artifacts._PRIVATE_ARTIFACT_ROOTS if key.endswith("_handoffs")]
        if len(keys) != 1:
            raise ValueError("legacy handoff root is ambiguous")
        kind = keys[0]
        nominal, _, family, api = artifacts._allowlisted_root_context(kind)
        roots = [nominal]
        if family == artifacts._CODEX_PACKAGE_FAMILY_NAME:
            private = Path(api.known_local_app_data()) / "Packages" / family / "LocalCache" / "Local"
            roots.append(private.joinpath(*artifacts._PRIVATE_ARTIFACT_ROOTS[kind]))
    elif sys.platform in {"linux", "darwin"}:
        fs = __import__("cux_linux_fs" if sys.platform == "linux" else "cux_macos_fs")
        roots = [fs.root("handoffs", create=False)]
    else:
        raise ValueError("legacy handoff root is unavailable")
    paths = [str(root / source / "CREATION-RECEIPT.json") for root in roots]
    return migration._validate_legacy_sources(unit, {"CREATION-RECEIPT.json": {"paths": paths}})


def _legacy_receipts(source):
    aliases, found = {}, []
    try:
        roots = _legacy_roots(source)
    except FileNotFoundError:
        if sys.platform == "linux":
            return []
        raise
    for root in roots:
        info = None
        for component in (*reversed(root.parents), root):
            try:
                info = component.lstat()
            except FileNotFoundError:
                info = None
                break
            if (stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400
                    or not stat.S_ISDIR(info.st_mode)):
                raise ValueError("unsafe legacy handoff directory")
        if info is None:
            continue
        raw, _ = migration._read_exact(root / "CREATION-RECEIPT.json", aliases=aliases, name="receipt")
        found.append(raw)
    if len(found) > 1 and any(raw != found[0] for raw in found[1:]):
        raise ValueError("legacy handoff receipts disagree")
    return found


def verify_receipts(ctx, native, link, *, confirming):
    """Inspect only confirmed project sources; caller holds both writer locks."""
    if project.resolve_project_context() != ctx or ctx.project_id != link["project_id"]:
        raise ValueError("current project context differs")
    if any(row["project_id"] == ctx.project_id and row["host_id"] != "local" for row in native["threads"]):
        raise ValueError("project contains a source on an unverified host")
    if any(row["host_id"] == "local" and row["project_id"] is None for row in native["threads"]):
        raise ValueError("native inventory contains a source with unknown project")
    sources = {row["thread_id"] for row in native["threads"]
               if row["host_id"] == "local" and row["project_id"] == ctx.project_id}
    if not {link["source_thread_id"], link["successor_thread_id"]} <= sources:
        raise ValueError("native inventory does not identify source and target")
    parent = project.project_artifact_path(ctx, "handoffs/" + link["source_thread_id"]).parent
    if project._existing_info(parent) is not None:
        for directory in parent.iterdir():
            try:
                canonical = str(UUID(directory.name))
            except ValueError:
                raise ValueError("unidentified project handoff entry") from None
            if canonical != directory.name or canonical not in sources:
                raise ValueError("project handoff source is missing from native inventory")
    for source in sorted(sources):
        unit = "handoffs/" + source
        destination = project.project_artifact_path(ctx, unit)
        marker = project.project_artifact_path(ctx, migration._marker(unit))
        present = project._existing_info(destination) is not None
        marked = project._existing_info(marker) is not None
        if present and not marked:
            raise ValueError("project handoff has no migration marker")
        if marked:
            raw = migration.read_handoff_receipt(ctx, unit)
            _check_receipt(_receipt(raw, source, ctx.project_id), source, link, confirming)
        else:
            for raw in _legacy_receipts(source):
                _check_receipt(_receipt(raw, source, ctx.project_id), source, link, confirming)
