"""Validate the durable creation identity independently of checkpoint refresh."""
import hashlib
import json
import re
import uuid


from cux_routine_client_device_grants_origin import (
    _hash, _history, _origin, _identity, _receipt_revisions, operation_origin, remember_creation, known_binding_digest,
    operation_origin_valid, remember_operation, device_grant_ref, require_device_grant_handoff)


def remember_receipt(receipt, path):
    if len(_history(receipt)) > 40:
        raise ValueError("checkpoint revision history exhausted")
    if receipt.get("state") == "created":
        entries = _receipt_revisions(receipt)
        receipt["routine_receipt_revisions"] = [*entries, dict(
            _identity(receipt), fingerprint=hashlib.sha256(path.read_bytes()).hexdigest(),
            handoff_sha256=receipt["handoff_sha256"])]


def _device_grant_receipt_revisions(receipt):
    entries = receipt.get("routine_device_grant_receipt_revisions", [])
    if not isinstance(entries, list) or len(entries) > 1:
        raise ValueError("invalid device-grant receipt revision history")
    if not entries:
        return []
    stage = receipt.get("device_grant_rotation")
    if (type(stage) is not dict or set(stage) != {"operation_id", "stage_digest", "stage_handoff_sha256",
                                                  "readback_sha256"}
            or stage["operation_id"] != receipt.get("operation_id")
            or not _hash(stage["stage_digest"]) or not _hash(stage["stage_handoff_sha256"])
            or (stage["readback_sha256"] is not None and not _hash(stage["readback_sha256"]))):
        raise ValueError("device-grant receipt revisions have no matching stage")
    history = _history(receipt)
    origin = _origin(receipt, history)
    if stage["stage_handoff_sha256"] not in history[origin:]:
        raise ValueError("device-grant receipt revisions have an unknown stage checkpoint")
    fingerprints = set()
    for entry in entries:
        if (not isinstance(entry, dict) or not _hash(entry.get("fingerprint"))
                or not _hash(entry.get("handoff_sha256")) or entry["handoff_sha256"] not in history[origin:]
                or entry != dict(_identity(receipt), fingerprint=entry["fingerprint"],
                                 handoff_sha256=entry["handoff_sha256"],
                                 stage_digest=stage["stage_digest"],
                                 stage_handoff_sha256=stage["stage_handoff_sha256"])
                or entry["fingerprint"] in fingerprints):
            raise ValueError("device-grant receipt revision binding mismatch")
        fingerprints.add(entry["fingerprint"])
    return entries


def remember_device_grant_receipt(receipt, path, stage):
    """Keep the exact pre-write receipt fingerprint tied to its device-grant stage."""
    if receipt.get("state") != "created":
        raise ValueError("device-grant receipt revision requires a created operation")
    entries = _device_grant_receipt_revisions(receipt)
    if (type(stage) is not dict or set(stage) != {"operation_id", "stage_digest", "stage_handoff_sha256",
                                                 "readback_sha256"}
            or stage["operation_id"] != receipt.get("operation_id")
            or not _hash(stage["stage_digest"]) or not _hash(stage["stage_handoff_sha256"])
            or (stage["readback_sha256"] is not None and not _hash(stage["readback_sha256"]))
            or stage["stage_handoff_sha256"] not in _history(receipt)[_origin(receipt, _history(receipt)):]):
        raise ValueError("device-grant stage does not match the created operation")
    if entries:
        if (entries[0]["stage_digest"] != stage["stage_digest"]
                or entries[0]["stage_handoff_sha256"] != stage["stage_handoff_sha256"]):
            raise ValueError("device-grant stage changed after its receipt was bound")
        return entries
    fingerprint = hashlib.sha256(path.read_bytes()).hexdigest()
    return [*entries, dict(_identity(receipt), fingerprint=fingerprint,
                           handoff_sha256=receipt["handoff_sha256"],
                           stage_digest=stage["stage_digest"],
                           stage_handoff_sha256=stage["stage_handoff_sha256"])]


def same_device_grant_stage_transition(previous, current):
    """Accept only the exact first-stage receipt mutation for an existing client context."""
    if not isinstance(previous, dict) or not isinstance(current, dict):
        return False
    if (previous.get("device_grant_rotation") is not None
            or previous.get("routine_device_grant_receipt_revisions", [])):
        return False
    try:
        entries = _device_grant_receipt_revisions(current)
        stage = current.get("device_grant_rotation")
        fingerprint = hashlib.sha256((json.dumps(previous, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
                                     .encode("utf-8")).hexdigest()
        if (len(entries) != 1 or type(stage) is not dict or stage["readback_sha256"] is not None
                or stage["operation_id"] != previous.get("operation_id")
                or stage["stage_handoff_sha256"] != previous.get("handoff_sha256")
                or entries[0]["fingerprint"] != fingerprint
                or entries[0]["handoff_sha256"] != previous.get("handoff_sha256")):
            return False
        old = dict(previous)
        new = dict(current)
        old.pop("device_grant_rotation", None)
        old.pop("routine_device_grant_receipt_revisions", None)
        new.pop("device_grant_rotation", None)
        new.pop("routine_device_grant_receipt_revisions", None)
        return old == new
    except (KeyError, TypeError, ValueError):
        return False


def receipt_revision(receipt, path, fingerprint, digest):
    entries = _receipt_revisions(receipt)
    if fingerprint == hashlib.sha256(path.read_bytes()).hexdigest() and digest == receipt.get("handoff_sha256"):
        return True
    return (any(entry["fingerprint"] == fingerprint and entry["handoff_sha256"] == digest
                for entry in entries)
            or any(entry["fingerprint"] == fingerprint and entry["handoff_sha256"] == digest
                   for entry in _device_grant_receipt_revisions(receipt)))


def known_fingerprint(receipt, path, fingerprint):
    return (fingerprint == hashlib.sha256(path.read_bytes()).hexdigest()
            or any(entry["fingerprint"] == fingerprint for entry in _receipt_revisions(receipt))
            or any(entry["fingerprint"] == fingerprint for entry in _device_grant_receipt_revisions(receipt)))


def binding_digest_valid(receipt, digest, historical):
    return known_binding_digest(receipt, digest) if historical else digest == receipt.get("handoff_sha256")


def valid_expected(expected, fields):
    for key in fields:
        value = expected[key]
        if key in ("creation_attempt", "created_epoch"):
            valid = type(value) is int and value > 0
        elif key in ("api_only", "courier_continuity"):
            valid = type(value) is bool
        else:
            valid = isinstance(value, str) and bool(value.strip())
        if not valid:
            return False
    return (expected["creation_attempt"] in (1, 2)
            and expected["profile"] in ("author", "reader", "coordinator", "designer", "security")
            and all(re.fullmatch(r"[0-9a-f]{64}", expected[k])
                    for k in ("handoff_sha256", "project_token_hash")))


def successor_binding_valid(receipt):
    attempts = receipt.get("creation_attempts")
    if not isinstance(attempts, list) or not attempts or not isinstance(attempts[-1], dict):
        return True
    attempt = attempts[-1]
    return "successor_thread_id" not in attempt or attempt["successor_thread_id"] == receipt.get("successor_thread_id")


def matches_preflight(receipt, prepared):
    digest = prepared.get("handoff_sha256")
    operation = prepared.get("operation_id")
    if "successor_thread_id" in prepared:
        return (prepared["successor_thread_id"] == receipt.get("successor_thread_id")
                and operation == receipt.get("operation_id") and known_binding_digest(receipt, digest))
    history = _history(receipt)
    try:
        origin = operation_origin(receipt)
    except ValueError:
        return False
    if not _hash(digest) or operation != str(uuid.uuid5(uuid.UUID(receipt["source_thread_id"]), history[origin])):
        return False
    superseded = receipt.get("superseded_operation_ids", [])
    corrections = receipt.get("project_corrections", [])
    if not isinstance(superseded, list) or not isinstance(corrections, list):
        return False
    if operation in superseded and operation != receipt["creation_attempts"][0]["operation_id"]:
        return False
    # Unmarked legacy receipts prove the operation's origin, but not every pre-create refresh.
    creation_index = _origin(receipt, history) if "routine_creation_checkpoint" in receipt else origin
    return digest in history[origin:creation_index + 1] and not any(
        not isinstance(item, dict) or item.get("handoff_sha256") == digest for item in corrections)


def source_preflight(core, source, project, direction):
    try:
        return core.prepared_source(source, project, direction), None
    except core.RoutineError:
        context = core.created_context(source, project, direction, "source")
        return {key: context.receipt[key] for key in ("operation_id", "handoff_sha256", "successor_thread_id")}, context


def require_staged_source(core, context, binding):
    source = context.receipt["source_thread_id"]
    path = context.root / ("routine-" + binding["operation_id"] + "-source.json")
    expected = dict(role="source", actor=source, binding=binding)
    if core._document_hash(core._read_record(path)) != core._document_hash(expected):
        raise core.RoutineError("historical pending binding lacks the exact source intent")


def load_checkpoint(core, source, *, r2_device_journal=False):
    handoff = core.handoff
    root = handoff._safe_root(handoff._test_root(None, source, create=False), create=False)
    receipt_path, checkpoint_path = root / "CREATION-RECEIPT.json", root / "HANDOFF.md"
    for path in (receipt_path, checkpoint_path):
        handoff._assert_under_root(path, root, path.name)
        core._guard_path(path)
    receipt = handoff._read_receipt(receipt_path)
    content = handoff._validate_checkpoint(checkpoint_path, receipt, source)
    if r2_device_journal is True:
        release = receipt.get("ownership_release")
        acceptance = receipt.get("successor_acceptance")
        if release is None and acceptance is None:
            core._before_release(receipt)
        elif isinstance(release, dict) and isinstance(acceptance, dict):
            try:
                accepted = core.handoff._successor_accepted(receipt)
            except (KeyError, TypeError, ValueError, OverflowError):
                accepted = False
            if not accepted:
                raise core.RoutineError("R2 receipt has no matching durable release and successor acceptance")
        else:
            raise core.RoutineError("R2 receipt has partial ownership release or successor acceptance")
    else:
        core._before_release(receipt)
    try:
        _history(receipt)
    except ValueError as exc:
        raise core.RoutineError(str(exc)) from exc
    if isinstance(content, bytes):
        header = "\n\n".join(("# CUX handoff checkpoint", f"Source thread: {source}",
            f"Project: {receipt.get('project_id')}", f"Successor title: {receipt.get('successor_title')}",
            f"Project connection: {receipt.get('project_connection')}",
            f"Canonical project direction: {receipt.get('canonical_direction')}"))
        if not content.startswith((header + "\n\n").encode("utf-8")):
            raise core.RoutineError("checkpoint header does not match the creation receipt")
    return root, receipt


def _uuid(value, version=None):
    try:
        parsed = uuid.UUID(value)
        return str(parsed) == value and (version is None or parsed.version == version)
    except (ValueError, TypeError, AttributeError):
        return False


def _reconciliation(proof, attempt, successor):
    if (not isinstance(proof, dict) or type(proof.get("creation_attempt")) is not int
            or proof["creation_attempt"] != attempt["creation_attempt"]
            or proof.get("operation_id") != attempt["operation_id"]
            or not _uuid(proof.get("reconciliation_id"), 4)
            or proof.get("canonical_successor_thread_id") != successor
            or proof.get("result") != ("successor_found" if successor else "no_successor_found")):
        raise ValueError("invalid creation reconciliation")
    for kind in ("native", "local"):
        evidence = proof.get(kind)
        if (not isinstance(evidence, dict) or evidence.get("complete") is not True
                or evidence.get("candidate_thread_ids") != ([successor] if successor else [])):
            raise ValueError("creation reconciliation is incomplete")
    if proof["local"].get("ambiguous_thread_ids") != []:
        raise ValueError("ambiguous local creation evidence")


def validate_created(receipt, source, successor):
    if (not _uuid(source) or not _uuid(successor) or source == successor
            or receipt.get("source_thread_id") != source or receipt.get("successor_thread_id") != successor
            or receipt.get("successor_id_kind", "thread_id") != "thread_id"
            or receipt.get("successor_client_thread_id") is not None):
        raise ValueError("invalid creation participant identity")
    history = _history(receipt)
    _receipt_revisions(receipt)
    _device_grant_receipt_revisions(receipt)
    attempts = receipt.get("creation_attempts")
    count = receipt.get("creation_attempt")
    if (type(count) is not int or count not in (1, 2) or not isinstance(attempts, list)
            or len(attempts) != count or any(not isinstance(item, dict) for item in attempts)):
        raise ValueError("invalid creation attempts")
    first = attempts[0]
    anchor = history[operation_origin(receipt)]
    if (first.get("creation_attempt") != 1 or type(first.get("creation_attempt")) is not int
            or first.get("operation_id") != str(uuid.uuid5(uuid.UUID(source), anchor))):
        raise ValueError("first attempt is not anchored to checkpoint history")
    last = attempts[-1]
    if (last.get("creation_attempt") != count or type(last.get("creation_attempt")) is not int
            or last.get("result") != "created" or last.get("operation_id") != receipt.get("operation_id")
            or last.get("successor_thread_id") != successor):
        raise ValueError("created attempt does not match the canonical pair")
    if count == 1:
        superseded = receipt.get("superseded_operation_ids", [])
        if (not isinstance(superseded, list) or receipt["operation_id"] in superseded
                or any(not _uuid(item) for item in superseded) or len(set(superseded)) != len(superseded)):
            raise ValueError("invalid superseded operation history")
        return
    operation = receipt.get("operation_id")
    superseded = receipt.get("superseded_operation_ids")
    proofs = receipt.get("creation_reconciliations")
    if (not _uuid(operation, 4) or first.get("result") != "no_successor_found"
            or first.get("successor_thread_id") is not None
            or superseded != [first["operation_id"]]
            or not isinstance(proofs, list) or not proofs
            or any(not isinstance(item, dict) for item in proofs)):
        raise ValueError("invalid second attempt history")
    if last.get("direct_confirmed") is True:
        negative = proofs[-1]
        _reconciliation(negative, first, None)
        if (negative.get("record_no_creation_ref") != negative["reconciliation_id"]
                or negative.get("creation_attempt") != 1
                or any(item.get("creation_attempt") == 2 for item in proofs)
                or last.get("unknown_at_epoch_ms") is not None
                or last.get("failed_at_epoch_ms") is not None
                or last.get("reconciliation_ref") is not None
                or not isinstance(receipt.get("tool_ref"), str) or not receipt["tool_ref"].strip()):
            raise ValueError("direct attempt 2 has no confirmed negative first-attempt reconciliation")
        return
    if len(proofs) < 2:
        raise ValueError("unknown second attempt has no reconciliation")
    negative, proof = proofs[-2:]
    _reconciliation(negative, first, None)
    _reconciliation(proof, last, successor)
    if (negative.get("record_no_creation_ref") != negative["reconciliation_id"]
            or proof["reconciliation_id"] != last.get("reconciliation_ref")
            or proof["reconciliation_id"] == negative["reconciliation_id"]
            or not isinstance(receipt.get("tool_ref"), str) or not receipt["tool_ref"].strip()
            or receipt["tool_ref"] != proof["native"].get("tool_ref")
            or not isinstance(proof["local"].get("source_refs"), list)
            or not proof["local"]["source_refs"]):
        raise ValueError("second attempt has no matching reconciliation")
