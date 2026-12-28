"""Checkpoint and initial operation identity for Routine."""
import re
import uuid


def _hash(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _history(receipt):
    revisions = receipt.get("checkpoint_revisions", [])
    if (not isinstance(revisions, list) or len(revisions) > 40
            or not all(_hash(item) for item in [*revisions, receipt.get("handoff_sha256")])):
        raise ValueError("invalid checkpoint revision history")
    return [*revisions, receipt["handoff_sha256"]]


def _origin(receipt, history):
    if "routine_creation_checkpoint" not in receipt:
        attempts = receipt.get("creation_attempts")
        source = receipt.get("source_thread_id")
        if (not isinstance(source, str) or not isinstance(attempts, list) or not attempts
                or not isinstance(attempts[0], dict)):
            raise ValueError("invalid legacy creation identity")
        try:
            namespace = uuid.UUID(source)
        except (ValueError, TypeError, AttributeError):
            raise ValueError("invalid legacy creation identity") from None
        if str(namespace) != source:
            raise ValueError("invalid legacy creation identity")
        operation = attempts[0].get("operation_id")
        matches = [index for index, digest in enumerate(history)
                   if str(uuid.uuid5(namespace, digest)) == operation]
        if not matches or any(history[index] != history[matches[0]] for index in matches[1:]):
            raise ValueError("first attempt has no unique checkpoint revision")
        return matches[0]
    marker = receipt["routine_creation_checkpoint"]
    if (not isinstance(marker, dict) or set(marker) != {"handoff_sha256", "revision_count"}
            or type(marker["revision_count"]) is not int or not 0 <= marker["revision_count"] < len(history)
            or marker["handoff_sha256"] != history[marker["revision_count"]]):
        raise ValueError("invalid creation checkpoint marker")
    return marker["revision_count"]


def operation_origin(receipt):
    """Find the initial operation's checkpoint, separately from stage revisions."""
    history = _history(receipt)
    attempts = receipt.get("creation_attempts", [])
    if not isinstance(attempts, list) or (attempts and not isinstance(attempts[0], dict)):
        raise ValueError("invalid creation attempts")
    operation = attempts[0].get("operation_id") if attempts else receipt.get("operation_id")
    marker = receipt.get("routine_operation_checkpoint")
    if "routine_operation_checkpoint" in receipt:
        if (not isinstance(marker, dict) or set(marker) != {"handoff_sha256", "revision_count"}
                or type(marker["revision_count"]) is not int
                or not 0 <= marker["revision_count"] < len(history)
                or marker["handoff_sha256"] != history[marker["revision_count"]]):
            raise ValueError("invalid operation checkpoint marker")
        index = marker["revision_count"]
    else:
        try:
            source = uuid.UUID(receipt["source_thread_id"])
            matches = [i for i, digest in enumerate(history) if str(uuid.uuid5(source, digest)) == operation]
        except (ValueError, KeyError, TypeError, AttributeError):
            raise ValueError("invalid operation origin") from None
        if not matches or any(history[index] != history[matches[0]] for index in matches[1:]):
            raise ValueError("operation origin missing or ambiguous in checkpoint history")
        index = matches[0]
    try:
        expected = str(uuid.uuid5(uuid.UUID(receipt["source_thread_id"]), history[index]))
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ValueError("invalid operation origin") from None
    if operation != expected:
        raise ValueError("operation origin does not match operation id")
    return index


def remember_creation(receipt):
    history = _history(receipt)
    receipt["routine_creation_checkpoint"] = dict(handoff_sha256=history[-1], revision_count=len(history) - 1)


def operation_origin_valid(receipt):
    try:
        operation_origin(receipt)
        return True
    except ValueError:
        return False


def remember_operation(receipt, error, *, refresh_digest=None):
    superseded = receipt.get("superseded_operation_ids", [])
    operation = receipt.get("operation_id")
    if not isinstance(superseded, list):
        raise error("invalid superseded operation history")
    if refresh_digest is not None and receipt.get("state") == "prepared" and receipt.get("aborted_timeout_attempts"):
        target = str(uuid.uuid5(uuid.UUID(receipt["source_thread_id"]), refresh_digest))
        if target in superseded:
            raise error("refresh_checkpoint must produce a new operation_id")
    if operation in superseded:
        proofs = receipt.get("creation_reconciliations")
        history = receipt.get("aborted_timeout_attempts")
        last = proofs[-1] if isinstance(proofs, list) and proofs else None
        if (refresh_digest is None or receipt.get("state") != "prepared"
                or type(receipt.get("creation_attempt")) is not int or receipt["creation_attempt"] != 0
                or receipt.get("creation_attempts") != [] or not isinstance(history, list) or not history
                or not isinstance(history[-1], dict) or history[-1].get("operation_id") != operation
                or not isinstance(last, dict) or last.get("operation_id") != operation
                or last.get("result") != "no_successor_found" or not last.get("reconciliation_id")
                or last.get("record_no_creation_ref") != last["reconciliation_id"]):
            raise error("confirmed reset reconciliation is required")
        receipt["operation_id"] = target
        receipt["routine_operation_checkpoint"] = {
            "handoff_sha256": refresh_digest, "revision_count": len(_history(receipt))}
        return
    state = receipt.get("state")
    attempt = receipt.get("creation_attempt")
    if not ((state == "prepared" and attempt == 0)
            or (state == "created" and type(attempt) is int and attempt >= 1)):
        return
    try:
        index = operation_origin(receipt)
        history = _history(receipt)
    except ValueError as exc:
        raise error(str(exc)) from exc
    receipt["routine_operation_checkpoint"] = {
        "handoff_sha256": history[index], "revision_count": index}


def _identity(receipt):
    return {key: receipt.get(key) for key in ("operation_id", "source_thread_id",
            "successor_thread_id", "project_id", "canonical_direction")}


def _receipt_revisions(receipt):
    history = _history(receipt)
    entries = receipt.get("routine_receipt_revisions", [])
    if not isinstance(entries, list) or len(entries) >= len(history):
        raise ValueError("invalid receipt revision history")
    start = len(history) - len(entries) - 1
    origin = _origin(receipt, history)
    if start < origin or ("routine_creation_checkpoint" in receipt and start != origin):
        raise ValueError("receipt revisions do not cover the created operation")
    for index, entry in enumerate(entries, start):
        if (not isinstance(entry, dict) or not _hash(entry.get("fingerprint"))
                or entry != dict(_identity(receipt), fingerprint=entry["fingerprint"],
                                 handoff_sha256=history[index])):
            raise ValueError("receipt revision binding mismatch")
    return entries


def known_binding_digest(receipt, digest):
    history = _history(receipt)
    if "routine_creation_checkpoint" not in receipt:
        return digest == receipt.get("handoff_sha256") or any(
            entry["handoff_sha256"] == digest for entry in _receipt_revisions(receipt))
    return digest in history[_origin(receipt, history):]


def device_grant_ref(receipt, error):
    """A readback from another revision cannot authorize the current release."""
    if "device_grant_rotation" not in receipt:
        return None
    stage = receipt["device_grant_rotation"]
    if (type(stage) is not dict or set(stage) != {"operation_id", "stage_digest",
                                                  "stage_handoff_sha256", "readback_sha256"}
            or stage["operation_id"] != receipt.get("operation_id")
            or not _hash(stage["stage_digest"]) or not _hash(stage["stage_handoff_sha256"])
            or stage["readback_sha256"] != receipt.get("handoff_sha256")
            or not known_binding_digest(receipt, stage["stage_handoff_sha256"])):
        raise error("device-grant rotation requires both readbacks on the current checkpoint")
    return "device-grant/" + "/".join((stage["operation_id"], stage["stage_digest"],
                                         stage["readback_sha256"]))


def require_device_grant_handoff(receipt, request, action, error):
    if action not in ("mark_project_connected", "release_ownership", "accept_ownership"):
        return
    reference = device_grant_ref(receipt, error)
    if reference is None:
        return
    if action == "mark_project_connected":
        if request.get("tool_ref") != reference:
            raise error("device-grant readback reference mismatch")
    elif (receipt.get("succession_readback_ref") != reference
          or receipt.get("succession_readback_confirmed") is not True
          or (action == "accept_ownership" and request.get("operation_id") != receipt["operation_id"])):
        raise error("device-grant ownership evidence mismatch")
