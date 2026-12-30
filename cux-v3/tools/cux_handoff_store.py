"""Whole-unit storage for a lifecycle handoff pair and its direction intent.

Callers must validate the receipt, checkpoint and any intent before use.  The
unit must already have been independently attested by the actual main.
"""

import uuid

import cux_artifacts_migration as migration
import cux_artifacts_project as project


HANDOFF = "HANDOFF.md"
RECEIPT = "CREATION-RECEIPT.json"
INTENT = "DIRECTION-RECONCILIATION.json"
MEMBERS = frozenset((HANDOFF, RECEIPT, INTENT))


def _unit(source_id):
    try:
        canonical = str(uuid.UUID(source_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("source thread must be a canonical UUID") from exc
    if source_id != canonical:
        raise ValueError("source thread must be a canonical UUID")
    return "handoffs/" + canonical


def _composition(files):
    if not isinstance(files, dict) or set(files) != MEMBERS:
        raise ValueError("handoff unit must contain the complete pair and intent")
    if not isinstance(files[HANDOFF], bytes) or not isinstance(files[RECEIPT], bytes):
        raise ValueError("handoff pair must be present")
    if files[INTENT] is not None and not isinstance(files[INTENT], bytes):
        raise ValueError("handoff intent must be bytes or attested absence")
    return dict(files)


def _projection(files):
    if not isinstance(files, dict) or not {HANDOFF, RECEIPT} <= set(files):
        raise migration.MigrationError("handoff unit pair is incomplete")
    if not isinstance(files[HANDOFF], bytes) or not isinstance(files[RECEIPT], bytes):
        raise migration.MigrationError("handoff pair must be present")
    intent = files.get(INTENT)
    if intent is not None and not isinstance(intent, bytes):
        raise migration.MigrationError("handoff intent must be bytes or attested absence")
    return {HANDOFF: files[HANDOFF], RECEIPT: files[RECEIPT], INTENT: intent}


def _context(ctx):
    current = project.resolve_project_context()
    if ctx is not None and current != ctx:
        raise migration.MigrationError("confirmed current project binding required")
    return current if ctx is None else ctx


def read_pair(source_id, *, allow_new=False, ctx=None):
    """Return the complete attested revision, or None for an attested new unit."""
    ctx = _context(ctx)
    files = migration.read_unit(ctx, _unit(source_id), allow_new=allow_new)
    return None if files is None else _projection(files)


def write_pair(source_id, files, *, expected, ctx=None):
    """CAS the complete unit; migrate an attested legacy revision before writing."""
    ctx = _context(ctx)
    unit = _unit(source_id)
    target = _composition(files)
    with migration.handoff_writers(ctx, unit):
        if expected is not None:
            prior = _composition(expected)
            checked = migration.read_unit(ctx, unit)
            if _projection(checked) != prior:
                raise migration.MigrationError("handoff unit revision changed")
            full_prior = migration.migrate_unit(ctx, unit)
            if full_prior != checked:
                raise migration.MigrationError("handoff unit revision changed")
            target_full = dict(full_prior)
            for name in MEMBERS:
                if name == INTENT and name not in target_full and target[name] is None:
                    continue
                target_full[name] = target[name]
            migration.write_unit(ctx, unit, target_full, expected=full_prior)
        else:
            migration.write_unit(ctx, unit, target, expected=None)
