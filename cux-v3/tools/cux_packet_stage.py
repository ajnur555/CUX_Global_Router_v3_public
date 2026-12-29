"""Project-owned, revision-checked storage for a reviewer/publisher stage."""
import json
from pathlib import Path

import cux_artifacts_migration as migration
import cux_artifacts_project as project


class StageMembershipError(ValueError):
    pass


def is_stage_path(path):
    parts = Path(path).absolute().parts
    return any(parts[i].casefold() == '.cux' and parts[i + 1].casefold() == 'tasks'
               for i in range(len(parts) - 3))


def stage_path(path):
    ctx = project.resolve_project_context()
    root = ctx.project_root / '.cux'
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = Path.cwd() / candidate
    # Do not resolve through links before the project path checks.
    try:
        parts = candidate.relative_to(root).parts
    except ValueError as exc:
        raise ValueError('packet and ledger must be in the confirmed project stage') from exc
    if len(parts) < 3 or parts[0] != 'tasks':
        raise ValueError('packet and ledger require tasks/<task-id>/<member>')
    checked = project.project_artifact_path(ctx, '/'.join(parts))
    if checked != candidate:
        raise ValueError('non-canonical stage member path')

    layouts = [('tasks/' + parts[1], '/'.join(parts[2:]))]
    if len(parts) >= 4:
        layouts.append(('/'.join(parts[:3]), '/'.join(parts[3:])))
    matching = []
    for unit, name in layouts:
        try:
            marker, _ = migration._read_marker(ctx, unit)
        except FileNotFoundError:
            continue
        sources = marker.get('sources')
        if isinstance(sources, dict) and name in sources:
            matching.append((unit, name))
    if len(matching) != 1:
        raise StageMembershipError('path is ambiguous or lacks an attested stage member')
    unit, name = matching[0]
    return ctx, unit, name, checked


def materialize(ctx, unit, packet_name):
    """Use only attested A; after transition use only the complete B revision."""
    marker, _ = migration._read_marker(ctx, unit)
    if not isinstance(marker.get('sources'), dict) or packet_name not in marker['sources']:
        raise ValueError('packet is not an attested stage member')
    if marker['state'] == 'authorized' and marker['kind'] == 'legacy':
        files = migration.migrate_unit(ctx, unit)
    else:
        files = migration.read_unit(ctx, unit)
    if set(files) != set(marker['sources']):
        raise ValueError('stage composition differs from the attested members')
    return files


def ledger_member(unit, files, packet_name, packet):
    """Derive the counter from the whole stage, independently of --ledger."""
    unit_parts = unit.split('/')
    if len(unit_parts) == 3 and packet['stage_id'] != unit_parts[2]:
        raise ValueError('packet stage_id does not match the confirmed stage')
    if len(unit_parts) not in (2, 3) or unit_parts[0] != 'tasks':
        raise ValueError('packet requires one confirmed task or stage root')
    base = Path(packet_name).parent
    evidence = {(base / item['path']).as_posix() for item in packet['evidence']}
    if packet_name in evidence or any(files.get(name) is None for name in evidence):
        raise ValueError('packet evidence is not an attested stage member')
    # A new packet revision cannot reclassify the old counter as evidence
    # and thereby free another slot for initialization.
    for name in evidence | {packet_name}:
        try:
            data = json.loads(files[name].decode('utf-8-sig'))
        except (UnicodeError, ValueError):
            continue
        if isinstance(data, dict) and 'stage_id' in data and 'reads' in data:
            raise ValueError('stage ledger cannot be packet or evidence')
    remaining = set(files) - evidence - {packet_name}
    if packet['role'] == 'capability':
        if remaining:
            raise ValueError('capability cannot replace a budgeted stage')
        return None, None
    # Future delivery targets may be declared absent. Once a counter exists
    # it always wins over those slots. First use needs exactly one vacancy.
    present = {name for name in remaining if files[name] is not None}
    candidates = present or remaining
    if len(candidates) != 1:
        raise ValueError('stage requires one unambiguous attested ledger')
    name = candidates.pop()
    state = None
    if files[name] is not None:
        state = json.loads(files[name].decode('utf-8'))
        if (not isinstance(state, dict) or state.get('stage_id') != packet['stage_id']
                or type(state.get('reads')) is not int or state['reads'] < 0):
            raise ValueError('stage ledger mismatch')
        # A ledger without a role predates publisher budgets.
        if state.get('role', 'reviewer') != packet['role']:
            raise ValueError('stage ledger role mismatch')
    return name, state


def update(ctx, unit, files, expected):
    """Write the entire attested composition or fail on a changed revision."""
    migration.write_unit(ctx, unit, files, expected=expected)
