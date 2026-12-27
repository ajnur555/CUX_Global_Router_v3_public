"""Validate revision-bound CUX packets and reserve stage-wide reads.

This is a supported-wrapper gate, not an interception of Codex native tools.
Human approval and complete dependency coverage must be verified by main.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

if __name__ == '__main__':
    sys.dont_write_bytecode = True

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)

from cux_artifacts import ArtifactPathError, validate_artifact_path
import cux_artifacts_telemetry as telemetry


class PacketError(ValueError):
    pass


_ROTATION_REVIEWER_STEP_CAPS = {
    'cux_v3_astra_high_release_review': 40,
    'cux_v3_sol_high_coordinator': 30,
    'cux_v3_sol_high_worker': 30,
}


def _is_windows():
    return os.name == 'nt'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def reviewer_budget(packet):
    """Validate a bounded human-authorized extension, not human authority itself."""
    sol_profiles = ('cux_v3_sol_high_coordinator', 'cux_v3_sol_xhigh_coordinator',
                    'cux_v3_sol_high_worker')
    default_cap = 12 if packet.get('reviewer_profile') in sol_profiles else 20
    budget = packet.get('read_budget', default_cap)
    extension = packet.get('read_budget_extension')
    truncation = packet.get('read_budget_truncation_extension')
    if extension is None:
        if truncation is not None:
            raise PacketError('truncation extension requires the previous 20-to-21 extension')
        if type(budget) is not int or not 1 <= budget <= default_cap:
            raise PacketError(f'review read budget must be 1..{default_cap} without an extension')
        return budget, None
    if packet.get('role') != 'reviewer' or type(budget) is not int or budget != (22 if truncation is not None else 21):
        raise PacketError('extension permits only reviewer read 21 or the bounded truncation read 22')
    if not isinstance(extension, dict):
        raise PacketError('invalid read budget extension')
    if packet.get('reviewer_profile') not in (
            'cux_v3_astra_high_release_review', 'cux_v3_astra_xhigh_release_review'):
        raise PacketError('extension requires an Astra High/XHigh reviewer contract')
    for key in ('stage_id', 'revision', 'environment_digest', 'conditions_digest', 'reviewer_profile'):
        if extension.get(key) != packet.get(key) or not packet.get(key):
            raise PacketError('extension binding mismatch: ' + key)
    for key, value in (('previous_cap', 20), ('used_preserved', 20), ('new_total_cap', 21)):
        if type(extension.get(key)) is not int or extension[key] != value:
            raise PacketError('extension must preserve 20 reads and permit exactly one more')
    approval = extension.get('human_approval')
    if not isinstance(approval, dict) or approval.get('role') != 'reviewer':
        raise PacketError('extension requires direct human reviewer authority')
    for key in ('message_ref', 'quote', 'scope'):
        if not isinstance(approval.get(key), str) or not approval[key].strip():
            raise PacketError('extension missing human ' + key)
    target = extension.get('allowed_read')
    if (not isinstance(target, dict) or set(target) != {'path', 'sha256'} or
            not any(all(e.get(k) == target[k] for k in target) for e in packet.get('evidence', []))):
        raise PacketError('extension must name one hash-bound evidence file')
    ledger = extension.get('ledger')
    if not isinstance(ledger, dict) or set(ledger) != {'path', 'sha256_before'}:
        raise PacketError('extension requires the existing ledger binding')
    rel = ledger['path']
    if not isinstance(rel, str) or not rel or Path(rel).is_absolute() or '..' in Path(rel).parts:
        raise PacketError('extension ledger must be relative and contained')
    sha = ledger['sha256_before']
    if not isinstance(sha, str) or len(sha) != 64 or any(c not in '0123456789abcdef' for c in sha):
        raise PacketError('extension ledger hash is invalid')
    if truncation is not None:
        validate_truncation_extension(packet, extension, truncation)
    return budget, extension


def validate_reviewer_rotation_continuity(packet, budget):
    continuity = packet.get('reviewer_rotation_continuity')
    if continuity is None:
        return None
    keys = {'stage_id', 'reviewer_profile', 'previous_reviewer_id', 'successor_reviewer_id',
            'previous_parent_id', 'successor_parent_id', 'reason', 'used', 'budget',
            'modelsteps', 'ledger'}
    if packet.get('role') != 'reviewer' or not isinstance(continuity, dict) or set(continuity) != keys:
        raise PacketError('invalid reviewer rotation continuity record')
    for key in ('stage_id', 'reviewer_profile'):
        value = continuity.get(key)
        if not isinstance(value, str) or not value.strip() or value != packet.get(key):
            raise PacketError('reviewer rotation continuity binding mismatch: ' + key)
    cap = _ROTATION_REVIEWER_STEP_CAPS.get(continuity['reviewer_profile'])
    if cap is None:
        raise PacketError('reviewer rotation continuity requires an approved High reviewer profile')
    for key in ('previous_reviewer_id', 'successor_reviewer_id', 'previous_parent_id', 'successor_parent_id'):
        if not isinstance(continuity.get(key), str) or not continuity[key].strip():
            raise PacketError('reviewer rotation continuity missing ' + key)
    if (continuity['previous_reviewer_id'] == continuity['successor_reviewer_id'] or
            continuity['previous_parent_id'] == continuity['successor_parent_id']):
        raise PacketError('reviewer rotation continuity must name a new reviewer and parent')
    if continuity.get('reason') not in ('notLoaded', 'agent not found'):
        raise PacketError('reviewer rotation continuity requires a confirmed unavailable-agent reason')
    if (type(continuity.get('used')) is not int or type(continuity.get('budget')) is not int or
            type(continuity.get('modelsteps')) is not int or continuity['used'] < 0 or
            continuity['budget'] < 1 or continuity['used'] > continuity['budget'] or
            continuity['budget'] > budget or not 1 <= continuity['modelsteps'] < cap):
        raise PacketError('reviewer rotation continuity counters are invalid')
    ledger = continuity.get('ledger')
    if not isinstance(ledger, dict) or set(ledger) != {'path', 'sha256_before'}:
        raise PacketError('reviewer rotation continuity requires the existing ledger binding')
    rel = ledger.get('path')
    sha = ledger.get('sha256_before')
    if (not isinstance(rel, str) or not rel or Path(rel).is_absolute() or '..' in Path(rel).parts or
            not isinstance(sha, str) or len(sha) != 64 or any(c not in '0123456789abcdef' for c in sha)):
        raise PacketError('reviewer rotation continuity ledger binding is invalid')
    extension = packet.get('read_budget_extension')
    truncation = packet.get('read_budget_truncation_extension')
    same_budget = continuity['budget'] == budget
    extended_budget = (continuity['budget'] == 20 and budget == 21 and extension is not None and truncation is None) or (
        continuity['budget'] == 20 and budget == 22 and extension is not None and truncation is not None) or (
        continuity['budget'] == 21 and budget == 22 and extension is not None and truncation is not None)
    if not same_budget and not extended_budget:
        raise PacketError('reviewer rotation continuity budget changed without the approved extension')
    return continuity


def validate_truncation_extension(packet, previous, extension):
    if not isinstance(extension, dict):
        raise PacketError('invalid truncation extension')
    for key in ('stage_id', 'revision', 'environment_digest', 'conditions_digest',
                'reviewer_profile', 'reviewer_identity', 'previous_reviewer_identity'):
        if not isinstance(packet.get(key), str) or not packet[key].strip() or extension.get(key) != packet[key]:
            raise PacketError('truncation binding mismatch: ' + key)
    if 'reviewer_identity' in previous and previous['reviewer_identity'] != packet['previous_reviewer_identity']:
        raise PacketError('truncation must retain the previous reviewer identity')
    for key, value in (('previous_cap', 21), ('used_preserved', 21), ('new_total_cap', 22)):
        if type(extension.get(key)) is not int or extension[key] != value:
            raise PacketError('truncation extension must preserve 21 reads and permit exactly one more')
    approval = extension.get('human_approval')
    if not isinstance(approval, dict) or approval.get('role') != 'reviewer':
        raise PacketError('truncation extension requires separate direct human approval')
    for key in ('message_ref', 'quote', 'scope'):
        if not isinstance(approval.get(key), str) or not approval[key].strip():
            raise PacketError('truncation extension missing human ' + key)
    if approval['message_ref'] == previous['human_approval']['message_ref']:
        raise PacketError('truncation extension requires a separate human decision')
    target = extension.get('allowed_read')
    if (extension.get('source_read') != previous['allowed_read'] or not isinstance(target, dict) or
            set(target) != {'path', 'sha256'} or
            not any(all(e.get(k) == target[k] for k in target) for e in packet['evidence'])):
        raise PacketError('truncation requires the previous source and one hash-bound compact read')
    ledger = extension.get('ledger')
    if (not isinstance(ledger, dict) or set(ledger) != {'path', 'sha256_before'} or
            ledger['path'] != previous['ledger']['path'] or
            not isinstance(ledger['sha256_before'], str) or len(ledger['sha256_before']) != 64 or
            any(c not in '0123456789abcdef' for c in ledger['sha256_before'])):
        raise PacketError('truncation extension requires the same ledger and its current hash')
    proof = extension.get('truncation_evidence')
    if (not isinstance(proof, dict) or set(proof) != {'path', 'sha256'} or
            not any(all(e.get(k) == proof[k] for k in proof) for e in packet['evidence'])):
        raise PacketError('truncation requires one hash-bound evidence record')


def extension_hash(extension):
    return hashlib.sha256(json.dumps(extension, sort_keys=True).encode('utf-8')).hexdigest()


def validate_truncation_evidence(packet, directory):
    extension = packet.get('read_budget_truncation_extension')
    if extension is None:
        return
    target = directory / extension['allowed_read']['path']
    source = directory / extension['source_read']['path']
    proof_path = directory / extension['truncation_evidence']['path']
    source_bytes, target_bytes, proof_bytes = source.read_bytes(), target.read_bytes(), proof_path.read_bytes()
    if (hashlib.sha256(source_bytes).hexdigest() != extension['source_read']['sha256'] or
            hashlib.sha256(target_bytes).hexdigest() != extension['allowed_read']['sha256'] or
            hashlib.sha256(proof_bytes).hexdigest() != extension['truncation_evidence']['sha256']):
        raise PacketError('truncation evidence or target hash mismatch')
    if len(target_bytes) > 32768:
        raise PacketError('truncation read exceeds 32 KiB')
    proof = json.loads(proof_bytes.decode('utf-8-sig'))
    if not isinstance(proof, dict) or proof.get('source_kind') not in ('tool_delivery', 'reviewer_final_report'):
        raise PacketError('truncation requires actual tool delivery or explicit reviewer final report')
    if proof.get('truncated') is not True or type(proof.get('read_number')) is not int or proof['read_number'] != 21:
        raise PacketError('truncation evidence must confirm read 21 was truncated')
    for key in ('source_ref', 'quote'):
        if not isinstance(proof.get(key), str) or not proof[key].strip():
            raise PacketError('truncation evidence missing ' + key)
    ids = proof.get('open_defect_ids')
    if not isinstance(ids, list) or not ids or any(not isinstance(d, str) or not d.strip() for d in ids):
        raise PacketError('truncation evidence requires explicit open defect IDs')
    if proof['source_kind'] == 'reviewer_final_report' and any(d not in proof['quote'] for d in ids):
        raise PacketError('reviewer report quote must identify the open defects')
    for key in ('stage_id', 'revision', 'environment_digest', 'conditions_digest',
                'reviewer_profile', 'reviewer_identity', 'previous_reviewer_identity'):
        if proof.get(key) != packet[key]:
            raise PacketError('truncation evidence binding mismatch: ' + key)
    if (proof.get('source_read') != extension['source_read'] or proof.get('allowed_read') != extension['allowed_read'] or
            proof.get('previous_extension_sha256') != extension_hash(packet['read_budget_extension'])):
        raise PacketError('truncation evidence must bind the previous read and extension')
    ranges = proof.get('missing_ranges')
    if not isinstance(ranges, list) or not ranges:
        raise PacketError('truncation requires exact missing ranges and defect IDs')
    source_lines = source_bytes.splitlines(keepends=True)
    compact_lines = target_bytes.splitlines(keepends=True)
    covered = set()
    source_used = set()
    compact_used = set()
    for item in ranges:
        if (not isinstance(item, dict) or set(item) != {'start', 'end', 'source_start', 'source_end', 'defect_ids'} or
                any(type(item[k]) is not int for k in ('start', 'end', 'source_start', 'source_end')) or
                not 1 <= item['start'] <= item['end'] <= len(compact_lines) or
                not 1 <= item['source_start'] <= item['source_end'] <= len(source_lines) or
                not isinstance(item.get('defect_ids'), list) or not item['defect_ids'] or
                any(not isinstance(d, str) or d not in ids for d in item['defect_ids'])):
            raise PacketError('truncation requires exact missing ranges and defect IDs')
        compact_range = set(range(item['start'], item['end'] + 1))
        source_range = set(range(item['source_start'], item['source_end'] + 1))
        if (compact_used.intersection(compact_range) or source_used.intersection(source_range) or
                compact_lines[item['start'] - 1:item['end']] !=
                source_lines[item['source_start'] - 1:item['source_end']]):
            raise PacketError('compact ranges must map to identical non-overlapping source lines')
        compact_used.update(compact_range)
        source_used.update(source_range)
        covered.update(item['defect_ids'])
    if covered != set(ids):
        raise PacketError('compact ranges must cover the reported open defect IDs')
    if compact_used != set(range(1, len(compact_lines) + 1)):
        raise PacketError('compact read contains lines outside the missing ranges')


def validate_packet(path):
    if _is_windows():
        try:
            validate_artifact_path(path)
        except ArtifactPathError as exc:
            raise PacketError(str(exc)) from exc
    try:
        packet_path = Path(path).resolve(strict=True)
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise PacketError('packet path is unavailable or invalid') from exc
    if packet_path.stat().st_size > 65536:
        raise PacketError('packet exceeds 64 KiB; use hashed references')
    packet_bytes = packet_path.read_bytes()
    packet = json.loads(packet_bytes.decode('utf-8-sig'))
    if not isinstance(packet, dict) or packet.get('schema_version') != 1:
        raise PacketError('unsupported packet schema')
    role = packet.get('role')
    if role not in ('reviewer', 'publisher', 'capability'):
        raise PacketError('unknown role')
    for key in ('stage_id', 'goal', 'revision', 'environment_digest', 'conditions_digest'):
        if not isinstance(packet.get(key), str) or not packet[key].strip():
            raise PacketError('missing ' + key)
    for key in ('invariants', 'criteria', 'non_goals'):
        if not isinstance(packet.get(key), list) or not packet[key] or any(not isinstance(s, str) or not s.strip() for s in packet[key]):
            raise PacketError('missing ' + key)
    if not isinstance(packet.get('source_root'), str) or not packet['source_root'].strip():
        raise PacketError('missing source_root')
    root = Path(packet['source_root']).resolve(strict=True)
    files = packet.get('files')
    if not isinstance(files, list) or not files:
        raise PacketError('missing source files')
    seen = set()
    for entry in files:
        if not isinstance(entry, dict) or not isinstance(entry.get('path'), str):
            raise PacketError('invalid file entry')
        rel = Path(entry['path'])
        if rel.is_absolute() or '..' in rel.parts:
            raise PacketError('source must be relative and contained')
        actual = (root / rel).resolve(strict=True)
        if not actual.is_relative_to(root) or not actual.is_file():
            raise PacketError('source escapes packet root')
        key = str(actual).casefold() if os.name == 'nt' else str(actual)
        if key in seen:
            raise PacketError('duplicate source')
        seen.add(key)
        if digest(actual) != entry.get('sha256'):
            raise PacketError('source hash mismatch')
    # Evidence references are files beside the packet, never arbitrary URLs or a full transcript.
    evidence = packet.get('evidence')
    if not isinstance(evidence, list) or not evidence:
        raise PacketError('missing evidence and coverage')
    for entry in evidence:
        if not isinstance(entry, dict) or entry.get('status') not in ('pass', 'partial', 'failed', 'not-run'):
            raise PacketError('invalid evidence status')
        rel = Path(entry.get('path', ''))
        actual = (packet_path.parent / rel).resolve(strict=True)
        if rel.is_absolute() or not actual.is_relative_to(packet_path.parent) or not actual.is_file():
            raise PacketError('evidence escapes packet directory')
        if digest(actual) != entry.get('sha256') or not isinstance(entry.get('scope'), str) or not entry['scope'].strip():
            raise PacketError('evidence hash/scope mismatch')
    if role == 'reviewer':
        budget, _ = reviewer_budget(packet)
        validate_reviewer_rotation_continuity(packet, budget)
        validate_truncation_evidence(packet, packet_path.parent)
        validate_reviewer_delivery(packet, packet_path.parent)
        if packet.get('reviewer_profile') == 'cux_v3_astra_max_review':
            if packet.get('base_class') != 'critical':
                raise PacketError('Astra Max reviewer requires critical base class')
            approval = packet.get('human_approval')
            if not isinstance(approval, dict) or approval.get('role') != 'reviewer':
                raise PacketError('Astra Max reviewer requires explicit human reviewer approval')
            for key in ('message_ref', 'scope'):
                if not isinstance(approval.get(key), str) or not approval[key].strip():
                    raise PacketError('Astra Max reviewer approval missing human ' + key)
    elif 'read_budget_extension' in packet or 'read_budget_truncation_extension' in packet:
        raise PacketError('read budget extensions are only for Astra reviewers')
    if role == 'publisher':
        budget = packet.get('read_budget', 25)
        if isinstance(budget, bool) or not isinstance(budget, int) or not 1 <= budget <= 25:
            raise PacketError('publisher additional-read budget must be 1..25')
    if role in ('publisher', 'capability'):
        approval = packet.get('human_approval')
        if not isinstance(approval, dict) or approval.get('role') != role or not approval.get('message_ref') or not approval.get('scope'):
            raise PacketError('explicit human approval reference/scope required')
    if role == 'publisher':
        for key in ('remote', 'branch', 'rollback'):
            if not isinstance(packet.get(key), str) or not packet[key].strip():
                raise PacketError('missing ' + key)
        if not isinstance(packet.get('operations'), list) or not packet['operations']:
            raise PacketError('missing authorized operations')
        if packet.get('audit_gate') not in ('accepted', 'not-required') or packet.get('cleanup') != 'confirmed':
            raise PacketError('publisher gate not satisfied')
        if any(e['status'] != 'pass' for e in evidence):
            raise PacketError('publisher evidence incomplete')
    packet['_packet_path'] = str(packet_path)
    packet['_packet_sha256'] = hashlib.sha256(packet_bytes).hexdigest()
    return packet


def validate_reviewer_delivery(packet, directory, required=False):
    """Check one exact evidence target against the remaining tool allowance."""
    delivery = packet.get('reviewer_delivery')
    if delivery is None:
        if required or packet.get('read_budget_truncation_extension') is not None:
            raise PacketError('missing_context_request: reviewer delivery allowance required')
        return
    if not isinstance(delivery, dict) or set(delivery) != {'path', 'sha256', 'available_chars', 'available_lines'}:
        raise PacketError('missing_context_request: invalid reviewer delivery allowance')
    target = {key: delivery[key] for key in ('path', 'sha256')}
    matches = [e for e in packet['evidence'] if all(e.get(k) == v for k, v in target.items())]
    if len(matches) != 1 or not isinstance(matches[0].get('scope'), str) or not matches[0]['scope'].strip():
        raise PacketError('missing_context_request: reviewer delivery must bind one evidence path, hash and scope')
    for extension_key in ('read_budget_extension', 'read_budget_truncation_extension'):
        extension = packet.get(extension_key)
        if extension is not None and extension['allowed_read'] != target:
            # At read 22 the compact target supersedes the read 21 target.
            if extension_key == 'read_budget_extension' and packet.get('read_budget_truncation_extension') is not None:
                continue
            raise PacketError('missing_context_request: delivery must match the allowed read')
    if any(type(delivery[k]) is not int or delivery[k] < 1 for k in ('available_chars', 'available_lines')):
        raise PacketError('missing_context_request: invalid reviewer delivery allowance')
    try:
        rel = Path(delivery['path'])
        actual = (directory / rel).resolve(strict=True)
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise PacketError('missing_context_request: reviewer delivery unavailable') from exc
    if rel.is_absolute() or not actual.is_relative_to(directory) or not actual.is_file():
        raise PacketError('missing_context_request: reviewer delivery escapes packet directory')
    try:
        data = actual.read_bytes()
    except OSError as exc:
        raise PacketError('missing_context_request: reviewer delivery unavailable') from exc
    if len(data) > 32768 or hashlib.sha256(data).hexdigest() != target['sha256']:
        raise PacketError('missing_context_request: reviewer delivery allowance size or hash mismatch (32 KiB maximum)')
    try:
        content = data.decode('utf-8-sig')
    except UnicodeError as exc:
        raise PacketError('missing_context_request: reviewer delivery must be UTF-8') from exc
    if len(content) > delivery['available_chars'] or len(content.splitlines()) > delivery['available_lines']:
        raise PacketError('missing_context_request: reviewer evidence exceeds declared tool delivery allowance')
    return dict(target, scope=matches[0]['scope'], available_chars=delivery['available_chars'],
                available_lines=delivery['available_lines'])


def bind_reviewer_rotation_ledger(packet, ledger, continuity):
    packet_path = Path(packet.get('_packet_path', ''))
    root = packet_path.parent.resolve(strict=True)
    expected = (root / continuity['ledger']['path']).resolve(strict=True)
    actual = ledger.resolve(strict=True)
    if not expected.is_relative_to(root) or expected != actual:
        raise PacketError('reviewer rotation continuity must use the existing stage ledger')


def record_reviewer_stage_contract(packet, state, budget):
    profile = packet.get('reviewer_profile')
    if 'reviewer_profile' in state:
        if state['reviewer_profile'] != profile:
            raise PacketError('stage ledger reviewer profile mismatch')
    elif profile is not None:
        state['reviewer_profile'] = profile
    previous_budget = state.get('read_budget')
    if previous_budget is not None:
        if type(previous_budget) is not int:
            raise PacketError('stage ledger reviewer budget is invalid')
        if previous_budget != budget:
            extension = packet.get('read_budget_extension')
            truncation = packet.get('read_budget_truncation_extension')
            allowed = ((previous_budget == 20 and budget == 21 and extension is not None and truncation is None) or
                       (previous_budget == 21 and budget == 22 and extension is not None and truncation is not None))
            if not allowed:
                raise PacketError('stage ledger reviewer budget changed without the approved extension')
    state['read_budget'] = budget


def record_reviewer_rotation_continuity(packet, ledger, state, continuity, budget):
    current = state.get('reviewer_rotation_continuity')
    history = state.get('reviewer_rotation_continuity_history', [])
    if not isinstance(history, list) or any(not isinstance(item, dict) for item in history):
        raise PacketError('stage ledger reviewer rotation history is invalid')
    if current is None:
        if ('reviewer_rotation_continuity_history' in state or history or
                state['reads'] != continuity['used'] or continuity['budget'] != budget):
            raise PacketError('reviewer rotation continuity does not match the existing stage ledger')
        if digest(ledger) != continuity['ledger']['sha256_before']:
            raise PacketError('reviewer rotation continuity ledger hash mismatch')
        state['reviewer_rotation_continuity_history'] = history
        state['reviewer_rotation_continuity'] = continuity
        return
    if not isinstance(current, dict):
        raise PacketError('stage ledger reviewer rotation continuity is invalid')
    if 'reviewer_rotation_continuity_history' not in state:
        raise PacketError('stage ledger reviewer rotation history is invalid')
    try:
        prior_budget = current.get('budget')
        if type(prior_budget) is not int:
            raise PacketError('invalid prior continuity budget')
        validate_reviewer_rotation_continuity(
            {'role': 'reviewer', 'stage_id': current.get('stage_id'),
             'reviewer_profile': current.get('reviewer_profile'),
             'reviewer_rotation_continuity': current}, prior_budget)
    except PacketError as exc:
        raise PacketError('stage ledger reviewer rotation continuity is invalid') from exc
    if current == continuity:
        if state['reads'] < continuity['used']:
            raise PacketError('reviewer rotation continuity ledger counters moved backwards')
        return
    if (continuity['budget'] != budget or state['reads'] != continuity['used'] or
            continuity['used'] < current['used'] or continuity['budget'] < current['budget'] or
            continuity['stage_id'] != current['stage_id'] or
            continuity['reviewer_profile'] != current['reviewer_profile'] or
            continuity['ledger']['path'] != current['ledger']['path'] or
            continuity['previous_reviewer_id'] != current['successor_reviewer_id'] or
            continuity['previous_parent_id'] != current['successor_parent_id'] or
            continuity['modelsteps'] < current['modelsteps']):
        raise PacketError('reviewer rotation continuity does not continue the existing reviewer stage')
    if digest(ledger) != continuity['ledger']['sha256_before']:
        raise PacketError('reviewer rotation continuity ledger hash mismatch')
    history.append(current)
    state['reviewer_rotation_continuity_history'] = history
    state['reviewer_rotation_continuity'] = continuity


def reserve_read(packet, ledger_path):
    if packet['role'] not in ('reviewer', 'publisher'):
        raise PacketError('read budget is only for reviewer or publisher')
    default_budget = 25 if packet['role'] == 'publisher' else 20
    budget = packet.get('read_budget', default_budget)
    extension = None
    if packet['role'] == 'reviewer':
        budget, extension = reviewer_budget(packet)
        continuity = validate_reviewer_rotation_continuity(packet, budget)
    elif ('read_budget_extension' in packet or 'read_budget_truncation_extension' in packet or
          type(budget) is not int or not 1 <= budget <= 25):
        raise PacketError('publisher additional-read budget must be 1..25 without extensions')
    else:
        continuity = None
    if _is_windows():
        try:
            validate_artifact_path(ledger_path)
        except ArtifactPathError as exc:
            raise PacketError(str(exc)) from exc
    try:
        ledger = Path(ledger_path).resolve()
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise PacketError('ledger path is invalid') from exc
    if continuity is not None:
        if not ledger.is_file():
            raise PacketError('reviewer rotation continuity requires the existing stage ledger')
        bind_reviewer_rotation_ledger(packet, ledger, continuity)
    if extension is not None or packet['role'] == 'reviewer':
        # Reservations must use the unchanged validated packet.
        packet_path = Path(packet.get('_packet_path', ''))
        if not packet_path.is_file():
            raise PacketError('missing_context_request: unchanged validated packet required')
        packet_bytes = packet_path.read_bytes()
        public_packet = {k: v for k, v in packet.items() if not k.startswith('_')}
        if (hashlib.sha256(packet_bytes).hexdigest() != packet.get('_packet_sha256') or
                json.loads(packet_bytes.decode('utf-8-sig')) != public_packet):
            raise PacketError('missing_context_request: unchanged validated packet required')
    if extension is not None:
        validate_truncation_evidence(packet, packet_path.parent)
        truncation = packet.get('read_budget_truncation_extension')
        ledger_binding = truncation['ledger'] if truncation is not None else extension['ledger']
        actual = (packet_path.parent / ledger_binding['path']).resolve(strict=True)
        if not actual.is_relative_to(packet_path.parent) or actual != ledger or not ledger.is_file():
            raise PacketError('extension cannot create or replace the stage ledger')
    if continuity is None:
        ledger.parent.mkdir(parents=True, exist_ok=True)
    # Never create a fresh ledger to reset the budget on continuation/restart.
    lock = ledger.with_name(ledger.name + '.lock')
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise PacketError('ledger busy; defer, do not poll or reset') from exc
    try:
        os.close(fd)
        if continuity is not None and not ledger.is_file():
            raise PacketError('reviewer rotation continuity requires the existing stage ledger')
        state = json.loads(ledger.read_text()) if ledger.exists() else {
            'stage_id': packet['stage_id'], 'role': packet['role'], 'reads': 0}
        if state.get('stage_id') != packet['stage_id'] or type(state.get('reads')) is not int or state['reads'] < 0:
            raise PacketError('stage ledger mismatch')
        # Existing reviewer ledgers predate the role field; accept them only as
        # reviewer state, never as publisher budget or a cross-role reset.
        ledger_role = state.get('role', 'reviewer')
        if ledger_role != packet['role']:
            raise PacketError('stage ledger role mismatch')
        state['role'] = packet['role']
        if extension is not None:
            truncation = packet.get('read_budget_truncation_extension')
            prior_reads = 21 if truncation is not None else 20
            if state['reads'] != prior_reads:
                raise PacketError(f'missing_context_request: extension requires exactly {prior_reads} prior reads; not PASS')
            binding = truncation['ledger'] if truncation is not None else extension['ledger']
            if digest(ledger) != binding['sha256_before']:
                raise PacketError('extension ledger hash mismatch')
            if truncation is None:
                state['read_budget_extension'] = {
                    'sha256': extension_hash(extension),
                    'previous_reads': 20,
                    'new_total_cap': 21,
                    'allowed_read': extension['allowed_read'],
                    'human_message_ref': extension['human_approval']['message_ref'],
                }
            else:
                prior = state.get('read_budget_extension')
                if (not isinstance(prior, dict) or prior.get('sha256') != extension_hash(extension) or
                        prior.get('new_total_cap') != 21 or prior.get('previous_reads') != 20 or
                        prior.get('allowed_read') != extension['allowed_read'] or
                        prior.get('human_message_ref') != extension['human_approval']['message_ref']):
                    raise PacketError('truncation requires preserved 20-to-21 ledger history')
                if 'reported_by' in state and state['reported_by'] != packet['previous_reviewer_identity']:
                    raise PacketError('truncation reviewer does not match the previous ledger report')
                state['read_budget_truncation_extension'] = {
                    'sha256': extension_hash(truncation), 'previous_reads': 21, 'new_total_cap': 22,
                    'allowed_read': truncation['allowed_read'],
                    'human_message_ref': truncation['human_approval']['message_ref'],
                    'truncation_evidence': truncation['truncation_evidence'],
                }
        if state['reads'] >= budget:
            label = 'publication' if packet['role'] == 'publisher' else 'review'
            raise PacketError(f'missing_context_request: {label} read budget exhausted; not PASS')
        if packet['role'] == 'reviewer':
            previous_budget = state.get('read_budget', (truncation or extension)['previous_cap'] if extension else budget)
            record_reviewer_stage_contract(packet, state, budget)
            if continuity is not None:
                record_reviewer_rotation_continuity(packet, ledger, state, continuity, previous_budget)
            elif ('reviewer_rotation_continuity' in state or
                  'reviewer_rotation_continuity_history' in state):
                raise PacketError('stage ledger reviewer rotation continuity is required')
            # Check under the ledger lock immediately before debiting the read.
            delivery = validate_reviewer_delivery(packet, packet_path.parent, required=True)
            records = state.setdefault('reviewer_reads', [])
            if not isinstance(records, list):
                raise PacketError('stage ledger reviewer history is invalid')
            records.append(dict(delivery, read_number=state['reads'] + 1,
                                stage_id=packet['stage_id'], revision=packet['revision'],
                                packet_sha256=packet['_packet_sha256']))
        state['reads'] += 1
        temp = ledger.with_name(ledger.name + '.tmp')
        with temp.open('x', encoding='utf-8') as out:
            json.dump(state, out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, ledger)
        return state['reads']
    finally:
        lock.unlink()


@telemetry.capture("cux_packet")
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['validate', 'consume-read'])
    parser.add_argument('--packet', required=True)
    parser.add_argument('--ledger')
    args = parser.parse_args()
    telemetry.observe(stage=args.action)
    try:
        packet = validate_packet(args.packet)
        if args.action == 'consume-read' and not args.ledger:
            raise PacketError('stage ledger required')
        count = reserve_read(packet, args.ledger) if args.action == 'consume-read' else None
        print(json.dumps({'status': 'ready', 'role': packet['role'], 'reads': count}))
        return 0
    except (PacketError, OSError, ValueError, TypeError, KeyError) as exc:
        telemetry.observe_failure('PACKET_BLOCKED', exc)
        print(json.dumps({'status': 'blocked', 'reason': str(exc)[:300]}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
