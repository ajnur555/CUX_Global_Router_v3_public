"""Validate revision-bound CUX packets and reserve stage-wide reads.

This is a supported-wrapper gate, not an interception of Codex native tools.
Human approval and complete dependency coverage must be verified by main.
"""
import argparse
from contextlib import contextmanager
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
import cux_artifacts_project as project
import cux_packet_stage as stage


class PacketError(ValueError):
    pass


_ROTATION_REVIEWER_STEP_CAPS = {
    'cux_v3_astra_high_release_review': 40,
    'cux_v3_astra_xhigh_release_review': 40,
    'cux_v3_sol_high_coordinator': 30,
    'cux_v3_sol_high_worker': 30,
}

_ASTRA_REVIEWERS = ('cux_v3_astra_high_release_review', 'cux_v3_astra_xhigh_release_review')
_MAX_REVIEW_BYTES = 18432


def reviewer_default_cap(profile):
    if profile in _ASTRA_REVIEWERS:
        return 30
    if profile in ('cux_v3_sol_high_coordinator', 'cux_v3_sol_xhigh_coordinator',
                   'cux_v3_sol_high_worker'):
        return 12
    return 20


def reviewer_extension_transition(previous, budget, extension, truncation):
    if not isinstance(extension, dict):
        return False
    base = extension.get('previous_cap')
    return (base in (20, 30) and
            ((previous == base and budget == base + 1 and truncation is None) or
             (previous in (base, base + 1) and budget == base + 2 and truncation is not None)))


def _is_windows():
    return os.name == 'nt'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def reviewer_candidate_sha256(packet):
    files = packet.get('files')
    if not isinstance(files, list) or not files:
        raise PacketError('reviewer candidate requires source files')
    entries = []
    for item in files:
        if not isinstance(item, dict) or not isinstance(item.get('path'), str):
            raise PacketError('invalid reviewer candidate file')
        sha = item.get('sha256')
        if not isinstance(sha, str) or len(sha) != 64 or any(c not in '0123456789abcdef' for c in sha):
            raise PacketError('invalid reviewer candidate file hash')
        entries.append({'path': item['path'].replace('\\', '/'), 'sha256': sha})
    entries.sort(key=lambda item: item['path'])
    raw = json.dumps(entries, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    return hashlib.sha256(raw).hexdigest()


def validate_reviewer_delta(packet, directory=None, verify_sources=False):
    delta = packet.get('reviewer_delta')
    keys = {'stage_id', 'reviewer_profile', 'basis', 'basis_ref',
            'basis_evidence', 'previous_cap', 'previous_reads', 'previous_revision',
            'previous_candidate_sha256', 'candidate_sha256', 'ledger', 'allowed_reads'}
    if not isinstance(delta, dict) or set(delta) != keys:
        raise PacketError('invalid reviewer revision delta authorization')
    if (packet.get('role') != 'reviewer' or
            delta.get('stage_id') != packet.get('stage_id') or
            delta.get('reviewer_profile') != packet.get('reviewer_profile') or
            packet.get('reviewer_profile') != 'cux_v3_astra_high_release_review'):
        raise PacketError('reviewer revision delta requires the same Astra High stage')
    if delta.get('basis') not in ('audit_finding', 'ARCH_REJECTED'):
        raise PacketError('reviewer revision delta requires an audit finding or ARCH_REJECTED')
    if not isinstance(delta.get('basis_ref'), str) or not delta['basis_ref'].strip():
        raise PacketError('reviewer revision delta missing basis_ref')
    if (type(delta.get('previous_cap')) is not int or not 1 <= delta['previous_cap'] <= reviewer_default_cap(packet.get('reviewer_profile')) or
            type(delta.get('previous_reads')) is not int or not 1 <= delta['previous_reads'] <= delta['previous_cap'] or
            not isinstance(delta.get('previous_revision'), str) or not delta['previous_revision'].strip() or
            delta['previous_revision'] == packet.get('revision')):
        raise PacketError('reviewer revision delta requires the prior read count and a new revision')
    for key in ('previous_candidate_sha256', 'candidate_sha256'):
        value = delta.get(key)
        if not isinstance(value, str) or len(value) != 64 or any(c not in '0123456789abcdef' for c in value):
            raise PacketError('reviewer revision delta has an invalid ' + key)
    if delta['previous_candidate_sha256'] == delta['candidate_sha256']:
        raise PacketError('reviewer revision delta requires a changed candidate SHA')
    if reviewer_candidate_sha256(packet) != delta['candidate_sha256']:
        raise PacketError('reviewer revision delta candidate SHA mismatch')
    ledger_binding = delta.get('ledger')
    if not isinstance(ledger_binding, dict) or set(ledger_binding) != {'path', 'sha256_before'}:
        raise PacketError('reviewer revision delta requires the existing stage ledger binding')
    ledger_rel = ledger_binding.get('path')
    ledger_sha = ledger_binding.get('sha256_before')
    if (not isinstance(ledger_rel, str) or not ledger_rel or Path(ledger_rel).is_absolute() or
            '..' in Path(ledger_rel).parts or not isinstance(ledger_sha, str) or len(ledger_sha) != 64 or
            any(c not in '0123456789abcdef' for c in ledger_sha)):
        raise PacketError('reviewer revision delta ledger binding is invalid')

    evidence = packet.get('evidence')
    if not isinstance(evidence, list):
        raise PacketError('reviewer revision delta requires packet evidence')
    basis = delta.get('basis_evidence')
    if not isinstance(basis, dict) or set(basis) != {'path', 'sha256'}:
        raise PacketError('reviewer revision delta requires hash-bound audit evidence')
    basis_matches = [item for item in evidence if isinstance(item, dict) and
                     item.get('path') == basis.get('path') and item.get('sha256') == basis.get('sha256')]
    if len(basis_matches) != 1 or basis_matches[0].get('status') == 'not-run':
        raise PacketError('reviewer revision delta audit evidence is missing or not-run')

    allowed = delta.get('allowed_reads')
    if not isinstance(allowed, list) or not 1 <= len(allowed) <= 2:
        raise PacketError('reviewer revision delta permits one or two targeted reads')
    seen = set()
    for item in allowed:
        if not isinstance(item, dict) or set(item) != {'path', 'sha256', 'scope'}:
            raise PacketError('reviewer revision delta target must bind path, SHA and scope')
        if not isinstance(item.get('path'), str) or not item['path']:
            raise PacketError('reviewer revision delta target is invalid')
        rel = Path(item['path'])
        sha = item.get('sha256')
        scope = item.get('scope')
        if (rel.is_absolute() or '..' in rel.parts or
                not isinstance(sha, str) or len(sha) != 64 or any(c not in '0123456789abcdef' for c in sha) or
                not isinstance(scope, str) or not scope.strip() or delta['basis_ref'] not in scope):
            raise PacketError('reviewer revision delta target is invalid')
        key = (item['path'], sha)
        if key in seen or any(prior[0] == item['path'] for prior in seen):
            raise PacketError('reviewer revision delta targets must be unique')
        seen.add(key)
        matches = [entry for entry in evidence if isinstance(entry, dict) and
                   entry.get('path') == item['path'] and entry.get('sha256') == sha and
                   entry.get('scope') == scope and isinstance(scope, str) and scope.strip()]
        if len(matches) != 1:
            raise PacketError('reviewer revision delta target must bind one evidence scope')

    if directory is None:
        return delta
    directory = Path(directory).resolve(strict=True)

    def read_bound_file(rel_value, expected_sha, label, max_bytes=None):
        rel = Path(rel_value)
        if rel.is_absolute() or '..' in rel.parts:
            raise PacketError(label + ' path escapes packet directory')
        try:
            actual = (directory / rel).resolve(strict=True)
            if not actual.is_relative_to(directory) or not actual.is_file():
                raise PacketError(label + ' path escapes packet directory')
            data = actual.read_bytes()
            if max_bytes is not None and len(data) > max_bytes:
                raise PacketError(label + ' exceeds 18 KiB')
        except PacketError:
            raise
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            raise PacketError(label + ' is unavailable') from exc
        if hashlib.sha256(data).hexdigest() != expected_sha:
            raise PacketError(label + ' hash mismatch')
        return data

    basis_bytes = read_bound_file(basis['path'], basis['sha256'], 'reviewer revision delta audit evidence')
    try:
        report = json.loads(basis_bytes.decode('utf-8-sig'))
    except (UnicodeError, ValueError) as exc:
        raise PacketError('reviewer revision delta audit evidence must be a JSON report') from exc
    if (not isinstance(report, dict) or report.get('schema_version') != 1 or
            report.get('stage_id') != delta['stage_id'] or
            report.get('reviewer_profile') != delta['reviewer_profile'] or
            report.get('revision') != delta['previous_revision'] or
            report.get('candidate_sha256') != delta['previous_candidate_sha256'] or
            report.get('verdict') not in (('FAIL',) if delta['basis'] == 'audit_finding' else ('ARCH_APPROVED', 'ARCH_REJECTED'))):
        raise PacketError('reviewer revision delta report must bind the prior SHA, stage and Astra High verdict')
    if delta['basis'] == 'ARCH_REJECTED' and report['verdict'] != 'ARCH_REJECTED':
        raise PacketError('ARCH_REJECTED basis requires an actual ARCH_REJECTED report')
    findings = report.get('findings')
    if (not isinstance(findings, list) or not any(
            isinstance(item, dict) and item.get('id') == delta['basis_ref'] and
            isinstance(item.get('quote'), str) and item['quote'].strip() for item in findings)):
        raise PacketError('reviewer revision delta basis_ref must name a report finding')
    for item in allowed:
        read_bound_file(item['path'], item['sha256'], 'reviewer revision delta target', max_bytes=_MAX_REVIEW_BYTES)
    if verify_sources:
        try:
            root = Path(packet['source_root']).resolve(strict=True)
            for item in packet['files']:
                rel = Path(item['path'])
                actual = (root / rel).resolve(strict=True)
                if rel.is_absolute() or '..' in rel.parts or not actual.is_relative_to(root) or not actual.is_file():
                    raise PacketError('reviewer revision delta source escapes packet root')
                if digest(actual) != item['sha256']:
                    raise PacketError('reviewer revision delta source hash mismatch')
        except PacketError:
            raise
        except (OSError, RuntimeError, TypeError, ValueError, KeyError) as exc:
            raise PacketError('reviewer revision delta source is unavailable') from exc
    return delta


def reviewer_budget(packet):
    """Validate the normal reviewer cap and bounded reviewer continuations."""
    default_cap = reviewer_default_cap(packet.get('reviewer_profile'))
    budget = packet.get('read_budget', default_cap)
    extension = packet.get('read_budget_extension')
    truncation = packet.get('read_budget_truncation_extension')
    if 'reviewer_delta' in packet:
        if 'read_budget_extension' in packet or 'read_budget_truncation_extension' in packet:
            raise PacketError('reviewer revision delta cannot be combined with a prior read extension')
        delta = validate_reviewer_delta(packet)
        delta_budget = delta['previous_reads'] + len(delta['allowed_reads'])
        if type(budget) is not int or budget != delta_budget:
            raise PacketError('reviewer revision delta budget must match its one or two targeted reads')
        return delta_budget, delta
    if extension is None:
        if truncation is not None:
            raise PacketError('truncation extension requires the preceding extension')
        if type(budget) is not int or not 1 <= budget <= default_cap:
            raise PacketError(f'review read budget must be 1..{default_cap} without an extension')
        return budget, None
    if not isinstance(extension, dict):
        raise PacketError('invalid read budget extension')
    base = extension.get('previous_cap')
    if (packet.get('role') != 'reviewer' or type(base) is not int or base not in (20, 30) or
            type(budget) is not int or budget != base + (2 if truncation is not None else 1)):
        raise PacketError('extension permits one read and one separate bounded truncation read')
    if packet.get('reviewer_profile') not in _ASTRA_REVIEWERS:
        raise PacketError('extension requires an Astra High/XHigh reviewer contract')
    for key in ('stage_id', 'revision', 'environment_digest', 'conditions_digest', 'reviewer_profile'):
        if extension.get(key) != packet.get(key) or not packet.get(key):
            raise PacketError('extension binding mismatch: ' + key)
    for key, value in (('previous_cap', base), ('used_preserved', base), ('new_total_cap', base + 1)):
        if type(extension.get(key)) is not int or extension[key] != value:
            raise PacketError('extension must preserve the prior cap and permit exactly one more')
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
    delta = packet.get('reviewer_delta')
    delta_continuity = (isinstance(delta, dict) and continuity.get('budget') == delta.get('previous_cap') and
                        type(continuity.get('used')) is int and type(delta.get('previous_reads')) is int and
                        continuity['used'] <= delta['previous_reads'] and
                        budget == delta.get('previous_reads', -1) + len(delta.get('allowed_reads', [])))
    if (type(continuity.get('used')) is not int or type(continuity.get('budget')) is not int or
            type(continuity.get('modelsteps')) is not int or continuity['used'] < 0 or
            continuity['budget'] < 1 or continuity['used'] > budget or
            continuity['budget'] > budget and not delta_continuity or not 1 <= continuity['modelsteps'] < cap):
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
    extended_budget = reviewer_extension_transition(continuity['budget'], budget, extension, truncation)
    delta_budget = (isinstance(delta, dict) and continuity['budget'] == delta.get('previous_cap') and
                    budget == delta.get('previous_reads', -1) + len(delta.get('allowed_reads', [])) and
                    type(continuity.get('used')) is int and type(delta.get('previous_reads')) is int and
                    continuity['used'] <= delta['previous_reads'] and
                    packet.get('reviewer_profile') == 'cux_v3_astra_high_release_review')
    if not same_budget and not extended_budget and not delta_budget:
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
    base = previous['previous_cap']
    for key, value in (('previous_cap', base + 1), ('used_preserved', base + 1), ('new_total_cap', base + 2)):
        if type(extension.get(key)) is not int or extension[key] != value:
            raise PacketError('truncation extension must preserve the preceding read and permit exactly one more')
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
    if len(target_bytes) > _MAX_REVIEW_BYTES:
        raise PacketError('truncation read exceeds 18 KiB')
    proof = json.loads(proof_bytes.decode('utf-8-sig'))
    if not isinstance(proof, dict) or proof.get('source_kind') not in ('tool_delivery', 'reviewer_final_report'):
        raise PacketError('truncation requires actual tool delivery or explicit reviewer final report')
    if proof.get('truncated') is not True or type(proof.get('read_number')) is not int or proof['read_number'] != packet['read_budget_extension']['new_total_cap']:
        raise PacketError('truncation evidence must confirm the preceding read was truncated')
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


@contextmanager
def _locked_stage(path):
    try:
        ctx, unit, name, checked = stage.stage_path(path)
        with project.project_lock(ctx, unit + '/.packet-stage'):
            files = stage.materialize(ctx, unit, name)
            if files.get(name) is None:
                raise PacketError('attested packet member is missing')
            yield ctx, unit, name, checked, files
    except PacketError:
        raise
    except (OSError, ValueError, KeyError) as exc:
        raise PacketError(f'missing_context_request: stage unavailable or changed: {exc}') from exc


def validate_packet(path, role=None):
    if not stage.is_stage_path(path):
        packet = _validate_packet(path, managed=False)
        if role is not None and packet['role'] != role:
            raise PacketError('packet role mismatch')
        return packet
    with _locked_stage(path) as (ctx, unit, name, checked, files):
        packet = _validate_packet(checked, managed=True)
        if role is not None and packet['role'] != role:
            raise PacketError('packet role mismatch')
        stage.ledger_member(unit, files, name, packet)
        if (hashlib.sha256(files[name]).hexdigest() != packet['_packet_sha256'] or
                stage.materialize(ctx, unit, name) != files):
            raise PacketError('stage changed during packet validation')
        return packet


def _validate_packet(path, managed):
    if _is_windows() and not managed:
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
    if not managed and role != 'capability':
        raise PacketError('reviewer and publisher packets require a confirmed project stage')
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
    delta_read_paths = set()
    delta = packet.get('reviewer_delta')
    if isinstance(delta, dict):
        allowed_reads = delta.get('allowed_reads')
        if isinstance(allowed_reads, list):
            delta_read_paths.update(item['path'] for item in allowed_reads
                                    if isinstance(item, dict) and isinstance(item.get('path'), str))
        delivery = packet.get('reviewer_delivery')
        if isinstance(delivery, dict) and isinstance(delivery.get('path'), str):
            delta_read_paths.add(delivery['path'])
    for entry in evidence:
        if not isinstance(entry, dict) or entry.get('status') not in ('pass', 'partial', 'failed', 'not-run'):
            raise PacketError('invalid evidence status')
        rel = Path(entry.get('path', ''))
        actual = (packet_path.parent / rel).resolve(strict=True)
        if rel.is_absolute() or not actual.is_relative_to(packet_path.parent) or not actual.is_file():
            raise PacketError('evidence escapes packet directory')
        if role == 'reviewer' and entry.get('path') in delta_read_paths and actual.stat().st_size > _MAX_REVIEW_BYTES:
            raise PacketError('reviewer revision delta target exceeds 18 KiB')
        if digest(actual) != entry.get('sha256') or not isinstance(entry.get('scope'), str) or not entry['scope'].strip():
            raise PacketError('evidence hash/scope mismatch')
    if role == 'reviewer':
        budget, _ = reviewer_budget(packet)
        validate_reviewer_rotation_continuity(packet, budget)
        if 'reviewer_delta' in packet:
            validate_reviewer_delta(packet, packet_path.parent, verify_sources=True)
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
    elif ('read_budget_extension' in packet or 'read_budget_truncation_extension' in packet or
          'reviewer_delta' in packet):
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
        if required or packet.get('read_budget_truncation_extension') is not None or 'reviewer_delta' in packet:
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
            # The compact target supersedes the preceding extension target.
            if extension_key == 'read_budget_extension' and packet.get('read_budget_truncation_extension') is not None:
                continue
            raise PacketError('missing_context_request: delivery must match the allowed read')
    delta = packet.get('reviewer_delta')
    if delta is not None:
        allowed = [item for item in delta['allowed_reads'] if item['path'] == target['path'] and
                   item['sha256'] == target['sha256']]
        if len(allowed) != 1 or allowed[0]['scope'] != matches[0]['scope']:
            raise PacketError('missing_context_request: delivery must match one addressed revision-delta target')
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
        if len(data) > _MAX_REVIEW_BYTES:
            raise PacketError('missing_context_request: reviewer delivery exceeds 18 KiB')
    except PacketError:
        raise
    except OSError as exc:
        raise PacketError('missing_context_request: reviewer delivery unavailable') from exc
    if hashlib.sha256(data).hexdigest() != target['sha256']:
        raise PacketError('missing_context_request: reviewer delivery allowance size or hash mismatch (18 KiB maximum)')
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


def bind_reviewer_delta_ledger(packet, ledger, delta):
    packet_path = Path(packet.get('_packet_path', ''))
    root = packet_path.parent.resolve(strict=True)
    expected = (root / delta['ledger']['path']).resolve(strict=True)
    actual = ledger.resolve(strict=True)
    if not expected.is_relative_to(root) or expected != actual:
        raise PacketError('reviewer revision delta must use the existing stage ledger')


def valid_reviewer_read_record(record, read_number, stage_id, revision, reviewer_profile,
                               environment_digest, conditions_digest, candidate_sha256,
                               reviewer_delta_sha256=None):
    keys = {
        'path', 'sha256', 'available_chars', 'available_lines', 'scope', 'read_number', 'stage_id',
        'revision', 'reviewer_profile', 'environment_digest', 'conditions_digest',
        'candidate_sha256', 'packet_sha256',
    }
    if reviewer_delta_sha256 is not None:
        keys.add('reviewer_delta_sha256')
    return (
        isinstance(record, dict) and set(record) == keys and
        type(record.get('read_number')) is int and record['read_number'] == read_number and
        record.get('stage_id') == stage_id and record.get('revision') == revision and
        record.get('reviewer_profile') == reviewer_profile and
        record.get('environment_digest') == environment_digest and
        record.get('conditions_digest') == conditions_digest and
        record.get('candidate_sha256') == candidate_sha256 and
        all(isinstance(record.get(key), str) and record[key].strip() for key in ('path', 'scope')) and
        all(isinstance(record.get(key), str) and len(record[key]) == 64 and
            all(char in '0123456789abcdef' for char in record[key])
            for key in ('sha256', 'packet_sha256')) and
        all(type(record.get(key)) is int and record[key] >= 1
            for key in ('available_chars', 'available_lines')) and
        (reviewer_delta_sha256 is None or
         (record.get('reviewer_delta_sha256') == reviewer_delta_sha256 and
          isinstance(record.get('reviewer_delta_sha256'), str) and
          len(record['reviewer_delta_sha256']) == 64 and
          all(char in '0123456789abcdef' for char in record['reviewer_delta_sha256'])))
    )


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
            allowed = reviewer_extension_transition(previous_budget, budget, extension, truncation)
            delta = packet.get('reviewer_delta')
            delta_allowed = (isinstance(delta, dict) and previous_budget == delta.get('previous_cap') and
                             budget == delta.get('previous_reads', -1) + len(delta.get('allowed_reads', [])) and
                             state.get('reads') == delta.get('previous_reads') and
                             'read_budget_extension' not in state and
                             'read_budget_truncation_extension' not in state)
            if not allowed and not delta_allowed:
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
    delta = packet.get('reviewer_delta')
    delta_budget_shrink = (isinstance(delta, dict) and current.get('budget') == delta.get('previous_cap') and
                           continuity.get('budget') == budget and state['reads'] == continuity['used'] and
                           continuity['used'] > delta.get('previous_reads', -1) and
                           continuity['budget'] == delta.get('previous_reads', -1) + len(delta.get('allowed_reads', [])))
    if (continuity['budget'] != budget or state['reads'] != continuity['used'] or
            continuity['used'] < current['used'] or continuity['budget'] < current['budget'] and not delta_budget_shrink or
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


def record_reviewer_delta(packet, ledger, state, delta, budget, delivery):
    reads = state.get('reviewer_reads')
    if not isinstance(reads, list):
        raise PacketError('stage ledger reviewer history is invalid')
    preserved = delta['previous_reads']
    target_cap = budget
    target = {'path': delivery['path'], 'sha256': delivery['sha256'], 'scope': delivery['scope']}
    authorization_sha256 = extension_hash(delta)
    current = state.get('reviewer_delta')
    def validate_primary_reads():
        for expected_number, record in enumerate(reads[:preserved], 1):
            if not valid_reviewer_read_record(
                    record, expected_number, delta['stage_id'], delta['previous_revision'],
                    packet['reviewer_profile'], packet['environment_digest'], packet['conditions_digest'],
                    delta['previous_candidate_sha256']):
                raise PacketError('reviewer revision delta does not continue the complete prior SHA history')
    if current is None:
        if ('reviewer_delta' in state or state.get('reads') != preserved or
                state.get('read_budget') != delta['previous_cap'] or
                'read_budget_extension' in state or 'read_budget_truncation_extension' in state or
                'reviewer_delta_history' in state or len(reads) != preserved):
            raise PacketError('reviewer revision delta must continue the existing primary ledger without extensions')
        validate_primary_reads()
        if digest(ledger) != delta['ledger']['sha256_before']:
            raise PacketError('reviewer revision delta ledger hash mismatch')
        if state.get('reviewer_profile') != packet['reviewer_profile']:
            raise PacketError('reviewer revision delta profile does not match the existing stage ledger')
        current = {
            'authorization_sha256': authorization_sha256,
            'stage_id': delta['stage_id'],
            'reviewer_profile': delta['reviewer_profile'],
            'revision': packet['revision'],
            'environment_digest': packet['environment_digest'],
            'conditions_digest': packet['conditions_digest'],
            'previous_cap': delta['previous_cap'],
            'previous_reads': preserved,
            'previous_revision': delta['previous_revision'],
            'previous_candidate_sha256': delta['previous_candidate_sha256'],
            'candidate_sha256': delta['candidate_sha256'],
            'ledger': delta['ledger'],
            'basis': delta['basis'],
            'basis_ref': delta['basis_ref'],
            'basis_evidence': delta['basis_evidence'],
            'allowed_reads': delta['allowed_reads'],
            'used_reads': [],
        }
    else:
        if not isinstance(current, dict):
            raise PacketError('stage ledger reviewer revision delta history is invalid')
        expected = {
            'authorization_sha256': authorization_sha256,
            'stage_id': delta['stage_id'],
            'reviewer_profile': delta['reviewer_profile'],
            'revision': packet['revision'],
            'environment_digest': packet['environment_digest'],
            'conditions_digest': packet['conditions_digest'],
            'previous_cap': delta['previous_cap'],
            'previous_reads': preserved,
            'previous_revision': delta['previous_revision'],
            'previous_candidate_sha256': delta['previous_candidate_sha256'],
            'candidate_sha256': delta['candidate_sha256'],
            'ledger': delta['ledger'],
            'basis': delta['basis'],
            'basis_ref': delta['basis_ref'],
            'basis_evidence': delta['basis_evidence'],
            'allowed_reads': delta['allowed_reads'],
        }
        if (set(current) != (set(expected) | {'used_reads'}) or
                any(current.get(key) != value for key, value in expected.items()) or
                'read_budget_extension' in state or 'read_budget_truncation_extension' in state):
            raise PacketError('reviewer revision delta changed after its first reserved read')
        if state.get('read_budget') != target_cap:
            raise PacketError('reviewer revision delta ledger budget changed')
        used = current.get('used_reads')
        if (not isinstance(used, list) or state.get('reads') != preserved + len(used) or
                len(used) >= len(delta['allowed_reads']) or len(reads) != preserved + len(used)):
            raise PacketError('reviewer revision delta history is not continuous')
        validate_primary_reads()
        used_pairs = set()
        for index, used_item in enumerate(used):
            row = reads[preserved + index]
            if (not isinstance(used_item, dict) or set(used_item) != {'path', 'sha256'} or
                    not valid_reviewer_read_record(
                        row, preserved + index + 1, delta['stage_id'], packet['revision'],
                        packet['reviewer_profile'], packet['environment_digest'], packet['conditions_digest'],
                        delta['candidate_sha256'], authorization_sha256) or
                    used_item != {'path': row['path'], 'sha256': row['sha256']} or
                    (used_item['path'], used_item['sha256']) in used_pairs or
                    not any(item['path'] == used_item['path'] and item['sha256'] == used_item['sha256'] and
                            item['scope'] == row['scope'] for item in delta['allowed_reads'])):
                raise PacketError('reviewer revision delta read history was rewritten')
            used_pairs.add((used_item['path'], used_item['sha256']))
    used = current['used_reads']
    if any(item.get('path') == target['path'] and item.get('sha256') == target['sha256'] for item in used):
        raise PacketError('reviewer revision delta target was already consumed')
    if not any(item['path'] == target['path'] and item['sha256'] == target['sha256'] and
               item['scope'] == target['scope'] for item in delta['allowed_reads']):
        raise PacketError('reviewer revision delta target is not authorized')
    if state.get('reviewer_delta') is None:
        state['reviewer_delta'] = current
    used.append({'path': target['path'], 'sha256': target['sha256']})


def reserve_read(packet, ledger_path):
    if packet.get('role') not in ('reviewer', 'publisher'):
        raise PacketError('read budget is only for reviewer or publisher')
    with _locked_stage(packet.get('_packet_path', '')) as (ctx, unit, packet_name, _, prior):
        try:
            ledger_ctx, ledger_unit, ledger_name, ledger = stage.stage_path(ledger_path)
        except stage.StageMembershipError as exc:
            raise PacketError(f'requested ledger is not the attested stage ledger: {exc}') from exc
        if ledger_ctx != ctx or ledger_unit != unit:
            raise PacketError('packet and ledger must belong to the same stage')
        public_packet = {k: v for k, v in packet.items() if not k.startswith('_')}
        if (hashlib.sha256(prior[packet_name]).hexdigest() != packet.get('_packet_sha256') or
                json.loads(prior[packet_name].decode('utf-8-sig')) != public_packet):
            raise PacketError('unchanged validated packet required')
        bound_name, state = stage.ledger_member(unit, prior, packet_name, packet)
        if ledger_name != bound_name:
            raise PacketError('requested ledger is not the attested stage ledger')
        return _reserve_read(packet, ledger, ctx, unit, ledger_name, prior, state)


def _reserve_read(packet, ledger_path, ctx, unit, ledger_name, prior, state):
    default_budget = 25 if packet['role'] == 'publisher' else reviewer_default_cap(packet.get('reviewer_profile'))
    budget = packet.get('read_budget', default_budget)
    extension = None
    if packet['role'] == 'reviewer':
        budget, extension = reviewer_budget(packet)
        continuity = validate_reviewer_rotation_continuity(packet, budget)
        delta = packet.get('reviewer_delta')
    elif ('read_budget_extension' in packet or 'read_budget_truncation_extension' in packet or
          'reviewer_delta' in packet or type(budget) is not int or not 1 <= budget <= 25):
        raise PacketError('publisher additional-read budget must be 1..25 without extensions')
    else:
        continuity = None
        delta = None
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
    if extension is not None and delta is None:
        validate_truncation_evidence(packet, packet_path.parent)
        truncation = packet.get('read_budget_truncation_extension')
        ledger_binding = truncation['ledger'] if truncation is not None else extension['ledger']
        actual = (packet_path.parent / ledger_binding['path']).resolve(strict=True)
        if not actual.is_relative_to(packet_path.parent) or actual != ledger or not ledger.is_file():
            raise PacketError('extension cannot create or replace the stage ledger')
    if delta is not None and not ledger.is_file():
        raise PacketError('reviewer revision delta requires the existing stage ledger')
    if delta is not None:
        bind_reviewer_delta_ledger(packet, ledger, delta)
    if continuity is not None and not ledger.is_file():
        raise PacketError('reviewer rotation continuity requires the existing stage ledger')
    if state is None:
        state = {'stage_id': packet['stage_id'], 'reads': 0}
    elif (packet['role'] == 'reviewer' and 'read_budget' not in state and
            budget > 20 and not (extension is not None and extension.get('previous_cap') == 20)):
        raise PacketError('missing_context_request: legacy ledger has no established reviewer cap')
    state['role'] = packet['role']
    if extension is not None and delta is None:
        truncation = packet.get('read_budget_truncation_extension')
        base = extension['previous_cap']
        prior_reads = base + (1 if truncation is not None else 0)
        if state['reads'] != prior_reads:
            raise PacketError(f'missing_context_request: extension requires exactly {prior_reads} prior reads; not PASS')
        binding = truncation['ledger'] if truncation is not None else extension['ledger']
        if digest(ledger) != binding['sha256_before']:
            raise PacketError('extension ledger hash mismatch')
        if truncation is None:
            state['read_budget_extension'] = {
                'sha256': extension_hash(extension),
                'previous_reads': base,
                'new_total_cap': base + 1,
                'allowed_read': extension['allowed_read'],
                'human_message_ref': extension['human_approval']['message_ref'],
            }
        else:
            previous = state.get('read_budget_extension')
            if (not isinstance(previous, dict) or previous.get('sha256') != extension_hash(extension) or
                    previous.get('new_total_cap') != base + 1 or previous.get('previous_reads') != base or
                    previous.get('allowed_read') != extension['allowed_read'] or
                    previous.get('human_message_ref') != extension['human_approval']['message_ref']):
                raise PacketError('truncation requires preserved extension ledger history')
            if 'reported_by' in state and state['reported_by'] != packet['previous_reviewer_identity']:
                raise PacketError('truncation reviewer does not match the previous ledger report')
            state['read_budget_truncation_extension'] = {
                'sha256': extension_hash(truncation), 'previous_reads': base + 1, 'new_total_cap': base + 2,
                'allowed_read': truncation['allowed_read'],
                'human_message_ref': truncation['human_approval']['message_ref'],
                'truncation_evidence': truncation['truncation_evidence'],
            }
    if state['reads'] >= budget:
        label = 'publication' if packet['role'] == 'publisher' else 'review'
        raise PacketError(f'missing_context_request: {label} read budget exhausted; not PASS')
    if packet['role'] == 'reviewer':
        previous_budget = state['read_budget'] if 'read_budget' in state else (
            (truncation or extension)['previous_cap'] if extension is not None and delta is None else budget)
        if delta is not None:
            validate_reviewer_delta(packet, packet_path.parent, verify_sources=True)
            initial_delivery = validate_reviewer_delivery(packet, packet_path.parent, required=True)
            record_reviewer_delta(packet, ledger, state, delta, budget, initial_delivery)
        record_reviewer_stage_contract(packet, state, budget)
        if state.get('reviewer_delta') is not None and delta is None:
            raise PacketError('reviewer revision delta is required to continue the existing stage')
        if continuity is not None:
            record_reviewer_rotation_continuity(packet, ledger, state, continuity, previous_budget)
        elif ('reviewer_rotation_continuity' in state or
              'reviewer_rotation_continuity_history' in state):
            raise PacketError('stage ledger reviewer rotation continuity is required')
        # Check under the ledger lock immediately before debiting the read.
        if delta is None:
            previous_reads = state.get('reviewer_reads', [])
            candidate_sha256 = reviewer_candidate_sha256(packet)
            if ('reviewer_delta_history' in state or not isinstance(previous_reads, list) or
                    len(previous_reads) > state['reads'] or
                    any(not valid_reviewer_read_record(
                        record, state['reads'] - len(previous_reads) + index + 1,
                        packet['stage_id'], packet['revision'], packet.get('reviewer_profile'),
                        packet['environment_digest'], packet['conditions_digest'], candidate_sha256)
                        for index, record in enumerate(previous_reads))):
                raise PacketError(
                    'reviewer revision or candidate changed without an approved revision delta')
        delivery = validate_reviewer_delivery(packet, packet_path.parent, required=True)
        records = state.setdefault('reviewer_reads', [])
        if not isinstance(records, list):
            raise PacketError('stage ledger reviewer history is invalid')
        read_record = dict(delivery, read_number=state['reads'] + 1,
                           stage_id=packet['stage_id'], revision=packet['revision'],
                           reviewer_profile=packet.get('reviewer_profile'),
                           environment_digest=packet['environment_digest'],
                           conditions_digest=packet['conditions_digest'],
                           candidate_sha256=reviewer_candidate_sha256(packet),
                           packet_sha256=packet['_packet_sha256'])
        if delta is not None:
            read_record['reviewer_delta_sha256'] = extension_hash(delta)
        records.append(read_record)
    state['reads'] += 1
    updated = dict(prior)
    updated[ledger_name] = json.dumps(state).encode('utf-8')
    stage.update(ctx, unit, updated, prior)
    return state['reads']


@telemetry.capture("cux_packet")
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['validate', 'consume-read'])
    parser.add_argument('--packet', required=True)
    parser.add_argument('--ledger')
    parser.add_argument('--role', choices=['capability'])
    args = parser.parse_args()
    telemetry.observe(stage=args.action)
    try:
        packet = validate_packet(args.packet, role=args.role)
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
