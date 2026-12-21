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


class PacketError(ValueError):
    pass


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
    if extension is None:
        if type(budget) is not int or not 1 <= budget <= default_cap:
            raise PacketError(f'review read budget must be 1..{default_cap} without an extension')
        return budget, None
    if packet.get('role') != 'reviewer' or type(budget) is not int or budget != 21:
        raise PacketError('extension permits only reviewer read 21')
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
    return budget, extension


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
        reviewer_budget(packet)
        if packet.get('reviewer_profile') == 'cux_v3_astra_max_review':
            if packet.get('base_class') != 'critical':
                raise PacketError('Astra Max reviewer requires critical base class')
            approval = packet.get('human_approval')
            if not isinstance(approval, dict) or approval.get('role') != 'reviewer':
                raise PacketError('Astra Max reviewer requires explicit human reviewer approval')
            for key in ('message_ref', 'scope'):
                if not isinstance(approval.get(key), str) or not approval[key].strip():
                    raise PacketError('Astra Max reviewer approval missing human ' + key)
    elif 'read_budget_extension' in packet:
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


def reserve_read(packet, ledger_path):
    if packet['role'] not in ('reviewer', 'publisher'):
        raise PacketError('read budget is only for reviewer or publisher')
    default_budget = 25 if packet['role'] == 'publisher' else 20
    budget = packet.get('read_budget', default_budget)
    extension = None
    if packet['role'] == 'reviewer':
        budget, extension = reviewer_budget(packet)
    elif 'read_budget_extension' in packet or type(budget) is not int or not 1 <= budget <= 25:
        raise PacketError('publisher additional-read budget must be 1..25 without extensions')
    if _is_windows():
        try:
            validate_artifact_path(ledger_path)
        except ArtifactPathError as exc:
            raise PacketError(str(exc)) from exc
    try:
        ledger = Path(ledger_path).resolve()
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise PacketError('ledger path is invalid') from exc
    if extension is not None:
        # An extended packet must come from validate_packet and still be exact.
        packet_path = Path(packet.get('_packet_path', ''))
        if not packet_path.is_file():
            raise PacketError('extension requires the unchanged validated packet')
        packet_bytes = packet_path.read_bytes()
        public_packet = {k: v for k, v in packet.items() if not k.startswith('_')}
        if (hashlib.sha256(packet_bytes).hexdigest() != packet.get('_packet_sha256') or
                json.loads(packet_bytes.decode('utf-8-sig')) != public_packet):
            raise PacketError('extension requires the unchanged validated packet')
        actual = (packet_path.parent / extension['ledger']['path']).resolve(strict=True)
        if not actual.is_relative_to(packet_path.parent) or actual != ledger or not ledger.is_file():
            raise PacketError('extension cannot create or replace the stage ledger')
    ledger.parent.mkdir(parents=True, exist_ok=True)
    # Never create a fresh ledger to reset the budget on continuation/restart.
    lock = ledger.with_name(ledger.name + '.lock')
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise PacketError('ledger busy; defer, do not poll or reset') from exc
    try:
        os.close(fd)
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
            if state['reads'] != 20:
                raise PacketError('missing_context_request: extension requires exactly 20 prior reads; not PASS')
            if digest(ledger) != extension['ledger']['sha256_before']:
                raise PacketError('extension ledger hash mismatch')
            state['read_budget_extension'] = {
                'sha256': hashlib.sha256(json.dumps(extension, sort_keys=True).encode('utf-8')).hexdigest(),
                'previous_reads': 20,
                'new_total_cap': 21,
                'allowed_read': extension['allowed_read'],
                'human_message_ref': extension['human_approval']['message_ref'],
            }
        if state['reads'] >= budget:
            label = 'publication' if packet['role'] == 'publisher' else 'review'
            raise PacketError(f'missing_context_request: {label} read budget exhausted; not PASS')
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['validate', 'consume-read'])
    parser.add_argument('--packet', required=True)
    parser.add_argument('--ledger')
    args = parser.parse_args()
    try:
        packet = validate_packet(args.packet)
        if args.action == 'consume-read' and not args.ledger:
            raise PacketError('stage ledger required')
        count = reserve_read(packet, args.ledger) if args.action == 'consume-read' else None
        print(json.dumps({'status': 'ready', 'role': packet['role'], 'reads': count}))
        return 0
    except (PacketError, OSError, ValueError, TypeError, KeyError) as exc:
        print(json.dumps({'status': 'blocked', 'reason': str(exc)[:300]}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
