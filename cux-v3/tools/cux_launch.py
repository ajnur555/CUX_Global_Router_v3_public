"""Supported CUX launcher: packet gate -> cumulative read budget -> runner.

It does not intercept native Codex calls or grant provider/account access.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tomllib

if __name__ == '__main__':
    sys.dont_write_bytecode = True

from cux_artifacts import ArtifactPathError, validate_artifact_path
from cux_packet import PacketError, reserve_read, validate_packet
from cux_runner import RequestError, attach_rotation, reuse_requested, run_request


def _is_windows():
    return os.name == 'nt'


def _preflight_transient_paths(request):
    """Read-only Windows path gate, run before consuming reviewer budget."""
    if not _is_windows():
        return
    log_root = request.get('log_root')
    if not isinstance(log_root, str) or not log_root:
        raise RequestError('log_root must be an explicit directory')
    try:
        validate_artifact_path(log_root, require_child=False)
        if request.get('ledger'):
            validate_artifact_path(request['ledger'])
        if reuse_requested(request):
            cache_file = request.get('cache_file')
            if not isinstance(cache_file, str) or not cache_file:
                raise RequestError('reuse requires cache_file')
            validate_artifact_path(cache_file)
    except ArtifactPathError as exc:
        raise RequestError(str(exc)) from exc


def canonical_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()


def bind_request(request, packet):
    root = Path(packet['source_root']).resolve(strict=True)
    if not request.get('cwd') or Path(request['cwd']).resolve(strict=True) != root:
        raise PacketError('execution cwd does not match packet')
    if not request.get('source_root') or Path(request['source_root']).resolve(strict=True) != root:
        raise PacketError('execution source root does not match packet')
    if sorted(request.get('source_files', [])) != sorted(e['path'] for e in packet['files']):
        raise PacketError('execution source coverage does not match packet')
    for key in ('environment', 'conditions'):
        if not isinstance(request.get(key), dict) or not request[key] or canonical_digest(request[key]) != packet[key + '_digest']:
            raise PacketError('execution ' + key + ' does not match packet')
    overrides = request.get('env', {})
    if not isinstance(overrides, dict):
        raise PacketError('invalid execution env')
    effective_environment = {**os.environ, **overrides}
    if canonical_digest(effective_environment) != packet.get('execution_environment_digest'):
        raise PacketError('effective execution environment does not match packet')
    command = canonical_digest({'argv': request.get('argv'), 'cwd': str(root), 'env': overrides})
    if command not in packet.get('allowed_command_sha256', []):
        raise PacketError('command not bound to packet')


def launch(request):
    role = request.get('role')
    if role is not None:
        if role not in ('reviewer', 'publisher', 'capability') or not request.get('packet'):
            if role == 'publisher' and not request.get('packet'):
                raise PacketError('missing_context_request: ready publisher packet required before release work')
            raise PacketError('ready packet required for role')
        try:
            packet = validate_packet(request['packet'])
        except PacketError as exc:
            if role == 'publisher':
                raise PacketError(f'missing_context_request: publisher package is incomplete or stale: {exc}') from exc
            raise
        except (OSError, ValueError, TypeError, KeyError, RuntimeError) as exc:
            if role == 'publisher':
                raise PacketError(
                    f'missing_context_request: publisher package is incomplete or stale: {type(exc).__name__}: {exc}'
                ) from exc
            raise
        if packet['role'] != role:
            if role == 'publisher':
                raise PacketError('missing_context_request: publisher packet role does not match the authorized stage')
            raise PacketError('packet role mismatch')
        if role in ('publisher', 'capability') and request.get('reuse'):
            raise PacketError('role execution cannot be reused')
        additional_read = request.get('additional_read', False)
        if not isinstance(additional_read, bool):
            raise PacketError('additional_read must be a boolean')
        if role != 'publisher' and additional_read:
            raise PacketError('additional_read is only supported for publisher stages')
        try:
            bind_request(request, packet)
        except PacketError as exc:
            if role == 'publisher':
                raise PacketError(f'missing_context_request: publisher packet does not bind the requested execution: {exc}') from exc
            raise
        if role == 'reviewer':
            if not request.get('ledger'):
                raise PacketError('persistent stage ledger required')
            _preflight_transient_paths(request)
            reserve_read(packet, request['ledger'])
        elif role == 'publisher' and additional_read:
            if not request.get('ledger'):
                raise PacketError('missing_context_request: persistent publication stage ledger required')
            _preflight_transient_paths(request)
            reserve_read(packet, request['ledger'])
    result = run_request(request)
    if role is not None and result.get('status') == 'completed':
        # Never accept a check/publication receipt for a source changed during execution.
        try:
            current = validate_packet(request['packet'])
            if current['_packet_sha256'] != packet['_packet_sha256']:
                raise PacketError('packet identity changed during execution')
        except (PacketError, OSError, ValueError) as exc:
            result['status'] = 'source_changed_unknown'
            result['reason'] = str(exc)[:300]
    return attach_rotation(result, request)


def validate_agent_profile(profile, model, effort):
    """Resolve a declared cux_v3 profile and verify its actual model/effort."""
    if not isinstance(profile, str):
        raise RequestError('profile must be a named cux_v3_* agent profile')
    if profile.endswith('.toml'):
        name = profile[:-5]
    else:
        name = profile
    if not re.fullmatch(r'cux_v3_[a-z0-9_]+', name):
        raise RequestError('profile must be a named cux_v3_* agent profile')
    agents_root = (Path(__file__).resolve().parents[2] / 'agents').resolve(strict=True)
    try:
        path = (agents_root / (name + '.toml')).resolve(strict=True)
        path.relative_to(agents_root)
    except (OSError, RuntimeError, ValueError):
        raise RequestError('named agent profile not found below trusted installedroot/agents')
    try:
        content = path.read_bytes()
        data = tomllib.loads(content.decode('utf-8'))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise RequestError(f'agent profile unreadable: {type(exc).__name__}') from exc
    declared_model = data.get('model')
    declared_effort = data.get('model_reasoning_effort')
    if declared_model not in ('gpt-6.2-sol', 'gpt-6-luna', 'gpt-6.2-astra', 'gpt-6.1-terra'):
        raise RequestError('legacy or unknown model in agent profile')
    terra_worker = re.fullmatch(r'cux_v3_terra_(medium|high|xhigh)_worker', name)
    if declared_model == 'gpt-6.1-terra' and (not terra_worker or declared_effort != terra_worker.group(1)):
        raise RequestError('Terra is permitted only for matching medium/high/xhigh worker profiles')
    if name.startswith('cux_v3_terra_') and (not terra_worker or declared_model != 'gpt-6.1-terra' or declared_effort != terra_worker.group(1)):
        raise RequestError('Terra is permitted only for matching medium/high/xhigh worker profiles')
    if declared_model == 'gpt-6-luna' and declared_effort != 'max':
        raise RequestError('GPT-6 Luna profiles must declare max reasoning effort')
    if data.get('name') != name or declared_model != model or declared_effort != effort:
        raise RequestError('requested model/effort does not match declared profile')
    result = {'status': 'validated', 'profile': name, 'model': declared_model,
              'effort': declared_effort, 'profile_sha256': hashlib.sha256(content).hexdigest()}
    if terra_worker:
        instructions = data.get('developer_instructions')
        if not isinstance(instructions, str) or not instructions.strip():
            raise RequestError('Terra worker profile requires non-empty developer_instructions')
        plain_keys = {'name', 'description', 'model', 'model_reasoning_effort', 'developer_instructions'}
        compatible = set(data) == plain_keys
        descriptor = {
            'allowed': compatible,
            'only_on': 'unknown_agent_type',
            'instructions_sha256': hashlib.sha256(instructions.encode('utf-8')).hexdigest(),
            'require_full_validated_instructions_in_message': True,
            'require_actual_runtime_verification_before_task': True,
        }
        if compatible:
            descriptor['spawn_kwargs'] = {'agent_type': 'worker', 'model': 'gpt-6.1-terra',
                                          'reasoning_effort': declared_effort, 'fork_turns': 'none'}
        result['native_worker_compatibility'] = descriptor
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request-file')
    parser.add_argument('--final-release', action='store_true',
                        help='force a fresh execution without reading or writing the reuse cache')
    parser.add_argument('--validate-agent-file', metavar='PROFILE')
    parser.add_argument('--model')
    parser.add_argument('--effort')
    args = parser.parse_args(argv)
    request = {}
    try:
        if args.validate_agent_file:
            if not args.model or not args.effort or args.request_file:
                raise RequestError('--validate-agent-file requires --model and --effort, and cannot execute a request')
            result = validate_agent_profile(args.validate_agent_file, args.model, args.effort)
            result = attach_rotation(result, {})
            print(json.dumps(result, ensure_ascii=False, separators=(',', ':')))
            return 0
        if args.request_file and _is_windows():
            try:
                request_path = validate_artifact_path(args.request_file)
            except ArtifactPathError as exc:
                raise RequestError(str(exc)) from exc
        else:
            request_path = Path(args.request_file) if args.request_file else None
        raw = request_path.read_text(encoding='utf-8-sig') if request_path else sys.stdin.read()
        request = json.loads(raw)
        if not isinstance(request, dict):
            raise RequestError('request must be object')
        if args.final_release:
            request['final_release'] = True
        result = launch(request)
    except (PacketError, RequestError, OSError, ValueError, TypeError) as exc:
        result = {'status': 'blocked', 'reason': str(exc)[:500]}
        result = attach_rotation(result, request)
    print(json.dumps(result, ensure_ascii=False, separators=(',', ':')))
    return 0 if result['status'] == 'completed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
