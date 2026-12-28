"""Supported CUX launcher: packet gate -> cumulative read budget -> runner.

It does not intercept native Codex calls or grant provider/account access.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

if __name__ == '__main__':
    sys.dont_write_bytecode = True

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)

from cux_artifacts import ArtifactPathError, validate_artifact_path
from cux_packet import PacketError, reserve_read, validate_packet, reviewer_default_cap
from cux_runner import RequestError, attach_rotation, reuse_requested, run_request
import cux_artifacts_telemetry as telemetry


_SOLO_ROLE_ALIASES = json.loads((Path(__file__).resolve().parent.parent / 'registry.json').read_text(encoding='utf-8-sig'))['solo_role_aliases']
_ROLE_ALIASES = {
    **_SOLO_ROLE_ALIASES,
    'executor': 'executor', 'исполнитель': 'executor',
    'publisher': 'publisher', 'github': 'publisher',
}
_SUBAGENT_TASKS = {'code', 'review', 'dev_qa', 'safe_analysis', 'capability', 'publisher'}
_LAUNCH_ROLE_TASKS = {'reviewer': 'review'}
_ZONE_ASSIGNMENT_FIELDS = {'project_id', 'owner_id', 'root', 'worktree', 'card_path',
                           'role', 'checkpoint', 'approval_confirmed', 'legacy_confirmed'}
_RUNTIME_UUID = re.compile(r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\Z')


def canonical_caller_role(role):
    if not isinstance(role, str):
        return None
    return _ROLE_ALIASES.get(role.strip().casefold())


def is_solo_role(role):
    """Use the same canonical role rule for routing and runtime guards."""
    return isinstance(role, str) and role.strip().casefold() in _SOLO_ROLE_ALIASES


def _is_windows():
    return os.name == 'nt'


def _check_subagent_caller(request, task, error_type):
    if not isinstance(task, str):
        return
    task = _LAUNCH_ROLE_TASKS.get(task, task)
    if task not in _SUBAGENT_TASKS:
        return
    supplied = []
    for field in ('caller_role', 'main_role'):
        raw = request.get(field)
        if raw is None:
            continue
        if not isinstance(raw, str) or not raw.strip():
            raise error_type('subagent caller role is invalid')
        role = _ROLE_ALIASES.get(raw.strip().casefold())
        if role is None:
            raise error_type('subagent caller role must be executor or publisher')
        supplied.append((field, role))
    if any(is_solo_role(role) for _, role in supplied):
        raise error_type('solo_role_subagents_forbidden')
    if len({role for _, role in supplied}) > 1:
        raise error_type('conflicting caller_role and main_role')


def _session_meta_for_runtime(environ=None):
    """Resolve only the current native session_meta header, never its history."""
    env = os.environ if environ is None else environ
    current_id = env.get('CODEX_THREAD_ID')
    if not isinstance(current_id, str) or not _RUNTIME_UUID.fullmatch(current_id):
        raise RequestError('assigned launch requires the actual CODEX_THREAD_ID')
    home_value = env.get('CODEX_HOME')
    home = Path(home_value).expanduser() if isinstance(home_value, str) and home_value else Path.home() / '.codex'
    if not home.is_absolute():
        raise RequestError('assigned launch requires an absolute CODEX_HOME')
    try:
        home = home.resolve(strict=True)
        sessions = (home / 'sessions').resolve(strict=True)
        sessions.relative_to(home)
    except (OSError, RuntimeError, ValueError) as exc:
        raise RequestError('trusted current session metadata is unavailable') from exc
    if not sessions.is_dir():
        raise RequestError('trusted current session metadata is unavailable')
    try:
        candidates = [path for path in sessions.rglob('*.jsonl')
                      if path.name.casefold().endswith(current_id.casefold() + '.jsonl')]
    except OSError as exc:
        raise RequestError('trusted current session metadata is unavailable') from exc
    if len(candidates) != 1:
        raise RequestError('trusted current session metadata is unavailable')
    path = candidates[0]
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(sessions)
        if path.is_symlink() or not resolved.is_file():
            raise ValueError('unsafe session metadata path')
        with resolved.open('rb') as stream:
            raw = stream.readline(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError('session metadata header too large')
        header = json.loads(raw.decode('utf-8'))
    except (OSError, RuntimeError, ValueError, UnicodeError, json.JSONDecodeError) as exc:
        raise RequestError('trusted current session metadata is unreadable') from exc
    if not isinstance(header, dict) or header.get('type') != 'session_meta':
        raise RequestError('trusted current session metadata is invalid')
    payload = header.get('payload')
    if (not isinstance(payload, dict) or not isinstance(payload.get('id'), str)
            or payload['id'].casefold() != current_id.casefold()):
        raise RequestError('runtime identity does not match trusted session metadata')
    session_id = payload.get('session_id')
    if not isinstance(session_id, str) or not _RUNTIME_UUID.fullmatch(session_id):
        raise RequestError('trusted session metadata has no valid root session id')
    source = payload.get('source')
    subagent = source.get('subagent') if isinstance(source, dict) else None
    spawned = subagent.get('thread_spawn') if isinstance(subagent, dict) else None
    is_subagent = payload.get('thread_source') == 'subagent'
    if is_subagent:
        agent_role = payload.get('agent_role')
        parent_id = spawned.get('parent_thread_id') if isinstance(spawned, dict) else None
        if (not isinstance(spawned, dict)
                or not isinstance(parent_id, str) or not _RUNTIME_UUID.fullmatch(parent_id)
                or parent_id.casefold() != session_id.casefold()
                or type(spawned.get('depth')) is not int or spawned['depth'] != 1
                or not isinstance(agent_role, str) or spawned.get('agent_role') != agent_role):
            raise RequestError('trusted subagent metadata is incomplete or inconsistent')
        return {'session_id': session_id, 'agent_id': payload['id'], 'agent_role': agent_role}
    if spawned is not None or payload.get('agent_role') not in (None, '') or session_id.casefold() != current_id.casefold():
        raise RequestError('trusted main session metadata is inconsistent')
    return {'session_id': current_id, 'agent_id': None, 'agent_role': None}


def _profile_names():
    try:
        registry_path = Path(__file__).resolve().parent.parent / 'registry.json'
        profiles = json.loads(registry_path.read_text(encoding='utf-8-sig'))['profiles']
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise RequestError('named agent profile registry unavailable') from exc
    if not isinstance(profiles, dict):
        raise RequestError('named agent profile registry invalid')
    return set(profiles)


def _canonical_zone_role(role):
    if not isinstance(role, str):
        return None
    value = role.strip().casefold()
    if value in _SOLO_ROLE_ALIASES:
        return _SOLO_ROLE_ALIASES[value]
    if value in ('worker', 'reviewer', 'publisher'):
        return value
    return None


def _validate_zone_assignment_role(request, role, identity):
    agent_role = identity['agent_role']
    for field in ('profile', 'agent_profile', 'agent_role'):
        if field in request:
            supplied = request[field]
            if field in ('profile', 'agent_profile') and isinstance(supplied, str) and supplied.endswith('.toml'):
                supplied = supplied[:-5]
            if agent_role is None or supplied != agent_role:
                raise RequestError('request profile does not match the trusted session role')
    env_overrides = request.get('env', {})
    if 'env' in request and not isinstance(env_overrides, dict):
        raise RequestError('assigned launch env must be an object')
    spoofable = {'codex_thread_id', 'codex_home', 'agent_role', 'agent_profile',
                 'agent_type', 'profile', 'role', 'cux_role', 'cux_agent_role',
                 'cux_agent_profile', 'cux_profile'}
    if any(isinstance(key, str) and key.casefold() in spoofable for key in env_overrides):
        raise RequestError('assigned launch cannot override runtime identity or profile in env')
    if agent_role is None:
        if role not in set(_SOLO_ROLE_ALIASES.values()):
            raise RequestError('main session assignment must name an approved Solo role')
        for field in ('caller_role', 'main_role'):
            if field in request and canonical_caller_role(request[field]) != role:
                raise RequestError('assigned Solo role does not match the current caller role')
        return role

    if agent_role not in _profile_names():
        raise RequestError('trusted agent role is not a named installed profile')
    if agent_role.endswith('_coordinator'):
        if role not in set(_SOLO_ROLE_ALIASES.values()):
            raise RequestError('coordinator profile requires its assigned Solo role')
        return role
    if agent_role.endswith('_review'):
        expected = 'reviewer'
    elif agent_role.endswith('_release_worker'):
        expected = 'publisher'
    elif agent_role.endswith('_worker'):
        expected = 'reviewer' if request.get('role') == 'reviewer' or request.get('task') == 'review' else 'worker'
    else:
        raise RequestError('trusted profile cannot receive a zone assignment')
    if role != expected:
        raise RequestError('zone assignment role does not match the trusted agent profile')
    return role


def _zone_binding_payload(request):
    assignment = request.get('zone_assignment')
    if assignment is None:
        return None
    if not isinstance(assignment, dict) or set(assignment) != _ZONE_ASSIGNMENT_FIELDS:
        raise RequestError('zone_assignment must contain only the approved card fields')
    if 'session_id' in request or 'agent_id' in request:
        raise RequestError('assigned launch identity must come from the trusted runtime')
    worktree = assignment.get('worktree')
    try:
        if not isinstance(worktree, str) or not Path(worktree).is_absolute():
            raise ValueError('worktree must be absolute')
        resolved_worktree = Path(worktree).resolve(strict=True)
        Path.cwd().resolve(strict=True).relative_to(resolved_worktree)
        requested_cwd = request.get('cwd')
        if requested_cwd is not None:
            if not isinstance(requested_cwd, str):
                raise ValueError('request cwd must be a path')
            Path(requested_cwd).resolve(strict=True).relative_to(resolved_worktree)
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise RequestError('assigned launch cwd is outside its worktree') from exc
    identity = _session_meta_for_runtime()
    role = _canonical_zone_role(assignment.get('role'))
    if role is None:
        raise RequestError('zone assignment role is invalid')
    _validate_zone_assignment_role(request, role, identity)
    return {**assignment, 'role': role, **{key: identity[key] for key in ('session_id', 'agent_id')}}


def _refresh_zone_binding(request):
    data = _zone_binding_payload(request)
    if data is None:
        return
    tools_dir = Path(__file__).resolve(strict=True).parent
    try:
        guard_path = (tools_dir / 'cux_zones_pretool_hook.py').resolve(strict=True)
        if guard_path.parent != tools_dir:
            raise RequestError('trusted zone guard path is outside the CUX tools directory')
    except (OSError, RuntimeError, ValueError) as exc:
        raise RequestError('trusted zone guard CLI is unavailable') from exc
    try:
        completed = subprocess.run(
            [sys.executable, '-I', '-B', str(guard_path), '--binding', 'refresh'],
            input=json.dumps(data, ensure_ascii=True, separators=(',', ':')),
            text=True, capture_output=True, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RequestError('zone binding refresh failed') from exc
    if completed.returncode != 0:
        raise RequestError('zone binding refresh failed')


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


@telemetry.capture("cux_launch")
def launch(request):
    telemetry.observe(stage='launch')
    role = request.get('role')
    role_task = _LAUNCH_ROLE_TASKS.get(role, role) if isinstance(role, str) else role
    for task in (request.get('task'), role_task):
        _check_subagent_caller(request, task, RequestError)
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
        elif role == 'publisher' and additional_read:
            if not request.get('ledger'):
                raise PacketError('missing_context_request: persistent publication stage ledger required')
            _preflight_transient_paths(request)
    _refresh_zone_binding(request)
    if role == 'reviewer' or (role == 'publisher' and additional_read):
        reserve_read(packet, request['ledger'])
    result = run_request(request)
    telemetry.observe_remote(result)
    if role is not None and result.get('status') == 'completed':
        # Never accept a check/publication receipt for a source changed during execution.
        try:
            current = validate_packet(request['packet'])
            if current['_packet_sha256'] != packet['_packet_sha256']:
                raise PacketError('packet identity changed during execution')
        except (PacketError, OSError, ValueError) as exc:
            result['status'] = 'source_changed_unknown'
            result['reason'] = str(exc)[:300]
    result = attach_rotation(result, request)
    if isinstance(result, dict) and result.get('status') != 'completed':
        telemetry.observe_failure('LAUNCH_BLOCKED', result.get('reason'))
    return result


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
    if declared_model not in ('gpt-6.2-sol', 'gpt-6-luna', 'gpt-6.3-astra', 'gpt-6.1-terra'):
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


def select_route(request):
    """Select a named profile from the actual main runtime and approved task state.

    The caller supplies runtime facts. Selection never starts an agent or grants
    approval. Execution still requires the existing packet and profile gates.
    """
    if not isinstance(request, dict):
        raise RequestError('route request must be an object')
    _check_subagent_caller(request, request.get('task'), RequestError)
    model, effort = request.get('main_model'), request.get('main_effort')
    allowed = {'gpt-6.2-sol': ('xhigh', 'max'),
               'gpt-6.3-astra': ('xhigh', 'max', 'persistent')}
    if not isinstance(model, str) or model not in allowed or effort not in allowed[model]:
        raise RequestError('unsupported actual main model/effort')
    registry = Path(__file__).resolve().parents[1] / 'registry.json'
    try:
        registry_data = json.loads(registry.read_text(encoding='utf-8-sig'))
        routes = registry_data['routing_policy']['main_routes']
        route = routes[model]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise RequestError('main routing policy unavailable') from exc
    task = request.get('task')
    complexity = request.get('complexity', 'high')
    if complexity not in ('high', 'xhigh', 'max'):
        raise RequestError('unsupported route complexity')
    for key in ('luna_failed', 'fallback', 'architecture_xhigh_approved',
                'critical_approved', 'persistent_approved', 'advantage_approved'):
        if key in request and type(request[key]) is not bool:
            raise RequestError(key + ' must be a boolean')
    fallback = request.get('fallback', False)
    if fallback and route['mode'] != 'B':
        raise RequestError('reserve route is available only in mode B')
    if fallback and task not in ('code', 'review', 'publisher'):
        raise RequestError('reserve is available only for repair, review or publication')
    key = None
    profile = None
    step_cap = None
    read_budget = None
    if task == 'code':
        failures = request.get('terra_failures', 0)
        if type(failures) is not int or failures not in (0, 1, 2):
            raise RequestError('terra_failures must be 0..2')
        direct = request.get('direct_entry')
        if direct is not None and direct not in ('heavy_migration', 'complex_external_api', 'deep_contract_refactor'):
            raise RequestError('unsupported direct Terra entry')
        if direct and request.get('luna_failed'):
            raise RequestError('direct Terra entry cannot also be a Luna repair')
        terra_effort = request.get('terra_effort', 'high')
        if terra_effort not in ('high', 'xhigh'):
            raise RequestError('code Terra effort must be high or xhigh')
        if not direct and not request.get('luna_failed', False):
            if failures or fallback:
                raise RequestError('Terra failures require a failed Luna attempt')
            profile, step_cap = 'cux_v3_luna_max_code_worker', 60
        elif failures < 2:
            if fallback:
                raise RequestError('reserve repair requires two failed Terra attempts')
            profile, step_cap = f'cux_v3_terra_{terra_effort}_worker', 60
        else:
            if complexity == 'max':
                raise RequestError('code repair permits high or xhigh only')
            key = 'repair_' + complexity
            step_cap = 100 if route['mode'] == 'A' or fallback else None
    elif task == 'review':
        kind = request.get('audit_kind')
        if kind not in ('ordinary', 'architectural', 'security'):
            raise RequestError('audit_kind must be ordinary, architectural or security')
        if complexity == 'max':
            if fallback:
                raise RequestError('Max review has no reserve route')
            if not request.get('critical_approved') or request.get('base_class') != 'critical':
                raise RequestError('Max review requires separate critical approval')
            profile = 'cux_v3_astra_max_review'
        else:
            if kind != 'ordinary' and complexity == 'xhigh' and not request.get('architecture_xhigh_approved'):
                raise RequestError('architectural/security XHigh requires a plan reason')
            group = 'ordinary' if kind == 'ordinary' else 'arch'
            if fallback:
                group = 'ordinary'
            key = 'review_' + group + '_' + complexity
        if profile == 'cux_v3_astra_max_review' or (route['mode'] == 'B' and not fallback) or kind != 'ordinary' and not fallback:
            step_cap = 40
            read_budget = (20 if profile == 'cux_v3_astra_max_review' else
                           reviewer_default_cap('cux_v3_astra_high_release_review'))
        else:
            step_cap, read_budget = 30, 12
    elif task == 'publisher':
        key = 'publisher_reserve' if fallback else 'publisher'
        read_budget = 25
    elif task in ('coordinator', 'architect'):
        if fallback:
            raise RequestError('coordinator follows the selected main profile')
        if effort == 'max' and model == 'gpt-6.3-astra' and (request.get('base_class') != 'critical' or not request.get('critical_approved')):
            raise RequestError('Astra Max coordinator requires critical approval')
        if effort == 'persistent' and not request.get('persistent_approved'):
            raise RequestError('persistent coordinator requires explicit replacement approval')
        prefix = 'astra' if model == 'gpt-6.3-astra' else 'sol'
        profile = f'cux_v3_{prefix}_{effort}_coordinator'
    elif task == 'capability':
        level = request.get('capability_effort')
        if not request.get('advantage_approved') or level not in ('low', 'medium', 'high', 'xhigh', 'persistent', 'max'):
            raise RequestError('capability route requires confirmed Astra advantage and a supported effort')
        if level == 'max' and request.get('base_class') != 'critical':
            raise RequestError('Astra Max capability requires a critical task')
        profile = f'cux_v3_astra_{level}_capability_worker'
    elif task in ('dev_qa', 'safe_analysis'):
        level = request.get('terra_effort', 'medium')
        if level not in (('medium', 'high') if task == 'dev_qa' else ('medium',)):
            raise RequestError('unsupported Terra effort for this task')
        profile = f'cux_v3_terra_{level}_worker'
        step_cap = 60
    else:
        raise RequestError('unknown route task')
    if key:
        # Mode B reserve uses the Sol routes declared for mode A.
        selected = routes['gpt-6.2-sol'] if fallback and key != 'publisher_reserve' else route
        profile = selected.get(key)
        if not profile:
            raise RequestError('route profile unavailable: ' + key)
    try:
        expected = registry_data['profiles'][profile]
        verified = validate_agent_profile(profile, expected['model'], expected['effort'])
    except (KeyError, TypeError) as exc:
        raise RequestError('route profile unavailable or invalid') from exc
    return {'status': 'selected', 'mode': route['mode'], 'profile': verified['profile'],
            'model': verified['model'], 'effort': verified['effort'],
            'model_step_cap': step_cap, 'read_budget': read_budget}


@telemetry.capture("cux_launch")
def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request-file')
    parser.add_argument('--final-release', action='store_true',
                        help='force a fresh execution without reading or writing the reuse cache')
    parser.add_argument('--validate-agent-file', metavar='PROFILE')
    parser.add_argument('--select-route', metavar='JSON_FILE_OR_DASH',
                        help='select a profile from actual main runtime and task state; - reads stdin')
    parser.add_argument('--model')
    parser.add_argument('--effort')
    args = parser.parse_args(argv)
    request = {}
    try:
        if getattr(args, 'select_route', None):
            if args.validate_agent_file or args.request_file or args.final_release or args.model or args.effort:
                raise RequestError('--select-route cannot be combined with execution or profile validation options')
            raw = sys.stdin.read() if args.select_route == '-' else Path(args.select_route).read_text(encoding='utf-8-sig')
            result = select_route(json.loads(raw))
            print(json.dumps(result, ensure_ascii=False, separators=(',', ':')))
            return 0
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
        telemetry.observe_failure("LAUNCH_BLOCKED", exc)
        result = attach_rotation(result, request)
    if result.get("status") != "completed":
        telemetry.observe_failure("LAUNCH_BLOCKED", result.get("reason"))
    print(json.dumps(result, ensure_ascii=False, separators=(',', ':')))
    return 0 if result['status'] == 'completed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
