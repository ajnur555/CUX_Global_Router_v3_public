"""Portable policy/profile contract checks; run in an isolated DEV snapshot."""
import json
import pathlib
import re
import tomllib
import hashlib

root = pathlib.Path(__file__).resolve().parents[1]


def assert_final_confirmation_section(policy_name, policy_text):
    lines = policy_text.splitlines()
    heading = '## Финальное подтверждение в чате исполнителя'
    headings = [index for index, line in enumerate(lines) if line == heading]
    assert len(headings) == 1, (policy_name, 'expected exactly one final confirmation section')
    start = headings[0] + 1
    end = next((index for index in range(start, len(lines)) if lines[index].startswith('## ')), len(lines))
    section = '\n'.join(lines[start:end]).casefold()
    required = (
        'PLAN_ACTIVE', 'pre-install', 'финальный аудит', 'очередь', 'GitHub v1.N',
        'Guardian', 'deploy --apply', 'merge', 'push', 'main', 'миграция БД',
        'не запрашивает подтверждение в своём чате', 'codex://threads/', 'полный SHA',
        'начало и конец окна', 'часовой пояс', 'напрямую в чат исполнителя',
        'CHECKPOINT.md', 'smoke', 'Wake-Before-Sleep', 'однострочный пинг',
        'следующий пункт очереди',
    )
    for fragment in required:
        assert fragment.casefold() in section, (policy_name, fragment)


registry = json.loads((root / 'cux-v3/registry.json').read_text(encoding='utf-8-sig'))
assert registry['routing_policy']['max_concurrent_subagents'] == 2
assert registry['routing_policy']['external_route_order'] == []
assert registry['routing_policy']['external_routes_require_current_task_authorization'] is True
assert registry['routing_policy']['nested_subagents_allowed'] is False
execution = registry['routing_policy']
assert execution['spawn_fork_turns'] == 'none' and execution['fork_turns_all_allowed'] is False
assert execution['model_step_caps_per_run'] == {
    'luna': 60, 'terra': 60, 'sol_high_code': 100, 'sol_xhigh_code': 100,
    'sol_high_xhigh_audit': 30, 'astra_high_xhigh_audit': 40,
}
assert execution['audit_read_budget_cumulative_per_stage'] == 30
assert execution['model_step_counter'] == 'actual_runtime_metadata_excludes_user_turns_and_tool_calls'
assert execution['cap_carries_across_compaction_resume'] is True
assert execution['main_stops_own_agent_at_cap'] is True
assert execution['new_work_after_cap_allowed'] is False
assert execution['native_hard_interception_claimed'] is False
profiles = list((root / 'agents').glob('*.toml'))
assert len(profiles) == 28, 'Public snapshot must contain exactly 28 agent profiles'
profile_names = {path.stem for path in profiles}
assert set(registry['profiles']) == profile_names, 'Public agent profiles must match registry names exactly'
for path in profiles:
    profile = tomllib.loads(path.read_text(encoding='utf-8-sig'))
    assert not profile['model'].startswith('gpt-5'), path.name
    assert profile['name'] == path.stem, path.name
    registered = registry['profiles'][profile['name']]
    assert profile['model'] == registered['model'], path.name
    assert profile['model_reasoning_effort'] == registered['effort'], path.name
    required_keys = {'name', 'description', 'model', 'model_reasoning_effort', 'developer_instructions'}
    assert required_keys <= set(profile) <= required_keys | {'sandbox_mode'}, path.name
    if 'sandbox_mode' in profile:
        assert profile['sandbox_mode'] == 'read-only', path.name
    instructions = profile['developer_instructions']
    assert 'fork_turns=none' in instructions and 'fork_turns=all' in instructions, path.name
    if profile['model'] == 'gpt-6-luna':
        assert profile['model_reasoning_effort'] == 'max', path.name
        assert '60 model steps/run' in instructions, path.name
    if '_sol_' in path.name:
        assert profile['model'] == 'gpt-6.2-sol', path.name
    if 'coordinator' in path.name:
        assert any(word in profile['developer_instructions'] for word in ('двух', 'два')), path.name
medium = tomllib.loads((root / 'agents/cux_v3_sol_medium_coordinator.toml').read_text(encoding='utf-8'))
assert medium['model'] == registry['profiles']['cux_v3_sol_medium_coordinator']['model'] == 'gpt-6.2-sol'
assert medium['model_reasoning_effort'] == 'medium'
luna = tomllib.loads((root / 'agents/cux_v3_luna_max_code_worker.toml').read_text(encoding='utf-8'))
assert luna['model'] == 'gpt-6-luna' and luna['model_reasoning_effort'] == 'max'
for name in ('cux_v3_astra_persistent_coordinator', 'cux_v3_astra_persistent_capability_worker'):
    profile = tomllib.loads((root / f'agents/{name}.toml').read_text(encoding='utf-8'))
    registered = registry['profiles'][name]
    assert profile['name'] == name
    assert profile['model'] == registered['model'] == 'gpt-6.3-astra'
    assert profile['model_reasoning_effort'] == registered['effort'] == 'persistent'
agents = (root / 'AGENTS.md').read_text(encoding='utf-8')
assert agents.count('<!-- BEGIN CUX_GLOBAL_POLICY_V3 -->') == 1
assert agents.count('<!-- END CUX_GLOBAL_POLICY_V3 -->') == 1
start = agents.index('<!-- BEGIN CUX_GLOBAL_POLICY_V3 -->')
end_marker = '<!-- END CUX_GLOBAL_POLICY_V3 -->'
end = agents.index(end_marker) + len(end_marker)
global_core = agents[start:end]
assert len(global_core.encode('utf-8')) < 14000, 'CUX core grew beyond compact budget'
assert 'Luna' in agents and 'Terra High' in agents and 'Sol High/XHigh' in agents
assert 'двух активных субагентов' in agents and 'без вложенного spawn' in agents
assert 'аудит нужен только финальным шагом утверждённого checkpoint' in agents.lower()
assert 'Проектный `AGENTS.md` сохраняется' in agents
quality = (root / 'cux-v3/policies/QUALITY_LOG.md').read_text(encoding='utf-8')
assert 'quality-log.txt' in agents
for required in ('240', '200', '64 KiB', 'unknown', 'not-run', 'последние 20', 'эксклюзивной', 'stage-id', 'один writer', 'не публикуется в GitHub'):
    assert required in quality, required
sample = (root / 'templates/quality-log.example.txt').read_text(encoding='utf-8').splitlines()
assert 'EXAMPLE ONLY' in sample[0]
for row in sample[2:]:
    fields = row.split(' | ')
    assert len(row) <= 240 and len(fields) == 9, row
    assert fields[4] in ('accepted', 'failed', 'blocked')
    assert fields[5] in ('pass', 'partial', 'fail', 'not-run', 'unknown')
    assert fields[8] == 'unknown', 'No unobserved zero-regression claims in examples'
ignore = (root / '.gitignore').read_text(encoding='utf-8')
assert 'quality-log.txt' in ignore.splitlines()
assert '.quality-log.archive/' in ignore.splitlines()
for rel in ('scripts/validate-task-state.ps1', 'cux-v3/tools/validate-task-state.ps1'):
    text = (root / rel).read_text(encoding='utf-8-sig')
    assert 'Assert-CuxRouteSelection $inference $externalRoute $state.approvals_scope' in text
    assert 'Assert-CuxAntigravityFirst $inference' not in text
for rel in ('scripts/Cux.Common.ps1', 'cux-v3/tools/Cux.Common.ps1'):
    text = (root / rel).read_text(encoding='utf-8-sig')
    assert 'inference work must route to antigravity_cli first' not in text
    assert 'External route requires exactly one explicit current-task approval' in text
    approval = text.split('function Assert-CuxAstraApproval', 1)[1].split('function ConvertFrom-CuxLegacyTaskClass', 1)[0]
    assert "if ($CoordinatorProfile -notin @('cux_v3_astra_max_coordinator','cux_v3_astra_max_review','cux_v3_astra_persistent_coordinator'))" in approval
    assert 'return [pscustomobject]@{ required=$false; approved=$true; profile=$CoordinatorProfile }' in approval
    assert 'astra_escalation_approved=' in approval
release_policy = (root / 'cux-v3/policies/GITHUB_RELEASE.md').read_text(encoding='utf-8')
assert_final_confirmation_section('GITHUB_RELEASE.md', release_policy)
publisher = tomllib.loads((root / 'agents/cux_v3_astra_max_release_worker.toml').read_text(encoding='utf-8'))
sol_publisher = tomllib.loads((root / 'agents/cux_v3_sol_max_release_worker.toml').read_text(encoding='utf-8'))
assert publisher['model'] == registry['profiles'][publisher['name']]['model'] == 'gpt-6.3-astra'
assert publisher['model_reasoning_effort'] == registry['profiles'][publisher['name']]['effort'] == 'max'
assert sol_publisher['model'] == registry['profiles'][sol_publisher['name']]['model'] == 'gpt-6.2-sol'
assert sol_publisher['model_reasoning_effort'] == registry['profiles'][sol_publisher['name']]['effort'] == 'max'
modes = registry['routing_policy']['main_routes']
sol, astra = modes['gpt-6.2-sol'], modes['gpt-6.3-astra']
assert sol['mode'] == 'A' and astra['mode'] == 'B'
assert sol['publisher'] == sol_publisher['name'] and 'publisher_reserve' not in sol
assert astra['publisher'] == publisher['name'] and astra['publisher_reserve'] == sol['publisher']
for level in ('high', 'xhigh'):
    assert sol['repair_' + level].startswith('cux_v3_sol_' + level)
    assert astra['repair_' + level] == f'cux_v3_astra_{level}_capability_worker'
    assert sol['review_ordinary_' + level] == f'cux_v3_sol_{level}_coordinator'
    assert sol['review_arch_' + level] == astra['review_arch_' + level] == astra['review_ordinary_' + level] == f'cux_v3_astra_{level}_release_review'
release = registry['routing_policy']['github_release']
assert registry['routing_policy']['coordination_default'] == 'gpt-6.3-astra'
assert registry['routing_policy']['coordination_default_effort'] == 'xhigh'
assert registry['routing_policy']['coordination_default_profile'] == 'cux_v3_astra_xhigh_coordinator'
assert registry['routing_policy']['coordinator_model_fallback'] == 'gpt-6.2-sol'
assert registry['routing_policy']['coordinator_fallback_profile'] == 'cux_v3_sol_xhigh_coordinator'
assert 'release_default_effort' not in registry['routing_policy']
assert 'release_default' not in registry['routing_policy']
assert release['profile'] == publisher['name']
assert release['model'] == publisher['model'] and release['effort'] == 'max'
assert release['fallback_profile'] == sol_publisher['name']
assert release['fallback_model'] == sol_publisher['model'] and release['fallback_effort'] == 'max'
assert release['executor'] == 'subagent' and release['automatic_fallback_allowed'] is False
review = registry['routing_policy']['astra_release_review']
assert set(review['triggers']) == {'architecture_release', 'explicit_human_request'}
assert review['approved_checkpoint_final_step_required'] is True
assert review['max_still_requires_user_confirmation'] is True
assert review['xhigh_requires_high_insufficiency_evidence'] is True
assert review['xhigh_condition_required_in_approved_checkpoint'] is True
assert review['read_only'] is True and review['compact_delta_only'] is True
for effort in ('high', 'xhigh'):
    reviewer = tomllib.loads((root / f'agents/cux_v3_astra_{effort}_release_review.toml').read_text(encoding='utf-8'))
    assert reviewer['model'] == 'gpt-6.3-astra' and reviewer['model_reasoning_effort'] == effort
    assert 'reviewer' in reviewer['developer_instructions']
    assert '21→22' in reviewer['developer_instructions'] and '18 KiB' in reviewer['developer_instructions']
    assert 'Не меняй файлы' in reviewer['developer_instructions']
    assert 'не запускай агентов' in reviewer['developer_instructions']
for word in ('defect_id', 'revision', 'не полный', 'двух', 'финальный пункт', 'Astra Max'):
    assert word.lower() in release_policy.lower(), word
assert 'GITHUB_RELEASE.md' in agents
assert registry['routing_policy']['max_concurrent_subagents'] == 2

audit_policy = (root / 'cux-v3/policies/AUDITS.md').read_text(encoding='utf-8')
audit = registry['routing_policy']['independent_audit']
assert audit['minimum_reasoning_effort'] == audit['default_effort'] == 'high'
assert audit['default_model'] == 'gpt-6.3-astra'
assert audit['default_profile'] == 'cux_v3_astra_high_release_review'
assert audit['fallback_model'] == 'gpt-6.2-sol'
assert audit['fallback_profiles'] == ['cux_v3_sol_high_worker', 'cux_v3_sol_xhigh_coordinator']
assert audit['fallback_efforts'] == ['high', 'xhigh']
assert audit['max_model_steps_per_run'] == 40 and audit['cumulative_read_budget_per_stage'] == 30
assert audit['fallback_max_model_steps_per_run'] == 30 and audit['fallback_cumulative_read_budget_per_stage'] == 12
assert audit['reject_author_model_effort_pair'] is True
assert audit['verify_actual_runtime'] is True
assert audit['automatic_medium_fallback_allowed'] is False
assert audit['reuse_revision_bound_review'] is True
assert 'минимум High' in audit_policy and 'Low/Medium' in audit_policy
assert 'минимум High' in agents

manifest = json.loads((root / 'manifest.json').read_text(encoding='utf-8-sig'))
assert manifest['schema_version'] == 1 and manifest['kit_version'] == '3.0.0'
manifest_paths = {entry['path'] for entry in manifest['files']}
assert 'manifest.json' not in manifest_paths
assert not any(path.startswith(('.git/', 'public-overrides/', 'artifacts/', 'backups/')) for path in manifest_paths)
for excluded in ('cux-v3/policies/DEV_CENTER_RECONCILIATION.md', 'cux-v3/policies/CURRENT_TASK_MIGRATION.md'):
    assert not (root / excluded).exists(), excluded
assert not (root / 'artifacts').exists()
assert not (root / 'backups').exists()
efficiency = registry['routing_policy']['efficiency']
assert efficiency['output_max_chars'] == 8000
assert efficiency['review_stage_extra_read_budget'] == 30
assert efficiency['native_tool_interception'] is False
assert efficiency['capability_requires_explicit_human_approval'] is True
assert efficiency['standard_astra_role_approval_exemptions'] == [
    'main_xhigh', 'coordinator_xhigh', 'github_publisher_max',
    'sensitive_scope_audit_high_xhigh', 'third_tier_code_repair_high_xhigh',
]
assert efficiency['critical_max_coordinator_or_audit_requires_separate_human_approval'] is True
assert efficiency['persistent_coordinator_subagent_requires_separate_human_approval'] is True
assert efficiency['success_output_only_compact'] is True
assert efficiency['failure_diagnostics_unabridged'] is True
assert efficiency['final_release_requires_fresh_checks'] is True
assert efficiency['final_release_flag_supported'] is True
assert efficiency['luna_max_code_preapproved'] is True
assert efficiency['publisher_stage_extra_read_budget'] == 25
assert efficiency['publisher_read_budget_cumulative_across_resume'] is True
assert efficiency['reuse_default_deterministic_read_only_checks'] is True
assert efficiency['reuse_requires_exact_source_environment_sha256'] is True
assert efficiency['reuse_provider_mutation_fail_closed'] is True
assert efficiency['reuse_disabled_for_publisher_capability'] is True
assert efficiency['reuse_never_on_final_release'] is True
efficiency_policy = (root / 'cux-v3/policies/EFFICIENCY.md').read_text(encoding='utf-8')
assert 'Main подтверждает связь родителя с точным `agent_thread_id` по собственному `SubAgentActivity` или записи native spawn.' in efficiency_policy
assert 'Через `read_thread(threadId=agent_thread_id, includeTurns=false)` сверяет `thread.id`, `thread.model` и `thread.reasoningEffort`.' in efficiency_policy
assert 'session_meta.id' in efficiency_policy and 'cumulative usage' in efficiency_policy
assert 'lower-bound/unknown' in efficiency_policy
assert 'luna_high_xhigh_code_preapproved' not in efficiency
assert registry['adaptive_routing']['coding_fallback'] == luna['name']
luna_route = registry['routing_policy']['luna_coding']
assert luna_route['model'] == 'gpt-6-luna' and luna_route['effort'] == 'max'
assert luna_route['default_profile'] == luna['name']
assert luna_route['all_ordinary_code_scopes_start_here'] is True
assert luna_route['scope_includes_any_file_count_and_functions_scripts_adapters_ui_fixtures_tests'] is True
assert luna_route['max_model_steps_per_run'] == 60
assert luna_route['after_first_failed_code_attempt'] == 'terra_initial_exact_scope_attempt_plus_one_focused_repair'
for compat in luna_route['compatibility_profiles']:
    profile = tomllib.loads((root / f'agents/{compat}.toml').read_text(encoding='utf-8'))
    assert profile['model'] == 'gpt-6-luna' and profile['model_reasoning_effort'] == 'max'
publisher = tomllib.loads((root / 'agents/cux_v3_astra_max_release_worker.toml').read_text(encoding='utf-8'))
assert 'не более 25 дополнительных read-вызовов' in publisher['developer_instructions']
assert 'cumulative ledger' in publisher['developer_instructions']
assert 'missing_context_request' in publisher['developer_instructions']
assert 'не исследуй проект автономно' in publisher['developer_instructions']
assert 'EFFICIENCY.md' in agents
for rel in ('cux_runner.py', 'cux_packet.py', 'cux_launch.py'):
    assert (root / 'cux-v3/tools' / rel).is_file()
verify_script = (root / 'scripts/verify.ps1').read_text(encoding='utf-8-sig')
active_models = "'gpt-6.2-sol','gpt-6-luna','gpt-6.3-astra','gpt-6.1-terra'"
assert verify_script.count(active_models) == 2, 'Verifier profile and registry whitelists must match active model IDs'
assert "notin @('gpt-6-sol'" not in verify_script, 'Verifier must not reject the current gpt-6.2-sol profile ID'
for rel in ('scripts/Cux.Common.ps1', 'cux-v3/tools/Cux.Common.ps1'):
    common = (root / rel).read_text(encoding='utf-8-sig')
    assert 'Get-Item -LiteralPath $target -Force' in common, f'Manifest verifier must read hidden file sizes: {rel}'
    inventory_marker = 'function Get-CuxPortableSourceFiles([string]$ProjectRoot) {'
    assert inventory_marker in common, f'Manifest inventory helper is missing: {rel}'
    inventory = common.split(inventory_marker, 1)[1].split('\nfunction ', 1)[0]
    inventory_requirements = (
        '[Collections.Generic.Stack[string]]::new()',
        '$pending.Push([IO.Path]::GetFullPath($ProjectRoot))',
        'while ($pending.Count -gt 0)',
        '$pending.Pop()',
        'Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop',
        'Assert-CuxNoReparse $directory',
        'Assert-CuxNoReparse $item.FullName',
        "if ($item.Name -eq '.cux')",
        'continue',
        'if ($item.PSIsContainer)',
        '$pending.Push($item.FullName)',
        'Get-CuxRelativePath $ProjectRoot $item.FullName',
    )
    assert all(token in inventory for token in inventory_requirements), f'Manifest inventory must include hidden descendants within root and reject reparse points: {rel}'
for profile in (root / 'agents').glob('*astra*capability*.toml'):
    text = profile.read_text(encoding='utf-8')
    if profile.name in ('cux_v3_astra_high_capability_worker.toml', 'cux_v3_astra_xhigh_capability_worker.toml'):
        assert 'Для стандартного третьего эшелона кода отдельное Astra-согласие не требуется' in text
        capability_scope = 'special-tool' if profile.name == 'cux_v3_astra_high_capability_worker.toml' else 'GUI'
        assert f'Для {capability_scope}/visual/Blender capability отдельное согласие человека на точный scope обязательно' in text
    else:
        assert 'явное согласие человека' in text
for entry in manifest['files']:
    path = (root / entry['path']).resolve()
    assert path.is_relative_to(root), entry['path']
    data = path.read_bytes()
    assert len(data) == entry['size'], entry['path']
    assert hashlib.sha256(data).hexdigest() == entry['sha256'], entry['path']

terra = registry['routing_policy']['terra']
assert terra['context_window'] == 500000 and set(terra['modalities']) == {'text', 'image'}
assert terra['capability_source'] == 'user_declared_not_provider_verified'
assert terra['implementation_triggers'] == ['first_failed_luna_code_scope']
assert terra['luna_code_failure_repair_attempts'] == 1
assert terra['sol_high_after_luna_repair_failure'] == 'after_two_terra_attempts_exact_narrow_nontrivial_defect_no_retry'
assert set(terra['direct_entry_triggers']) == {
    'heavy_crossmodule_migration_gt_5_related_files',
    'complex_external_api_integration',
    'deep_contract_changing_refactor',
}
assert terra['direct_terra_repair_attempts_after_initial_failure'] == 1
assert terra['sol_high_after_terra_failure'] == 'direct_path_second_failed_iteration_or_luna_path_second_terra_attempt_narrow_nontrivial_defect'
assert terra['max_model_steps_per_run'] == 60
assert terra['retry_other_terra_effort_after_failure'] is False
assert 'ordinary_review_default' not in terra and 'ordinary_review_escalation' not in terra
assert terra['sensitive_audit_minimum'] == 'astra_high'
assert terra['sensitive_audit_fallback'] == 'sol_high_xhigh'
code_route = terra['third_tier_code_route']
assert code_route['default_profiles'] == ['cux_v3_astra_high_capability_worker', 'cux_v3_astra_xhigh_capability_worker']
assert code_route['default_model'] == 'gpt-6.3-astra'
assert code_route['operation_scope_requires_approved_checkpoint'] is True
assert code_route['extra_astra_model_approval_required'] is False
assert code_route['fallback_profiles'] == ['cux_v3_sol_high_worker', 'cux_v3_sol_xhigh_coordinator']
assert code_route['fallback_model'] == 'gpt-6.2-sol' and code_route['automatic_fallback_allowed'] is False
assert terra['real_ui_account_auth_owner'] == 'current_task_main'
for effort in ('high', 'xhigh'):
    name = f'cux_v3_terra_{effort}_worker'
    instruction = tomllib.loads((root / f'agents/{name}.toml').read_text(encoding='utf-8'))['developer_instructions']
    assert 'Ordinary local/standard code defaults to Luna Max' in instruction, name
    after_luna, direct = instruction.split('AFTER_LUNA: ', 1)[1].split('DIRECT_TERRA: ', 1)
    assert 'after a failed Luna attempt, perform the initial exact-scope implementation and one focused repair using compact diff/error/test evidence' in after_luna, name
    assert 'Only after both failed Terra attempts may Sol High/XHigh in A or Astra High/XHigh in B (Sol reserve) receive the narrow unresolved nontrivial architectural/logical defect' in after_luna, name
    for scope in ('heavy cross-module migrations >5 related files', 'complex external API integration', 'deep contract-changing refactor'):
        assert scope in direct, (name, scope)
    assert 'A direct code route gets one initial attempt plus one same-profile repair' in direct, name
    assert 'only the second failure may escalate the narrow nontrivial defect to Sol High/XHigh in A or Astra High/XHigh in B (Sol reserve)' in direct, name
    assert 'Do not switch Terra effort to retry' in direct, name
    for stale in ('Выполняй назначенную многофайловую реализацию', 'Если первая итерация Terra', 'Исполняй только назначенную реализацию/интеграцию/миграцию/repair'):
        assert stale not in instruction, (name, stale)
sol_worker = tomllib.loads((root / 'agents/cux_v3_sol_high_worker.toml').read_text(encoding='utf-8'))
assert 'Code role: work only on the exact narrow nontrivial defect after failed Luna Max then two failed Terra High/XHigh attempts (initial exact-scope implementation plus one focused repair), or after two failed direct Terra attempts (initial attempt plus one same-profile repair)' in sol_worker['developer_instructions']
assert '100 model steps/run' in sol_worker['developer_instructions']
assert 'audit' in sol_worker['developer_instructions'] and '30 model steps/run' in sol_worker['developer_instructions']
assert 'cumulative read_budget<=12' in sol_worker['developer_instructions']
sol_xhigh = tomllib.loads((root / 'agents/cux_v3_sol_xhigh_coordinator.toml').read_text(encoding='utf-8'))
assert sol_xhigh['model'] == 'gpt-6.2-sol' and sol_xhigh['model_reasoning_effort'] == 'xhigh'
xhigh_instruction = sol_xhigh['developer_instructions']
code_role, audit_role = xhigh_instruction.split('CODE_REPAIR: ', 1)[1].split('AUDIT: ', 1)
audit_role, coordinator_role = audit_role.split('COORDINATOR_REPLACEMENT: ', 1)
assert 'failed Luna Max then two failed Terra High/XHigh attempts (initial exact-scope implementation plus one focused repair), or after two failed direct Terra attempts (initial attempt plus one same-profile repair)' in code_role
assert 'cap 100 model steps/run' in code_role and 'Never start the whole project, take coordinator ownership' in code_role
for requirement in ('ready goal/changed diff/invariants/tests-readbacks packet', 'read-only, no code edits or agent launches', 'delta-only', 'cap 30 model steps/run', 'cumulative read_budget<=12'):
    assert requirement in audit_role, requirement
for requirement in ('explicit human replacement permission', 'complete state handoff', 'explicit prior-owner release', 'sole ownership with no overlap'):
    assert requirement in coordinator_role, requirement
assert 'The profile name grants no coordinator ownership' in xhigh_instruction
assert 'Main and Coordinator follow actual runtime (A: GPT-6.2 Sol, B: GPT-6.3 Astra)' in xhigh_instruction
assert 'Ты единственный persistent coordinator' not in xhigh_instruction
assert registry['profiles'][sol_xhigh['name']]['capabilities'] == ['narrow_code_repair', 'independent_audit', 'explicit_human_replacement_coordination']
for rel in ('AGENTS.md', 'AGENTS.override.md', 'developer-instructions.txt', 'cux-v3/policies/EFFICIENCY.md', 'cux-v3/policies/ROUTING.md'):
    path = root / rel
    if rel == 'AGENTS.override.md' and not path.exists():
        continue
    text = path.read_text(encoding='utf-8')
    assert 'Astra High' in text and 'Sol High/XHigh' in text, rel
assert audit['read_only'] is True and audit['ready_packet_only'] is True
assert audit['required_packet_sections'] == ['approved_checkpoint', 'criteria', 'goal', 'changed_diff', 'invariants', 'tests_readbacks']
astra_release = registry['routing_policy']['astra_release_review']
assert astra_release['read_only'] is True and astra_release['ready_packet_only'] is True
assert astra_release['max_model_steps_per_run'] == 40 and astra_release['cumulative_read_budget_per_stage'] == 30
assert astra_release['required_packet_sections'] == ['approved_checkpoint', 'criteria', 'goal', 'changed_diff', 'invariants', 'tests_readbacks']
for effort in ('high', 'xhigh'):
    reviewer = tomllib.loads((root / f'agents/cux_v3_astra_{effort}_release_review.toml').read_text(encoding='utf-8'))
    assert '40 model steps/run' in reviewer['developer_instructions']
    assert 'cumulative read_budget<=30' in reviewer['developer_instructions']
    assert '21→22' in reviewer['developer_instructions'] and '18 KiB' in reviewer['developer_instructions']
    assert 'Не меняй файлы' in reviewer['developer_instructions']
for path in profiles:
    if path.name.startswith(('cux_v3_astra_high_', 'cux_v3_astra_xhigh_')):
        instructions = tomllib.loads(path.read_text(encoding='utf-8-sig'))['developer_instructions']
        assert '40 model steps/run' in instructions, path.name
        assert 'cumulative read_budget<=30' in instructions, path.name
high_reviewer = (root / 'agents/cux_v3_astra_high_release_review.toml').read_text(encoding='utf-8')
internal_id = re.compile(r'\b(?:r\d{4,}-[a-z0-9-]+-\d{8}|inc\d{3,}-id\d+-[a-z0-9-]+|01a[0-9a-f]{5}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\b', re.IGNORECASE)
assert not internal_id.search(high_reviewer), 'Public reviewer profile must not contain internal identifiers'
for effort in ('medium', 'high', 'xhigh'):
    name = f'cux_v3_terra_{effort}_worker'
    profile = tomllib.loads((root / f'agents/{name}.toml').read_text(encoding='utf-8'))
    assert profile['model'] == registry['profiles'][name]['model'] == 'gpt-6.1-terra'
    assert profile['model_reasoning_effort'] == registry['profiles'][name]['effort'] == effort
    assert '60 model steps/run' in profile['developer_instructions']
assert not any(name.startswith('cux_v3_terra_') and not name.endswith('_worker') for name in registry['profiles'])
assert not list((root / 'agents').glob('cux_v3_terra_*_review.toml'))

routing = (root / 'cux-v3/policies/ROUTING.md').read_text(encoding='utf-8')
assert_final_confirmation_section('ROUTING.md', routing)
execution_approvals = (root / 'cux-v3/policies/EXECUTION_APPROVALS.md').read_text(encoding='utf-8')
for policy_name, policy_text in (
    ('ROUTING.md', routing),
    ('EXECUTION_APPROVALS.md', execution_approvals),
):
    for requirement in (
        'Если в проекте есть действующий Координатор или его подтверждённый преемник',
        'фиксирует готовый пакет и ссылку на \u0060HANDOFF.md\u0060 в своём \u0060CHECKPOINT.md\u0060',
        'однострочный пинг Координатору',
        'Только Координатор ставит пакет в план выпуска по приоритетам',
        'обратный отчёт из \u0060GitHub\u0060 Координатору',
    ):
        assert requirement in policy_text, policy_name + ': ' + requirement
    assert 'автоматически передай в подтверждённый \u0060GitHub\u0060-чат' not in policy_text, policy_name + ': obsolete route'

legacy_direct_routes = (
    'Исполнитель может передать пакет напрямую в \u0060GitHub\u0060 только по прямому указанию Координатора в поручении',
    'Если в проекте нет Координатора',
    'Если в проекте нет Координатора и подтверждённого преемника, исполнитель по-прежнему передаёт пакет напрямую в подтверждённый \u0060GitHub\u0060-чат своего проекта на staging/review',
)
for requirement in legacy_direct_routes:
    assert requirement in execution_approvals, requirement
    assert requirement not in routing, 'ROUTING.md retains a legacy horizontal route: ' + requirement

for requirement in (
    'работают строго Solo',
    'solo_role_subagents_forbidden',
    'Все межролевые поручения, возвраты и вопросы внутри проекта идут через подтверждённого действующего Координатора',
    'исполнитель участка ↔ исполнитель другого участка',
    'bootstrap собственной штатной ротации',
    'Правило Solo и звезды в ROUTING.md имеет приоритет над прежними исключениями прямой передачи',
):
    assert requirement in routing, 'ROUTING.md missing Solo/star rule: ' + requirement

dot_heading = '## Роль Dot — межпроектный ассистент'
assert routing.count(dot_heading) == 1
dot_role = routing.split(dot_heading, 1)[1].split(chr(10) + '## ', 1)[0]
for requirement in (
    'только читать `CHECKPOINT.md`, `BLOCKERS.md`, `QUESTIONS.md`, `INBOX.md` и метаданные `state_5.sqlite` без секретов',
    'готовить сводки, собирать пакетные вопросы, тихо мониторить ЧП и напоминать об отложенных окнах',
    'передаёт прямые поручения пользователя и пакетные утверждения',
    'только действующему Координатору целевого проекта или его подтверждённому преемнику',
    'Dot использует `send_message_to_thread` или `INBOX.md`',
    'канал `dot` и точный текст либо ссылку на исходное решение пользователя',
    'Канал `dot` обозначает только маршрут',
    'не является решением или утверждением пользователя',
    'не заменяет проверку действующего Координатора или его подтверждённого преемника',
    'не расширяет решение пользователя или его scope',
    'Dot не исполняет поручения',
    'Он не меняет код, БД, серверы, рекламные кампании, доступы, права, `config.toml` или файлы CUX',
    'Исполнение остаётся за Координаторами и исполнителями проектов по правилам CUX',
    'включая «План → Утверждение» и красные линии',
    'Не сохраняй в памяти Dot и не включай в его сводки секреты, пароли, токены, ключи или персональные данные',
    'согласования с Dot',
    'Dot не задерживает очереди проектов',
):
    assert requirement in dot_role, requirement
inbox_template = (root / 'cux-v3/templates/INBOX.md').read_text(encoding='utf-8')
assert 'Не требуй отдельный `astra_escalation_approved` для Astra main/Coordinator xhigh, штатных Astra High/XHigh reviewer и capability-worker ролей или Astra Max publisher' in routing
assert 'Для стандартного третьего эшелона кода отдельное Astra-согласие не требуется' in tomllib.loads((root / 'agents/cux_v3_astra_high_capability_worker.toml').read_text(encoding='utf-8'))['developer_instructions']
assert 'Для стандартного третьего эшелона кода отдельное Astra-согласие не требуется' in tomllib.loads((root / 'agents/cux_v3_astra_xhigh_capability_worker.toml').read_text(encoding='utf-8'))['developer_instructions']
for requirement in (
    'действующему Координатору целевого проекта', 'Координатора нет',
    'человек назвал точный чат', 'project_id, thread_id и title',
    'source thread_id и title', 'не дублируй', 'со статусом `new`',
    'перед завершением перечитывает', 'утверждённого плана',
    'статус на `delegated`', '`waiting_human`', 'send_message_to_thread',
    'повторного запроса согласия', 'передачу доступа или секрета',
):
    assert requirement in routing, requirement
main_route = next(line for line in routing.splitlines() if line.startswith('2. Текущий main'))
coordinator = routing.split('## Проектная роль «Координатор»', 1)[1]
coordinator_section = coordinator.split('\n## ', 1)[0]
simplicity = coordinator_section.split('### Принцип простоты и оптимального пути (Anti-Overengineering)\n', 1)[1].split('\n### ', 1)[0]
for requirements in (
    ('самый простой и быстрый путь', 'без потери качества, надёжности и безопасности'),
    ('в план на утверждение', 'одной строкой объясняет'),
    ('не дробят работу на микрозадачи', 'дублирующие проверки', 'один исполнитель за один проход', 'без цепочки пересылок'),
    ('обязательны изоляция DEV', 'cleanup', 'предусмотренный финальный аудит', 'ограничений на действия в production'),
):
    assert all(value in simplicity for value in requirements), requirements
coordinator_route = next(line for line in coordinator.splitlines() if line.startswith('2. Для роли'))
assert 'A — `gpt-6.2-sol`' in main_route and 'B — `gpt-6.3-astra`' in main_route
assert '`gpt-6.2-sol`/`xhigh|max`' in main_route
assert '`gpt-6.3-astra`/`max|persistent`' in main_route
assert 'выбранной пользователем' in main_route and 'actual runtime' in main_route
assert 'режим A или B' in coordinator_route and 'config.toml' in coordinator_route
assert all(value in coordinator_route for value in ('xhigh', 'max', 'Выбранную пользователем', 'runtime metadata'))
delegation = next(line for line in routing.splitlines() if '`cux_v3_astra_persistent_coordinator`' in line)
assert 'Отдельный субагент `cux_v3_astra_persistent_coordinator` запускается только при обоснованной длительной сложной работе и отдельном явном согласовании.' in delegation
for field in (
    'ID', 'Дата', 'От кого', 'project_id', 'проект', 'чат / title',
    'thread_id', 'Суть', 'Evidence', 'Статус', 'Исполнитель',
    'Связь с CHECKPOINT', 'Ответ / ссылка', '`new`', '`delegated`',
    '`waiting_human`', '`answered`', '`closed`',
):
    assert field in inbox_template, field

process = (root / 'cux-v3/policies/PROCESS_LIFECYCLE.md').read_text(encoding='utf-8')
post_accept = next(line for line in process.splitlines() if line.startswith('Post-Accept Source Archival.'))
assert all(value in post_accept for value in (
    'ownership_released=true', 'successor_accepted=true', 'source_may_continue_work=false',
    'operation_id', 'handoff_sha256', 'read_thread', 'list_threads', 'set_thread_archived',
    'record_archived', 'release_id', 'tool_ref', 'pending', 'orphan self-archive',
    'ровно один финальный пинг', 'не задерживает разрешённую работу',
))

for requirement in (
    'одну машинную блокировку `create_thread`',
    '<machine_root>/<host_id>/locks/create-thread.lock',
    'сохраняет владельца между процессами до подтверждения результата',
    'При переходе между версиями останови старых писателей и исключи их повторный запуск',
    'Перед первым захватом проверь прежнего владельца и получи подтверждение завершения перехода',
    'В прежних каталогах запрещены создание, обновление и удаление блокировки',
    'Ранее использовавшийся путь открыт только на чтение',
    'TTL 240 секунд', 'owner_thread_id', 'remaining_ttl_seconds',
    'record_created',
    'record_no_creation', 'record_creation_error', 'creation_unknown',
    'in_flight_guardian_allowed', 'Через 15 секунд', 'двух источников',
    'source_thread_id', 'project_id', 'operation_id', 'reconciliation_ref',
    'record_post_dedup', 'bind_existing_successor', 'confirm_existing_successor',
    'Открытые записи INBOX при ротации', 'До `release_ownership`',
    'в приватные `HANDOFF.md` и `CHECKPOINT.md` преемника',
):
    assert requirement in process, requirement

lock_wait = next(line for line in process.splitlines() if 'ограниченное ожидание и повтор только попытки захвата' in line)
assert 'Не вызывай `create_thread` до успешного захвата' in lock_wait

no_creation = next(line for line in process.splitlines() if 'вызови `record_no_creation`' in line)
assert all(value in no_creation for value in (
    'creation_attempt >= 1', 'active + archived + local', 'no_successor_found',
    'reconciliation_ref', 'no_successor_confirmed: true', 'aborted_timeout_attempts',
    'prepared/0', 'HANDOFF.md', 'stop_to_human', 'manual_reconciliation_required',
    'новый `operation_id`', 'штатную проверку платформы', 'явный отказ',
))
manual_bind = next(line for line in process.splitlines() if 'Для `bind_existing_successor`' in line)
assert all(value in manual_bind for value in (
    'prepared/0', 'native_identity', 'native_list', 'native_thread', 'handoff_sha256',
    'awaiting_confirmation', 'bootstrap_prompt', 'confirm_existing_successor',
    'created/1', 'release_ownership', 'не заменяет решение платформы',
))
for policy_name, policy_text, marker, requirements in (
    ('PROCESS_LIFECYCLE.md', process, '**Штатная ротация `v1.N → v1.N+1`.**', (
        '10.11.2026', '16.12.2026', 'прежнего профиля (`author`, `coordinator`',
        'том же проекте с тем же scope', 'без расширения прав и без новых ролей',
        'Координатора проекта к действующему Координатору центра разработки',
        '`INBOX.md` и однострочный пинг', 'сверки состояния операции',
        '`owner-stage`', 'независимым чтением результата',
        'Запрещено останавливать ротацию и запрашивать отдельное разрешение',
        'изменении прав или scope', 'создании новой роли', 'неразрешимом конфликте',
    )),
    ('ROUTING.md', routing, '**`owner-stage` при штатной ротации `v1.N → v1.N+1`.**', (
        '10.11.2026', '16.12.2026', 'прежнего профиля (`author`, `coordinator`',
        'том же проекте с тем же scope', 'без расширения прав и без новых ролей',
        'Координатор проекта обращается к действующему Координатору центра разработки',
        '`INBOX.md` и однострочный пинг', 'сверяет состояние той же операции',
        'штатный `owner-stage`', 'независимым чтением',
        'Запрещено останавливать ротацию и запрашивать отдельное разрешение',
        'изменении прав или scope', 'создании новой роли', 'неразрешимом конфликте',
    )),
):
    paragraphs = [line for line in policy_text.splitlines() if line.startswith(marker)]
    assert len(paragraphs) == 1, policy_name
    for requirement in requirements:
        assert requirement in paragraphs[0], (policy_name, requirement)
rotation = process.split('## Автоматическая ротация длинного main', 1)[1]
selection = next(line for line in rotation.splitlines() if line.startswith('5. После drain'))
assert all(value in selection for value in ('successor_profile', 'config.toml', 'gpt-6.2-sol', 'gpt-6.3-astra',
    'xhigh', 'max', 'по последнему `turn_context` rollout-сессии точного `source_thread_id`',
    'используется только как fallback при недоступной или неподдерживаемой фактической модели',
    'actual runtime', 'rotation_pending', 'владение у исходного чата',
    'Координатора', 'Архитектора', 'mark_pending_creation'))
create = next(line for line in rotation.splitlines() if 'В `create_thread` передай' in line)
sol, astra = create.split('либо', 1)
assert all(value in sol for value in ('successor_model', 'successor_thinking', 'на верхнем уровне'))
assert all(value in sol for value in ('model: "gpt-6.2-sol"', 'thinking: "xhigh"', '"max"'))
assert all(value in astra for value in ('model: "gpt-6.3-astra"', 'thinking: "xhigh"', '"max"'))
assert '"persistent"' not in create and 'не создавай дубликат' in create
assert 'После начала создания сверяй сохранённую пару этой операции' in create
assert 'Не пересчитывай её по более позднему turn_context или изменённому config.toml' in create
readback = rotation.split('До durable `release_ownership`', 1)[1].splitlines()[0]
assert all(value in readback for value in ('actual runtime metadata', '`model`/`thinking`', 'rotation_pending', 'владение у исходного чата'))

keep_heading = '## Хранить только последнюю резервную копию (Keep Last 1)'
release_policy = (root / 'cux-v3/policies/GITHUB_RELEASE.md').read_text(encoding='utf-8')
test_policy = (root / 'cux-v3/policies/TEST_EXECUTION.md').read_text(encoding='utf-8')
for policy_name, policy_text, requirements in (
    ('GITHUB_RELEASE.md', release_policy, (
        'подтверждённого релиза или установки', '`smoke PASS`', 'версии `N`',
        'ровно одну проверенную резервную копию', 'версию `N-1`',
        'Сначала проверь сохранность `N-1`', 'Только после этого удали',
        '`N-2`, `N-3` и старше', 'только собственных копий и пакетов этой задачи',
    )),
    ('TEST_EXECUTION.md', test_policy, (
        'При пересборке DEV-кандидата', 'только после замены новым кандидатом',
        'только если они больше не нужны для активного отката',
        'только собственные предрелизные пакеты этой задачи',
    )),
):
    assert policy_text.count(keep_heading) == 1, policy_name
    section = policy_text.split(keep_heading, 1)[1].split('\n## ', 1)[0]
    if policy_name == 'GITHUB_RELEASE.md':
        assert section.index('Сначала проверь сохранность `N-1`') < section.index('Только после этого удали'), policy_name
    for requirement in requirements + (
        'Не удаляй плановые архивные бэкапы БД и серверов',
        'собственные сроки хранения', 'рабочие исходники, чужие каталоги',
        'журналы аудита, `CHECKPOINT.md` и квитанции',
    ):
        assert requirement in section, (policy_name, requirement)

# Cross-platform delivery and mandatory review criteria.
assert 'TASK_SEPARATION.md' in global_core
for relative in ('cux-v3/tools/cux_stream_guard.py', 'cux-v3/templates/TASK_CARD.md',
                 'cux-v3/templates/FEATURE_FLAGS_AND_SHADOW.md', 'scripts/build-distributions.py'):
    assert (root / relative).is_file(), relative
separation = (root / 'cux-v3/policies/TASK_SEPARATION.md').read_text(encoding='utf-8')
for marker in ('CB-1', 'CB-2', 'CB-3', 'CB-4', 'G1', 'G2', 'G3', 'G4', 'STALE_WIP', 'PARKED'):
    assert marker in separation, marker
for source in ['developer-instructions.txt', *(p.relative_to(root) for p in profiles)]:
    contract = (root / source).read_text(encoding='utf-8-sig')
    assert all(term in contract for term in ('TASK_SEPARATION.md', 'G1–G4', 'blocking major', 'even if omitted')), source
for policy, terms in {
    'AUDITS': ('G1–G4', 'major', 'Anti-Bloat'),
    'ROUTING': ('Atomic Dual-Close', 'G1–G4', 'STALE_WIP', 'LIVE_VERIFIED'),
    'GITHUB_RELEASE': ('TECH_DEPLOYED', 'LIVE_VERIFIED', 'FEATURE_FLAGS_AND_SHADOW.md', 'SEV-1/P0'),
    'TEST_EXECUTION': ('post-start soak', '2.5 × T_max_worker', 'cux_stream_guard.py'),
}.items():
    content = (root / f'cux-v3/policies/{policy}.md').read_text(encoding='utf-8')
    assert all(term in content for term in terms), policy

# Refusal must stop the affected branch without replacing the approved goal.
for policy in ('TASK_SEPARATION', 'ROUTING', 'AUDITS'):
    content = (root / f'cux-v3/policies/{policy}.md').read_text(encoding='utf-8')
    assert 'Fail-Fast on Safety/Capability Refusal' in content, policy
    assert 'read-only' in content and 'safety refusal' in content, policy
routing = (root / 'cux-v3/policies/ROUTING.md').read_text(encoding='utf-8')
assert 'Coordinator Refusal Stop-Gate' in routing

def policy_section(text, heading):
    lines = text.splitlines()
    start = lines.index(heading) + 1
    end = next((i for i in range(start, len(lines)) if lines[i].startswith(('## ', '### '))), len(lines))
    return '\n'.join(lines[start:end]).strip()


for policy in ('TASK_SEPARATION', 'ROUTING', 'AUDITS'):
    content = (root / f'cux-v3/policies/{policy}.md').read_text(encoding='utf-8')
    fail_fast = policy_section(content, '### Fail-Fast on Safety/Capability Refusal')
    assert any('No Silent Mutation Drop' in p and 'major' in p for p in fail_fast.split('\n\n')), policy
    assert any('MODEL_SAFETY_REFUSAL_ON_SOL' in p and 'независимые разрешённые шаги' in p
               for p in fail_fast.split('\n\n')), policy
    if policy in ('TASK_SEPARATION', 'ROUTING'):
        assert '### Declarative CLI Boundary' in content, policy

# Each policy must carry the complete criteria for all four lifecycle rules.
lifecycle_rules = (
    ('Full-Enum & N->N+1->N+2 Lifecycle Completeness.', (
        'полный перечень значений схемы', 'аудитор', 'PROFILES', 'номера попыток',
        'ОС', 'первичная привязка → рабочий вызов → ротация N+1 → ротация N+2',
        'Получатель каждого поколения становится источником следующего',
        'разрыв цепочки', 'major', 'совместимость установленного сервера',
    )),
    ('Meta-Plumbing Stop-Valve.', (
        'META_SPIRAL_STOP', 'третий патч за 7 дней', '585 шагов',
        'без закрытия продуктовой задачи', 'независимо от смены владельца',
        'таблицу', 'единым выпуском',
    )),
    ('Control-Plane Never Starves Product & Fast INBOX Fallback.', (
        'P0 / CB-3', 'send_message_to_thread', 'read_thread',
        'inbox_written_ping_timed_out', 'INBOX.md', 'CHECKPOINT.md',
        'Доставленное сообщение не дублируй', 'Явный запрет',
    )),
    ('Batch Read & Zero Re-Verification Burn for Coordinators.', (
        'CHECKPOINT.md', 'INBOX.md', 'одним пакетом', 'результату, версии и ссылке',
        'Не пересчитывай', 'не разбирай его тестовые файлы',
        'не запускай многошаговые REPL-проверки', 'независимый аудит', 'разрешения публикации',
    )),
)
for policy in ('TASK_SEPARATION', 'ROUTING', 'AUDITS', 'PROCESS_LIFECYCLE'):
    content = (root / f'cux-v3/policies/{policy}.md').read_text(encoding='utf-8')
    section = policy_section(content, '## Полный жизненный цикл и приоритет продуктовой работы')
    paragraphs = section.split('\n\n')
    for heading, requirements in lifecycle_rules:
        matches = [p for p in paragraphs if p.startswith(f'**{heading}**')]
        assert len(matches) == 1, (policy, heading)
        for requirement in requirements:
            assert requirement in matches[0], (policy, heading, requirement)


main_selection = policy_section(routing, '### Выбор профиля по фактической модели main')
for fragment in ('Владелец свободно выбирает модель main', 'GPT-6.2 Sol', 'GPT-6.3 Astra'):
    assert fragment in main_selection, fragment

print(json.dumps({'status': 'PASS', 'scope': 'policy/profile/validator contract', 'profiles': len(profiles), 'cux_core_bytes': len(global_core.encode('utf-8'))}))
