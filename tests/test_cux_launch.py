import importlib.util
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
import tomllib
import unittest
import uuid
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cux-v3/tools'))
import cux_launch as launch
import cux_packet
import cux_artifacts_binding as zone_project_binding
import cux_artifacts_migration as zone_migration
import cux_zones_pretool_hook as zone_hook
from cux_packet import PacketError


class LaunchTests(unittest.TestCase):
    @staticmethod
    def _publisher_packet(root, *, missing=None):
        source = root / 'source.txt'
        evidence = root / 'evidence.txt'
        source.write_text('source bytes', encoding='utf-8')
        evidence.write_text('verified receipt', encoding='utf-8')
        source_path = 'source.txt' if missing != 'source' else 'missing-source.txt'
        evidence_path = 'evidence.txt' if missing != 'evidence' else 'missing-evidence.txt'
        source_hash = hashlib.sha256(source.read_bytes()).hexdigest() if missing != 'source' else '0' * 64
        evidence_hash = hashlib.sha256(evidence.read_bytes()).hexdigest() if missing != 'evidence' else '0' * 64
        packet = {
            'schema_version': 1,
            'role': 'publisher',
            'stage_id': 'release-stage-1',
            'goal': 'publish scoped release',
            'revision': 'test-revision',
            'source_root': str(root),
            'files': [{'path': source_path, 'sha256': source_hash}],
            'environment_digest': 'environment-digest',
            'conditions_digest': 'conditions-digest',
            'invariants': ['preserve authorized scope'],
            'criteria': ['all supplied evidence is current'],
            'non_goals': ['investigate outside the packet'],
            'evidence': [{'path': evidence_path, 'sha256': evidence_hash,
                          'status': 'pass', 'scope': 'release checks'}],
            'human_approval': {'role': 'publisher', 'message_ref': 'human-message',
                               'scope': 'scoped release'},
            'remote': 'origin',
            'branch': 'main',
            'operations': ['push'],
            'rollback': 'revert published commit',
            'audit_gate': 'accepted',
            'cleanup': 'confirmed',
            'read_budget': 25,
        }
        packet_path = root / 'packet.json'
        packet_path.write_text(json.dumps(packet), encoding='utf-8')
        return packet_path

    def test_ordinary_routes_through_runner(self):
        with patch.object(launch, 'run_request', return_value={'status': 'completed'}) as run:
            self.assertEqual(launch.launch({'argv': ['test']})['status'], 'completed')
            run.assert_called_once()

    def test_solo_role_blocks_subagent_launch_before_packet_or_runner(self):
        cases = (
            ({'role': 'publisher', 'packet': 'packet'}, 'caller_role'),
            ({'role': 'reviewer', 'packet': 'packet'}, 'caller_role'),
            ({'task': 'code', 'argv': ['test']}, 'caller_role'),
            ({'task': 'dev_qa', 'argv': ['test']}, 'main_role'),
        )
        for base, field in cases:
            request = {**base, field: 'coordinator'}
            with self.subTest(request=base, field=field), patch.object(launch, 'validate_packet') as validate, \
                    patch.object(launch, 'run_request') as run:
                with self.assertRaisesRegex(launch.RequestError, 'solo_role_subagents_forbidden'):
                    launch.launch(request)
                validate.assert_not_called()
                run.assert_not_called()

    def test_new_solo_specialists_block_launch_for_both_caller_fields(self):
        roles = ('designer', 'Дизайнер', 'lawyer', 'Юрист',
                 'marketer', 'Маркетолог', 'optimizer', 'Оптимизация')
        for field in ('caller_role', 'main_role'):
            for role in roles:
                request = {'role': 'reviewer', 'packet': 'packet', field: role}
                with self.subTest(field=field, role=role), \
                        patch.object(launch, 'validate_packet') as validate, \
                        patch.object(launch, 'run_request') as run:
                    with self.assertRaisesRegex(launch.RequestError, 'solo_role_subagents_forbidden'):
                        launch.launch(request)
                    validate.assert_not_called()
                    run.assert_not_called()

    def test_conflicting_role_aliases_cannot_authorize_subagent_launch(self):
        request = {'role': 'publisher', 'packet': 'packet',
                   'caller_role': 'executor', 'main_role': 'Координатор'}
        with patch.object(launch, 'validate_packet') as validate, patch.object(launch, 'run_request') as run:
            with self.assertRaisesRegex(launch.RequestError, 'solo_role_subagents_forbidden'):
                launch.launch(request)
            validate.assert_not_called()
            run.assert_not_called()

    def test_same_publisher_aliases_can_launch_subagent(self):
        packet = {'role': 'publisher', '_packet_sha256': 'same-packet'}
        request = {'role': 'publisher', 'packet': 'packet',
                   'caller_role': 'GitHub', 'main_role': 'publisher'}
        with patch.object(launch, 'validate_packet', return_value=packet), \
                patch.object(launch, 'bind_request'), \
                patch.object(launch, 'run_request', return_value={'status': 'completed'}):
            self.assertEqual(launch.launch(request)['status'], 'completed')

    def test_solo_role_can_run_standalone_action(self):
        with patch.object(launch, 'run_request', return_value={'status': 'completed'}) as run:
            self.assertEqual(launch.launch({'caller_role': 'coordinator', 'argv': ['test']})['status'], 'completed')
            run.assert_called_once()

    def test_missing_packet_blocks_before_process(self):
        with patch.object(launch, 'run_request') as run:
            with self.assertRaises(PacketError):
                launch.launch({'role': 'capability'})
            run.assert_not_called()

    def test_exhausted_ledger_blocks_before_process(self):
        packet = {'role': 'reviewer'}
        with patch.object(launch, 'validate_packet', return_value=packet), patch.object(launch, 'bind_request'), patch.object(launch, 'validate_runner_storage_paths'), patch.object(launch, 'reserve_read', side_effect=PacketError('missing_context_request')) as reserve, patch.object(launch, 'run_request') as run:
            with self.assertRaisesRegex(PacketError, 'missing_context_request'):
                launch.launch({'role': 'reviewer', 'packet': 'packet', 'ledger': 'ledger'})
            reserve.assert_called_once_with(packet, 'ledger')
            run.assert_not_called()

    def test_publisher_additional_read_reserves_persistent_ledger(self):
        packet = {'role': 'publisher', '_packet_sha256': 'same-packet'}
        with patch.object(launch, 'validate_packet', return_value=packet), patch.object(launch, 'bind_request'), patch.object(launch, 'validate_runner_storage_paths'), patch.object(launch, 'reserve_read', return_value=1) as reserve, patch.object(launch, 'run_request', return_value={'status': 'completed'}):
            request = {'role': 'publisher', 'packet': 'packet', 'ledger': 'same-stage-ledger', 'additional_read': True}
            self.assertEqual(launch.launch(request)['status'], 'completed')
        reserve.assert_called_once_with(packet, 'same-stage-ledger')

    def test_publisher_read_without_ledger_requests_main_context(self):
        with patch.object(launch, 'validate_packet', return_value={'role': 'publisher', '_packet_sha256': 'same-packet'}), patch.object(launch, 'bind_request'), patch.object(launch, 'reserve_read') as reserve, patch.object(launch, 'run_request') as run:
            with self.assertRaisesRegex(PacketError, 'missing_context_request: persistent publication stage ledger'):
                launch.launch({'role': 'publisher', 'packet': 'packet', 'additional_read': True})
            reserve.assert_not_called()
            run.assert_not_called()

    def test_publisher_malformed_json_requests_main_before_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            packet = Path(temporary) / 'packet.json'
            packet.write_text('{invalid json', encoding='utf-8')
            with patch.object(cux_packet, '_is_windows', return_value=False), patch.object(launch, 'run_request') as run:
                with self.assertRaisesRegex(PacketError, 'missing_context_request: publisher package is incomplete or stale'):
                    launch.launch({'role': 'publisher', 'packet': str(packet)})
                run.assert_not_called()

    def test_publisher_missing_source_or_evidence_requests_main_before_run(self):
        for missing in ('source', 'evidence'):
            with tempfile.TemporaryDirectory() as temporary:
                packet = self._publisher_packet(Path(temporary), missing=missing)
                with self.subTest(missing=missing), patch.object(cux_packet, '_is_windows', return_value=False), patch.object(launch, 'run_request') as run:
                    with self.assertRaisesRegex(PacketError, 'missing_context_request: publisher package is incomplete or stale'):
                        launch.launch({'role': 'publisher', 'packet': str(packet)})
                    run.assert_not_called()

    def test_role_mismatch_and_mutation_cache_block(self):
        with patch.object(launch, 'validate_packet', return_value={'role': 'publisher'}):
            with self.assertRaises(PacketError):
                launch.launch({'role': 'capability', 'packet': 'packet'})
            with self.assertRaises(PacketError):
                launch.launch({'role': 'publisher', 'packet': 'packet', 'reuse': True})

    def test_final_release_cli_flag_preserves_packet_bound_conditions(self):
        root = str(Path(__file__).resolve().parent)
        conditions = {'criteria': 'v1'}
        environment = {'runtime': 'v1'}
        argv = ['safe']
        request = dict(role='reviewer', packet='packet', ledger='ledger', cwd=root,
                       source_root=root, source_files=['test_cux_launch.py'], argv=argv,
                       env={}, environment=environment, conditions=conditions,
                       log_root=root)
        packet = dict(role='reviewer', _packet_sha256='packet-sha', source_root=root,
                      files=[{'path': 'test_cux_launch.py'}],
                      environment_digest=launch.canonical_digest(environment),
                      conditions_digest=launch.canonical_digest(conditions),
                      execution_environment_digest=launch.canonical_digest(dict(os.environ)),
                      allowed_command_sha256=[launch.canonical_digest(
                          {'argv': argv, 'cwd': str(Path(root).resolve()), 'env': {}})])
        with patch.object(launch.sys, 'stdin', io.StringIO(json.dumps(request))), patch.object(launch, 'validate_packet', return_value=packet), patch.object(launch, 'validate_runner_storage_paths'), patch.object(launch, 'reserve_read', return_value=1), patch.object(launch, 'run_request', return_value={'status': 'completed'}), redirect_stdout(io.StringIO()):
            self.assertEqual(launch.main(['--final-release']), 0)
        self.assertEqual(conditions, {'criteria': 'v1'})

    def test_binding_wrong_command_and_conditions(self):
        root = str(Path(__file__).resolve().parent)
        request = dict(cwd=root, source_root=root, source_files=['test.py'], argv=['safe'], environment={'runtime': 'v1'}, conditions={'criteria': 'v1'})
        packet = dict(source_root=root, files=[{'path': 'test.py'}], environment_digest=launch.canonical_digest(request['environment']), conditions_digest=launch.canonical_digest(request['conditions']), execution_environment_digest=launch.canonical_digest(dict(os.environ)), allowed_command_sha256=[launch.canonical_digest({'argv': ['safe'], 'cwd': str(Path(root).resolve()), 'env': {}})])
        launch.bind_request(request, packet)
        request['argv'] = ['different']
        with self.assertRaises(PacketError):
            launch.bind_request(request, packet)
        request['argv'] = ['safe']
        request['conditions'] = {'criteria': 'different'}
        with self.assertRaises(PacketError):
            launch.bind_request(request, packet)
        request['conditions'] = {'criteria': 'v1'}
        request['env'] = {'CUX_OVERRIDE': 'different'}
        with self.assertRaises(PacketError):
            launch.bind_request(request, packet)

    def test_mutated_packet_never_accepted(self):
        first = {'role': 'publisher', '_packet_sha256': 'original'}
        changed = {'role': 'publisher', '_packet_sha256': 'changed'}
        with patch.object(launch, 'validate_packet', side_effect=[first, changed]), patch.object(launch, 'bind_request'), patch.object(launch, 'run_request', return_value={'status': 'completed'}):
            result = launch.launch({'role': 'publisher', 'packet': 'packet'})
        self.assertEqual(result['status'], 'source_changed_unknown')

    def test_luna_profiles_and_compatibility_ids_are_pinned_to_max(self):
        profile_root = Path(__file__).resolve().parents[1] / 'agents'
        profiles = sorted(profile_root.glob('cux_v3_luna_*.toml'))
        self.assertIn('cux_v3_luna_max_code_worker.toml', {path.name for path in profiles})
        for path in profiles:
            with self.subTest(profile=path.name):
                result = launch.validate_agent_profile(path.stem, 'gpt-6-luna', 'max')
                self.assertEqual(result['effort'], 'max')

    def test_astra_persistent_profiles_require_persistent_effort(self):
        profile_root = Path(__file__).resolve().parents[1] / 'agents'
        for name in ('cux_v3_astra_persistent_coordinator', 'cux_v3_astra_persistent_capability_worker'):
            with self.subTest(profile=name):
                profile = tomllib.loads((profile_root / (name + '.toml')).read_text(encoding='utf-8'))
                self.assertEqual(profile['name'], name)
                self.assertEqual(profile['model'], 'gpt-6.3-astra')
                self.assertEqual(profile['model_reasoning_effort'], 'persistent')
                validated = launch.validate_agent_profile(name, 'gpt-6.3-astra', 'persistent')
                self.assertEqual(validated['effort'], 'persistent')
                with self.assertRaisesRegex(launch.RequestError, 'requested model/effort does not match declared profile'):
                    launch.validate_agent_profile(name, 'gpt-6.3-astra', 'high')

    def test_future_luna_profile_with_nonmax_effort_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            tools_root = root / 'cux-v3' / 'tools'
            agents_root = root / 'agents'
            tools_root.mkdir(parents=True)
            agents_root.mkdir()
            fake_launcher = tools_root / 'cux_launch.py'
            fake_launcher.write_text('', encoding='utf-8')
            (agents_root / 'cux_v3_luna_future_worker.toml').write_text(
                'name = "cux_v3_luna_future_worker"\n'
                'description = "test"\n'
                'model = "gpt-6-luna"\n'
                'model_reasoning_effort = "medium"\n'
                'developer_instructions = "test"\n',
                encoding='utf-8',
            )
            with patch.object(launch, '__file__', str(fake_launcher)):
                with self.assertRaisesRegex(launch.RequestError, 'GPT-6 Luna profiles must declare max reasoning effort'):
                    launch.validate_agent_profile('cux_v3_luna_future_worker', 'gpt-6-luna', 'medium')


    def test_terra_worker_profiles(self):
        for effort in ('medium', 'high', 'xhigh'):
            result = launch.validate_agent_profile(f'cux_v3_terra_{effort}_worker', 'gpt-6.1-terra', effort)
            self.assertEqual(result['effort'], effort)

    def test_terra_compatibility_descriptor_for_each_worker(self):
        import hashlib
        for effort in ('medium', 'high', 'xhigh'):
            name = f'cux_v3_terra_{effort}_worker'
            profile = tomllib.loads((Path(__file__).resolve().parents[1] / 'agents' / (name + '.toml')).read_text(encoding='utf-8'))
            result = launch.validate_agent_profile(name, 'gpt-6.1-terra', effort)
            descriptor = result['native_worker_compatibility']
            self.assertTrue(descriptor['allowed'])
            self.assertEqual(descriptor['only_on'], 'unknown_agent_type')
            self.assertEqual(descriptor['spawn_kwargs'], {'agent_type': 'worker', 'model': 'gpt-6.1-terra', 'reasoning_effort': effort, 'fork_turns': 'none'})
            self.assertEqual(descriptor['instructions_sha256'], hashlib.sha256(profile['developer_instructions'].encode('utf-8')).hexdigest())
            self.assertTrue(descriptor['require_full_validated_instructions_in_message'])
            self.assertTrue(descriptor['require_actual_runtime_verification_before_task'])
            self.assertNotIn(profile['developer_instructions'], str(result))

    def test_non_terra_has_no_compatibility_descriptor(self):
        for name, model, effort in (
            ('cux_v3_sol_high_worker', 'gpt-6.2-sol', 'high'),
            ('cux_v3_luna_max_code_worker', 'gpt-6-luna', 'max'),
            ('cux_v3_astra_high_capability_worker', 'gpt-6.3-astra', 'high'),
        ):
            with self.subTest(name=name):
                self.assertNotIn('native_worker_compatibility', launch.validate_agent_profile(name, model, effort))

    def test_terra_compatibility_requires_instructions_and_no_extra_overrides(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            tools_root = root / 'cux-v3' / 'tools'
            agents_root = root / 'agents'
            tools_root.mkdir(parents=True)
            agents_root.mkdir()
            fake_launcher = tools_root / 'cux_launch.py'
            fake_launcher.write_text('', encoding='utf-8')
            path = agents_root / 'cux_v3_terra_high_worker.toml'
            base = ('name = "cux_v3_terra_high_worker"\n'
                    'description = "test"\nmodel = "gpt-6.1-terra"\n'
                    'model_reasoning_effort = "high"\n')
            with patch.object(launch, '__file__', str(fake_launcher)):
                for instructions in ('', 'developer_instructions = "  "\n'):
                    path.write_text(base + instructions, encoding='utf-8')
                    with self.assertRaisesRegex(launch.RequestError, 'non-empty developer_instructions'):
                        launch.validate_agent_profile('cux_v3_terra_high_worker', 'gpt-6.1-terra', 'high')
                for extra in ('skills = ["example"]\n', 'capabilities = ["example"]\n', 'custom_override = true\n'):
                    path.write_text(base + 'developer_instructions = "bounded work"\n' + extra, encoding='utf-8')
                    descriptor = launch.validate_agent_profile('cux_v3_terra_high_worker', 'gpt-6.1-terra', 'high')['native_worker_compatibility']
                    self.assertFalse(descriptor['allowed'])
                    self.assertNotIn('spawn_kwargs', descriptor)

    def test_reject_legacy_and_terra_review_or_audit(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            tools_root = root / 'cux-v3' / 'tools'
            agents_root = root / 'agents'
            tools_root.mkdir(parents=True)
            agents_root.mkdir()
            fake_launcher = tools_root / 'cux_launch.py'
            fake_launcher.write_text('', encoding='utf-8')
            with patch.object(launch, '__file__', str(fake_launcher)):
                for name, model, effort, reason in (
                    ('cux_v3_terra_high_worker', 'gpt-5.6-terra', 'high', 'legacy or unknown model'),
                    ('cux_v3_terra_high_review', 'gpt-6.1-terra', 'high', 'Terra is permitted only'),
                    ('cux_v3_terra_xhigh_review', 'gpt-6.1-terra', 'xhigh', 'Terra is permitted only'),
                    ('cux_v3_terra_high_audit', 'gpt-6.1-terra', 'high', 'Terra is permitted only'),
                    ('cux_v3_unrelated_worker', 'gpt-6.1-terra', 'high', 'Terra is permitted only'),
                    ('cux_v3_terra_high_worker', 'gpt-6.1-terra', 'medium', 'Terra is permitted only'),
                ):
                    with self.subTest(name=name, model=model, effort=effort):
                        (agents_root / (name + '.toml')).write_text(
                            f'name = "{name}"\nmodel = "{model}"\nmodel_reasoning_effort = "{effort}"\nread_budget = 20\n', encoding='utf-8')
                        with self.assertRaisesRegex(launch.RequestError, reason):
                            launch.validate_agent_profile(name, model, effort)


class ZoneBindingLaunchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name).resolve()
        self.root = base / 'project'
        self.root.mkdir(parents=True)
        self.worktree = self.root
        subprocess.run(['git', 'init', '-q', str(self.root)], check=True, capture_output=True)
        self.codex_home = base / 'codex-home'
        (self.codex_home / 'sessions').mkdir(parents=True)
        task = self.root / '.cux' / 'tasks' / 'task-1'
        task.mkdir(parents=True)
        self.card_path = task / 'card.json'
        self.checkpoint = task / 'CHECKPOINT.md'
        self.card_path.write_text(json.dumps({
            'id': 'task-1', 'module': 'alpha', 'stream': 'B', 'status': 'WIP',
            'updated_at': '2026-01-01T00:00:00Z', 'approval_ref': '',
            'extra_allowed_paths': [],
        }), encoding='utf-8')
        self.checkpoint.write_text('task checkpoint', encoding='utf-8')
        (self.worktree / 'cux-zones.json').write_text(json.dumps({
            'mode': 'enforce', 'zones': {
                'alpha': {'clean_zone': ['alpha/**'], 'legacy_freeze': []},
            },
        }), encoding='utf-8')
        self.assignment = {
            'project_id': str(uuid.uuid4()), 'owner_id': 'owner-1', 'root': str(self.root),
            'worktree': str(self.worktree), 'card_path': str(self.card_path),
            'role': 'worker', 'checkpoint': str(self.checkpoint),
            'approval_confirmed': False, 'legacy_confirmed': False,
        }
        self.main_id = str(uuid.uuid4())
        self._write_session_meta(self.main_id)
        with self._runtime(self.main_id):
            self.ctx = zone_project_binding.bind({
                'thread': {'id': self.main_id, 'hostId': 'local', 'cwd': str(self.root)},
                'project': {'projectId': self.assignment['project_id'], 'hostId': 'local',
                            'path': str(self.root), 'rootPaths': [str(self.root)], 'catalog_complete': True},
                'membership': {'id': self.main_id, 'projectId': self.assignment['project_id'],
                               'hostId': 'local', 'cwd': str(self.root), 'history_complete': True},
                'native_ref': 'test', 'connection': 'not_connected', 'device_id': None,
                'device_ref': None, 'owners': [], 'registration_operator': None})
            zone_project_binding.assign_owner({'object': 'tasks/task-1', 'host_id': self.ctx.host_id,
                                                'exclusive': True, 'basis': 'test', 'evidence_ref': 'test'})

    def _write_session_meta(self, current_id, *, session_id=None, agent_role=None,
                            payload_id=None, thread_source=None):
        session_id = session_id or current_id
        payload = {'id': payload_id or current_id, 'session_id': session_id,
                   'cwd': str(self.root), 'runtime_workspace_roots': [str(self.root)]}
        if agent_role is None:
            payload.update(thread_source=thread_source or 'agent_created_thread', source={})
        else:
            payload.update(
                thread_source=thread_source or 'subagent', agent_role=agent_role,
                source={'subagent': {'thread_spawn': {
                    'parent_thread_id': session_id, 'depth': 1, 'agent_role': agent_role,
                }}},
            )
        path = self.codex_home / 'sessions' / ('rollout-test-' + current_id + '.jsonl')
        path.write_text(json.dumps({'type': 'session_meta', 'payload': payload}) + '\n', encoding='utf-8')
        return path

    def _runtime(self, current_id):
        return patch.dict(os.environ, {
            'CODEX_HOME': str(self.codex_home), 'CODEX_THREAD_ID': current_id,
        })

    def _issue(self, agent_id, assignment):
        with self._runtime(self.main_id):
            unit = zone_hook._unit(self.ctx, self.main_id, agent_id)
            zone_migration.attest_unit(self.ctx, unit, {'kind': 'new', 'evidence_ref': 'test',
                                                       'revision': 'test', 'members': {'.': None}})
            zone_hook.binding_action('issue', dict(assignment, session_id=self.main_id, agent_id=agent_id))

    def test_subagent_reads_main_issued_binding_and_refresh(self):
        root_id = self.main_id
        agent_id = '00000000-0000-0000-0000-000000000102'
        profile = 'cux_v3_luna_max_code_worker'
        self._write_session_meta(agent_id, session_id=root_id, agent_role=profile)
        request = {'zone_assignment': dict(self.assignment), 'profile': profile}
        self._issue(agent_id, self.assignment)
        with self._runtime(agent_id), contextlib.chdir(self.worktree), \
                patch.object(launch, 'run_request', return_value={'status': 'completed'}), \
                patch.object(launch, 'attach_rotation', side_effect=lambda result, request: result):
            self.assertEqual(launch.launch(request)['status'], 'completed')
            request['zone_assignment']['legacy_confirmed'] = True
            with self.assertRaises(launch.RequestError):
                launch.launch(request)
        with self._runtime(self.main_id):
            zone_hook.binding_action('refresh', dict(request['zone_assignment'], session_id=root_id, agent_id=agent_id))
        with self._runtime(agent_id), contextlib.chdir(self.worktree), \
                patch.object(launch, 'run_request', return_value={'status': 'completed'}), \
                patch.object(launch, 'attach_rotation', side_effect=lambda result, request: result):
            self.assertEqual(launch.launch(request)['status'], 'completed')
        self.assertFalse((self.codex_home / 'cux-zone-bindings').exists())

    def test_main_solo_identity_comes_from_current_session_meta(self):
        session_id = self.main_id
        assignment = dict(self.assignment, role='architect')
        request = {'zone_assignment': assignment, 'caller_role': 'architect'}
        self._issue(None, assignment)
        with self._runtime(session_id), contextlib.chdir(self.worktree), \
                patch.object(launch, 'run_request', return_value={'status': 'completed'}), \
                patch.object(launch, 'attach_rotation', side_effect=lambda result, request: result):
            self.assertEqual(launch.launch(request)['status'], 'completed')

    def test_worker_launch_does_not_issue_its_own_binding(self):
        agent_id = str(uuid.uuid4())
        profile = 'cux_v3_luna_max_code_worker'
        self._write_session_meta(agent_id, session_id=self.main_id, agent_role=profile)
        request = {'zone_assignment': dict(self.assignment), 'profile': profile}
        with self._runtime(agent_id), contextlib.chdir(self.worktree):
            with self.assertRaisesRegex(launch.RequestError, 'zone binding refresh failed'):
                launch.launch(request)
        self.assertFalse((self.codex_home / 'cux-zone-bindings').exists())

    def test_session_meta_identity_mismatch_blocks_before_runner(self):
        current_id = '00000000-0000-0000-0000-000000000104'
        self._write_session_meta(current_id, payload_id='00000000-0000-0000-0000-000000000105')
        with self._runtime(current_id), patch.object(Path, 'cwd', return_value=self.worktree), \
                patch.object(launch, 'run_request') as run:
            with self.assertRaisesRegex(launch.RequestError, 'runtime identity does not match'):
                launch.launch({'zone_assignment': self.assignment})
        run.assert_not_called()

    def test_role_and_environment_profile_substitution_block_assigned_launch(self):
        agent_id = '00000000-0000-0000-0000-000000000106'
        profile = 'cux_v3_luna_max_code_worker'
        self._write_session_meta(agent_id, session_id='00000000-0000-0000-0000-000000000107',
                                 agent_role=profile)
        with self._runtime(agent_id), patch.object(Path, 'cwd', return_value=self.worktree), \
                patch.object(launch, 'run_request') as run:
            with self.assertRaisesRegex(launch.RequestError, 'role does not match'):
                launch.launch({'zone_assignment': dict(self.assignment, role='designer')})
            with self.assertRaisesRegex(launch.RequestError, 'override runtime identity or profile'):
                launch.launch({'zone_assignment': self.assignment, 'env': {'CODEX_THREAD_ID': 'fake'}})
        run.assert_not_called()

    def test_missing_assignment_keeps_ordinary_launch_and_assignment_cannot_supply_identity(self):
        with patch.object(launch, '_session_meta_for_runtime') as identity, \
                patch.object(launch.subprocess, 'run') as cli, \
                patch.object(launch, 'run_request', return_value={'status': 'completed'}), \
                patch.object(launch, 'attach_rotation', side_effect=lambda result, request: result):
            self.assertEqual(launch.launch({'argv': ['ordinary']})['status'], 'completed')
        identity.assert_not_called()
        cli.assert_not_called()
        invalid = dict(self.assignment, session_id='caller-supplied', agent_id='caller-supplied')
        with patch.object(launch, 'run_request') as run:
            with self.assertRaisesRegex(launch.RequestError, 'only the approved card fields'):
                launch.launch({'zone_assignment': invalid})
        run.assert_not_called()

    def test_bad_assigned_identity_blocks_before_reviewer_budget_reservation(self):
        agent_id = '00000000-0000-0000-0000-000000000108'
        root_id = '00000000-0000-0000-0000-000000000109'
        profile = 'cux_v3_astra_high_release_review'
        self._write_session_meta(agent_id, session_id=root_id, agent_role=profile)
        assignment = dict(self.assignment, role='worker')
        with self._runtime(agent_id), patch.object(Path, 'cwd', return_value=self.worktree), \
                patch.object(launch, 'validate_packet', return_value={'role': 'reviewer'}), \
                patch.object(launch, 'bind_request'), patch.object(launch, 'validate_runner_storage_paths'), \
                patch.object(launch, 'reserve_read') as reserve, patch.object(launch, 'run_request') as run:
            with self.assertRaisesRegex(launch.RequestError, 'role does not match'):
                launch.launch({'role': 'reviewer', 'packet': 'packet', 'ledger': 'ledger',
                               'zone_assignment': assignment})
        reserve.assert_not_called()
        run.assert_not_called()


class LaunchTelemetryTests(unittest.TestCase):
    @staticmethod
    def _telemetry_environment(root):
        project = root / 'project'
        project.mkdir()
        home = root / 'codex'
        sessions = home / 'sessions'
        sessions.mkdir(parents=True)
        sid = '12345678-1234-1234-1234-123456789abc'
        pid = '12345678-1234-1234-1234-123456789abd'
        (sessions / ('rollout-' + sid + '.jsonl')).write_text(json.dumps({
            'type': 'session_meta', 'payload': {'id': sid, 'session_id': sid, 'cwd': str(project),
                                               'runtime_workspace_roots': [str(project)]}}) + '\n', encoding='utf-8')
        env = dict(os.environ, LOCALAPPDATA=str(root), XDG_DATA_HOME=str(root), HOME=str(root),
                   CODEX_HOME=str(home), CODEX_THREAD_ID=sid)
        with patch.dict(os.environ, env, clear=True):
            ctx = zone_project_binding.bind({
                'thread': {'id': sid, 'hostId': 'local', 'cwd': str(project)},
                'project': {'projectId': pid, 'hostId': 'local', 'path': str(project),
                            'rootPaths': [str(project)], 'catalog_complete': True},
                'membership': {'id': sid, 'projectId': pid, 'hostId': 'local',
                               'cwd': str(project), 'history_complete': True},
                'native_ref': 'test:project', 'connection': 'not_connected', 'device_id': None,
                'device_ref': None, 'owners': [], 'registration_operator': None})
        return env, project / '.cux' / 'telemetry' / ctx.host_id / 'events.jsonl'

    def test_python_launch_records_specific_refusal_once(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            env, events_path = self._telemetry_environment(root)
            with patch.dict(os.environ, env, clear=True):
                with self.assertRaisesRegex(launch.RequestError, 'solo_role_subagents_forbidden'):
                    launch.launch({'task': 'code', 'caller_role': 'coordinator'})
            rows = events_path.read_text(encoding='utf-8').splitlines()
            self.assertEqual(len(rows), 1)
            event = json.loads(rows[0])
            self.assertEqual((event['tool'], event['status']), ('cux_launch', 'blocked'))
            self.assertEqual(event['errors'], ['LAUNCH_BLOCKED', 'SOLO_SUBAGENT_FORBIDDEN'])
            self.assertNotIn('coordinator', json.dumps(event))

    def test_remote_gate_codes_survive_truncated_runner_json(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            env, events_path = self._telemetry_environment(root)
            remote = {'status': 'failed',
                      'stdout': '{"errors":[{"code":"SECURITY_GATE_REQUIRED","path":"raw-path"}',
                      'stderr': ''}
            with patch.dict(os.environ, env, clear=True), \
                    patch.object(launch, 'run_request', return_value=remote), \
                    patch.object(launch, 'attach_rotation', side_effect=lambda result, request: result):
                result = launch.launch({'argv': ['remote-command']})
            self.assertEqual(result['status'], 'failed')
            rows = events_path.read_text(encoding='utf-8').splitlines()
            self.assertEqual(len(rows), 1)
            event = json.loads(rows[0])
            self.assertEqual(event['errors'], ['LAUNCH_BLOCKED', 'SECURITY_GATE_REQUIRED'])
            self.assertNotIn('raw-path', json.dumps(event))

    def test_argparse_failure_keeps_exit_code_and_records_launch_block(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            env, events_path = self._telemetry_environment(root)
            with patch.dict(os.environ, env, clear=True), \
                    redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
                launch.main(['--unknown-option'])
            self.assertEqual(raised.exception.code, 2)
            rows = events_path.read_text(encoding='utf-8').splitlines()
            self.assertEqual(len(rows), 1)
            event = json.loads(rows[0])
            self.assertEqual((event['status'], event['errors']), ('blocked', ['LAUNCH_BLOCKED']))


class RouteTests(unittest.TestCase):
    def route(self, model='gpt-6.3-astra', **fields):
        return launch.select_route(dict(main_model=model, main_effort='xhigh', **fields))

    def test_code_escalation_in_both_modes(self):
        for model, mode, repair in (
                ('gpt-6.2-sol', 'A', 'cux_v3_sol_high_worker'),
                ('gpt-6.3-astra', 'B', 'cux_v3_astra_high_capability_worker')):
            with self.subTest(model=model):
                initial = self.route(model, task='code')
                self.assertEqual((initial['mode'], initial['profile'], initial['model_step_cap']),
                                 (mode, 'cux_v3_luna_max_code_worker', 60))
                for failures in (0, 1):
                    result = self.route(model, task='code', luna_failed=True, terra_failures=failures)
                    self.assertEqual(result['profile'], 'cux_v3_terra_high_worker')
                result = self.route(model, task='code', luna_failed=True, terra_failures=2)
                self.assertEqual(result['profile'], repair)
        self.assertEqual(self.route(task='code', luna_failed=True, terra_failures=2, fallback=True)['profile'],
                         'cux_v3_sol_high_worker')
        self.assertEqual(self.route(task='code', direct_entry='heavy_migration', terra_effort='xhigh',
                                    terra_failures=1)['profile'], 'cux_v3_terra_xhigh_worker')
        with self.assertRaises(launch.RequestError):
            self.route(task='code', terra_failures=2)

    def test_audit_and_publication_routes(self):
        for model, ordinary, budget, publisher in (
                ('gpt-6.2-sol', 'cux_v3_sol_high_coordinator', 12, 'cux_v3_sol_max_release_worker'),
                ('gpt-6.3-astra', 'cux_v3_astra_high_release_review', 30, 'cux_v3_astra_max_release_worker')):
            with self.subTest(model=model):
                result = self.route(model, task='review', audit_kind='ordinary')
                self.assertEqual((result['profile'], result['read_budget']), (ordinary, budget))
                for kind in ('architectural', 'security'):
                    result = self.route(model, task='review', audit_kind=kind)
                    self.assertEqual((result['profile'], result['read_budget']),
                                     ('cux_v3_astra_high_release_review', 30))
                    with self.assertRaises(launch.RequestError):
                        self.route(model, task='review', audit_kind=kind, complexity='xhigh')
                    result = self.route(model, task='review', audit_kind=kind, complexity='xhigh',
                                        architecture_xhigh_approved=True)
                    self.assertEqual(result['profile'], 'cux_v3_astra_xhigh_release_review')
                self.assertEqual(self.route(model, task='publisher')['profile'], publisher)
        self.assertEqual(self.route(task='publisher', fallback=True)['profile'], 'cux_v3_sol_max_release_worker')
        with self.assertRaises(launch.RequestError):
            self.route('gpt-6.2-sol', task='publisher', fallback=True)

    def test_approval_and_runtime_requirements(self):
        with self.assertRaises(launch.RequestError):
            launch.select_route(dict(main_model='unknown', main_effort='xhigh', task='publisher'))
        with self.assertRaises(launch.RequestError):
            self.route(task='review', audit_kind='security', complexity='max')
        with self.assertRaises(launch.RequestError):
            self.route(task='capability', capability_effort='high')
        self.assertEqual(self.route(task='dev_qa', terra_effort='medium')['profile'], 'cux_v3_terra_medium_worker')
        self.assertEqual(self.route(task='coordinator')['profile'], 'cux_v3_astra_xhigh_coordinator')
        with self.assertRaises(launch.RequestError):
            launch.select_route(dict(main_model='gpt-6.3-astra', main_effort='persistent', task='coordinator'))

    def test_selected_profile_matches_registry(self):
        original_read = Path.read_bytes
        for field, replacement in ((b'model = "gpt-6.3-astra"', b'model = "gpt-6.2-sol"'),
                                   (b'model_reasoning_effort = "xhigh"', b'model_reasoning_effort = "high"')):
            def changed_read(path):
                content = original_read(path)
                if path.name == 'cux_v3_astra_xhigh_coordinator.toml':
                    self.assertIn(field, content)
                    return content.replace(field, replacement)
                return content
            with self.subTest(field=field), patch.object(Path, 'read_bytes', changed_read):
                with self.assertRaises(launch.RequestError):
                    self.route(task='coordinator')

    def test_coordinator_architect_and_max_capability(self):
        for model, prefix in (('gpt-6.2-sol', 'sol'), ('gpt-6.3-astra', 'astra')):
            for task in ('coordinator', 'architect'):
                with self.subTest(model=model, task=task):
                    self.assertEqual(self.route(model, task=task)['profile'], f'cux_v3_{prefix}_xhigh_coordinator')
                    request = dict(main_model=model, main_effort='max', task=task)
                    if prefix == 'astra':
                        for fields in ({}, {'critical_approved': True}, {'base_class': 'critical'}):
                            with self.assertRaises(launch.RequestError):
                                launch.select_route({**request, **fields})
                        request.update(base_class='critical', critical_approved=True)
                    self.assertEqual(launch.select_route(request)['profile'], f'cux_v3_{prefix}_max_coordinator')
        for model in ('gpt-6.2-sol', 'gpt-6.3-astra'):
            with self.subTest(model=model):
                with self.assertRaises(launch.RequestError):
                    self.route(model, task='capability', capability_effort='max', advantage_approved=True)
                self.assertEqual(self.route(model, task='capability', capability_effort='max',
                                            advantage_approved=True, base_class='critical')['profile'],
                                 'cux_v3_astra_max_capability_worker')

    def test_solo_roles_cannot_select_any_subagent_scope(self):
        solo_roles = ('coordinator', 'architect', 'consultant', 'security_officer',
                      'Координатор', 'Архитектор', 'Консультант', 'Безопасность',
                      'designer', 'Дизайнер', 'lawyer', 'Юрист',
                      'marketer', 'Маркетолог', 'optimizer', 'Оптимизация')
        tasks = ('code', 'review', 'dev_qa', 'safe_analysis', 'capability', 'publisher')
        for field in ('caller_role', 'main_role'):
            for role in solo_roles:
                for task in tasks:
                    with self.subTest(field=field, role=role, task=task):
                        request = dict(main_model='gpt-6.3-astra', main_effort='xhigh', task=task,
                                       **{field: role})
                        with self.assertRaisesRegex(launch.RequestError, 'solo_role_subagents_forbidden'):
                            launch.select_route(request)

    def test_role_aliases_conflicts_and_missing_role_compatibility(self):
        self.assertEqual(self.route(task='code')['profile'], 'cux_v3_luna_max_code_worker')
        self.assertEqual(self.route(task='publisher', caller_role='GitHub')['profile'],
                         'cux_v3_astra_max_release_worker')
        self.assertEqual(self.route(task='code', caller_role='executor', main_role='executor')['profile'],
                         'cux_v3_luna_max_code_worker')
        with self.assertRaisesRegex(launch.RequestError, 'conflicting caller_role and main_role'):
            self.route(task='code', caller_role='executor', main_role='publisher')
        with self.assertRaisesRegex(launch.RequestError, 'solo_role_subagents_forbidden'):
            self.route(task='code', caller_role='executor', main_role='coordinator')
        with self.assertRaisesRegex(launch.RequestError, 'must be executor or publisher'):
            self.route(task='code', caller_role='unknown')
        self.assertEqual(self.route(task='coordinator', main_role='coordinator')['profile'],
                         'cux_v3_astra_xhigh_coordinator')


if __name__ == '__main__':
    unittest.main()
