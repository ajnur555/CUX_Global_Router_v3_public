import importlib.util
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cux-v3/tools'))
import cux_launch as launch
import cux_packet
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

    def test_missing_packet_blocks_before_process(self):
        with patch.object(launch, 'run_request') as run:
            with self.assertRaises(PacketError):
                launch.launch({'role': 'capability'})
            run.assert_not_called()

    def test_exhausted_ledger_blocks_before_process(self):
        with patch.object(launch, 'validate_packet', return_value={'role': 'reviewer'}), patch.object(launch, 'bind_request'), patch.object(launch, 'reserve_read', side_effect=PacketError('missing_context_request')), patch.object(launch, 'run_request') as run:
            with self.assertRaises(PacketError):
                launch.launch({'role': 'reviewer', 'packet': 'packet', 'ledger': 'ledger'})
            run.assert_not_called()

    def test_publisher_additional_read_reserves_persistent_ledger(self):
        packet = {'role': 'publisher', '_packet_sha256': 'same-packet'}
        with patch.object(launch, 'validate_packet', return_value=packet), patch.object(launch, 'bind_request'), patch.object(launch, '_preflight_transient_paths'), patch.object(launch, 'reserve_read', return_value=1) as reserve, patch.object(launch, 'run_request', return_value={'status': 'completed'}):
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
            with patch.object(launch, '_is_windows', return_value=False), patch.object(cux_packet, '_is_windows', return_value=False), patch.object(launch, 'run_request') as run:
                with self.assertRaisesRegex(PacketError, 'missing_context_request: publisher package is incomplete or stale'):
                    launch.launch({'role': 'publisher', 'packet': str(packet)})
                run.assert_not_called()

    def test_publisher_missing_source_or_evidence_requests_main_before_run(self):
        for missing in ('source', 'evidence'):
            with tempfile.TemporaryDirectory() as temporary:
                packet = self._publisher_packet(Path(temporary), missing=missing)
                with self.subTest(missing=missing), patch.object(launch, '_is_windows', return_value=False), patch.object(cux_packet, '_is_windows', return_value=False), patch.object(launch, 'run_request') as run:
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
        with patch.object(launch.sys, 'stdin', io.StringIO(json.dumps(request))), patch.object(launch, '_is_windows', return_value=False), patch.object(launch, 'validate_packet', return_value=packet), patch.object(launch, 'reserve_read', return_value=1), patch.object(launch, 'run_request', return_value={'status': 'completed'}), redirect_stdout(io.StringIO()):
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


if __name__ == '__main__':
    unittest.main()
