"""Rotation sensor and named-agent validation tests; execute on DEV."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import contextmanager
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cux-v3' / 'tools'))
import cux_artifacts_binding as binding
import cux_artifacts_migration as migration
import cux_rotation
from cux_rotation_store import RotationStore
import cux_launch


class RotationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.project_root = self.root / 'project'
        self.project_root.mkdir()
        self.project_id = str(uuid.uuid4())
        self.host_id = 'local'
        self.home = self.root / 'codex'
        self.sessions = self.home / 'sessions' / '2026' / '10'
        self.sessions.mkdir(parents=True)
        env = patch.dict(os.environ, {
            'CODEX_HOME': str(self.home),
            'XDG_DATA_HOME': str(self.root / 'xdg'),
        })
        env.start()
        self.addCleanup(env.stop)
        self.configure_session('01234567-89ab-cdef-0123-456789abcdef')

    def configure_session(self, sid=None):
        self.sid = sid or str(uuid.uuid4())
        os.environ['CODEX_THREAD_ID'] = self.sid
        self.session_file = self.sessions / f'rollout-{self.sid}.jsonl'
        self.session_file.write_text(json.dumps(self.session_header()) + '\n', encoding='utf-8')
        self.ctx = None
        self.unit = None
        self.names = (self.sid + '.json', self.sid + '.sticky.json')
        self.state_path = None

    def session_header(self, **payload):
        return {'type': 'session_meta', 'payload': {
            'id': self.sid,
            'session_id': self.sid,
            'cwd': str(self.project_root),
            'runtime_workspace_roots': [str(self.project_root)],
            **payload,
        }}

    def bind_project(self, legacy_pair=None):
        if self.ctx is not None:
            return self.ctx
        request = {
            'thread': {'id': self.sid, 'hostId': self.host_id, 'cwd': str(self.project_root)},
            'project': {'projectId': self.project_id, 'hostId': self.host_id,
                        'path': str(self.project_root), 'rootPaths': [str(self.project_root)],
                        'catalog_complete': True},
            'membership': {'id': self.sid, 'projectId': self.project_id,
                           'hostId': self.host_id, 'cwd': str(self.project_root),
                           'history_complete': True},
            'native_ref': 'test-project-readback', 'connection': 'not_connected',
            'device_id': None, 'device_ref': None, 'owners': [],
            'registration_operator': None,
        }
        self.ctx = binding.bind(request)
        self.unit = f'rotation/{self.ctx.host_id}/{self.sid}'
        self.state_path = Path(self.unit) / (self.sid + '.json')
        if legacy_pair is None:
            evidence = {'kind': 'new', 'evidence_ref': 'test:new-rotation-pair',
                        'revision': 'new', 'members': dict.fromkeys(self.names)}
        else:
            old = self.root / 'xdg' / 'cux' / 'rotation'
            old.mkdir(parents=True, exist_ok=True, mode=0o700)
            for directory in (old, old.parent, old.parent.parent):
                directory.chmod(0o700)
            regular, sticky = legacy_pair
            members = {}
            contents = []
            for name, state in zip(self.names, (regular, sticky)):
                if state is None:
                    members[name] = None
                    continue
                raw = state if isinstance(state, bytes) else json.dumps(
                    state, separators=(',', ':'), sort_keys=True).encode('utf-8')
                source = old / name
                source.write_bytes(raw)
                source.chmod(0o600)
                members[name] = {'paths': [str(source)],
                                 'sha256': hashlib.sha256(raw).hexdigest()}
                contents.append(name.encode() + b'\0' + raw)
            revision = hashlib.sha256(b'\0'.join(contents)).hexdigest()
            evidence = {'kind': 'legacy', 'evidence_ref': 'test:confirmed-A-rotation-pair',
                        'revision': revision, 'members': members}
        migration.attest_unit(self.ctx, self.unit, evidence)
        return self.ctx

    def ensure_project_binding(self):
        if self.ctx is None:
            self.bind_project()

    def state_pair(self):
        self.ensure_project_binding()
        return migration.read_unit(self.ctx, self.unit, allow_new=True)

    @staticmethod
    def encode_state(state):
        if state is None or isinstance(state, bytes):
            return state
        return json.dumps(state, separators=(',', ':'), sort_keys=True).encode('utf-8')

    def write_pair(self, regular, sticky):
        self.ensure_project_binding()
        previous = migration.read_unit(self.ctx, self.unit, allow_new=True)
        files = dict.fromkeys(self.names) if previous is None else dict(previous)
        files[self.names[0]] = self.encode_state(regular)
        files[self.names[1]] = self.encode_state(sticky)
        migration.write_unit(self.ctx, self.unit, files, expected=previous)

    def write_state(self, state, *, sticky=False):
        previous = self.state_pair()
        regular, sticky_state = self.state_from_pair(previous, self.names)
        if sticky:
            sticky_state = state
        else:
            regular = state
        self.write_pair(regular, sticky_state)

    @staticmethod
    def state_from_pair(files, names):
        values = []
        for name in names:
            raw = files.get(name) if files else None
            values.append(json.loads(raw.decode('utf-8')) if isinstance(raw, bytes) else None)
        return tuple(values)

    def read_state(self, *, sticky=False):
        pair = self.state_pair()
        states = self.state_from_pair(pair, self.names)
        return states[1 if sticky else 0]

    def load_state(self):
        self.ensure_project_binding()
        store = RotationStore(self.sid, str(self.session_file), self.sid)
        token = cux_rotation._store.set(store)
        try:
            return cux_rotation._load_state(self.state_path, self.sid)
        finally:
            cux_rotation._store.reset(token)

    def bound_store(self):
        self.ensure_project_binding()
        return RotationStore(self.sid, str(self.session_file), self.sid)

    @contextmanager
    def rotation_store_context(self):
        token = cux_rotation._store.set(self.bound_store())
        try:
            yield
        finally:
            cux_rotation._store.reset(token)

    def session_request(self, **metrics):
        return {'session': {'id': self.sid, 'file': str(self.session_file),
                            'codex_home': str(self.home), **metrics}}

    def inspect(self, request):
        self.ensure_project_binding()
        return cux_rotation.inspect_rotation(
            request, environ={'CODEX_THREAD_ID': self.sid, 'CODEX_HOME': str(self.home)})

    def inspect_unbound(self, request):
        return cux_rotation.inspect_rotation(
            request, environ={'CODEX_THREAD_ID': self.sid, 'CODEX_HOME': str(self.home)})

    def write_records(self, records):
        records = list(records)
        if records and isinstance(records[0], dict) and records[0].get('type') == 'session_meta':
            payload = records[0].get('payload')
            if isinstance(payload, dict) and self.sid in (payload.get('id'), payload.get('session_id')):
                records[0] = dict(records[0], payload={
                    **payload,
                    'session_id': payload.get('session_id', self.sid),
                    'cwd': payload.get('cwd', str(self.project_root)),
                    'runtime_workspace_roots': payload.get(
                        'runtime_workspace_roots', [str(self.project_root)]),
                })
        self.session_file.write_text(''.join(json.dumps(record) + '\n' for record in records), encoding='utf-8')

    def test_explicit_thresholds_are_independent_and_inclusive(self):
        result = cux_rotation.inspect_rotation({'session': {'input_tokens': 650000}}, environ={})
        self.assertTrue(result['rotation_required'])
        self.assertEqual(result['rotation']['reasons'], ['latest_step_input_tokens>=650000'])
        self.assertIsNone(result['rotation']['metrics']['modelsteps'])
        below = cux_rotation.inspect_rotation({'session': {'input_tokens': 649999}}, environ={})
        self.assertFalse(below['rotation_required'])
        self.assertEqual(below['rotation']['reasons'], [])
        steps = cux_rotation.inspect_rotation({'session': {'modelsteps': 585}}, environ={})
        self.assertEqual(steps['rotation']['reasons'], ['modelsteps>=585'])

    def test_verified_file_metadata_counts_distinct_progress_and_latest_input(self):
        self.write_records([
            {'type': 'session_meta', 'payload': {'id': self.sid}},
            {'type': 'event_msg', 'payload': {'type': 'token_count', 'info': {
                'last_token_usage': {'input_tokens': 21}, 'total_token_usage': {
                    'input_tokens': 21, 'cached_input_tokens': 0, 'output_tokens': 5,
                    'reasoning_output_tokens': 2, 'total_tokens': 26}}}},
            {'type': 'event_msg', 'payload': {'type': 'token_count', 'info': {
                'last_token_usage': {'input_tokens': 21}, 'total_token_usage': {
                    'input_tokens': 21, 'cached_input_tokens': 0, 'output_tokens': 5,
                    'reasoning_output_tokens': 2, 'total_tokens': 26}}}},
            {'type': 'event_msg', 'payload': {'type': 'token_count', 'info': {
                'last_token_usage': {'input_tokens': 37}, 'total_token_usage': {
                    'input_tokens': 37, 'cached_input_tokens': 0, 'output_tokens': 8,
                    'reasoning_output_tokens': 3, 'total_tokens': 45}}}},
        ])
        request = self.session_request()
        result = self.inspect(request)
        metrics = result['rotation']['metrics']
        self.assertEqual(metrics['latest_step_input_tokens'], 37)
        self.assertEqual(metrics['modelsteps'], 2)
        self.assertEqual(result['rotation']['coverage']['usage_scan'], 'complete')
        del request['session']['file']
        path_type = type(Path())
        class NoSensorFilenameWalk(path_type):
            def rglob(self, *args, **kwargs):
                raise AssertionError('repeat filename walk')
        with patch.object(cux_rotation, 'Path', NoSensorFilenameWalk):
            cached = self.inspect(request)
        self.assertEqual(cached['rotation']['metrics']['modelsteps'], 2)

    def test_rotation_flag_is_sticky_for_verified_session_id(self):
        self.write_records([{'type': 'session_meta', 'payload': {'id': self.sid}}])
        first = self.inspect(self.session_request(input_tokens=650000))
        self.assertTrue(first['rotation_required'])
        self.write_state(b'{broken')
        later = self.inspect(self.session_request(input_tokens=12))
        self.assertTrue(later['rotation_required'])
        self.assertIn('latest_step_input_tokens>=650000', later['rotation']['reasons'])

    def test_requested_old_session_cannot_read_or_cache_against_actual_thread(self):
        request = self.session_request(input_tokens=650000)
        different = 'fedcba98-7654-3210-fedc-ba9876543210'
        with patch.object(cux_rotation, '_state_dir', side_effect=AssertionError('state access')), \
                patch.object(cux_rotation, '_state_path', side_effect=AssertionError('state path')), \
                patch.object(cux_rotation, '_load_state', side_effect=AssertionError('state read')), \
                patch.object(cux_rotation, '_resolve_session', side_effect=AssertionError('session read')):
            result = cux_rotation.inspect_rotation(
                request, environ={'CODEX_THREAD_ID': different, 'CODEX_HOME': str(self.home)})
        self.assertEqual(result['rotation']['coverage']['session_identity'], 'requested_id_mismatch')
        self.assertIsNone(result['rotation']['metrics']['session_file_bytes'])
        self.assertTrue(result['rotation_required'])

    def test_large_session_threshold_uses_stat_without_usage_scan(self):
        self.write_records([{'type': 'session_meta', 'payload': {'id': self.sid}}])
        with self.session_file.open('ab') as stream:
            stream.truncate(cux_rotation.FILE_LIMIT)
        with patch.object(cux_rotation, '_scan_usage', side_effect=AssertionError('body scan')):
            result = self.inspect(self.session_request())
        self.assertTrue(result['rotation_required'])
        self.assertEqual(result['rotation']['coverage']['usage_scan'], 'skipped_file_threshold')

    def test_long_header_identity_and_subagent_checks(self):
        padding = 'ж' * cux_rotation.LINE_LIMIT
        for source in ('cli', {'subagent': {'id': 'other'}},
                       json.dumps({'subagent': {'id': 'other'}})):
            with self.subTest(source=source):
                self.write_records([{'type': 'session_meta', 'payload': {
                    'id': self.sid, 'source': source, 'padding': padding}}])
                result = self.inspect_unbound(self.session_request())
                coverage = result['rotation']['coverage']
                expected = 'verified' if source == 'cli' else 'session_file_identity_mismatch'
                self.assertEqual(coverage['session_identity'], expected)
                self.assertTrue(result['rotation_pending'])
        self.write_records([{'type': 'session_meta', 'payload': {
            'id': 'fedcba98-7654-3210-fedc-ba9876543210', 'padding': padding}}])
        self.assertEqual(self.inspect_unbound(self.session_request())['rotation']['coverage']['session_identity'],
                         'session_file_identity_mismatch')
        self.write_records([{'type': 'session_meta', 'payload': {
            'id': self.sid, 'thread_source': 'subagent', 'padding': padding}}])
        self.assertEqual(self.inspect_unbound(self.session_request())['rotation']['coverage']['session_identity'],
                         'session_file_identity_mismatch')

    def test_long_header_at_file_limit_does_not_scan_body(self):
        self.write_records([{'type': 'session_meta', 'payload': {
            'id': self.sid, 'padding': 'x' * (cux_rotation.LINE_LIMIT + 1)}}])
        with self.session_file.open('ab') as stream:
            stream.truncate(cux_rotation.FILE_LIMIT)
        with patch.object(cux_rotation, '_scan_usage', side_effect=AssertionError('body scan')):
            result = self.inspect(self.session_request())
        self.assertTrue(result['rotation_required'])
        self.assertEqual(result['rotation']['coverage']['session_identity'], 'verified')
        self.assertEqual(result['rotation']['coverage']['usage_scan'], 'skipped_file_threshold')

    def test_invalid_long_line_keeps_coverage_incomplete(self):
        header = json.dumps(self.session_header()) + '\n'
        record = {'type': 'event_msg', 'payload': {'type': 'token_count', 'info': {
            'last_token_usage': {'input_tokens': 4}, 'total_token_usage': {
                'input_tokens': 4, 'cached_input_tokens': 0, 'output_tokens': 1,
                'reasoning_output_tokens': 0, 'total_tokens': 5}}}}
        self.session_file.write_text(header + ('x' * 700000) + '\n' + json.dumps(record) + '\n', encoding='utf-8')
        result = self.inspect(self.session_request())
        self.assertEqual(result['rotation']['coverage']['usage_scan'], 'lower_bound')
        self.assertEqual(result['rotation']['metrics']['modelsteps'], 1)
        result = self.inspect(self.session_request())
        self.assertEqual(result['rotation']['metrics']['latest_step_input_tokens'], 4)
        self.assertEqual(result['rotation']['coverage']['usage_scan'], 'lower_bound')

    @staticmethod
    def usage_record(n, padding='', input_tokens=None):
        return {'type': 'event_msg', 'payload': {
            'padding': padding, 'type': 'token_count', 'info': {
                'last_token_usage': {'input_tokens': n + 100 if input_tokens is None else input_tokens},
                'total_token_usage': {
                    'input_tokens': n * 10, 'cached_input_tokens': 0,
                    'output_tokens': n, 'reasoning_output_tokens': 0,
                    'total_tokens': n * 11}}}}

    def test_long_records_legacy_recovery_and_consecutive_duplicates(self):
        header = self.session_header()
        records = [header]
        for n in range(1, 344):
            padding = ('Ж\\\"' * 100000) if n in (278, 290, 310, 330, 342) else ''
            records.extend([self.usage_record(n, padding), self.usage_record(n)])
        records[-1]['payload']['info']['last_token_usage']['input_tokens'] = 123446
        self.write_records(records)
        # Older versions could checkpoint inside a discarded record.
        legacy = {'session_id': self.sid, 'device': self.session_file.stat().st_dev,
                  'inode': self.session_file.stat().st_ino, 'offset': 300000,
                  'steps': 277, 'skipped_overlong': True, 'discard_partial_line': True,
                  'last_usage_signature': [2770, 0, 277, 0, 3047]}
        self.bind_project(legacy_pair=(legacy, None))
        expected = 0
        previous = None
        for record in records:
            if record.get('payload', {}).get('type') == 'token_count':
                total = record['payload']['info']['total_token_usage']
                signature = tuple(total[k] for k in cux_rotation._USAGE_FIELDS)
                expected += signature != previous
                previous = signature
        result = self.inspect(self.session_request())['rotation']
        self.assertEqual(expected, 343)
        self.assertEqual(result['metrics']['modelsteps'], expected)
        self.assertEqual(result['metrics']['latest_step_input_tokens'], 123446)
        self.assertEqual(result['coverage']['usage_scan'], 'complete')
        self.assertEqual(self.inspect(self.session_request())['rotation']['metrics']['modelsteps'], expected)

    def test_partial_long_record_resumes_without_losing_or_doubling(self):
        self.write_records([{'type': 'session_meta', 'payload': {'id': self.sid}},
                            self.usage_record(1)])
        line = json.dumps(self.usage_record(2, 'x' * (cux_rotation.SCAN_BUDGET + 13)),
                          ensure_ascii=False).encode('utf-8') + b'\n'
        with self.session_file.open('ab') as stream:
            stream.write(line[:-12])
        first = self.inspect(self.session_request())['rotation']
        self.assertEqual(first['coverage']['usage_scan'], 'lower_bound')
        self.assertEqual(first['metrics']['modelsteps'], 1)
        with self.session_file.open('ab') as stream:
            stream.write(line[-12:])
        second = self.inspect(self.session_request())['rotation']
        self.assertEqual(second['coverage']['usage_scan'], 'complete')
        self.assertEqual(second['metrics']['modelsteps'], 2)
        self.assertEqual(self.inspect(self.session_request())['rotation']['metrics']['modelsteps'], 2)

    def test_legacy_partial_checkpoint_recovers_after_newline(self):
        self.write_records([{'type': 'session_meta', 'payload': {'id': self.sid}},
                            self.usage_record(1)])
        self.inspect(self.session_request())
        line = (json.dumps(self.usage_record(2, 'x' * (cux_rotation.LINE_LIMIT + 10))) + '\n').encode()
        with self.session_file.open('ab') as stream:
            stream.write(line[:-12])
        saved = self.read_state()
        saved.update(offset=self.session_file.stat().st_size, discard_partial_line=True,
                     skipped_overlong=True, checkpoint_hash=hashlib.sha256(line[-76:-12]).hexdigest())
        self.write_state(saved)
        first = self.inspect(self.session_request())['rotation']
        self.assertEqual(first['metrics']['modelsteps'], 1)
        self.assertEqual(first['coverage']['usage_scan'], 'lower_bound')
        with self.session_file.open('ab') as stream:
            stream.write(line[-12:])
        after = self.inspect(self.session_request())['rotation']
        self.assertEqual(after['coverage']['usage_scan'], 'complete')
        self.assertEqual(after['metrics']['modelsteps'], 2)
        self.assertEqual(self.inspect(self.session_request())['rotation']['metrics']['modelsteps'], 2)

    def test_long_unterminated_value_and_corrupt_usage_record(self):
        self.write_records([{'type': 'session_meta', 'payload': {'id': self.sid}},
                            self.usage_record(1)])
        line = json.dumps(self.usage_record(2, 'x' * (cux_rotation.LINE_LIMIT + 10))).encode()
        with self.session_file.open('ab') as stream:
            stream.write(line)
        first = self.inspect(self.session_request())['rotation']
        self.assertEqual(first['metrics']['modelsteps'], 2)
        with self.session_file.open('ab') as stream:
            stream.write(b'\n' + line[:-1] + b'!}\n')
            stream.write((json.dumps(self.usage_record(3)) + '\n').encode())
        result = self.inspect(self.session_request())['rotation']
        self.assertEqual(result['metrics']['modelsteps'], 3)
        self.assertEqual(result['coverage']['usage_scan'], 'lower_bound')
        self.assertEqual(self.inspect(self.session_request())['rotation']['metrics']['modelsteps'], 3)

    def test_step_boundary_after_append_and_sticky_after_truncation(self):
        self.write_records([{'type': 'session_meta', 'payload': {'id': self.sid}}]
                           + [self.usage_record(n) for n in range(1, 585)])
        below = self.inspect(self.session_request())
        self.assertEqual(below['rotation']['metrics']['modelsteps'], 584)
        self.assertFalse(below['rotation_required'])
        with self.session_file.open('ab') as stream:
            stream.write((json.dumps(self.usage_record(585)) + '\n').encode())
        at = self.inspect(self.session_request())
        self.assertEqual(at['rotation']['metrics']['modelsteps'], 585)
        self.assertTrue(at['rotation_required'])
        self.write_records([{'type': 'session_meta', 'payload': {'id': self.sid}}])
        truncated = self.inspect(self.session_request())
        self.assertTrue(truncated['rotation_required'])
        self.assertEqual(truncated['rotation']['coverage']['usage_scan'], 'lower_bound')

    def test_exact_copy_recounts_repeated_signature_and_584_boundary(self):
        for values in ([1, 2, 1], list(range(1, 583)) + [1, 2]):
            with self.subTest(count=len(values)):
                # Each case uses a separate session unit so prior state is preserved.
                self.configure_session()
                header = self.session_header()
                self.write_records([header] + [self.usage_record(n) for n in values])
                before = self.inspect(self.session_request())['rotation']
                self.assertEqual(before['metrics']['modelsteps'], len(values))
                saved = self.read_state()
                self.assertNotIn('prefix_hash', saved)
                copy = self.session_file.with_suffix('.copy')
                copy.write_bytes(self.session_file.read_bytes())
                copy.replace(self.session_file)
                after = self.inspect(self.session_request())['rotation']
                self.assertEqual(after['metrics']['modelsteps'], len(values))
                self.assertEqual(after['coverage']['usage_scan'], 'complete')
                self.assertNotIn('modelsteps>=585', after['reasons'])
                again = self.inspect(self.session_request())['rotation']
                self.assertEqual(again['metrics']['modelsteps'], len(values))
                self.assertEqual(again['coverage']['scanned_bytes'], 0)
                if len(values) == 584:
                    suffix = (json.dumps(self.usage_record(585)) + '\n').encode()
                    with self.session_file.open('ab') as stream:
                        stream.write(suffix)
                    at = self.inspect(self.session_request())
                    self.assertEqual(at['rotation']['coverage']['scanned_bytes'], len(suffix))
                    self.assertEqual(at['rotation']['metrics']['modelsteps'], 585)
                    self.assertTrue(at['rotation_required'])

    def test_exact_copy_recounts_verified_legacy_skips(self):
        header = {'type': 'session_meta', 'payload': {'id': self.sid}}
        self.write_records([header, self.usage_record(1), self.usage_record(2), self.usage_record(1)])
        self.inspect(self.session_request())
        regular = self.read_state()
        sticky = self.read_state(sticky=True)
        if sticky is None and regular is not None:
            sticky = dict(regular)
        for state in (regular, sticky):
            if state is None:
                continue
            state.pop('scan_version', None)
            state.pop('prefix_hash', None)
            state.update(steps=2, skipped_overlong=True)
        self.write_pair(regular, sticky)
        copy = self.session_file.with_suffix('.copy')
        copy.write_bytes(self.session_file.read_bytes())
        copy.replace(self.session_file)
        result = self.inspect(self.session_request())['rotation']
        self.assertEqual(result['metrics']['modelsteps'], 3)
        self.assertEqual(result['coverage']['usage_scan'], 'complete')

    def test_matching_checkpoint_suffix_cannot_hide_missing_steps(self):
        header = {'type': 'session_meta', 'payload': {'id': self.sid}}
        self.write_records([header] + [self.usage_record(n) for n in (1, 2, 1)])
        self.assertEqual(self.inspect(self.session_request())['rotation']['metrics']['modelsteps'], 3)
        copy = self.session_file.with_suffix('.copy')
        copy.write_bytes(self.session_file.read_bytes().replace(
            json.dumps(self.usage_record(2)).encode(), json.dumps(self.usage_record(1)).encode()))
        copy.replace(self.session_file)
        result = self.inspect(self.session_request())['rotation']
        self.assertEqual(result['metrics']['modelsteps'], 3)
        self.assertEqual(result['coverage']['usage_scan'], 'lower_bound')

    def test_truncated_repeated_anchor_does_not_trigger_rotation(self):
        header = {'type': 'session_meta', 'payload': {'id': self.sid}}
        self.write_records([header] + [self.usage_record(n) for n in list(range(1, 584)) + [1]])
        self.assertEqual(self.inspect(self.session_request())['rotation']['metrics']['modelsteps'], 584)
        self.write_records([header] + [self.usage_record(n) for n in (1, 2, 1)])
        result = self.inspect(self.session_request())
        self.assertEqual(result['rotation']['metrics']['modelsteps'], 584)
        self.assertEqual(result['rotation']['coverage']['usage_scan'], 'lower_bound')
        self.assertFalse(result['rotation_required'])

    def test_truncated_early_anchor_and_existing_suffix_are_not_added(self):
        header = {'type': 'session_meta', 'payload': {'id': self.sid}}
        self.write_records([header] + [self.usage_record(n) for n in list(range(1, 584)) + [1]])
        self.assertEqual(self.inspect(self.session_request())['rotation']['metrics']['modelsteps'], 584)
        self.write_records([header, self.usage_record(1), self.usage_record(2)])
        for _ in range(2):
            result = self.inspect(self.session_request())
            self.assertEqual(result['rotation']['metrics']['modelsteps'], 584)
            self.assertEqual(result['rotation']['coverage']['usage_scan'], 'lower_bound')
            self.assertFalse(result['rotation_required'])
        with self.session_file.open('ab') as stream:
            stream.write((json.dumps(self.usage_record(2)) + '\n').encode())
        self.assertFalse(self.inspect(self.session_request())['rotation_required'])
        with self.session_file.open('ab') as stream:
            stream.write((json.dumps(self.usage_record(1)) + '\n' +
                          json.dumps(self.usage_record(3)) + '\n').encode())
        result = self.inspect(self.session_request())
        self.assertEqual(result['rotation']['metrics']['modelsteps'], 585)
        self.assertTrue(result['rotation_required'])

    def test_replay_repeated_anchor_across_read_boundaries(self):
        old = list(range(1, 582)) + [1, 2, 1]
        for split in (2, 3, 100, 581, 583):
            with self.subTest(split=split):
                self.configure_session()
                header = self.session_header()
                self.write_records([header] + [self.usage_record(n) for n in old])
                self.assertEqual(self.inspect(self.session_request())['rotation']['metrics']['modelsteps'], 584)
                self.write_records([header] + [self.usage_record(n) for n in old[:2]])
                self.assertEqual(self.inspect(self.session_request())['rotation']['metrics']['modelsteps'], 584)
                for values in (old[2:split], old[split:]):
                    with self.session_file.open('ab') as stream:
                        for n in values:
                            stream.write((json.dumps(self.usage_record(n)) + '\n').encode())
                    result = self.inspect(self.session_request())
                    self.assertEqual(result['rotation']['metrics']['modelsteps'], 584)
                    self.assertFalse(result['rotation_required'])
                    self.assertEqual(result['rotation']['coverage']['usage_scan'], 'lower_bound')

    def test_replay_file_count_reaches_threshold_without_old_last_tuple(self):
        restored = list(range(2, 584)) + [585, 586]
        for split in (0, 1, 200, 582, len(restored)):
            with self.subTest(split=split):
                self.configure_session()
                header = self.session_header()
                self.write_records([header] + [self.usage_record(n) for n in range(1, 585)])
                self.assertEqual(self.inspect(self.session_request())['rotation']['metrics']['modelsteps'], 584)
                self.write_records([header, self.usage_record(1)])
                self.assertEqual(self.inspect(self.session_request())['rotation']['metrics']['modelsteps'], 584)
                for values in (restored[:split], restored[split:]):
                    with self.session_file.open('ab') as stream:
                        for n in values:
                            stream.write((json.dumps(self.usage_record(n)) + '\n').encode())
                    result = self.inspect(self.session_request())
                self.assertEqual(result['rotation']['metrics']['modelsteps'], 585)
                self.assertEqual(result['rotation']['coverage']['usage_scan'], 'lower_bound')
                self.assertTrue(result['rotation_required'])

    def test_replay_new_step_before_repeated_last_anchor_at_read_boundaries(self):
        for split in (0, 1, 2):
            with self.subTest(split=split):
                self.configure_session()
                header = self.session_header()
                self.write_records([header] + [self.usage_record(n) for n in range(1, 585)])
                self.assertEqual(self.inspect(self.session_request())['rotation']['metrics']['modelsteps'], 584)
                self.write_records([header, self.usage_record(583), self.usage_record(584)])
                before = self.inspect(self.session_request())
                self.assertEqual(before['rotation']['metrics']['modelsteps'], 584)
                self.assertFalse(before['rotation_required'])
                values = (585, 584)
                for part in (values[:split], values[split:]):
                    with self.session_file.open('ab') as stream:
                        for n in part:
                            stream.write((json.dumps(self.usage_record(n)) + '\n').encode())
                    result = self.inspect(self.session_request())
                self.assertEqual(result['rotation']['metrics']['modelsteps'], 586)
                self.assertEqual(result['rotation']['coverage']['usage_scan'], 'lower_bound')
                self.assertTrue(result['rotation_required'])
                self.assertTrue(self.inspect(self.session_request())['rotation_required'])

    def test_partial_total_usage_never_reports_complete(self):
        for padding in ('', 'x' * (cux_rotation.LINE_LIMIT + 10)):
            for newline in (True, False):
                with self.subTest(padding=len(padding), newline=newline):
                    self.configure_session()
                    header = self.session_header()
                    partial = self.usage_record(2, padding)
                    del partial['payload']['info']['total_token_usage']['total_tokens']
                    self.write_records([header, self.usage_record(1)])
                    with self.session_file.open('ab') as stream:
                        stream.write(json.dumps(partial).encode() + (b'\n' if newline else b''))
                    for _ in range(2):
                        result = self.inspect(self.session_request())['rotation']
                        self.assertEqual(result['metrics']['modelsteps'], 1)
                        self.assertEqual(result['coverage']['usage_scan'], 'lower_bound')

    def test_events_without_usage_do_not_make_scan_incomplete(self):
        header = {'type': 'session_meta', 'payload': {'id': self.sid}}
        self.write_records([header, self.usage_record(1),
                            {'type': 'event_msg', 'payload': {'type': 'token_count', 'info': None}},
                            {'type': 'event_msg', 'payload': {'type': 'other'}}])
        result = self.inspect(self.session_request())['rotation']
        self.assertEqual(result['metrics']['modelsteps'], 1)
        self.assertEqual(result['coverage']['usage_scan'], 'complete')

    def test_truncated_last_signature_retains_progress_and_counts_append(self):
        header = {'type': 'session_meta', 'payload': {'id': self.sid}}
        self.write_records([header] + [self.usage_record(n) for n in range(1, 585)])
        before = self.inspect(self.session_request())
        self.assertEqual(before['rotation']['metrics']['modelsteps'], 584)
        self.assertFalse(before['rotation_required'])
        self.write_records([header, self.usage_record(584)])
        recovered = self.inspect(self.session_request())
        self.assertEqual(recovered['rotation']['metrics']['modelsteps'], 584)
        self.assertEqual(recovered['rotation']['coverage']['usage_scan'], 'lower_bound')
        self.assertFalse(recovered['rotation_required'])
        self.assertEqual(self.inspect(self.session_request())['rotation']['metrics']['modelsteps'], 584)
        with self.session_file.open('ab') as stream:
            stream.write((json.dumps(self.usage_record(584)) + '\n' +
                          json.dumps(self.usage_record(585)) + '\n').encode())
        after = self.inspect(self.session_request())
        self.assertEqual(after['rotation']['metrics']['modelsteps'], 585)
        self.assertEqual(after['rotation']['coverage']['usage_scan'], 'lower_bound')
        self.assertTrue(after['rotation_required'])
        self.assertEqual(self.inspect(self.session_request())['rotation']['metrics']['modelsteps'], 585)

    def test_truncated_without_anchor_preserves_lower_bound(self):
        header = {'type': 'session_meta', 'payload': {'id': self.sid}}
        self.write_records([header] + [self.usage_record(n) for n in range(1, 585)])
        self.assertEqual(self.inspect(self.session_request())['rotation']['metrics']['modelsteps'], 584)
        self.write_records([header, self.usage_record(1)])
        result = self.inspect(self.session_request())
        self.assertEqual(result['rotation']['metrics']['modelsteps'], 584)
        self.assertEqual(result['rotation']['coverage']['usage_scan'], 'lower_bound')
        self.assertFalse(result['rotation_required'])
        with self.session_file.open('ab') as stream:
            stream.write((json.dumps(self.usage_record(584)) + '\n' +
                          json.dumps(self.usage_record(585)) + '\n').encode())
        result = self.inspect(self.session_request())
        self.assertEqual(result['rotation']['metrics']['modelsteps'], 585)
        self.assertEqual(result['rotation']['coverage']['usage_scan'], 'lower_bound')
        self.assertTrue(result['rotation_required'])

    def test_usage_scan_catches_up_to_snapshot_eof_in_one_call(self):
        header = json.dumps(self.session_header()) + '\n'
        filler = json.dumps({'type': 'other', 'padding': 'x' * 32000}) + '\n'
        record = {'type': 'event_msg', 'payload': {'type': 'token_count', 'info': {
            'last_token_usage': {'input_tokens': 19}, 'total_token_usage': {
                'input_tokens': 19, 'cached_input_tokens': 0, 'output_tokens': 2,
                'reasoning_output_tokens': 0, 'total_tokens': 21}}}}
        self.session_file.write_text(header + filler * 24 + json.dumps(record) + '\n', encoding='utf-8')

        result = self.inspect(self.session_request())

        self.assertEqual(result['rotation']['metrics']['modelsteps'], 1)
        self.assertEqual(result['rotation']['metrics']['latest_step_input_tokens'], 19)
        self.assertEqual(result['rotation']['coverage']['usage_scan'], 'complete')
        state = self.load_state()
        self.assertEqual(state['offset'], self.session_file.stat().st_size)

    def test_rotation_lock_uses_project_store_without_process_probe(self):
        lock = self.root / 'legacy-rotation.lock'
        lock.write_text('owner-pid', encoding='ascii')
        with patch.object(cux_rotation.os, 'kill', side_effect=AssertionError('process probe')) as kill:
            with self.rotation_store_context():
                acquired = cux_rotation._try_lock(lock)
                self.assertIsNotNone(acquired)
                acquired.__exit__(None, None, None)
        kill.assert_not_called()
        self.assertEqual(lock.read_text(encoding='ascii'), 'owner-pid')

    def test_stale_scan_snapshot_cannot_clear_concurrent_rotation_latch(self):
        self.write_records([{'type': 'session_meta', 'payload': {'id': self.sid}}])
        stale = {'session_id': self.sid, 'sticky_rotation_required': False,
                 'sticky_reasons': [], 'offset': 0, 'steps': 0}
        self.write_pair(stale, None)
        with self.rotation_store_context():
            state_path = self.state_path
            latched = cux_rotation._latch_reasons(
                state_path, self.sid, dict(stale), ['latest_step_input_tokens>=650000'])
            self.assertTrue(latched['sticky_rotation_required'])
            # Simulate a scan that captured state before the latch, then writes after it.
            cux_rotation._scan_usage(self.session_file, self.sid, state_path, dict(stale))
        final_state = self.load_state()
        self.assertTrue(final_state['sticky_rotation_required'])
        self.assertIn('latest_step_input_tokens>=650000', final_state['sticky_reasons'])

    def test_stale_latch_merges_existing_and_new_reasons(self):
        existing_reason = 'latest_step_input_tokens>=650000'
        new_reason = 'modelsteps>=585'
        persisted = {'session_id': self.sid, 'sticky_rotation_required': True,
                     'sticky_reasons': [existing_reason]}
        self.write_pair(persisted, persisted)
        stale = {'session_id': self.sid, 'sticky_rotation_required': False,
                 'sticky_reasons': []}
        with self.rotation_store_context():
            cux_rotation._latch_reasons(
                self.state_path, self.sid, stale, [new_reason])
        final_state = self.load_state()
        self.assertTrue(final_state['sticky_rotation_required'])
        self.assertEqual(set(final_state['sticky_reasons']), {existing_reason, new_reason})

    def test_file_threshold_and_session_identity_gate(self):
        self.write_records([{'type': 'session_meta', 'payload': {'id': self.sid}}])
        with self.session_file.open('ab') as stream:
            stream.truncate(cux_rotation.FILE_LIMIT)
        result = self.inspect(self.session_request(input_tokens=0, modelsteps=0))
        self.assertTrue(result['rotation_required'])
        self.assertIn('session_file_bytes>=650MiB', result['rotation']['reasons'])
        self.assertEqual(result['rotation']['coverage']['session_identity'], 'verified')
        wrong = self.session_request()
        wrong['session']['file'] = str(self.root / f'other-{self.sid}.jsonl')
        result = self.inspect(wrong)
        self.assertEqual(result['rotation']['coverage']['session_identity'], 'session_file_identity_mismatch')
        self.assertEqual(result['rotation']['metrics']['session_file_bytes'], None)

    def test_legacy_180k_reason_recalculates_at_650k_and_preserves_other_reasons_and_progress(self):
        self.write_records([{'type': 'session_meta', 'payload': {'id': self.sid}}])
        with self.session_file.open('ab') as stream:
            stream.truncate(cux_rotation.FILE_LIMIT)
        old_reason = 'latest_step_input_tokens>=180000'
        new_reason = 'latest_step_input_tokens>=650000'
        file_reason = 'session_file_bytes>=650MiB'
        steps_reason = 'modelsteps>=585'
        saved = {'session_id': self.sid, 'sticky_rotation_required': True,
                 'sticky_reasons': [old_reason, file_reason, steps_reason],
                 'steps': 432, 'offset': 123, 'checkpoint_hash': 'keep'}
        self.bind_project(legacy_pair=(saved, saved))

        below = self.inspect(self.session_request(input_tokens=649999, modelsteps=0))
        self.assertTrue(below['rotation_required'])
        self.assertEqual(set(below['rotation']['reasons']), {file_reason, steps_reason})
        migrated = self.load_state()
        self.assertEqual(set(migrated['sticky_reasons']), {file_reason, steps_reason})
        self.assertTrue(migrated['sticky_rotation_required'])
        self.assertEqual((migrated['steps'], migrated['offset'], migrated['checkpoint_hash']), (432, 123, 'keep'))

        saved.update(sticky_rotation_required=True,
                     sticky_reasons=[old_reason, file_reason, steps_reason])
        self.write_pair(saved, saved)
        at_threshold = self.inspect(self.session_request(input_tokens=650000, modelsteps=0))
        self.assertTrue(at_threshold['rotation_required'])
        self.assertEqual(set(at_threshold['rotation']['reasons']), {new_reason, file_reason, steps_reason})
        migrated = self.load_state()
        self.assertEqual(set(migrated['sticky_reasons']), {new_reason, file_reason, steps_reason})
        self.assertEqual((migrated['steps'], migrated['offset'], migrated['checkpoint_hash']), (432, 123, 'keep'))

    def test_legacy_50mib_reason_migrates_without_clearing_other_reasons_or_progress(self):
        self.write_records([self.session_header()] +
                           [self.usage_record(n) for n in range(1, 433)])
        metrics, coverage, saved = cux_rotation._scan_usage(self.session_file, self.sid, None, {})
        self.assertEqual(metrics['modelsteps'], 432)
        progress = {key: saved[key] for key in ('steps', 'offset', 'checkpoint_hash')}
        previous_size = 301_624_750
        with self.session_file.open('ab') as stream:
            stream.truncate(previous_size)
        old_reason = 'session_file_bytes>=50MiB'
        input_reason = 'latest_step_input_tokens>=650000'
        saved.update(sticky_rotation_required=True, sticky_reasons=[old_reason])
        self.bind_project(legacy_pair=(saved, saved))
        result = self.inspect(self.session_request())
        migrated = self.load_state()
        self.assertLess(previous_size, 500 * 1024 * 1024)
        self.assertFalse(result['rotation_required'])
        self.assertFalse(migrated['sticky_rotation_required'])
        self.assertEqual(migrated['sticky_reasons'], [])
        self.assertEqual({key: migrated[key] for key in progress}, progress)

        saved.update(sticky_rotation_required=True,
                     sticky_reasons=[old_reason, input_reason])
        self.write_pair(saved, saved)
        result = self.inspect(self.session_request(input_tokens=2))
        self.assertTrue(result['rotation_required'])
        self.assertEqual(result['rotation']['reasons'], [input_reason])

    def test_previous_260k_and_300mib_reasons_recalculate_at_650k_and_650mib(self):
        self.write_records([self.session_header()] +
                           [self.usage_record(n) for n in range(1, 433)])
        metrics, coverage, saved = cux_rotation._scan_usage(self.session_file, self.sid, None, {})
        self.assertEqual(metrics['modelsteps'], 432)
        progress = {key: saved[key] for key in ('steps', 'offset', 'checkpoint_hash')}
        with self.session_file.open('ab') as stream:
            stream.truncate(cux_rotation.FILE_LIMIT - 1)
        old_input_reason = 'latest_step_input_tokens>=260000'
        old_file_reason = 'session_file_bytes>=300MiB'
        new_input_reason = 'latest_step_input_tokens>=650000'
        new_file_reason = 'session_file_bytes>=650MiB'
        steps_reason = 'modelsteps>=585'
        saved.update(sticky_rotation_required=True,
                     sticky_reasons=[old_input_reason, old_file_reason, steps_reason])
        self.bind_project(legacy_pair=(saved, saved))
        lock = self.root / (self.sid + '.lock')
        lock.write_text('owned-by-another-scan', encoding='ascii')

        below = self.inspect(self.session_request(input_tokens=649999, modelsteps=0))
        self.assertTrue(below['rotation_required'])
        self.assertEqual(below['rotation']['metrics']['session_file_bytes'], cux_rotation.FILE_LIMIT - 1)
        self.assertEqual(set(below['rotation']['reasons']), {steps_reason})
        migrated = self.load_state()
        self.assertEqual(migrated['sticky_reasons'], [steps_reason])
        self.assertTrue(migrated['sticky_rotation_required'])
        self.assertEqual({key: migrated[key] for key in progress}, progress)
        self.assertEqual(lock.read_text(encoding='ascii'), 'owned-by-another-scan')

        lock.unlink()
        with self.session_file.open('ab') as stream:
            stream.truncate(cux_rotation.FILE_LIMIT)
        at_threshold = self.inspect(self.session_request(input_tokens=650000, modelsteps=0))
        self.assertTrue(at_threshold['rotation_required'])
        self.assertEqual(at_threshold['rotation']['metrics']['session_file_bytes'], cux_rotation.FILE_LIMIT)
        self.assertEqual(set(at_threshold['rotation']['reasons']), {
            new_input_reason, new_file_reason, steps_reason,
        })
        migrated = self.load_state()
        self.assertEqual(set(migrated['sticky_reasons']), {
            new_input_reason, new_file_reason, steps_reason,
        })
        self.assertEqual({key: migrated[key] for key in progress}, progress)
        self.assertFalse(lock.exists())

    def test_old_sticky_thresholds_recalculate_from_current_metrics(self):
        old = ['latest_step_input_tokens>=500000', 'session_file_bytes>=500MiB', 'modelsteps>=450']
        partial = self.usage_record(1)
        del partial['payload']['info']['total_token_usage']['total_tokens']
        self.write_records([self.session_header()] +
                           [self.usage_record(n) for n in range(1, 451)] + [partial])
        metrics, coverage, saved = cux_rotation._scan_usage(self.session_file, self.sid, None, {})
        self.assertEqual(metrics['modelsteps'], 450)
        self.assertEqual(coverage['usage_scan'], 'lower_bound')
        saved.update(sticky_rotation_required=True, sticky_reasons=old)
        self.bind_project(legacy_pair=(saved, saved))
        # A partial scan must not turn old reasons into a new rotation.
        below = self.inspect(self.session_request(input_tokens=649999, modelsteps=584))
        self.assertFalse(below['rotation_required'])
        self.assertEqual(below['rotation']['reasons'], [])
        self.assertEqual(self.load_state()['steps'], 450)
        with self.session_file.open('ab') as stream:
            stream.write((json.dumps(self.usage_record(451)) + '\n').encode())
        continued = self.inspect(self.session_request(input_tokens=649999, modelsteps=584))
        self.assertFalse(continued['rotation_required'])
        self.assertEqual(self.load_state()['steps'], 451)
        with self.session_file.open('ab') as stream:
            stream.truncate(cux_rotation.FILE_LIMIT)
        at = self.inspect(self.session_request(input_tokens=650000, modelsteps=585))
        self.assertEqual(set(at['rotation']['reasons']), {
            'latest_step_input_tokens>=650000', 'session_file_bytes>=650MiB', 'modelsteps>=585'})
        self.assertTrue(at['rotation_required'])
        migrated = self.load_state()
        self.assertEqual(migrated['steps'], 451)
        self.assertFalse(set(old).intersection(migrated['sticky_reasons']))

    def save_old_step_cap(self, last_input=None, **state_fields):
        self.write_records([self.session_header()] +
                           [self.usage_record(n) for n in range(1, 500)] +
                           [self.usage_record(500, input_tokens=last_input)])
        self.assertEqual(self.inspect(self.session_request())['rotation']['metrics']['modelsteps'], 500)
        regular = self.read_state()
        sticky = self.read_state(sticky=True)
        if sticky is None and regular is not None:
            sticky = dict(regular)
        for saved in (regular, sticky):
            if saved is None:
                continue
            saved['usage_sequence'] = saved['usage_sequence'][:450]
            saved.update(sticky_rotation_required=True, sticky_reasons=['modelsteps>=450'])
            saved.update(state_fields)
        self.write_pair(regular, sticky)
        return self.state_path

    def test_old_step_cap_preserves_cached_progress_and_replay(self):
        self.save_old_step_cap()
        copy = self.session_file.with_suffix('.copy')
        copy.write_bytes(self.session_file.read_bytes())
        copy.replace(self.session_file)
        replay = self.inspect(self.session_request())
        self.assertEqual(replay['rotation']['metrics']['modelsteps'], 500)
        self.assertFalse(replay['rotation_required'])
        for start, stop in ((501, 585), (585, 586)):
            with self.session_file.open('ab') as stream:
                for n in range(start, stop):
                    stream.write((json.dumps(self.usage_record(n)) + '\n').encode())
            result = self.inspect(self.session_request())
            self.assertEqual(result['rotation']['metrics']['modelsteps'], stop - 1)
            self.assertEqual(result['rotation_required'], stop == 586)
            self.assertEqual(result['rotation']['reasons'], ['modelsteps>=585'] if stop == 586 else [])

    def test_old_cap_rebuild_uses_final_input_before_latching(self):
        old = ['modelsteps>=450', 'latest_step_input_tokens>=500000']
        current = 'latest_step_input_tokens>=650000'
        for ending, final_input, latched in (('\n', 100000, []), ('', 100000, []),
                                             ('\n', 650000, []), ('\n', 100000, [current])):
            with self.subTest(ending=ending, final_input=final_input, latched=latched):
                self.configure_session()
                operation = {'operation_id': 'confirmed-operation'} if latched else {}
                self.save_old_step_cap(650000, sticky_reasons=old + latched, **operation)
                with self.session_file.open('ab') as stream:
                    stream.write((json.dumps(self.usage_record(501, input_tokens=final_input)) + ending).encode())
                expected = [current] if latched or final_input == 650000 else []
                for _ in range(2):
                    result = self.inspect(self.session_request())
                    self.assertEqual(result['rotation']['metrics']['modelsteps'], 501)
                    self.assertEqual(result['rotation']['metrics']['latest_step_input_tokens'], final_input)
                    self.assertEqual(result['rotation']['coverage']['usage_scan'], 'complete')
                    self.assertEqual(result['rotation_required'], bool(expected))
                    self.assertEqual(result['rotation']['reasons'], expected)
        saved = self.read_state()
        self.assertEqual(len(saved['usage_sequence']), 501)
        self.assertEqual(saved['operation_id'], 'confirmed-operation')
        self.write_records([self.session_header(), self.usage_record(500),
                            self.usage_record(501), self.usage_record(502)])
        result = self.inspect(self.session_request())['rotation']
        self.assertEqual(result['metrics']['modelsteps'], 502)
        self.assertEqual(result['coverage']['usage_scan'], 'lower_bound')

    def test_old_cap_rebuild_rejects_mismatched_prefix(self):
        self.save_old_step_cap(650000, sticky_reasons=['latest_step_input_tokens>=500000'])
        data = self.session_file.read_bytes().replace(json.dumps(self.usage_record(10)).encode(),
                                                      json.dumps(self.usage_record(11)).encode(), 1)
        self.session_file.write_bytes(data + json.dumps(self.usage_record(501, input_tokens=100000)).encode())
        result = self.inspect(self.session_request())['rotation']
        self.assertEqual(result['metrics']['modelsteps'], 500)
        self.assertEqual(result['coverage']['usage_scan'], 'lower_bound')
        self.assertEqual(result['metrics']['latest_step_input_tokens'], 100000)
        self.assertEqual(result['reasons'], ['latest_step_input_tokens>=650000'])

    def test_partial_tail_is_not_appended_across_sequence_gap(self):
        self.save_old_step_cap()
        regular = self.read_state()
        sticky = self.read_state(sticky=True)
        for saved in (regular, sticky):
            if saved is None:
                continue
            saved['resync_sequence'] = saved['usage_sequence'][:]
            saved['resync_floor'] = 584
        self.write_pair(regular, sticky)
        with self.session_file.open('ab') as stream:
            stream.write(json.dumps(self.usage_record(501)).encode())
        for _ in range(2):
            result = self.inspect(self.session_request())
            self.assertEqual(result['rotation']['metrics']['modelsteps'], 584)
            self.assertEqual(result['rotation']['coverage']['usage_scan'], 'lower_bound')
            self.assertFalse(result['rotation_required'])

    def test_legacy_reasons_preserve_current_latches_and_unknown_state(self):
        old = ['latest_step_input_tokens>=180000', 'session_file_bytes>=300MiB',
               'latest_step_input_tokens>=500000', 'modelsteps>=450']
        current = 'modelsteps>=585'
        for reasons, required in ((old, False), (old + [current], True), ([], True)):
            state = {'sticky_rotation_required': True, 'sticky_reasons': reasons, 'steps': 481}
            normalized = cux_rotation._normalize_sticky_state(state)
            self.assertEqual(normalized['sticky_rotation_required'], required)
            self.assertEqual(normalized['sticky_reasons'], [current] if current in reasons else [])
            self.assertEqual(normalized['steps'], 481)

    def test_named_agent_profile_requires_actual_declared_model_and_effort(self):
        profile = cux_launch.validate_agent_profile('cux_v3_sol_high_worker', 'gpt-6.2-sol', 'high')
        self.assertEqual(profile['status'], 'validated')
        self.assertEqual(len(profile['profile_sha256']), 64)
        with self.assertRaises(cux_launch.RequestError):
            cux_launch.validate_agent_profile('high', 'gpt-6.2-sol', 'high')
        with self.assertRaises(cux_launch.RequestError):
            cux_launch.validate_agent_profile('cux_v3_sol_high_worker', 'gpt-6.2-sol', 'xhigh')


if __name__ == '__main__':
    unittest.main()
