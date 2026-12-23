"""Rotation sensor and named-agent validation tests; execute on DEV."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cux-v3' / 'tools'))
import cux_rotation
import cux_launch


class RotationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.home = self.root / 'codex'
        self.sessions = self.home / 'sessions' / '2026' / '10'
        self.sessions.mkdir(parents=True)
        self.sid = '01234567-89ab-cdef-0123-456789abcdef'
        self.session_file = self.sessions / f'rollout-{self.sid}.jsonl'
        self.state = self.root / 'rotation-state'

    def session_request(self, **metrics):
        return {'session': {'id': self.sid, 'file': str(self.session_file),
                            'codex_home': str(self.home), **metrics},
                'rotation_state_dir': str(self.state)}

    def inspect(self, request):
        return cux_rotation.inspect_rotation(
            request, environ={'CODEX_THREAD_ID': self.sid, 'CODEX_HOME': str(self.home)})

    def write_records(self, records):
        self.session_file.write_text(''.join(json.dumps(record) + '\n' for record in records), encoding='utf-8')

    def test_explicit_thresholds_are_independent_and_inclusive(self):
        result = cux_rotation.inspect_rotation({'session': {'input_tokens': 650000}})
        self.assertTrue(result['rotation_required'])
        self.assertEqual(result['rotation']['reasons'], ['latest_step_input_tokens>=650000'])
        self.assertIsNone(result['rotation']['metrics']['modelsteps'])
        below = cux_rotation.inspect_rotation({'session': {'input_tokens': 649999}})
        self.assertFalse(below['rotation_required'])
        self.assertEqual(below['rotation']['reasons'], [])
        steps = cux_rotation.inspect_rotation({'session': {'modelsteps': 585}})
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
        del request['session']['file']
        result = self.inspect(request)
        metrics = result['rotation']['metrics']
        self.assertEqual(metrics['latest_step_input_tokens'], 37)
        self.assertEqual(metrics['modelsteps'], 2)
        self.assertEqual(result['rotation']['coverage']['usage_scan'], 'complete')
        with patch.object(Path, 'rglob', side_effect=AssertionError('repeat filename walk')):
            cached = self.inspect(request)
        self.assertEqual(cached['rotation']['metrics']['modelsteps'], 2)

    def test_rotation_flag_is_sticky_for_verified_session_id(self):
        self.write_records([{'type': 'session_meta', 'payload': {'id': self.sid}}])
        first = self.inspect(self.session_request(input_tokens=650000))
        self.assertTrue(first['rotation_required'])
        (self.state / f'{self.sid}.json').write_text('{broken', encoding='utf-8')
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
                result = self.inspect(self.session_request())['rotation']['coverage']
                expected = 'verified' if source == 'cli' else 'session_file_identity_mismatch'
                self.assertEqual(result['session_identity'], expected)
        self.write_records([{'type': 'session_meta', 'payload': {
            'id': 'fedcba98-7654-3210-fedc-ba9876543210', 'padding': padding}}])
        self.assertEqual(self.inspect(self.session_request())['rotation']['coverage']['session_identity'],
                         'session_file_identity_mismatch')
        self.write_records([{'type': 'session_meta', 'payload': {
            'id': self.sid, 'thread_source': 'subagent', 'padding': padding}}])
        self.assertEqual(self.inspect(self.session_request())['rotation']['coverage']['session_identity'],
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
        header = json.dumps({'type': 'session_meta', 'payload': {'id': self.sid}}) + '\n'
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
        header = {'type': 'session_meta', 'payload': {'id': self.sid}}
        records = [header]
        for n in range(1, 344):
            padding = ('Ж\\\"' * 100000) if n in (278, 290, 310, 330, 342) else ''
            records.extend([self.usage_record(n, padding), self.usage_record(n)])
        records[-1]['payload']['info']['last_token_usage']['input_tokens'] = 123446
        self.write_records(records)
        # Older versions could checkpoint inside a discarded record.
        self.state.mkdir(parents=True)
        legacy = {'session_id': self.sid, 'device': self.session_file.stat().st_dev,
                  'inode': self.session_file.stat().st_ino, 'offset': 300000,
                  'steps': 277, 'skipped_overlong': True, 'discard_partial_line': True,
                  'last_usage_signature': [2770, 0, 277, 0, 3047]}
        (self.state / (self.sid + '.json')).write_text(json.dumps(legacy), encoding='utf-8')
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
        state_file = self.state / (self.sid + '.json')
        saved = json.loads(state_file.read_text(encoding='utf-8'))
        saved.update(offset=self.session_file.stat().st_size, discard_partial_line=True,
                     skipped_overlong=True, checkpoint_hash=hashlib.sha256(line[-76:-12]).hexdigest())
        state_file.write_text(json.dumps(saved), encoding='utf-8')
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
        header = {'type': 'session_meta', 'payload': {'id': self.sid}}
        for values in ([1, 2, 1], list(range(1, 583)) + [1, 2]):
            with self.subTest(count=len(values)):
                # Each case owns a separate state so threshold latches do not leak.
                self.state = self.root / ('state-' + str(len(values)))
                self.assertFalse(self.state.exists())
                self.write_records([header] + [self.usage_record(n) for n in values])
                before = self.inspect(self.session_request())['rotation']
                self.assertEqual(before['metrics']['modelsteps'], len(values))
                saved = json.loads((self.state / (self.sid + '.json')).read_text(encoding='utf-8'))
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
        for suffix in ('.json', '.sticky.json'):
            state_file = self.state / (self.sid + suffix)
            state = json.loads(state_file.read_text(encoding='utf-8'))
            state.pop('scan_version', None)
            state.pop('prefix_hash', None)
            state.update(steps=2, skipped_overlong=True)
            state_file.write_text(json.dumps(state), encoding='utf-8')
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
        header = {'type': 'session_meta', 'payload': {'id': self.sid}}
        old = list(range(1, 582)) + [1, 2, 1]
        for split in (2, 3, 100, 581, 583):
            with self.subTest(split=split):
                self.state = self.root / ('replay-repeat-' + str(split))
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
        header = {'type': 'session_meta', 'payload': {'id': self.sid}}
        restored = list(range(2, 584)) + [585, 586]
        for split in (0, 1, 200, 582, len(restored)):
            with self.subTest(split=split):
                self.state = self.root / ('replay-file-' + str(split))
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
        header = {'type': 'session_meta', 'payload': {'id': self.sid}}
        for split in (0, 1, 2):
            with self.subTest(split=split):
                self.state = self.root / ('replay-last-again-' + str(split))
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
        header = {'type': 'session_meta', 'payload': {'id': self.sid}}
        for padding in ('', 'x' * (cux_rotation.LINE_LIMIT + 10)):
            for newline in (True, False):
                with self.subTest(padding=len(padding), newline=newline):
                    self.state = self.root / ('partial-%s-%s' % (len(padding), newline))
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
        header = json.dumps({'type': 'session_meta', 'payload': {'id': self.sid}}) + '\n'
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
        state = cux_rotation._load_state(self.state / f'{self.sid}.json', self.sid)
        self.assertEqual(state['offset'], self.session_file.stat().st_size)

    def test_existing_rotation_lock_is_never_probed_or_removed(self):
        lock = self.state / f'{self.sid}.lock'
        lock.parent.mkdir(parents=True)
        lock.write_text('owner-pid', encoding='ascii')
        with patch.object(cux_rotation.os, 'kill', side_effect=AssertionError('process probe')) as kill:
            self.assertIsNone(cux_rotation._try_lock(lock))
        kill.assert_not_called()
        self.assertEqual(lock.read_text(encoding='ascii'), 'owner-pid')

    def test_stale_scan_snapshot_cannot_clear_concurrent_rotation_latch(self):
        self.write_records([{'type': 'session_meta', 'payload': {'id': self.sid}}])
        self.state.mkdir(parents=True)
        state_path = self.state / f'{self.sid}.json'
        stale = {'session_id': self.sid, 'sticky_rotation_required': False,
                 'sticky_reasons': [], 'offset': 0, 'steps': 0}
        state_path.write_text(json.dumps(stale), encoding='utf-8')
        latched = cux_rotation._latch_reasons(
            state_path, self.sid, dict(stale), ['latest_step_input_tokens>=650000'])
        self.assertTrue(latched['sticky_rotation_required'])
        # Simulate a scan that captured state before the latch, then writes after it.
        cux_rotation._scan_usage(self.session_file, self.sid, state_path, dict(stale))
        final_state = cux_rotation._load_state(state_path, self.sid)
        self.assertTrue(final_state['sticky_rotation_required'])
        self.assertIn('latest_step_input_tokens>=650000', final_state['sticky_reasons'])

    def test_stale_latch_merges_existing_and_new_reasons(self):
        self.state.mkdir(parents=True)
        state_path = self.state / f'{self.sid}.json'
        existing_reason = 'latest_step_input_tokens>=650000'
        new_reason = 'modelsteps>=585'
        persisted = {'session_id': self.sid, 'sticky_rotation_required': True,
                     'sticky_reasons': [existing_reason]}
        state_path.write_text(json.dumps(persisted), encoding='utf-8')
        (self.state / f'{self.sid}.sticky.json').write_text(json.dumps(persisted), encoding='utf-8')
        stale = {'session_id': self.sid, 'sticky_rotation_required': False,
                 'sticky_reasons': []}
        cux_rotation._latch_reasons(state_path, self.sid, stale, [new_reason])
        final_state = cux_rotation._load_state(state_path, self.sid)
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
        self.state.mkdir(parents=True)
        state_path = self.state / f'{self.sid}.json'
        old_reason = 'latest_step_input_tokens>=180000'
        new_reason = 'latest_step_input_tokens>=650000'
        file_reason = 'session_file_bytes>=650MiB'
        steps_reason = 'modelsteps>=585'
        saved = {'session_id': self.sid, 'sticky_rotation_required': True,
                 'sticky_reasons': [old_reason, file_reason, steps_reason],
                 'steps': 432, 'offset': 123, 'checkpoint_hash': 'keep'}
        state_path.write_text(json.dumps(saved), encoding='utf-8')
        (self.state / f'{self.sid}.sticky.json').write_text(json.dumps(saved), encoding='utf-8')

        below = self.inspect(self.session_request(input_tokens=649999, modelsteps=0))
        self.assertTrue(below['rotation_required'])
        self.assertEqual(set(below['rotation']['reasons']), {file_reason, steps_reason})
        migrated = cux_rotation._load_state(state_path, self.sid)
        self.assertEqual(set(migrated['sticky_reasons']), {file_reason, steps_reason})
        self.assertTrue(migrated['sticky_rotation_required'])
        self.assertEqual((migrated['steps'], migrated['offset'], migrated['checkpoint_hash']), (432, 123, 'keep'))

        saved.update(sticky_rotation_required=True,
                     sticky_reasons=[old_reason, file_reason, steps_reason])
        state_path.write_text(json.dumps(saved), encoding='utf-8')
        (self.state / f'{self.sid}.sticky.json').write_text(json.dumps(saved), encoding='utf-8')
        at_threshold = self.inspect(self.session_request(input_tokens=650000, modelsteps=0))
        self.assertTrue(at_threshold['rotation_required'])
        self.assertEqual(set(at_threshold['rotation']['reasons']), {new_reason, file_reason, steps_reason})
        migrated = cux_rotation._load_state(state_path, self.sid)
        self.assertEqual(set(migrated['sticky_reasons']), {new_reason, file_reason, steps_reason})
        self.assertEqual((migrated['steps'], migrated['offset'], migrated['checkpoint_hash']), (432, 123, 'keep'))

    def test_legacy_50mib_reason_migrates_without_clearing_other_reasons_or_progress(self):
        self.write_records([{'type': 'session_meta', 'payload': {'id': self.sid}}])
        previous_size = 301_624_750
        with self.session_file.open('ab') as stream:
            stream.truncate(previous_size)
        self.state.mkdir(parents=True)
        state_path = self.state / f'{self.sid}.json'
        old_reason = 'session_file_bytes>=50MiB'
        input_reason = 'latest_step_input_tokens>=650000'
        saved = {'session_id': self.sid, 'sticky_rotation_required': True,
                 'sticky_reasons': [old_reason], 'steps': 432, 'offset': 123}
        state_path.write_text(json.dumps(saved), encoding='utf-8')
        (self.state / f'{self.sid}.sticky.json').write_text(json.dumps(saved), encoding='utf-8')
        with patch.object(cux_rotation, '_scan_usage', return_value=(
                {'latest_step_input_tokens': None, 'modelsteps': None},
                {'usage_scan': 'lower_bound'}, cux_rotation._load_state(state_path, self.sid))):
            result = self.inspect(self.session_request())
        migrated = cux_rotation._load_state(state_path, self.sid)
        self.assertLess(previous_size, 500 * 1024 * 1024)
        self.assertFalse(result['rotation_required'])
        self.assertFalse(migrated['sticky_rotation_required'])
        self.assertEqual(migrated['sticky_reasons'], [])
        self.assertEqual(migrated['steps'], 432)
        self.assertEqual(migrated['offset'], 123)

        saved.update(sticky_rotation_required=True,
                     sticky_reasons=[old_reason, input_reason])
        state_path.write_text(json.dumps(saved), encoding='utf-8')
        (self.state / f'{self.sid}.sticky.json').write_text(json.dumps(saved), encoding='utf-8')
        with patch.object(cux_rotation, '_scan_usage', return_value=(
                {'latest_step_input_tokens': None, 'modelsteps': None},
                {'usage_scan': 'lower_bound'}, cux_rotation._load_state(state_path, self.sid))):
            result = self.inspect(self.session_request(input_tokens=2))
        self.assertTrue(result['rotation_required'])
        self.assertEqual(result['rotation']['reasons'], [input_reason])

    def test_previous_260k_and_300mib_reasons_recalculate_at_650k_and_650mib(self):
        self.write_records([{'type': 'session_meta', 'payload': {'id': self.sid}}])
        with self.session_file.open('ab') as stream:
            stream.truncate(cux_rotation.FILE_LIMIT - 1)
        self.state.mkdir(parents=True)
        state_path = self.state / f'{self.sid}.json'
        old_input_reason = 'latest_step_input_tokens>=260000'
        old_file_reason = 'session_file_bytes>=300MiB'
        new_input_reason = 'latest_step_input_tokens>=650000'
        new_file_reason = 'session_file_bytes>=650MiB'
        steps_reason = 'modelsteps>=585'
        progress = {'steps': 432, 'offset': 123, 'checkpoint_hash': 'keep'}
        saved = {'session_id': self.sid, 'sticky_rotation_required': True,
                 'sticky_reasons': [old_input_reason, old_file_reason, steps_reason], **progress}
        state_path.write_text(json.dumps(saved), encoding='utf-8')
        sticky_path = self.state / f'{self.sid}.sticky.json'
        sticky_path.write_text(json.dumps(saved), encoding='utf-8')
        lock = state_path.with_suffix('.lock')
        lock.write_text('owned-by-another-scan', encoding='ascii')

        below = self.inspect(self.session_request(input_tokens=649999, modelsteps=0))
        self.assertTrue(below['rotation_required'])
        self.assertEqual(below['rotation']['metrics']['session_file_bytes'], cux_rotation.FILE_LIMIT - 1)
        self.assertEqual(set(below['rotation']['reasons']), {steps_reason})
        migrated = cux_rotation._load_state(state_path, self.sid)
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
        migrated = cux_rotation._load_state(state_path, self.sid)
        self.assertEqual(set(migrated['sticky_reasons']), {
            new_input_reason, new_file_reason, steps_reason,
        })
        self.assertEqual({key: migrated[key] for key in progress}, progress)
        self.assertFalse(lock.exists())

    def test_old_sticky_thresholds_recalculate_from_current_metrics(self):
        self.write_records([{'type': 'session_meta', 'payload': {'id': self.sid}}])
        self.state.mkdir(parents=True)
        state_path = self.state / f'{self.sid}.json'
        old = ['latest_step_input_tokens>=500000', 'session_file_bytes>=500MiB', 'modelsteps>=450']
        saved = {'session_id': self.sid, 'sticky_rotation_required': True,
                 'sticky_reasons': old, 'steps': 450, 'offset': 123, 'checkpoint_hash': 'keep'}
        for path in (state_path, state_path.with_suffix('.sticky.json')):
            path.write_text(json.dumps(saved), encoding='utf-8')
        # A partial scan must not turn old reasons into a new rotation.
        with patch.object(cux_rotation, '_scan_usage', return_value=(
                {'latest_step_input_tokens': None, 'modelsteps': None},
                {'usage_scan': 'lower_bound'}, cux_rotation._load_state(state_path, self.sid))):
            below = self.inspect(self.session_request(input_tokens=649999, modelsteps=584))
        self.assertFalse(below['rotation_required'])
        self.assertEqual(below['rotation']['reasons'], [])
        self.assertEqual(cux_rotation._load_state(state_path, self.sid)['steps'], 450)
        with self.session_file.open('ab') as stream:
            stream.truncate(cux_rotation.FILE_LIMIT)
        at = self.inspect(self.session_request(input_tokens=650000, modelsteps=585))
        self.assertEqual(set(at['rotation']['reasons']), {
            'latest_step_input_tokens>=650000', 'session_file_bytes>=650MiB', 'modelsteps>=585'})
        self.assertTrue(at['rotation_required'])
        migrated = cux_rotation._load_state(state_path, self.sid)
        self.assertEqual(migrated['steps'], 450)
        self.assertFalse(set(old).intersection(migrated['sticky_reasons']))

    def save_old_step_cap(self, last_input=None, **state_fields):
        self.write_records([{'type': 'session_meta', 'payload': {'id': self.sid}}] +
                           [self.usage_record(n) for n in range(1, 500)] +
                           [self.usage_record(500, input_tokens=last_input)])
        self.assertEqual(self.inspect(self.session_request())['rotation']['metrics']['modelsteps'], 500)
        state_path = self.state / f'{self.sid}.json'
        for path in (state_path, state_path.with_suffix('.sticky.json')):
            saved = json.loads(path.read_text(encoding='utf-8'))
            saved['usage_sequence'] = saved['usage_sequence'][:450]
            saved.update(sticky_rotation_required=True, sticky_reasons=['modelsteps>=450'])
            saved.update(state_fields)
            path.write_text(json.dumps(saved), encoding='utf-8')
        return state_path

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
        header = {'type': 'session_meta', 'payload': {'id': self.sid}}
        old = ['modelsteps>=450', 'latest_step_input_tokens>=500000']
        current = 'latest_step_input_tokens>=650000'
        for ending, final_input, latched in (('\n', 100000, []), ('', 100000, []),
                                             ('\n', 650000, []), ('\n', 100000, [current])):
            with self.subTest(ending=ending, final_input=final_input, latched=latched):
                self.state = self.root / str((bool(ending), final_input, bool(latched)))
                operation = {'operation_id': 'confirmed-operation'} if latched else {}
                state_path = self.save_old_step_cap(650000, sticky_reasons=old + latched, **operation)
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
        saved = json.loads(state_path.read_text(encoding='utf-8'))
        self.assertEqual(len(saved['usage_sequence']), 501)
        self.assertEqual(saved['operation_id'], 'confirmed-operation')
        self.write_records([header, self.usage_record(500), self.usage_record(501), self.usage_record(502)])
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
        state_path = self.save_old_step_cap()
        for path in (state_path, state_path.with_suffix('.sticky.json')):
            saved = json.loads(path.read_text(encoding='utf-8'))
            saved['resync_sequence'] = saved['usage_sequence'][:]
            saved['resync_floor'] = 584
            path.write_text(json.dumps(saved), encoding='utf-8')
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
