"""POSIX simulation; native Darwin mount and ACL APIs require native smoke."""
import argparse
import ctypes
import errno
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cux-v3/tools'))
import cux_handoff as handoff
import cux_macos_fs as mac
import cux_rotation as rotation
from test_cux_handoff import SOURCE, SUCCESSOR, PROJECT, prepare_request, transition, drained_transition

real_deny_only_acl = mac._deny_only_acl


@unittest.skipUnless(os.name == 'posix', 'POSIX simulation')
class DarwinStorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / 'account'
        self.home.mkdir(mode=0o700)
        trusted = mac._trusted_ancestor
        def simulated_ancestors(path):
            if Path(path) == self.home or self.home in Path(path).parents:
                return trusted(path)
        self.patches = [patch.object(sys, 'platform', 'darwin'),
                        patch.object(mac, '_home', return_value=self.home),
                        patch.object(mac, '_local'), patch.object(mac, '_no_acl'),
                        patch.object(mac, '_deny_only_acl'),
                        patch.object(mac, '_trusted_ancestor', side_effect=simulated_ancestors)]
        for item in self.patches:
            item.start()
        self.addCleanup(self.tmp.cleanup)
        for item in self.patches:
            self.addCleanup(item.stop)

    def call(self, request, thread=SOURCE):
        with tempfile.TemporaryDirectory(dir=self.tmp.name) as codex_home:
            (Path(codex_home) / 'config.toml').write_text('model = "gpt-6.3-astra"\n', encoding='utf-8')
            with patch.dict(os.environ, {'CODEX_THREAD_ID': thread, 'CODEX_HOME': codex_home}):
                return handoff.handle(request)

    def test_production_path_release_and_accept(self):
        self.call(prepare_request())
        self.call(drained_transition('mark_pending_creation'))
        self.call(transition('record_created', successor_thread_id=SUCCESSOR,
                             successor_id_kind='thread_id', project_id=PROJECT, tool_ref='readback'))
        receipt_path = mac.root('handoffs') / SOURCE / 'CREATION-RECEIPT.json'
        receipt = json.loads(receipt_path.read_text())
        self.call(drained_transition('release_ownership', checkpoint_sha256=receipt['handoff_sha256'],
                                     successor_thread_id=SUCCESSOR, project_id=PROJECT))
        receipt = json.loads(receipt_path.read_text())
        accepted = self.call(transition('accept_ownership', successor_thread_id=SUCCESSOR,
                                      project_id=PROJECT, release_id=receipt['ownership_release']['release_id'],
                                      handoff_sha256=receipt['handoff_sha256']), SUCCESSOR)
        self.assertTrue(accepted['ownership_accepted'])
        self.assertEqual(receipt_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(receipt_path.parent.stat().st_mode & 0o777, 0o700)
        self.assertIn('Library/Application Support/CUX/handoffs', str(receipt_path))

    def test_large_utf8_receipt_survives_release_and_accept(self):
        completed = [str(i) + '界' * 450 for i in range(13)]
        request = prepare_request(completed_work=completed)
        self.assertLess(len(json.dumps(request, ensure_ascii=False).encode()), handoff.MAX_REQUEST_BYTES)
        self.call(request)
        self.call(drained_transition('mark_pending_creation', completed_work=completed))
        self.call(transition('record_created', successor_thread_id=SUCCESSOR,
                             successor_id_kind='thread_id', project_id=PROJECT, tool_ref='readback'))
        receipt_path = mac.root('handoffs') / SOURCE / 'CREATION-RECEIPT.json'
        receipt = json.loads(receipt_path.read_text(encoding='utf-8'))
        self.call(drained_transition('release_ownership', completed_work=completed,
                                     checkpoint_sha256=receipt['handoff_sha256'],
                                     successor_thread_id=SUCCESSOR, project_id=PROJECT))
        self.assertGreater(receipt_path.stat().st_size, handoff.MAX_REQUEST_BYTES)
        receipt = json.loads(receipt_path.read_text(encoding='utf-8'))
        accepted = self.call(transition('accept_ownership', successor_thread_id=SUCCESSOR,
                             project_id=PROJECT, release_id=receipt['ownership_release']['release_id'],
                             handoff_sha256=receipt['handoff_sha256']), SUCCESSOR)
        self.assertTrue(accepted['ownership_accepted'])

    def test_request_file_and_unsafe_inputs(self):
        tasks = mac.root('tasks', create=True)
        request = tasks / 'request.json'
        request.write_text('{"action":"status"}')
        request.chmod(0o600)
        self.assertEqual(handoff._read_request(argparse.Namespace(request_file=str(request)))['action'], 'status')
        request.chmod(0o644)
        with self.assertRaises(OSError):
            handoff._read_request(argparse.Namespace(request_file=str(request)))
        request.chmod(0o600)
        hardlink = tasks / 'hardlink'
        os.link(request, hardlink)
        with self.assertRaises(OSError):
            mac.read_file('tasks', request, 100)
        hardlink.unlink()
        link = tasks / 'link'
        link.symlink_to(request)
        for bad in (link, tasks / '..' / 'outside', self.home / 'outside'):
            with self.subTest(path=bad), self.assertRaises(OSError):
                mac.read_file('tasks', bad, 100)

    def test_latch_persists_and_unsafe_state_blocks(self):
        path = mac.root('rotation', create=True) / (SOURCE + '.json')
        state = {'session_id': SOURCE}
        rotation._latch_reasons(path, SOURCE, state, ['modelsteps>=450'])
        self.assertTrue(rotation._load_state(path, SOURCE)['sticky_rotation_required'])
        path.with_suffix('.sticky.json').chmod(0o644)
        with patch.dict(os.environ, {'CODEX_THREAD_ID': SOURCE}):
            result = rotation.inspect_rotation()
        self.assertIsNone(result['rotation_required'])
        self.assertTrue(result['rotation_pending'])
        self.assertIn('state_error', result['rotation']['coverage'])

    def test_acl_and_volume_rejections_are_fail_closed(self):
        with patch.object(mac, '_local', side_effect=mac.MacPathError('nonlocal')):
            with self.assertRaises(mac.MacPathError):
                mac.root('handoffs', create=True)
        with patch.object(mac, '_no_acl', side_effect=mac.MacPathError('ACL')):
            with self.assertRaises(mac.MacPathError):
                mac.root('handoffs', create=True)

    def test_unsafe_ancestor_mode_owner_and_acl_block(self):
        from types import SimpleNamespace
        real_fstat = os.fstat
        self.home.chmod(0o720)
        with self.assertRaises(OSError):
            mac.root('handoffs', create=True)
        self.home.chmod(0o700)
        def wrong_owner(fd):
            st = real_fstat(fd)
            return SimpleNamespace(st_mode=st.st_mode, st_uid=123456789)
        with patch.object(mac.os, 'fstat', side_effect=wrong_owner):
            with self.assertRaises(OSError):
                mac.root('handoffs', create=True)

    def test_ancestor_acl_accepts_only_denies(self):
        libc = MagicMock()
        libc.acl_get_fd_np.return_value = 123
        def check(tag):
            def entry(_acl, selector, _out):
                if selector == 0:
                    return 0
                ctypes.set_errno(errno.EINVAL)
                return -1
            def tag_type(_entry, out):
                ctypes.cast(out, ctypes.POINTER(ctypes.c_int))[0] = tag
                return 0
            libc.acl_get_entry.side_effect = entry
            libc.acl_get_tag_type.side_effect = tag_type
            with patch.object(mac.ctypes, 'CDLL', return_value=libc):
                real_deny_only_acl(1)
        check(2)
        for tag in (1, 999):
            with self.subTest(tag=tag), self.assertRaises(mac.MacPathError):
                check(tag)
        libc.acl_get_fd_np.return_value = None
        def missing(*_):
            ctypes.set_errno(errno.ENOENT)
            return None
        libc.acl_get_fd_np.side_effect = missing
        with patch.object(mac.ctypes, 'CDLL', return_value=libc):
            real_deny_only_acl(1)
        with patch.object(mac, '_deny_only_acl', side_effect=mac.MacPathError('unsafe ACL')):
            with self.assertRaises(OSError):
                mac.root('handoffs', create=True)

    def test_invalid_and_incomplete_sticky_records_block(self):
        path = mac.root('rotation', create=True) / (SOURCE + '.json')
        good = {'session_id': SOURCE, 'sticky_rotation_required': True,
                'sticky_reasons': ['modelsteps>=450']}
        for bad in ({'session_id': SOURCE}, {**good, 'sticky_rotation_required': 'true'},
                    {**good, 'sticky_reasons': [4]}, {**good, 'session_id': SUCCESSOR}):
            path.write_text(json.dumps(good), encoding='utf-8')
            path.chmod(0o600)
            sticky = path.with_suffix('.sticky.json')
            sticky.write_text(json.dumps(bad), encoding='utf-8')
            sticky.chmod(0o600)
            with self.subTest(bad=bad), self.assertRaises(OSError):
                rotation._load_state(path, SOURCE)
        sticky.unlink()
        with self.assertRaises(OSError):
            rotation._load_state(path, SOURCE)
        with patch.object(mac, 'read_file', side_effect=PermissionError('denied')):
            with self.assertRaises(PermissionError):
                rotation._load_state(path, SOURCE)

    def test_oversized_rotation_record_blocks_even_with_valid_json_prefix(self):
        state = mac.root('rotation', create=True) / (SOURCE + '.json')
        sticky = state.with_suffix('.sticky.json')
        record = {'session_id': SOURCE, 'sticky_rotation_required': False, 'sticky_reasons': []}
        raw = json.dumps(record).encode('utf-8')
        at_limit = raw.ljust(1024 * 1024, b' ')
        env = {'CODEX_THREAD_ID': SOURCE, 'CODEX_HOME': str(self.home / 'codex')}

        for oversized in (state, sticky):
            with self.subTest(record=oversized.name):
                for path in (state, sticky):
                    path.write_bytes(at_limit if path == oversized else raw)
                    path.chmod(0o600)
                self.assertFalse(rotation._load_state(state, SOURCE)['sticky_rotation_required'])

                # The extra byte read by mac.read_file is whitespace. The corrupt suffix
                # begins after that byte, leaving a valid JSON prefix in the bounded read.
                oversized.write_bytes(at_limit + b' corrupt suffix')
                result = rotation.inspect_rotation(environ=env)
                self.assertTrue(result['rotation_pending'])
                self.assertIsNone(result['rotation_required'])
                self.assertIn('state_error', result['rotation']['coverage'])

    def test_observed_thresholds_survive_lock_and_write_failures(self):
        codex = self.home / 'codex'
        sessions = codex / 'sessions'
        sessions.mkdir(parents=True)
        session = sessions / (SOURCE + '.jsonl')
        session.write_text(json.dumps({'type': 'session_meta', 'payload': {'id': SOURCE}}) + '\n')
        with session.open('ab') as stream:
            stream.truncate(rotation.FILE_LIMIT)
        state_path = mac.root('rotation', create=True) / (SOURCE + '.json')
        rotation._latch_reasons(state_path, SOURCE, {'session_id': SOURCE}, ['modelsteps>=450'])
        lock = state_path.with_suffix('.lock')
        lock.write_text('other', encoding='ascii')
        lock.chmod(0o600)
        env = {'CODEX_THREAD_ID': SOURCE, 'CODEX_HOME': str(codex)}
        result = rotation.inspect_rotation({'session': {'file': str(session)}}, env)
        self.assertTrue(result['rotation_pending'])
        self.assertTrue(result['rotation_required'])
        self.assertEqual(set(result['rotation']['reasons']), {'modelsteps>=450', 'session_file_bytes>=500MiB'})
        lock.unlink()
        session.write_text(json.dumps({'type': 'session_meta', 'payload': {'id': SOURCE}}) + '\n' +
                           json.dumps({'type': 'event_msg', 'payload': {'type': 'token_count', 'info':
                           {'last_token_usage': {'input_tokens': 500000}}}}) + '\n')
        with patch.object(rotation, '_atomic_state', side_effect=OSError('write failed')):
            result = rotation.inspect_rotation({'session': {'file': str(session)}}, env)
        self.assertTrue(result['rotation_pending'])
        self.assertTrue(result['rotation_required'])
        self.assertIn('latest_step_input_tokens>=500000', result['rotation']['reasons'])
        self.assertIn('modelsteps>=450', result['rotation']['reasons'])
