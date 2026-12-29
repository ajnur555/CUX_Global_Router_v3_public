"""POSIX simulation; native Darwin mount and ACL APIs require native smoke."""
import argparse
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cux-v3/tools'))
import cux_artifacts_binding as binding
import cux_artifacts_migration as migration
import cux_artifacts_project as project
import cux_handoff as handoff
import cux_handoff_machine as handoff_machine
import cux_handoff_store as handoff_store
import cux_macos_fs as mac
import cux_rotation as rotation
import cux_rotation_store as rotation_store
from test_cux_handoff import SOURCE, SUCCESSOR, PROJECT, prepare_request, transition, drained_transition

real_deny_only_acl = mac._deny_only_acl


@unittest.skipUnless(os.name == 'posix', 'POSIX simulation')
class DarwinStorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name).resolve()
        self.home = Path(self.tmp.name) / 'account'
        self.home.mkdir(mode=0o700)
        self.project_root = self.base / 'project'
        self.project_root.mkdir()
        self.codex_home = self.base / 'codex'
        sessions = self.codex_home / 'sessions'
        sessions.mkdir(parents=True)
        self.project_id = str(uuid.uuid4())
        self.transcripts = {}
        for thread_id in (SOURCE, SUCCESSOR):
            transcript = sessions / ('rollout-' + thread_id + '.jsonl')
            transcript.write_text(json.dumps({'type': 'session_meta', 'payload': {
                'id': thread_id, 'session_id': thread_id, 'cwd': str(self.project_root),
                'runtime_workspace_roots': [str(self.project_root)]}}) + '\n', encoding='utf-8')
            self.transcripts[thread_id] = transcript
        (self.codex_home / 'config.toml').write_text(
            'model = "gpt-6.3-astra"\nmodel_reasoning_effort = "xhigh"\n', encoding='utf-8')
        trusted = mac._trusted_ancestor
        def simulated_ancestors(path):
            if Path(path) == self.home or self.home in Path(path).parents:
                return trusted(path)
        self.patches = [patch.object(migration, 'sys', SimpleNamespace(platform='darwin')),
                        patch.object(mac, '_home', return_value=self.home),
                        patch.object(mac, '_local'), patch.object(mac, '_no_acl'),
                        patch.object(mac, '_deny_only_acl'),
                        patch.object(mac, '_trusted_ancestor', side_effect=simulated_ancestors)]
        for item in self.patches:
            item.start()
        self.addCleanup(self.tmp.cleanup)
        for item in self.patches:
            self.addCleanup(item.stop)
        self.base_env = patch.dict(os.environ, {
            'CODEX_THREAD_ID': SOURCE, 'CODEX_HOME': str(self.codex_home),
            'XDG_DATA_HOME': str(self.base / 'xdg'),
        })
        self.base_env.start()
        self.addCleanup(self.base_env.stop)
        self.ctx = self.bind_session(SOURCE)
        self.successor_ctx = self.bind_session(SUCCESSOR)

    def call(self, request, thread=SOURCE):
        with patch.dict(os.environ, {'CODEX_THREAD_ID': thread, 'CODEX_HOME': str(self.codex_home)}):
            return handoff.handle(request)

    def bind_session(self, thread_id):
        with patch.dict(os.environ, {'CODEX_THREAD_ID': thread_id, 'CODEX_HOME': str(self.codex_home)}):
            return binding.bind({
                'thread': {'id': thread_id, 'hostId': 'local', 'cwd': str(self.project_root)},
                'project': {'projectId': self.project_id, 'hostId': 'local',
                            'path': str(self.project_root), 'rootPaths': [str(self.project_root)],
                            'catalog_complete': True},
                'membership': {'id': thread_id, 'projectId': self.project_id, 'hostId': 'local',
                               'cwd': str(self.project_root), 'history_complete': True},
                'native_ref': 'test-project-readback', 'connection': 'not_connected',
                'device_id': None, 'device_ref': None, 'owners': [],
                'registration_operator': None,
            })

    def assign_owner(self, thread_id, unit):
        ctx = self.ctx if thread_id == SOURCE else self.successor_ctx
        with patch.dict(os.environ, {'CODEX_THREAD_ID': thread_id, 'CODEX_HOME': str(self.codex_home)}):
            binding.assign_owner({
                'object': unit, 'host_id': ctx.host_id, 'exclusive': True,
                'basis': 'test project owner', 'evidence_ref': 'test:owner-readback',
            })

    def prepare_handoff_unit(self):
        unit = 'handoffs/' + SOURCE
        self.assign_owner(SOURCE, unit)
        self.assign_owner(SUCCESSOR, unit)
        with patch.dict(os.environ, {'CODEX_THREAD_ID': SOURCE, 'CODEX_HOME': str(self.codex_home)}):
            migration.attest_unit(self.ctx, unit, {
                'kind': 'new', 'evidence_ref': 'test:bound-handoff', 'revision': 'new',
                'members': {name: None for name in handoff_store.MEMBERS},
            })

    def begin_handoff(self, completed=None):
        self.prepare_handoff_unit()
        with patch.dict(os.environ, self.rotation_env()):
            handoff_machine.confirm_transition()
        request = prepare_request(project_id=self.project_id)
        if completed is not None:
            request['completed_work'] = completed
        prepared = self.call(request)['receipt']
        native_identity = {'host_id': self.ctx.host_id, 'project_id': self.project_id,
                           'cwd': str(self.project_root)}
        self.call(drained_transition(
            'mark_pending_creation', completed_work=(
                completed if completed is not None else request['completed_work']),
            native_identity=native_identity))
        self.call(transition('record_created', successor_thread_id=SUCCESSOR,
                             successor_id_kind='thread_id', project_id=self.project_id,
                             tool_ref='test:successor-readback'))
        return prepared

    def rotation_env(self):
        return {'CODEX_THREAD_ID': SOURCE, 'CODEX_HOME': str(self.codex_home)}

    def rotation_request(self, **metrics):
        return {'session': {'id': SOURCE, 'file': str(self.transcripts[SOURCE]), **metrics}}

    def attest_rotation(self, *, kind='new', legacy_files=None):
        unit = f'rotation/{self.ctx.host_id}/{SOURCE}'
        if kind == 'new':
            evidence = {'kind': 'new', 'evidence_ref': 'test:bound-rotation',
                        'revision': 'new', 'members': dict.fromkeys((SOURCE + '.json', SOURCE + '.sticky.json'))}
        else:
            old = mac.root('rotation', create=True)
            evidence = {'kind': 'legacy', 'evidence_ref': 'test:legacy-rotation',
                        'revision': 'legacy', 'members': {
                            name: {'paths': [str(old / name)], 'sha256': hashlib.sha256(data).hexdigest()}
                            for name, data in legacy_files.items()
                        }}
        with patch.dict(os.environ, self.rotation_env()):
            migration.attest_unit(self.ctx, unit, evidence)
        return unit

    def rotation_path(self, unit=None):
        unit = unit or f'rotation/{self.ctx.host_id}/{SOURCE}'
        return project.project_artifact_path(self.ctx, unit + '/' + SOURCE + '.json')

    def test_production_path_release_and_accept(self):
        self.begin_handoff()
        receipt_path = project.project_artifact_path(
            self.ctx, 'handoffs/' + SOURCE + '/CREATION-RECEIPT.json')
        receipt = json.loads(receipt_path.read_text())
        released = self.call(drained_transition(
            'release_ownership', checkpoint_sha256=receipt['handoff_sha256'],
            successor_thread_id=SUCCESSOR, project_id=self.project_id))
        self.assertTrue(released['ownership_released'])
        receipt = json.loads(receipt_path.read_text())
        accepted = self.call(transition(
            'accept_ownership', successor_thread_id=SUCCESSOR, project_id=self.project_id,
            release_id=receipt['ownership_release']['release_id'],
            handoff_sha256=receipt['handoff_sha256']), SUCCESSOR)
        self.assertTrue(accepted['ownership_accepted'])
        self.assertEqual(receipt_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(receipt_path.parent.stat().st_mode & 0o777, 0o700)
        self.assertTrue(receipt_path.is_relative_to(self.project_root / '.cux' / 'handoffs'))

    def test_large_utf8_receipt_survives_release_and_accept(self):
        completed = [str(i) + '界' * 450 for i in range(13)]
        request = prepare_request(completed_work=completed)
        request['project_id'] = self.project_id
        self.assertLess(len(json.dumps(request, ensure_ascii=False).encode()), handoff.MAX_REQUEST_BYTES)
        self.begin_handoff(completed)
        receipt_path = project.project_artifact_path(
            self.ctx, 'handoffs/' + SOURCE + '/CREATION-RECEIPT.json')
        receipt = json.loads(receipt_path.read_text(encoding='utf-8'))
        released = self.call(drained_transition(
            'release_ownership', completed_work=completed,
            checkpoint_sha256=receipt['handoff_sha256'],
            successor_thread_id=SUCCESSOR, project_id=self.project_id))
        self.assertTrue(released['ownership_released'])
        self.assertGreater(receipt_path.stat().st_size, handoff.MAX_REQUEST_BYTES)
        receipt = json.loads(receipt_path.read_text(encoding='utf-8'))
        accepted = self.call(transition(
            'accept_ownership', successor_thread_id=SUCCESSOR, project_id=self.project_id,
            release_id=receipt['ownership_release']['release_id'],
            handoff_sha256=receipt['handoff_sha256']), SUCCESSOR)
        self.assertTrue(accepted['ownership_accepted'])

    def test_request_file_and_unsafe_inputs(self):
        task_id = str(uuid.uuid4())
        unit = 'tasks/' + task_id
        self.assign_owner(SOURCE, unit)
        payload = b'{"action":"status"}'
        with patch.dict(os.environ, {'CODEX_THREAD_ID': SOURCE, 'CODEX_HOME': str(self.codex_home)}):
            migration.attest_unit(self.ctx, unit, {
                'kind': 'new', 'evidence_ref': 'test:bound-request', 'revision': 'new',
                'members': {'request.json': None},
            })
            migration.write_unit(self.ctx, unit, {'request.json': payload})
        request = project.project_artifact_path(self.ctx, unit + '/request.json')
        self.assertEqual(handoff._read_request(argparse.Namespace(request_file=str(request)))['action'], 'status')
        request_link = request.with_name('request-hardlink.json')
        os.link(request, request_link)
        with self.assertRaises(handoff.HandoffError):
            handoff._read_request(argparse.Namespace(request_file=str(request)))
        request_link.unlink()

        tasks = mac.root('tasks', create=True)
        unsafe_request = tasks / 'request.json'
        unsafe_request.write_bytes(payload)
        unsafe_request.chmod(0o600)
        with self.assertRaises(handoff.HandoffError):
            handoff._read_request(argparse.Namespace(request_file=str(unsafe_request)))
        hardlink = tasks / 'hardlink'
        os.link(unsafe_request, hardlink)
        with self.assertRaises(OSError):
            mac.read_file('tasks', unsafe_request, 100)
        hardlink.unlink()
        link = tasks / 'link'
        link.symlink_to(unsafe_request)
        for bad in (link, tasks / '..' / 'outside', self.home / 'outside'):
            with self.subTest(path=bad), self.assertRaises(OSError):
                mac.read_file('tasks', bad, 100)

    def test_attested_legacy_rotation_read_is_read_only(self):
        old = mac.root('rotation', create=True)
        records = {
            SOURCE + '.json': {'session_id': SOURCE,
                               'sticky_rotation_required': False, 'sticky_reasons': []},
            SOURCE + '.sticky.json': {'session_id': SOURCE,
                                      'sticky_rotation_required': True,
                                      'sticky_reasons': ['modelsteps>=585']},
        }
        contents = {name: json.dumps(record).encode('utf-8') for name, record in records.items()}
        for name, data in contents.items():
            path = old / name
            path.write_bytes(data)
            path.chmod(0o600)
        unit = self.attest_rotation(kind='legacy', legacy_files=contents)
        self.assertEqual(migration.read_unit(self.ctx, unit), contents)
        self.assertFalse(self.rotation_path(unit).exists())
        result = rotation.inspect_rotation(self.rotation_request(), self.rotation_env())
        self.assertTrue(result['rotation_required'])
        self.assertIn('modelsteps>=585', result['rotation']['reasons'])
        self.assertEqual({name: (old / name).read_bytes() for name in contents}, contents)

    def test_latch_persists_and_lost_or_corrupt_state_blocks(self):
        unit = self.attest_rotation()
        result = rotation.inspect_rotation(self.rotation_request(modelsteps=585), self.rotation_env())
        self.assertTrue(result['rotation_required'])
        path = self.rotation_path(unit)
        sticky = path.with_name(SOURCE + '.sticky.json')
        self.assertTrue(path.is_file())
        self.assertTrue(sticky.is_file())
        path.unlink()
        result = rotation.inspect_rotation(self.rotation_request(), self.rotation_env())
        self.assertTrue(result['rotation_required'])
        self.assertTrue(result['rotation_pending'])
        self.assertFalse(path.exists())
        sticky.write_bytes(b'{"damaged":')
        result = rotation.inspect_rotation(self.rotation_request(), self.rotation_env())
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
        unit = self.attest_rotation()
        path = self.rotation_path(unit)
        good = {'session_id': SOURCE, 'sticky_rotation_required': True,
                'sticky_reasons': ['modelsteps>=585']}
        prior = None
        for bad in ({**good, 'sticky_rotation_required': 'true'},
                    {**good, 'sticky_reasons': [4]}, {**good, 'session_id': SUCCESSOR}):
            files = {SOURCE + '.json': json.dumps(good).encode('utf-8'),
                     SOURCE + '.sticky.json': json.dumps(bad).encode('utf-8')}
            with patch.dict(os.environ, self.rotation_env()):
                migration.write_unit(self.ctx, unit, files, expected=prior)
                rotation._state_dir(self.rotation_request(), self.rotation_env())
            with self.subTest(bad=bad), self.assertRaises(OSError):
                rotation._load_state(path, SOURCE)
            prior = files
        sticky = path.with_name(SOURCE + '.sticky.json')
        sticky.unlink()
        with self.assertRaises(OSError):
            rotation._load_state(path, SOURCE)

    def test_oversized_rotation_record_blocks_even_with_valid_json_prefix(self):
        unit = self.attest_rotation()
        state = self.rotation_path(unit)
        sticky = state.with_suffix('.sticky.json')
        record = {'session_id': SOURCE, 'sticky_rotation_required': False, 'sticky_reasons': []}
        raw = json.dumps(record).encode('utf-8')
        at_limit = raw.ljust(1024 * 1024, b' ')
        prior = None

        for oversized in (state, sticky):
            with self.subTest(record=oversized.name):
                files = {SOURCE + '.json': at_limit if state == oversized else raw,
                         SOURCE + '.sticky.json': at_limit if sticky == oversized else raw}
                with patch.dict(os.environ, self.rotation_env()):
                    migration.write_unit(self.ctx, unit, files, expected=prior)
                    path = rotation._state_path(
                        rotation._state_dir(self.rotation_request(), self.rotation_env()), SOURCE)
                prior = files
                self.assertFalse(rotation._load_state(path, SOURCE)['sticky_rotation_required'])

                damaged = dict(files)
                damaged[oversized.name] = at_limit + b' corrupt suffix'
                with patch.dict(os.environ, self.rotation_env()):
                    migration.write_unit(self.ctx, unit, damaged, expected=prior)
                prior = damaged
                result = rotation.inspect_rotation(self.rotation_request(), self.rotation_env())
                self.assertTrue(result['rotation_pending'])
                self.assertIsNone(result['rotation_required'])
                self.assertIn('state_error', result['rotation']['coverage'])

    def test_observed_thresholds_survive_lock_and_write_failures(self):
        unit = self.attest_rotation()
        session = self.transcripts[SOURCE]
        with session.open() as stream:
            session_meta = stream.readline()
        with session.open('ab') as stream:
            stream.truncate(rotation.FILE_LIMIT)
        state_path = self.rotation_path(unit)
        with patch.dict(os.environ, self.rotation_env()):
            path = rotation._state_path(rotation._state_dir(self.rotation_request(), self.rotation_env()), SOURCE)
            rotation._latch_reasons(path, SOURCE, {'session_id': SOURCE}, ['modelsteps>=585'])
        lock_relative = f'locks/{self.ctx.host_id}/{unit}/.rotation.lock'
        lock = project.project_artifact_path(self.ctx, lock_relative, create_parent=True)
        lock_link = lock.with_name('rotation-hardlink')
        os.link(lock, lock_link)
        result = rotation.inspect_rotation(self.rotation_request(), self.rotation_env())
        self.assertTrue(result['rotation_pending'])
        self.assertTrue(result['rotation_required'])
        self.assertEqual(set(result['rotation']['reasons']), {'modelsteps>=585', 'session_file_bytes>=650MiB'})
        lock_link.unlink()
        session.write_text(session_meta +
                           json.dumps({'type': 'event_msg', 'payload': {'type': 'token_count', 'info':
                           {'last_token_usage': {'input_tokens': 650000}}}}) + '\n')
        with patch.object(rotation, '_atomic_state', side_effect=OSError('write failed')):
            result = rotation.inspect_rotation(self.rotation_request(), self.rotation_env())
        self.assertTrue(result['rotation_pending'])
        self.assertTrue(result['rotation_required'])
        self.assertIn('latest_step_input_tokens>=650000', result['rotation']['reasons'])
        self.assertIn('modelsteps>=585', result['rotation']['reasons'])
