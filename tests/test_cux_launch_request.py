import io
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
from contextlib import redirect_stdout
from types import SimpleNamespace
import unittest
import uuid
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cux-v3/tools'))
import cux_artifacts_binding as project_binding
import cux_artifacts_project as project_artifacts
import cux_launch as launch
import cux_runner as runner
import cux_runner_request as request_files


class RequestFileTaskBindingTests(unittest.TestCase):
    def test_request_file_is_read_from_the_bound_project_task(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            project = base / 'project'
            project.mkdir()
            subprocess.run(['git', 'init', '-q', str(project)], check=True, capture_output=True)
            task = project / '.cux' / 'tasks' / 'task-1'
            task.mkdir(parents=True)
            request_path = task / 'request.json'
            request = {'argv': ['safe-command'], 'log_root': str(task / 'logs')}
            request_path.write_text(json.dumps(request), encoding='utf-8')
            codex_home = base / 'codex-home'
            sessions = codex_home / 'sessions'
            sessions.mkdir(parents=True)
            session_id = str(uuid.uuid4())
            (sessions / f'rollout-{session_id}.jsonl').write_text(json.dumps({
                'type': 'session_meta', 'payload': {
                    'id': session_id, 'session_id': session_id, 'cwd': str(project),
                    'runtime_workspace_roots': [str(project)], 'thread_source': 'agent_created_thread',
                    'source': {},
                },
            }) + '\n', encoding='utf-8')
            project_id = str(uuid.uuid4())
            environment = {
                'LOCALAPPDATA': str(base), 'XDG_DATA_HOME': str(base), 'HOME': str(base),
                'CODEX_HOME': str(codex_home), 'CODEX_THREAD_ID': session_id,
            }
            with patch.dict(os.environ, environment, clear=True):
                ctx = project_binding.bind({
                    'thread': {'id': session_id, 'hostId': 'local', 'cwd': str(project)},
                    'project': {'projectId': project_id, 'hostId': 'local', 'path': str(project),
                                'rootPaths': [str(project)], 'catalog_complete': True},
                    'membership': {'id': session_id, 'projectId': project_id, 'hostId': 'local',
                                   'cwd': str(project), 'history_complete': True},
                    'native_ref': 'test:request-file', 'connection': 'not_connected', 'device_id': None,
                    'device_ref': None, 'owners': [], 'registration_operator': None,
                })
                project_binding.assign_owner({
                    'object': 'tasks/task-1', 'host_id': ctx.host_id, 'exclusive': True,
                    'basis': 'test', 'evidence_ref': 'test',
                })
                loaded = request_files.load_request_file(
                    str(request_path), runner.validate_runner_storage_paths, encoding='utf-8')
            self.assertEqual(loaded, request)

    def test_request_file_task_must_match_runner_storage_task(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            request_path = root / '.cux' / 'tasks' / 'request-task' / 'request.json'
            request_path.parent.mkdir(parents=True)
            raw = json.dumps({'log_root': str(root / '.cux' / 'tasks' / 'storage-task' / 'logs')}).encode()
            context = SimpleNamespace(project_root=root, project_id='project-1', host_id='host-1')
            storage = SimpleNamespace(ctx=context, task_id='storage-task')
            with patch.object(request_files, '_confirmed_request_limit', return_value=(len(raw), False, context)), \
                    patch.object(request_files, '_read_confirmed_request', return_value=raw):
                with self.assertRaisesRegex(request_files.RequestFileError, 'does not match runner'):
                    request_files.load_request_file(
                        str(request_path), lambda request: storage, encoding='utf-8')

    def test_request_file_rejects_duplicate_fields(self):
        root = Path(tempfile.gettempdir()).resolve() / 'project'
        request_path = str(root / '.cux' / 'tasks' / 'task-1' / 'request.json')
        raw = b'{"argv": [], "argv": ["unexpected"]}'
        context = SimpleNamespace(project_root=root, project_id='project-1', host_id='host-1')
        storage = SimpleNamespace(ctx=context, task_id='task-1')
        with patch.object(request_files, '_confirmed_request_limit', return_value=(len(raw), False, context)), \
                patch.object(request_files, '_read_confirmed_request', return_value=raw):
            with self.assertRaisesRegex(request_files.RequestFileError, 'duplicate JSON key: argv'):
                request_files.load_request_file(
                    request_path, lambda request: storage, encoding='utf-8')

    def test_final_release_is_present_before_storage_validation(self):
        root = Path(tempfile.gettempdir()).resolve() / 'project'
        request_path = str(root / '.cux' / 'tasks' / 'task-1' / 'request.json')
        raw = b'{"argv": []}'
        context = SimpleNamespace(project_root=root, project_id='project-1', host_id='host-1')
        storage = SimpleNamespace(ctx=context, task_id='task-1')
        observed = {}

        def validate_storage(request):
            observed['final_release'] = request.get('final_release')
            return storage

        with patch.object(request_files, '_confirmed_request_limit', return_value=(len(raw), False, context)), \
                patch.object(request_files, '_read_confirmed_request', return_value=raw):
            request_files.load_request_file(request_path, validate_storage,
                                            encoding='utf-8', final_release=True)
        self.assertIs(observed['final_release'], True)

    def test_confirmed_legacy_request_read_does_not_start_runner_writes(self):
        root = Path(tempfile.gettempdir()).resolve() / 'project'
        request_path = str(root / '.cux' / 'tasks' / 'task-1' / 'request.json')
        raw = b'{"argv": []}'
        context = SimpleNamespace(project_root=root, project_id='project-1', host_id='host-1')
        storage = SimpleNamespace(ctx=context, task_id='task-1')
        with patch.object(request_files, '_confirmed_request_limit', return_value=(len(raw), True, context)), \
                patch.object(request_files, '_read_confirmed_request', return_value=raw):
            with self.assertRaisesRegex(request_files.RequestFileError, 'complete task migration'):
                request_files.load_request_file(
                    request_path, lambda request: storage, encoding='utf-8')

    def test_launch_cli_uses_confirmed_request_loader_and_storage_check(self):
        request = {'argv': ['safe-command']}
        path = str(Path(tempfile.gettempdir()).resolve() / 'project' / '.cux' / 'tasks' / 'task-1' / 'request.json')
        with patch.object(launch, 'load_request_file', return_value=request) as load, \
                patch.object(launch, 'launch', return_value={'status': 'completed'}) as execute, \
                redirect_stdout(io.StringIO()):
            self.assertEqual(launch.main(['--request-file', path]), 0)
        load.assert_called_once_with(path, launch.validate_runner_storage_paths,
                                     encoding='utf-8-sig', final_release=False)
        execute.assert_called_once_with(request)

    def test_runner_cli_uses_confirmed_request_loader_and_storage_check(self):
        request = {'argv': ['safe-command']}
        path = str(Path(tempfile.gettempdir()).resolve() / 'project' / '.cux' / 'tasks' / 'task-1' / 'request.json')
        with patch.object(runner, 'load_request_file', return_value=request) as load, \
                patch.object(runner, 'run_request', return_value={'status': 'completed'}) as execute, \
                patch.object(runner, 'attach_rotation', side_effect=lambda result, request: result), \
                redirect_stdout(io.StringIO()):
            self.assertEqual(runner.main(['--request-file', path]), 0)
        load.assert_called_once_with(path, runner.validate_runner_storage_paths,
                                     encoding='utf-8', final_release=False)
        execute.assert_called_once_with(request)

    def test_role_storage_refusal_happens_before_read_reservation(self):
        cases = (
            {'role': 'reviewer', 'packet': 'packet', 'ledger': 'ledger'},
            {'role': 'publisher', 'packet': 'packet', 'ledger': 'ledger', 'additional_read': True},
        )
        for request in cases:
            packet = {'role': request['role']}
            with self.subTest(role=request['role']), \
                    patch.object(launch, 'validate_packet', return_value=packet), \
                    patch.object(launch, 'bind_request'), \
                    patch.object(launch, 'validate_runner_storage_paths',
                                 side_effect=launch.RequestError('task storage is not confirmed')) as validate, \
                    patch.object(launch, 'reserve_read') as reserve, \
                    patch.object(launch, '_refresh_zone_binding') as refresh, \
                    patch.object(launch, 'run_request') as execute:
                with self.assertRaisesRegex(launch.RequestError, 'task storage is not confirmed'):
                    launch.launch(request)
                validate.assert_called_once_with(request)
                reserve.assert_not_called()
                refresh.assert_not_called()
                execute.assert_not_called()

    def test_stdin_request_path_remains_supported(self):
        request = {'argv': ['safe-command']}
        with patch.object(launch, 'launch', return_value={'status': 'completed'}) as launch_execute, \
                patch.object(runner, 'run_request', return_value={'status': 'completed'}) as runner_execute, \
                patch.object(runner, 'attach_rotation', side_effect=lambda result, request: result), \
                redirect_stdout(io.StringIO()):
            with patch.object(launch.sys, 'stdin', io.StringIO(json.dumps(request))):
                self.assertEqual(launch.main([]), 0)
            with patch.object(runner.sys, 'stdin', io.StringIO(json.dumps(request))):
                self.assertEqual(runner.main([]), 0)
        launch_execute.assert_called_once_with(request)
        runner_execute.assert_called_once_with(request)


@unittest.skipUnless(os.name == 'nt', 'requires native Windows path semantics')
class WindowsIoPathTests(unittest.TestCase):
    def test_io_path_is_idempotent_for_local_extended_drive_path(self):
        logical = Path(r'C:\project\.cux\tasks\task-1\request.json')
        extended = Path(r'\\?\C:\project\.cux\tasks\task-1\request.json')

        self.assertEqual(project_artifacts._io_path(logical), extended)
        self.assertEqual(project_artifacts._io_path(extended), extended)

    def test_io_path_rejects_nonlocal_and_malformed_paths(self):
        invalid_paths = (
            r'\\server\share\project\.cux\tasks\task-1\request.json',
            r'\\?\UNC\server\share\project\.cux\tasks\task-1\request.json',
            r'\\.\C:\project\.cux\tasks\task-1\request.json',
            r'\\?\Volume{00000000-0000-0000-0000-000000000000}\project',
            r'\\?\\?\C:\project\.cux\tasks\task-1\request.json',
            r'project\.cux\tasks\task-1\request.json',
            r'C:project\.cux\tasks\task-1\request.json',
            r'\project\.cux\tasks\task-1\request.json',
        )
        for value in invalid_paths:
            with self.subTest(path=value):
                with self.assertRaises(project_artifacts.ProjectArtifactPathError):
                    project_artifacts._io_path(Path(value))


if __name__ == '__main__':
    unittest.main()
