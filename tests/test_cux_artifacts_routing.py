"""Exercise the PowerShell routing commands with a bound test project."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_cux_artifacts_environment import project_environment

import cux_artifacts_binding as binding
import cux_artifacts_migration as migration
import cux_artifacts_project as project
import cux_artifacts_request as request_reader


ROOT = Path(__file__).resolve().parents[1]
PWSH = shutil.which('pwsh')


class RequestMarkerTests(unittest.TestCase):
    task_id = 'e972e3bf-4933-4ee9-83a8-b03b178f640b'

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.env, _ = project_environment(self.base)
        with patch.dict(os.environ, self.env, clear=True):
            self.ctx = project.resolve_project_context()
            binding.assign_owner({
                'object': f'tasks/{self.task_id}', 'host_id': self.ctx.host_id,
                'exclusive': True, 'basis': 'isolated test', 'evidence_ref': 'isolated test',
            })

    def _attest(self, unit, members):
        migration.attest_unit(self.ctx, unit, {
            'kind': 'new', 'evidence_ref': 'request-marker-regression',
            'revision': 'request-marker-regression-v1',
            'members': {member: None for member in members},
        })

    def _write_complete(self, unit, files):
        with patch.dict(os.environ, self.env, clear=True):
            self._attest(unit, files)
            migration.write_unit(self.ctx, unit, files)
            member = next(iter(files))
            return project.project_artifact_path(self.ctx, unit + '/' + member)

    def _write_interrupted(self, unit, member, payload):
        with patch.dict(os.environ, self.env, clear=True):
            self._attest(unit, (member,))
            original_put = migration._put_marker
            writes = 0

            def interrupt_before_completion(ctx, marker_unit, marker, **kwargs):
                nonlocal writes
                writes += 1
                if writes == 2:
                    raise OSError('simulated interruption before completion marker')
                return original_put(ctx, marker_unit, marker, **kwargs)

            with patch.object(migration, '_put_marker', side_effect=interrupt_before_completion):
                with self.assertRaisesRegex(OSError, 'simulated interruption'):
                    migration.write_unit(self.ctx, unit, {member: payload})
            marker, _ = migration._read_marker(self.ctx, unit)
            self.assertEqual(marker['state'], 'started')
            return project.project_artifact_path(self.ctx, unit + '/' + member)

    def test_task_and_nested_stage_markers_both_gate_interrupted_reads(self):
        cases = ((self.task_id, '', 'stage/request.json'),
                 ('c31183ad-bdc5-4db4-b6ef-1d5930790ed9', '/stage', 'request.json'))
        for task_id, suffix, member in cases:
            with patch.dict(os.environ, self.env, clear=True):
                binding.assign_owner({
                    'object': f'tasks/{task_id}', 'host_id': self.ctx.host_id,
                    'exclusive': True, 'basis': 'isolated test', 'evidence_ref': 'isolated test',
                })
            unit = f'tasks/{task_id}' + suffix
            with self.subTest(unit=unit):
                path = self._write_interrupted(unit, member, b'{"action":"status"}')
                with patch.dict(os.environ, self.env, clear=True):
                    with self.assertRaisesRegex(request_reader.RequestFileError, 'not complete'):
                        request_reader.read_request_file(path, 1024)

    def test_nested_stage_marker_proves_the_exact_request_revision(self):
        task = f'tasks/{self.task_id}'
        self._write_complete(task, {'task.json': b'parent task'})
        unit = task + '/stage'
        path = self._write_complete(unit, {'request.json': b'confirmed'})
        with patch.dict(os.environ, self.env, clear=True):
            self.assertEqual(request_reader.read_request_file(path, 1024), b'confirmed')
            project.atomic_write_project_artifact(self.ctx, unit + '/request.json', b'changed')
            with self.assertRaisesRegex(request_reader.RequestFileError, 'confirmed revision'):
                request_reader.read_request_file(path, 1024)

    def test_double_task_and_stage_membership_is_rejected_even_with_equal_hashes(self):
        task = f'tasks/{self.task_id}'
        stage = task + '/stage'
        with patch.dict(os.environ, self.env, clear=True):
            self._attest(task, ('stage/request.json',))
            self._attest(stage, ('request.json',))
            migration.write_unit(self.ctx, task, {'stage/request.json': b'confirmed'})
            path = project.project_artifact_path(self.ctx, task + '/stage/request.json')
            marker, _ = migration._read_marker(self.ctx, stage)
            marker.update(state='complete', hashes={
                'request.json': hashlib.sha256(b'confirmed').hexdigest(),
            })
            migration._put_marker(self.ctx, stage, marker)
            with self.assertRaisesRegex(request_reader.RequestFileError, 'ambiguous|one attested'):
                request_reader.read_request_file(path, 1024)

    def test_marker_change_during_read_is_rejected(self):
        unit = f'tasks/{self.task_id}'
        path = self._write_complete(unit, {'request.json': b'confirmed'})
        original_read = request_reader._read_bounded

        def change_marker_after_read(*args, **kwargs):
            data = original_read(*args, **kwargs)
            marker, _ = migration._read_marker(self.ctx, unit)
            migration._put_marker(self.ctx, unit, dict(marker, evidence_ref='changed-during-read'))
            return data

        with patch.dict(os.environ, self.env, clear=True):
            with patch.object(request_reader, '_read_bounded', side_effect=change_marker_after_read):
                with self.assertRaisesRegex(request_reader.RequestFileError, 'marker changed'):
                    request_reader.read_request_file(path, 1024)

    def test_unmarked_task_and_stage_requests_remain_readable(self):
        task = f'tasks/{self.task_id}'
        with patch.dict(os.environ, self.env, clear=True):
            cases = ((task + '/request.json', b'task request'),
                     (task + '/stage/request.json', b'stage request'))
            for relative, payload in cases:
                with self.subTest(relative=relative):
                    project.atomic_write_project_artifact(self.ctx, relative, payload)
                    path = project.project_artifact_path(self.ctx, relative)
                    self.assertEqual(request_reader.read_request_file(path, 1024), payload)


@unittest.skipUnless(PWSH, 'PowerShell 7 is required')
class RoutingStorageTests(unittest.TestCase):
    def test_project_binding_machine_identity_and_reviews(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            env, telemetry = project_environment(root)
            runtime = root / 'runtime'
            scripts = runtime / 'scripts'
            tools = runtime / 'cux-v3' / 'tools'
            scripts.mkdir(parents=True)
            tools.mkdir(parents=True)
            for name in ('Cux.Common.ps1', 'record-routing.ps1', 'routing-report.ps1',
                         'daily-learning-review.ps1'):
                shutil.copy2(ROOT / 'scripts' / name, scripts / name)
            for name in ('cux_artifacts_routing.py', 'cux_artifacts_project.py', 'cux_artifacts_binding.py',
                         'cux_artifacts_binding_core.py', 'cux_artifacts_machine.py', 'cux_artifacts_request.py',
                         'cux_artifacts_git.py', 'cux_artifacts_git_core.py', 'cux_handoff_context.py'):
                shutil.copy2(ROOT / 'cux-v3' / 'tools' / name, tools / name)
            shutil.copy2(ROOT / 'cux-v3' / 'registry.json', runtime / 'cux-v3' / 'registry.json')
            legacy = runtime / 'shared-state' / 'routing-events' / 'foreign.jsonl'
            legacy.parent.mkdir(parents=True)
            legacy.write_text('legacy must remain unread and unchanged\n', encoding='utf-8')

            def invoke(script, *args, environment=env):
                return subprocess.run([PWSH, '-NoProfile', '-NonInteractive', '-File', str(scripts / script), *args],
                                      cwd=root, env=environment, capture_output=True, text=True, timeout=60)

            def output(result):
                self.assertEqual(result.returncode, 0, result.stderr)
                return json.loads(result.stdout)

            invalid_env = dict(env, CODEX_THREAD_ID='12345678-1234-1234-1234-123456789fff')
            record_args = ('-TaskSignature', 'test.routing', '-BaseClass', 'simple',
                           '-CoordinatorProfile', 'adequate_current_main', '-Outcome', 'success')
            self.assertNotEqual(invoke('record-routing.ps1', *record_args, environment=invalid_env).returncode, 0)
            self.assertNotEqual(invoke('routing-report.ps1', environment=invalid_env).returncode, 0)
            self.assertFalse((telemetry.parent / 'routing-events.jsonl').exists())
            self.assertEqual(output(invoke('routing-report.ps1'))['accepted_events'], 0)

            recorded = output(invoke('record-routing.ps1', *record_args))
            log = Path(recorded['log'])
            self.assertEqual(log, telemetry.parent / 'routing-events.jsonl')
            event = json.loads(log.read_text(encoding='utf-8'))
            self.assertEqual(event['machine_id'], recorded['machine_id'])
            foreign = dict(event, machine_id='0' * 24, event_id='12345678-1234-1234-1234-123456789aaa')
            if foreign['machine_id'] == event['machine_id']:
                foreign['machine_id'] = '1' * 24
            bridge = [sys.executable, '-I', '-B', str(tools / 'cux_artifacts_routing.py')]
            before = log.read_bytes()
            rejected = subprocess.run(bridge + ['record'], input=json.dumps({'event': foreign}),
                                      cwd=root, env=env, capture_output=True, text=True, timeout=30)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertEqual(log.read_bytes(), before)
            rejected_review = subprocess.run(bridge + ['review'], input=json.dumps({'report': {'reviewer_machine_id': foreign['machine_id']}}),
                                             cwd=root, env=env, capture_output=True, text=True, timeout=30)
            self.assertNotEqual(rejected_review.returncode, 0)
            with log.open('a', encoding='utf-8') as stream:
                stream.write(json.dumps(foreign) + '\n')
            report = output(invoke('routing-report.ps1'))
            self.assertEqual((report['input_lines'], report['accepted_events'], report['malformed_events']), (2, 1, 1))
            self.assertEqual(report['skipped_reasons'][0]['reason'], 'machine_id_mismatch')
            quiet = output(invoke('daily-learning-review.ps1', '-WriteReport'))
            self.assertEqual(quiet['status'], 'QUIET_INSUFFICIENT_DATA')
            self.assertIsNone(quiet['report'])
            self.assertFalse((telemetry.parent / 'daily-reviews').exists())
            diagnostic = output(invoke('daily-learning-review.ps1', '-WriteReport', '-Diagnostic'))
            review = Path(diagnostic['report'])
            self.assertEqual(review.parent, telemetry.parent / 'daily-reviews')
            self.assertEqual(json.loads(review.read_text(encoding='utf-8'))['reviewer_machine_id'], event['machine_id'])
            self.assertEqual(legacy.read_text(encoding='utf-8'), 'legacy must remain unread and unchanged\n')
            self.assertEqual(list(legacy.parent.iterdir()), [legacy])


if __name__ == '__main__':
    unittest.main()
