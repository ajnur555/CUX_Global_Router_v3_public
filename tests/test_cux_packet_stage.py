"""Exercise the packet's actual project migration and on-disk continuation."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch
import uuid

import test_cux_artifacts_migration as storage
import cux_artifacts_migration as migration
import cux_packet as packet


class ProjectStage(unittest.TestCase):
    owner = storage.MigrationTests.owner
    legacy_evidence = storage.MigrationTests.legacy_evidence

    def setUp(self):
        storage.MigrationTests.setUp(self)
        self.root = self.ctx.project_root
        self.path = None

    def packet_data(self, stage_id='stage-1'):
        source = self.root / 'source.txt'
        proof = self.root / 'proof.txt'
        source.write_bytes(b'source')
        proof.write_bytes(b'receipt')
        sha = lambda data: hashlib.sha256(data).hexdigest()
        ref = {'path': 'proof.txt', 'sha256': sha(proof.read_bytes())}
        return {'schema_version': 1, 'role': 'reviewer', 'stage_id': stage_id,
                'goal': 'review', 'revision': 'v1', 'environment_digest': 'env',
                'conditions_digest': 'conditions', 'source_root': str(self.root),
                'invariants': ['preserve'], 'criteria': ['check'], 'non_goals': ['publish'],
                'read_budget': 3, 'files': [{'path': 'source.txt', 'sha256': sha(source.read_bytes())}],
                'reviewer_delivery': dict(ref, available_chars=100, available_lines=10),
                'evidence': [dict(ref, scope='test', status='pass')]}

    def new_stage(self, ledger='ledger.json', state=None, future=(), packet_name='packet.json', nested=True):
        task = str(uuid.uuid4())
        self.owner('tasks', task)
        self.unit = f"tasks/{task}/{self.data['stage_id']}" if nested else f'tasks/{task}'
        self.path = self.root / '.cux' / self.unit / packet_name
        members = {packet_name: json.dumps(self.data).encode(), **dict.fromkeys(future)}
        for item in self.data['evidence']:
            members[item['path']] = (self.root / item['path']).read_bytes()
        if ledger is not None:
            members[ledger] = None if state is None else json.dumps(state).encode()
        migration.attest_unit(self.ctx, self.unit, {
            'kind': 'new', 'evidence_ref': 'test', 'revision': self.data['revision'],
            'members': dict.fromkeys(members)})
        migration.write_unit(self.ctx, self.unit, members)
        return self.path.parent / ledger if ledger is not None else None

    def save_revision(self):
        if self.path is None:
            self.new_stage(None if self.data['role'] == 'capability' else 'ledger.json')
            return
        prior = migration.read_unit(self.ctx, self.unit)
        files = dict(prior)
        files[self.path.name] = json.dumps(self.data).encode()
        for item in self.data['evidence']:
            files[item['path']] = (self.root / item['path']).read_bytes()
        if files != prior:
            migration.write_unit(self.ctx, self.unit, files, expected=prior)

    def replace_member(self, path, content):
        prior = migration.read_unit(self.ctx, self.unit)
        files = dict(prior)
        files[path.name] = content
        migration.write_unit(self.ctx, self.unit, files, expected=prior)

    def set_ledger_input(self, ledger, state):
        self.replace_member(ledger, json.dumps(state).encode())


class PacketStageTests(ProjectStage):

    def test_packet_and_ledger_at_task_root_continue_from_disk(self):
        self.data = self.packet_data()
        ledger = self.new_stage(nested=False)
        self.assertTrue(packet.stage.is_stage_path(self.path))
        self.assertNotEqual(self.unit.split('/')[1], self.data['stage_id'])
        validated = packet.validate_packet(self.path)
        self.assertEqual(validated['stage_id'], 'stage-1')
        self.assertEqual(packet.reserve_read(validated, ledger), 1)

        child = ("import sys; sys.path.insert(0, sys.argv[1]); import cux_packet as p; "
                 "print(p.reserve_read(p.validate_packet(sys.argv[2]), sys.argv[3]))")
        result = subprocess.run([sys.executable, '-I', '-B', '-c', child, str(Path(packet.__file__).parent),
                                 str(self.path), str(ledger)], capture_output=True, text=True, check=True, timeout=30)
        self.assertEqual(result.stdout.strip(), '2')
        state = json.loads(ledger.read_text(encoding='utf-8'))
        self.assertEqual((state['stage_id'], state['reads']), ('stage-1', 2))

    def test_existing_stage_id_remains_bound_to_directory(self):
        self.data = self.packet_data()
        self.new_stage()
        self.data['stage_id'] = 'another-stage'
        self.save_revision()
        with self.assertRaisesRegex(ValueError, 'stage_id does not match'):
            packet.validate_packet(self.path)

    def test_stage_path_requires_exactly_one_attested_membership(self):
        task = str(uuid.uuid4())
        self.owner('tasks', task)
        flat = f'tasks/{task}'
        nested = flat + '/stage-1'
        target = self.root / '.cux' / nested / 'packet.json'
        evidence = {'kind': 'new', 'evidence_ref': 'test', 'revision': 'v1',
                    'members': {'stage-1/packet.json': None}}
        migration.attest_unit(self.ctx, flat, evidence)
        self.assertEqual(packet.stage.stage_path(target)[1:3], (flat, 'stage-1/packet.json'))
        with self.assertRaisesRegex(ValueError, 'attested stage member'):
            packet.stage.stage_path(target.with_name('other.json'))
        migration.attest_unit(self.ctx, nested, dict(evidence, members={'packet.json': None}))
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            packet.stage.stage_path(target)
        with self.assertRaisesRegex(ValueError, 'attested stage member'):
            packet.stage.stage_path(target.with_name('other.json'))

    @unittest.skipUnless(sys.platform == 'linux', 'native Linux legacy roots')
    def test_attested_legacy_restart_and_lost_b(self):
        self.check_legacy_restart_and_damage(nested=True, corrupt=False)

    @unittest.skipUnless(sys.platform == 'linux', 'native Linux legacy roots')
    def test_flat_legacy_restart_and_lost_or_corrupt_b(self):
        for corrupt in (False, True):
            with self.subTest(corrupt=corrupt):
                self.check_legacy_restart_and_damage(nested=False, corrupt=corrupt)

    def check_legacy_restart_and_damage(self, nested, corrupt):
        task = str(uuid.uuid4())
        self.owner('tasks', task)
        unit = f'tasks/{task}/stage-1' if nested else f'tasks/{task}'
        xdg = self.base / ('xdg-' + task)
        env = patch.dict(os.environ, {'XDG_DATA_HOME': str(xdg)})
        env.start()
        self.addCleanup(env.stop)
        old = xdg / 'cux' / unit
        old.mkdir(parents=True, mode=0o700)
        for directory in (xdg, xdg / 'cux', xdg / 'cux' / 'tasks', old.parent, old):
            directory.chmod(0o700)
        source = self.ctx.project_root / 'source.txt'
        source.write_bytes(b'source')
        proof = old / 'proof.txt'
        proof.write_bytes(b'receipt')
        sha = lambda data: hashlib.sha256(data).hexdigest()
        ref = {'path': 'proof.txt', 'sha256': sha(proof.read_bytes())}
        data = {'schema_version': 1, 'role': 'reviewer', 'stage_id': 'stage-1',
                'goal': 'review', 'revision': 'v1', 'environment_digest': 'env',
                'conditions_digest': 'conditions', 'source_root': str(self.ctx.project_root),
                'invariants': ['preserve'], 'criteria': ['check'], 'non_goals': ['publish'],
                'read_budget': 3, 'files': [{'path': 'source.txt', 'sha256': sha(source.read_bytes())}],
                'reviewer_delivery': dict(ref, available_chars=100, available_lines=10),
                'evidence': [dict(ref, scope='test', status='pass')]}
        old_packet = old / 'review.v1'
        old_packet.write_text(json.dumps(data), encoding='utf-8')
        for path in (old_packet, proof):
            path.chmod(0o600)
        members = {'review.v1': old_packet, 'proof.txt': proof, 'old-budget': None}
        migration.attest_unit(self.ctx, unit, self.legacy_evidence(members))
        destination = self.ctx.project_root / '.cux' / unit
        packet_path = destination / 'review.v1'
        ledger = destination / 'old-budget'
        self.assertEqual(packet.reserve_read(packet.validate_packet(packet_path), ledger), 1)
        child = ("import sys; sys.path.insert(0, sys.argv[1]); import cux_packet as p; "
                 "print(p.reserve_read(p.validate_packet(sys.argv[2]), sys.argv[3]))")
        result = subprocess.run([sys.executable, '-I', '-B', '-c', child, str(Path(packet.__file__).parent),
                                 str(packet_path), str(ledger)], capture_output=True, text=True, check=True, timeout=30)
        self.assertEqual(result.stdout.strip(), '2')
        self.assertEqual(json.loads(ledger.read_text())['reads'], 2)
        self.assertFalse((old / 'old-budget').exists())
        if corrupt:
            ledger.write_text('corrupt', encoding='utf-8')
        else:
            ledger.unlink()
        with self.assertRaises((ValueError, OSError)):
            packet.validate_packet(packet_path)
        if corrupt:
            self.assertEqual(ledger.read_text(encoding='utf-8'), 'corrupt')
        else:
            self.assertFalse(ledger.exists())
        self.assertEqual(old_packet.read_text(encoding='utf-8'), json.dumps(data))

    def test_conflicting_stage_revision_is_not_overwritten(self):
        task = str(uuid.uuid4())
        self.owner('tasks', task)
        unit = f'tasks/{task}/stage-1'
        evidence = {'kind': 'new', 'evidence_ref': 'test', 'revision': 'first',
                    'members': {'packet.json': None, 'review-read-budget.json': None}}
        migration.attest_unit(self.ctx, unit, evidence)
        first = {'packet.json': b'packet', 'review-read-budget.json': None}
        migration.write_unit(self.ctx, unit, first)
        second = dict(first, **{'review-read-budget.json': b'one'})
        migration.write_unit(self.ctx, unit, second, expected=first)
        with self.assertRaises(migration.MigrationError):
            migration.write_unit(self.ctx, unit, dict(first, **{'review-read-budget.json': b'two'}), expected=first)
        self.assertEqual(migration.read_unit(self.ctx, unit), second)
