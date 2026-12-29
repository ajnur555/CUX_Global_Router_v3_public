import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import subprocess
import unittest
from unittest import mock
from test_cux_packet_stage import ProjectStage

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cux-v3' / 'tools'))
spec = importlib.util.spec_from_file_location('cux_packet', Path(__file__).resolve().parents[1] / 'cux-v3/tools/cux_packet.py')
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


class PacketTests(ProjectStage):
    def setUp(self):
        super().setUp()
        self.source = self.root / 'source.txt'
        self.source.write_text('source')
        self.proof = self.root / 'proof.txt'
        self.proof.write_text('receipt')
        self.data = dict(schema_version=1, role='reviewer', stage_id='stage-1', goal='review', revision='v1',
                         environment_digest='env-v1', conditions_digest='criteria-v1', source_root=str(self.root),
                         invariants=['preserve'], criteria=['check'], non_goals=['publish'], read_budget=2,
                         files=[dict(path='source.txt', sha256=p.digest(self.source))],
                         reviewer_delivery=dict(path='proof.txt', sha256=p.digest(self.proof),
                                                available_chars=100, available_lines=10),
                         evidence=[dict(path='proof.txt', sha256=p.digest(self.proof), scope='test', status='pass')])

    def save(self):
        self.save_revision()
        return p.validate_packet(self.path)

    def test_sol_reviewer_budget_is_twelve(self):
        self.data['reviewer_profile'] = 'cux_v3_sol_high_coordinator'
        self.data.pop('read_budget')
        self.assertEqual(p.reviewer_budget(self.data), (12, None))
        self.data['read_budget'] = 13
        with self.assertRaises(p.PacketError):
            self.save()

    def test_astra_new_caps_and_other_profiles_unchanged(self):
        for profile in ('cux_v3_astra_high_release_review', 'cux_v3_astra_xhigh_release_review'):
            self.data['reviewer_profile'] = profile
            self.data.pop('read_budget', None)
            self.assertEqual(p.reviewer_budget(self.data), (30, None))
        self.data['reviewer_profile'] = 'cux_v3_astra_max_review'
        self.assertEqual(p.reviewer_budget(self.data), (20, None))

    def test_delivery_byte_boundary_and_rejection_preserves_ledger(self):
        self.data.update(reviewer_profile='cux_v3_astra_high_release_review', read_budget=30)
        ledger = self.new_stage()
        for size in (18432, 18433):
            self.proof.write_bytes(b'a' * size)
            ref = dict(path=self.proof.name, sha256=p.digest(self.proof))
            self.data['reviewer_delivery'] = dict(ref, available_chars=size, available_lines=1)
            self.data['evidence'] = [dict(ref, scope='test', status='pass')]
            if size == 18432:
                self.assertEqual(p.reserve_read(self.save(), ledger), 1)
                before = ledger.read_bytes()
            else:
                with self.assertRaises(p.PacketError):
                    p.reserve_read(self.save(), ledger)
                self.assertEqual(ledger.read_bytes(), before)

    def test_legacy_missing_cap_never_becomes_new_cap(self):
        ledger = self.new_stage(state={'stage_id': 'stage-1', 'reads': 1})
        before = ledger.read_bytes()
        self.data.update(reviewer_profile='cux_v3_astra_high_release_review')
        self.data.pop('read_budget')
        with self.assertRaisesRegex(p.PacketError, 'legacy ledger'):
            p.reserve_read(self.save(), ledger)
        self.assertEqual(ledger.read_bytes(), before)

    def test_existing_twenty_cap_cannot_be_implicitly_raised(self):
        ledger = self.new_stage()
        self.data.update(reviewer_profile='cux_v3_astra_high_release_review', read_budget=20)
        self.assertEqual(p.reserve_read(self.save(), ledger), 1)
        before = ledger.read_bytes()
        self.data.pop('read_budget')
        with self.assertRaises(p.PacketError):
            p.reserve_read(self.save(), ledger)
        self.assertEqual(ledger.read_bytes(), before)
        self.data['read_budget'] = 20
        self.assertEqual(p.reserve_read(self.save(), ledger), 2)

    def test_new_budget_extension_rotation_and_restart_from_disk(self):
        self.proof.write_text('earlier line\nREC-01 fix', encoding='utf-8')
        ref = dict(path='proof.txt', sha256=p.digest(self.proof))
        self.data.update(reviewer_profile='cux_v3_astra_high_release_review',
                         reviewer_delivery=dict(ref, available_chars=100, available_lines=10),
                         evidence=[dict(ref, scope='test', status='pass')])
        self.data.pop('read_budget')
        ledger = self.new_stage('review-ledger.json', dict(stage_id='stage-1', reads=0, read_budget=30),
                                future=('compact.txt', 'truncation.json'))
        first_spec = importlib.util.spec_from_file_location('cux_packet_first', Path(p.__file__))
        first = importlib.util.module_from_spec(first_spec)
        first_spec.loader.exec_module(first)
        for number in range(1, 30):
            self.save_revision()
            self.assertEqual(first.reserve_read(first.validate_packet(self.path), ledger), number)
        self.data['reviewer_rotation_continuity'] = dict(
            stage_id='stage-1', reviewer_profile=self.data['reviewer_profile'],
            previous_reviewer_id='old', successor_reviewer_id='new',
            previous_parent_id='parent-old', successor_parent_id='parent-new',
            reason='notLoaded', used=29, budget=30, modelsteps=39,
            ledger=dict(path=ledger.name, sha256_before=p.digest(ledger)))
        self.save_revision()
        self.assertEqual(first.reserve_read(first.validate_packet(self.path), ledger), 30)
        extension = self.add_read_budget_extension(ledger)
        extension.update(previous_cap=30, used_preserved=30, new_total_cap=31)
        self.data['read_budget'] = 31
        self.save_revision()
        self.assertEqual(first.reserve_read(first.validate_packet(self.path), ledger), 31)
        proof_path, proof = self.configure_truncation_packet(ledger)
        proof['read_number'] = 31
        proof_path.write_text(json.dumps(proof))
        proof_ref = dict(path=proof_path.name, sha256=p.digest(proof_path))
        self.data['evidence'][-1].update(proof_ref)
        truncation = self.data['read_budget_truncation_extension']
        truncation.update(previous_cap=31, used_preserved=31, new_total_cap=32,
                          truncation_evidence=proof_ref)
        self.data['read_budget'] = 32
        self.data['reviewer_rotation_continuity'] = dict(
            stage_id='stage-1', reviewer_profile=self.data['reviewer_profile'],
            previous_reviewer_id='new', successor_reviewer_id='newer',
            previous_parent_id='parent-new', successor_parent_id='parent-newer',
            reason='notLoaded', used=31, budget=31, modelsteps=39,
            ledger=dict(path=ledger.name, sha256_before=p.digest(ledger)))
        # B is destroyed; C must use only the saved packet and ledger.
        self.save_revision()
        saved_b = ledger.read_bytes()
        del first, first_spec
        fresh_spec = importlib.util.spec_from_file_location('cux_packet_fresh', Path(p.__file__))
        fresh = importlib.util.module_from_spec(fresh_spec)
        fresh_spec.loader.exec_module(fresh)
        with mock.patch.object(self, 'add_read_budget_extension', side_effect=AssertionError('A preparation reused')) as prepare, \
             mock.patch.object(self, 'configure_truncation_packet', side_effect=AssertionError('A initialization reused')) as initialize:
            ledger.unlink()
            with self.assertRaises(fresh.PacketError):
                fresh.reserve_read(fresh.validate_packet(self.path), ledger)
            self.assertFalse(ledger.exists())
            incomplete = json.dumps({'stage_id': 'stage-1', 'reads': 31}).encode()
            ledger.write_bytes(incomplete)
            with self.assertRaises(fresh.PacketError):
                fresh.reserve_read(fresh.validate_packet(self.path), ledger)
            self.assertEqual(ledger.read_bytes(), incomplete)
            ledger.write_bytes(saved_b)
            self.assertEqual(fresh.reserve_read(fresh.validate_packet(self.path), ledger), 32)
            prepare.assert_not_called()
            initialize.assert_not_called()
        state = json.loads(ledger.read_text())
        self.assertEqual((state['reads'], state['read_budget']), (32, 32))
        self.assertEqual(state['reviewer_rotation_continuity']['successor_reviewer_id'], 'newer')
        self.assertEqual(len(state['reviewer_rotation_continuity_history']), 1)

    def test_valid_and_cumulative_budget(self):
        packet = self.save()
        ledger = self.path.parent / 'ledger.json'
        self.assertEqual(p.reserve_read(packet, ledger), 1)
        self.assertEqual(p.reserve_read(self.save(), ledger), 2)
        with self.assertRaisesRegex(p.PacketError, 'missing_context_request'):
            p.reserve_read(self.save(), ledger)

    def test_only_the_attested_counter_can_be_initialized(self):
        ledger = self.new_stage('remaining', packet_name='audit.input')
        packet = self.save()
        for path in (self.path, self.path.parent / 'proof.txt', self.path.parent / 'other.json'):
            with self.subTest(path=path.name), self.assertRaisesRegex(p.PacketError, 'attested stage ledger'):
                p.reserve_read(packet, path)
            self.assertFalse(ledger.exists())
        self.assertEqual(p.reserve_read(packet, ledger), 1)
        before = ledger.read_bytes()
        with self.assertRaisesRegex(p.PacketError, 'packet role mismatch'):
            p.validate_packet(self.path, role='capability')
        self.data['stage_id'] = 'another-stage'
        with self.assertRaisesRegex(p.PacketError, 'stage_id'):
            self.save()
        self.assertEqual(ledger.read_bytes(), before)

    def test_ambiguous_stage_never_picks_a_ledger_by_argument(self):
        ledger = self.new_stage('first', future=('second',))
        other = self.path.parent / 'second'
        with self.assertRaisesRegex(p.PacketError, 'unambiguous'):
            p.reserve_read(self.save(), ledger)
        self.assertFalse(ledger.exists())
        self.assertFalse(other.exists())
        self.set_ledger_input(ledger, dict(stage_id='stage-1', reads=0, legacy='keep'))
        packet = self.save()
        with self.assertRaisesRegex(p.PacketError, 'attested stage ledger'):
            p.reserve_read(packet, other)
        self.assertFalse(other.exists())
        self.assertEqual(p.reserve_read(packet, ledger), 1)
        before = ledger.read_bytes()
        with self.assertRaisesRegex(p.PacketError, 'attested stage ledger'):
            p.reserve_read(packet, other)
        self.assertEqual(json.loads(before)['legacy'], 'keep')
        self.assertFalse(other.exists())
        self.set_ledger_input(other, dict(stage_id='stage-1', reads=0))
        with self.assertRaisesRegex(p.PacketError, 'unambiguous'):
            p.reserve_read(packet, other)
        self.assertEqual(ledger.read_bytes(), before)

    def test_changed_evidence_cannot_hide_counter_or_convert_to_capability(self):
        ledger = self.new_stage('first', dict(stage_id='stage-1', reads=1), future=('second',))
        before = ledger.read_bytes()
        (self.root / ledger.name).write_bytes(before)
        self.data['evidence'].append(dict(path=ledger.name, sha256=p.digest(ledger), scope='other', status='pass'))
        with self.assertRaisesRegex(p.PacketError, 'cannot be packet or evidence'):
            self.save()
        self.data['role'] = 'capability'
        self.data['human_approval'] = dict(role='capability', message_ref='human-message', scope='read-only')
        with self.assertRaises(p.PacketError):
            self.save()
        self.assertFalse((ledger.parent / 'second').exists())
        self.assertEqual(ledger.read_bytes(), before)

    def test_existing_empty_bytes_do_not_authorize_first_read(self):
        ledger = self.new_stage('spent')
        self.replace_member(ledger, b'')
        with self.assertRaises(p.PacketError):
            p.reserve_read(self.save(), ledger)
        self.assertEqual(ledger.read_bytes(), b'')

    def test_publisher_budget_is_25_and_cumulative_across_restarts(self):
        self.data.update(role='publisher', human_approval=dict(role='publisher', message_ref='human-message', scope='push'), remote='origin', branch='main', rollback='revert', operations=['push'], audit_gate='accepted', cleanup='confirmed')
        self.data.pop('read_budget', None)
        ledger = self.new_stage('publication-ledger.json', packet_name='release-plan')
        packet = self.save()
        for expected in range(1, 26):
            self.assertEqual(p.reserve_read(packet, ledger), expected)
        with self.assertRaisesRegex(p.PacketError, 'missing_context_request: publication'):
            p.reserve_read(self.save(), ledger)

    def test_read_ledger_cannot_be_reused_across_roles(self):
        ledger = self.new_stage('shared-ledger.json')
        p.reserve_read(self.save(), ledger)
        self.data.update(role='publisher', human_approval=dict(role='publisher', message_ref='human-message', scope='push'), remote='origin', branch='main', rollback='revert', operations=['push'], audit_gate='accepted', cleanup='confirmed')
        with self.assertRaisesRegex(p.PacketError, 'ledger role mismatch'):
            p.reserve_read(self.save(), ledger)

    def test_legacy_reviewer_ledger_remains_cumulative(self):
        ledger = self.new_stage('legacy-reviewer-ledger.json', {'stage_id': 'stage-1', 'reads': 1})
        self.assertEqual(p.reserve_read(self.save(), ledger), 2)
        self.assertEqual(json.loads(ledger.read_text())['role'], 'reviewer')

    def test_rotation_continuity_records_once_and_keeps_same_ledger(self):
        self.data.update(reviewer_profile='cux_v3_astra_high_release_review', read_budget=4)
        ledger = self.new_stage('review-read-budget.json')
        self.assertEqual(p.reserve_read(self.save(), ledger), 1)
        continuity = dict(
            stage_id='stage-1', reviewer_profile='cux_v3_astra_high_release_review',
            previous_reviewer_id='reviewer-old', successor_reviewer_id='reviewer-new',
            previous_parent_id='parent-old', successor_parent_id='parent-new',
            reason='notLoaded', used=1, budget=4, modelsteps=17,
            ledger=dict(path=ledger.name, sha256_before=p.digest(ledger)))
        self.data['reviewer_rotation_continuity'] = continuity
        packet = self.save()
        self.assertEqual(p.reserve_read(packet, ledger), 2)
        self.assertEqual(p.reserve_read(self.save(), ledger), 3)
        state = json.loads(ledger.read_text())
        self.assertEqual(state['read_budget'], 4)
        self.assertEqual(state['reviewer_profile'], 'cux_v3_astra_high_release_review')
        self.assertEqual(state['reviewer_rotation_continuity'], continuity)
        self.assertEqual(state['reviewer_rotation_continuity_history'], [])
        self.assertEqual(state['reviewer_rotation_continuity']['modelsteps'], 17)

    def test_rotation_continuity_links_next_rotation_and_preserves_history(self):
        self.data.update(reviewer_profile='cux_v3_sol_high_coordinator', read_budget=5)
        ledger = self.new_stage('review-read-budget.json')
        self.assertEqual(p.reserve_read(self.save(), ledger), 1)
        first = dict(
            stage_id='stage-1', reviewer_profile='cux_v3_sol_high_coordinator',
            previous_reviewer_id='reviewer-a', successor_reviewer_id='reviewer-b',
            previous_parent_id='parent-a', successor_parent_id='parent-b',
            reason='agent not found', used=1, budget=5, modelsteps=12,
            ledger=dict(path=ledger.name, sha256_before=p.digest(ledger)))
        self.data['reviewer_rotation_continuity'] = first
        self.assertEqual(p.reserve_read(self.save(), ledger), 2)
        self.assertEqual(p.reserve_read(self.save(), ledger), 3)
        second = dict(
            stage_id='stage-1', reviewer_profile='cux_v3_sol_high_coordinator',
            previous_reviewer_id='reviewer-b', successor_reviewer_id='reviewer-c',
            previous_parent_id='parent-b', successor_parent_id='parent-c',
            reason='notLoaded', used=3, budget=5, modelsteps=14,
            ledger=dict(path=ledger.name, sha256_before=p.digest(ledger)))
        self.data['reviewer_rotation_continuity'] = second
        self.assertEqual(p.reserve_read(self.save(), ledger), 4)
        state = json.loads(ledger.read_text())
        self.assertEqual(state['reviewer_rotation_continuity_history'], [first])
        self.assertEqual(state['reviewer_rotation_continuity'], second)
        self.assertEqual(state['reads'], 4)

    def test_rotation_continuity_rejects_reset_or_wrong_ledger_without_writes(self):
        self.data.update(reviewer_profile='cux_v3_astra_high_release_review', read_budget=4)
        ledger = self.new_stage('review-read-budget.json')
        self.assertEqual(p.reserve_read(self.save(), ledger), 1)
        continuity = dict(
            stage_id='stage-1', reviewer_profile='cux_v3_astra_high_release_review',
            previous_reviewer_id='reviewer-old', successor_reviewer_id='reviewer-new',
            previous_parent_id='parent-old', successor_parent_id='parent-new',
            reason='notLoaded', used=1, budget=4, modelsteps=17,
            ledger=dict(path=ledger.name, sha256_before='0' * 64))
        self.data['reviewer_rotation_continuity'] = continuity
        self.assert_reservation_rejected(ledger, 'ledger hash mismatch')
        self.data['reviewer_rotation_continuity']['used'] = 0
        self.data['reviewer_rotation_continuity']['ledger']['sha256_before'] = p.digest(ledger)
        self.assert_reservation_rejected(ledger, 'does not match the existing stage ledger')

    def test_rotation_continuity_requires_existing_ledger_and_high_profile_below_cap(self):
        self.data.update(reviewer_profile='cux_v3_astra_high_release_review', read_budget=4)
        ledger = self.new_stage('missing-review-read-budget.json')
        self.data['reviewer_rotation_continuity'] = dict(
            stage_id='stage-1', reviewer_profile='cux_v3_astra_high_release_review',
            previous_reviewer_id='reviewer-old', successor_reviewer_id='reviewer-new',
            previous_parent_id='parent-old', successor_parent_id='parent-new',
            reason='notLoaded', used=0, budget=4, modelsteps=17,
            ledger=dict(path=ledger.name, sha256_before='1' * 64))
        with self.assertRaisesRegex(p.PacketError, 'requires the existing stage ledger'):
            p.reserve_read(self.save(), ledger)
        self.assertFalse(ledger.exists())
        for profile, steps in (('cux_v3_astra_high_release_review', 40),
                               ('cux_v3_sol_high_coordinator', 30),
                               ('cux_v3_astra_xhigh_release_review', 40),
                               ('unknown_reviewer', 17)):
            with self.subTest(profile=profile, steps=steps):
                self.data['reviewer_profile'] = profile
                self.data['reviewer_rotation_continuity'].update(
                    reviewer_profile=profile, modelsteps=steps)
                with self.assertRaises(p.PacketError):
                    self.save()

    def test_rotation_continuity_cannot_change_profile_or_budget_without_extension(self):
        self.data.update(reviewer_profile='cux_v3_astra_high_release_review', read_budget=4)
        ledger = self.new_stage('review-read-budget.json')
        self.assertEqual(p.reserve_read(self.save(), ledger), 1)
        continuity = dict(
            stage_id='stage-1', reviewer_profile='cux_v3_astra_high_release_review',
            previous_reviewer_id='reviewer-old', successor_reviewer_id='reviewer-new',
            previous_parent_id='parent-old', successor_parent_id='parent-new',
            reason='notLoaded', used=1, budget=4, modelsteps=17,
            ledger=dict(path=ledger.name, sha256_before=p.digest(ledger)))
        self.data['reviewer_rotation_continuity'] = continuity
        self.assertEqual(p.reserve_read(self.save(), ledger), 2)
        before = ledger.read_bytes()
        self.data['reviewer_profile'] = 'cux_v3_sol_high_coordinator'
        with self.assertRaises(p.PacketError):
            self.save()
        self.data['reviewer_profile'] = 'cux_v3_astra_high_release_review'
        self.data['read_budget'] = 5
        with self.assertRaisesRegex(p.PacketError, 'budget changed without the approved extension'):
            self.save()
        self.assertEqual(ledger.read_bytes(), before)

    def test_changed_source_blocks(self):
        self.save()
        self.source.write_text('changed')
        with self.assertRaises(p.PacketError):
            p.validate_packet(self.path)

    def test_missing_evidence(self):
        self.data['evidence'] = []
        with self.assertRaises(p.PacketError):
            self.save()

    def test_capability_requires_approval(self):
        self.data['role'] = 'capability'
        with self.assertRaises(p.PacketError):
            self.save()
        self.data['human_approval'] = dict(role='capability', message_ref='human-message', scope='read-only task')
        self.assertEqual(self.save()['role'], 'capability')
        result = subprocess.run([sys.executable, '-I', '-B', p.__file__, 'validate', '--packet', str(self.path)],
                                capture_output=True, text=True, timeout=30, check=True)
        self.assertEqual(json.loads(result.stdout), {'status': 'ready', 'role': 'capability', 'reads': None})
        ledger = self.path.parent / 'budget'
        with self.assertRaises(p.PacketError):
            p.reserve_read(self.save(), ledger)
        self.assertFalse(ledger.exists())

    def test_astra_code_repair_uses_approved_plan_scope_without_escalation_flag(self):
        approval = dict(role='capability', message_ref='approved-checkpoint-v1',
                        scope='CODE_REPAIR operation-123 under approved-checkpoint-v1')
        self.data.update(role='capability', task_type='CODE_REPAIR',
                         profile='cux_v3_astra_high_capability_worker', human_approval=approval)
        packet = self.save()
        self.assertEqual(packet['human_approval'], approval)
        self.assertNotIn('astra_escalation_approved', packet)

    def test_astra_max_reviewer_requires_critical_class_and_human_approval(self):
        approval = dict(role='reviewer', message_ref='approved-checkpoint-v1',
                        scope='critical final audit')
        self.data.update(reviewer_profile='cux_v3_astra_max_review', base_class='critical',
                         human_approval=approval)
        self.assertEqual(self.save()['human_approval'], approval)

        self.data.pop('human_approval')
        with self.assertRaisesRegex(p.PacketError, 'explicit human reviewer approval'):
            self.save()

        self.data['human_approval'] = approval
        self.data['base_class'] = 'high'
        with self.assertRaisesRegex(p.PacketError, 'critical base class'):
            self.save()

    def test_astra_high_xhigh_reviewers_need_no_separate_approval(self):
        for profile in ('cux_v3_astra_high_release_review', 'cux_v3_astra_xhigh_release_review'):
            with self.subTest(profile=profile):
                self.data.update(reviewer_profile=profile)
                self.data.pop('base_class', None)
                self.data.pop('human_approval', None)
                self.assertEqual(self.save()['reviewer_profile'], profile)

    def test_publisher_incomplete_gate(self):
        self.data.update(role='publisher', human_approval=dict(role='publisher', message_ref='human-message', scope='push'), remote='origin', branch='main', rollback='revert', operations=['push'], audit_gate='accepted', cleanup='confirmed')
        self.assertEqual(self.save()['role'], 'publisher')
        self.data['evidence'][0]['status'] = 'not-run'
        with self.assertRaises(p.PacketError):
            self.save()

    def test_publisher_budget_above_25_is_rejected(self):
        self.data.update(role='publisher', read_budget=26, human_approval=dict(role='publisher', message_ref='human-message', scope='push'), remote='origin', branch='main', rollback='revert', operations=['push'], audit_gate='accepted', cleanup='confirmed')
        with self.assertRaisesRegex(p.PacketError, '1..25'):
            self.save()

    def test_escape_and_duplicate(self):
        self.data['files'][0]['path'] = '../source.txt'
        with self.assertRaises(p.PacketError):
            self.save()
        self.data['files'][0]['path'] = 'source.txt'
        self.data['files'] *= 2
        with self.assertRaises(p.PacketError):
            self.save()

    def add_read_budget_extension(self, ledger):
        self.data.update(read_budget=21, reviewer_profile='cux_v3_astra_high_release_review')
        extension = {key: self.data[key] for key in (
            'stage_id', 'revision', 'environment_digest', 'conditions_digest', 'reviewer_profile')}
        extension.update(previous_cap=20, used_preserved=20, new_total_cap=21,
                         human_approval=dict(role='reviewer', message_ref='human-message-21',
                                             quote='One additional read, total 21', scope='proof.txt only'),
                         allowed_read=dict(path='proof.txt', sha256=p.digest(self.proof)),
                         ledger=dict(path=ledger.name, sha256_before=p.digest(ledger)))
        self.data['read_budget_extension'] = extension
        return extension

    def extended_packet(self):
        ledger = self.new_stage('review-ledger.json', dict(stage_id='stage-1', role='reviewer', reads=20),
                                future=('compact.txt', 'truncation.json'))
        self.add_read_budget_extension(ledger)
        return ledger

    def test_extension_is_one_read_without_reset_across_resume(self):
        ledger = self.extended_packet()
        self.assertEqual(p.reserve_read(self.save(), ledger), 21)
        state = json.loads(ledger.read_text())
        self.assertEqual(state['read_budget_extension']['human_message_ref'], 'human-message-21')
        self.assertEqual(state['read_budget_extension']['allowed_read']['sha256'], p.digest(self.proof))
        with self.assertRaisesRegex(p.PacketError, 'exactly 20 prior reads'):
            p.reserve_read(self.save(), ledger)
        self.assertEqual(json.loads(ledger.read_text())['reads'], 21)
        self.assertFalse(ledger.with_suffix('.json.lock').exists())

    def test_rotation_continuity_keeps_approved_20_to_21_to_22_budget(self):
        ledger = self.new_stage('review-ledger.json', dict(stage_id='stage-1', role='reviewer', reads=0),
                                future=('compact.txt', 'truncation.json'))
        self.proof.write_text('earlier line\nREC-01 fix', encoding='utf-8')
        proof_ref = dict(path='proof.txt', sha256=p.digest(self.proof))
        self.data.update(read_budget=20, reviewer_profile='cux_v3_astra_high_release_review',
                         reviewer_delivery=dict(proof_ref, available_chars=100, available_lines=10),
                         evidence=[dict(proof_ref, scope='test', status='pass')])
        for read_number in range(1, 19):
            self.assertEqual(p.reserve_read(self.save(), ledger), read_number)
        continuity = dict(
            stage_id='stage-1', reviewer_profile='cux_v3_astra_high_release_review',
            previous_reviewer_id='reviewer-runtime-1', successor_reviewer_id='reviewer-runtime-2',
            previous_parent_id='parent-old', successor_parent_id='parent-new',
            reason='agent not found', used=18, budget=20, modelsteps=39,
            ledger=dict(path=ledger.name, sha256_before=p.digest(ledger)))
        self.data['reviewer_rotation_continuity'] = continuity
        self.assertEqual(p.reserve_read(self.save(), ledger), 19)
        self.assertEqual(p.reserve_read(self.save(), ledger), 20)
        self.add_read_budget_extension(ledger)
        self.data['reviewer_rotation_continuity'] = continuity
        self.assertEqual(p.reserve_read(self.save(), ledger), 21)
        state = json.loads(ledger.read_text())
        self.assertEqual(state['reviewer_rotation_continuity'], continuity)
        self.assertEqual(state['read_budget'], 21)
        self.configure_truncation_packet(ledger)
        self.assertEqual(p.reserve_read(self.save(), ledger), 22)
        state = json.loads(ledger.read_text())
        self.assertEqual(state['reviewer_rotation_continuity'], continuity)
        self.assertEqual(state['read_budget'], 22)
        self.assertEqual(state['reads'], 22)
        self.assertEqual(state['read_budget_extension']['human_message_ref'], 'human-message-21')
        self.assertEqual(state['read_budget_truncation_extension']['human_message_ref'], 'human-message-22')

    def set_rotation(self, ledger, used, previous, current, previous_parent, current_parent):
        self.data['reviewer_rotation_continuity'] = dict(
            stage_id='stage-1', reviewer_profile=self.data['reviewer_profile'], reason='agent not found',
            previous_reviewer_id=previous, successor_reviewer_id=current,
            previous_parent_id=previous_parent, successor_parent_id=current_parent,
            used=used, budget=used, modelsteps=used, ledger=dict(path=ledger.name, sha256_before=p.digest(ledger)))

    def assert_reservation_rejected(self, ledger, message=''):
        before = ledger.read_bytes()
        with self.assertRaisesRegex(p.PacketError, message):
            p.reserve_read(self.save(), ledger)
        self.assertEqual(ledger.read_bytes(), before)

    def reserve_after_rotation(self, ledger):
        rotation = self.data['reviewer_rotation_continuity']
        used = rotation['used']
        for key, bad in (('budget', used + 1), ('used', used - 1), ('sha256_before', '0' * 64)):
            target = rotation['ledger'] if key == 'sha256_before' else rotation
            original = target[key]
            target[key] = bad
            self.assert_reservation_rejected(ledger)
            target[key] = original
        self.assertEqual(p.reserve_read(self.save(), ledger), used + 1)
        state = json.loads(ledger.read_text())
        self.assertEqual((state['reads'], state['read_budget']), (used + 1, used + 1))
        self.assertEqual(state['reviewer_rotation_continuity'], rotation)
        return state

    def test_rotation_at_each_extended_budget_boundary(self):
        self.proof.write_text('earlier line\nREC-01 fix', encoding='utf-8')
        ref = dict(path='proof.txt', sha256=p.digest(self.proof))
        packet = dict(self.data, read_budget=20, reviewer_profile='cux_v3_astra_high_release_review',
                      reviewer_delivery=dict(ref, available_chars=100, available_lines=10))
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                self.data = dict(packet, evidence=[dict(ref, scope='test', status='pass')])
                ledger = self.new_stage('legacy.json' if legacy else 'review-ledger.json',
                                        dict(stage_id='stage-1', role='reviewer', reads=20 if legacy else 0),
                                        future=('compact.txt', 'truncation.json'))
                if not legacy:
                    for number in range(1, 21):
                        self.assertEqual(p.reserve_read(self.save(), ledger), number)
                self.set_rotation(ledger, 20, 'reviewer-runtime-1', 'reviewer-runtime-2', 'parent-1', 'parent-2')
                self.assert_reservation_rejected(ledger)
                self.add_read_budget_extension(ledger)
                first = self.reserve_after_rotation(ledger)
                self.assertEqual(len(first['reviewer_reads']), 1 if legacy else 21)
                self.set_rotation(ledger, 21, 'reviewer-runtime-2', 'reviewer-runtime-3', 'parent-2', 'parent-3')
                self.assert_reservation_rejected(ledger)
                self.configure_truncation_packet(ledger, 'reviewer-runtime-2', 'reviewer-runtime-3')
                state = self.reserve_after_rotation(ledger)
                self.assertEqual(state['reviewer_rotation_continuity_history'], [first['reviewer_rotation_continuity']])
                self.assertEqual(len(state['reviewer_reads']), 2 if legacy else 22)
                self.assertEqual(state['read_budget_extension'], first['read_budget_extension'])
                self.assertEqual(state['read_budget_extension']['human_message_ref'], 'human-message-21')
                self.assertEqual(state['read_budget_truncation_extension']['human_message_ref'], 'human-message-22')

    def test_legacy_21_to_22_first_rotation(self):
        ledger, _, _ = self.truncation_packet()
        self.set_rotation(ledger, 21, 'reviewer-runtime-1', 'reviewer-runtime-2', 'parent-1', 'parent-2')
        state = self.reserve_after_rotation(ledger)
        self.assertEqual(len(state['reviewer_reads']), 1)
        self.assertEqual(state['reviewer_rotation_continuity_history'], [])
        self.assertEqual(state['read_budget_extension']['human_message_ref'], 'human-message-21')

    def test_explicit_conflicting_budget_is_not_replaced(self):
        ledger = self.new_stage('review-ledger.json', dict(stage_id='stage-1', role='reviewer', reads=20, read_budget=19))
        self.add_read_budget_extension(ledger)
        self.set_rotation(ledger, 20, 'reviewer-runtime-1', 'reviewer-runtime-2', 'parent-1', 'parent-2')
        self.assert_reservation_rejected(ledger)

    def test_extension_rejects_fresh_wrong_or_rewritten_ledger(self):
        for variant in ('missing', 'new-path', 'wrong-stage', 'reset', 'changed-bytes', 'wrong-role'):
            with self.subTest(variant=variant):
                ledger = self.extended_packet()
                packet = self.save()
                if variant == 'missing':
                    ledger.unlink()
                elif variant == 'new-path':
                    other = self.path.parent / 'other-ledger.json'
                    other.write_bytes(ledger.read_bytes())
                    ledger = other
                elif variant == 'changed-bytes':
                    self.replace_member(ledger, ledger.read_bytes() + b' ')
                else:
                    state = json.loads(ledger.read_text())
                    state[{'wrong-stage': 'stage_id', 'reset': 'reads', 'wrong-role': 'role'}[variant]] = {
                        'wrong-stage': 'stage-2', 'reset': 0, 'wrong-role': 'publisher'}[variant]
                    self.set_ledger_input(ledger, state)
                before = ledger.read_bytes() if ledger.exists() else None
                with self.assertRaises((p.PacketError, FileNotFoundError)):
                    p.reserve_read(packet, ledger)
                self.assertEqual(ledger.read_bytes() if ledger.exists() else None, before)

    def test_extension_binds_scope_version_and_human_authority(self):
        for key in ('stage_id', 'revision', 'environment_digest', 'conditions_digest', 'reviewer_profile'):
            with self.subTest(key=key):
                self.extended_packet()
                self.data['read_budget_extension'][key] = 'different'
                with self.assertRaisesRegex(p.PacketError, 'binding mismatch'):
                    self.save()
        for key in ('message_ref', 'quote', 'scope'):
            with self.subTest(key=key):
                self.extended_packet()
                self.data['read_budget_extension']['human_approval'][key] = ''
                with self.assertRaisesRegex(p.PacketError, 'missing human'):
                    self.save()
        self.extended_packet()
        self.data['read_budget_extension']['allowed_read']['sha256'] = '0' * 64
        with self.assertRaisesRegex(p.PacketError, 'one hash-bound evidence'):
            self.save()

    def test_extension_cannot_change_default_or_other_role_caps(self):
        self.data['read_budget'] = 21
        with self.assertRaisesRegex(p.PacketError, 'without an extension'):
            self.save()
        for key, value in (('read_budget', 22), ('read_budget', True),
                           ('reviewer_profile', 'cux_v3_sol_high_worker')):
            with self.subTest(key=key, value=value):
                self.extended_packet()
                self.data[key] = value
                with self.assertRaises(p.PacketError):
                    self.save()
        for key, value in (('previous_cap', 19), ('used_preserved', 0), ('new_total_cap', 22),
                           ('used_preserved', True)):
            with self.subTest(key=key, value=value):
                self.extended_packet()
                self.data['read_budget_extension'][key] = value
                with self.assertRaises(p.PacketError):
                    self.save()
        self.extended_packet()
        self.data['role'] = 'publisher'
        with self.assertRaisesRegex(p.PacketError, 'only for Astra reviewers'):
            self.save()

    def test_extension_rejects_packet_mutation_after_validation(self):
        ledger = self.extended_packet()
        packet = self.save()
        packet['read_budget_extension']['human_approval']['message_ref'] = 'different'
        with self.assertRaisesRegex(p.PacketError, 'unchanged validated packet'):
            p.reserve_read(packet, ledger)
        packet = self.save()
        self.replace_member(self.path, self.path.read_bytes() + b' ')
        with self.assertRaisesRegex(p.PacketError, 'unchanged validated packet'):
            p.reserve_read(packet, ledger)

    def test_extension_ledger_path_cannot_escape(self):
        for rel in ('../outside.json', str(self.root / 'absolute.json')):
            with self.subTest(path=rel):
                self.extended_packet()
                self.data['read_budget_extension']['ledger']['path'] = rel
                with self.assertRaisesRegex(p.PacketError, 'relative and contained'):
                    self.save()

    def configure_truncation_packet(self, ledger, previous_id='reviewer-runtime-1', current_id='reviewer-runtime-2'):
        previous = self.data['read_budget_extension']
        self.data.update(read_budget=22, reviewer_identity=current_id, previous_reviewer_identity=previous_id)
        binding = {key: self.data[key] for key in ('stage_id', 'revision', 'environment_digest',
                                                   'conditions_digest', 'reviewer_profile', 'reviewer_identity',
                                                   'previous_reviewer_identity')}
        compact = self.root / 'compact.txt'
        compact.write_text('REC-01 fix')
        compact_ref = dict(path=compact.name, sha256=p.digest(compact))
        self.data['reviewer_delivery'] = dict(compact_ref, available_chars=10, available_lines=1)
        self.data['evidence'].append(dict(compact_ref, scope='REC-01', status='partial'))
        proof = dict(binding, source_kind='tool_delivery', source_ref='tool-response-21', quote='output truncated',
                     truncated=True, read_number=21, source_read=previous['allowed_read'], allowed_read=compact_ref,
                     previous_extension_sha256=p.extension_hash(previous),
                     open_defect_ids=['REC-01'],
                     missing_ranges=[dict(start=1, end=1, source_start=2, source_end=2, defect_ids=['REC-01'])])
        proof_path = self.root / 'truncation.json'
        proof_path.write_text(json.dumps(proof))
        proof_ref = dict(path=proof_path.name, sha256=p.digest(proof_path))
        self.data['evidence'].append(dict(proof_ref, scope='read 21 delivery', status='partial'))
        self.data['read_budget_truncation_extension'] = dict(
            binding,
            previous_cap=21, used_preserved=21, new_total_cap=22,
            human_approval=dict(role='reviewer', message_ref='human-message-22', quote='One read after truncation',
            scope='missing REC-01 lines only'), source_read=previous['allowed_read'], allowed_read=compact_ref,
            ledger=dict(path=ledger.name, sha256_before=p.digest(ledger)), truncation_evidence=proof_ref)
        return proof_path, proof

    def truncation_packet(self):
        self.proof.write_text('earlier line\nREC-01 fix', encoding='utf-8')
        proof_ref = dict(path='proof.txt', sha256=p.digest(self.proof))
        self.data['evidence'] = [dict(proof_ref, scope='test', status='pass')]
        ledger = self.extended_packet()
        previous = self.data['read_budget_extension']
        self.set_ledger_input(ledger, {
            'stage_id': 'stage-1', 'role': 'reviewer', 'reads': 21, 'reported_by': 'reviewer-runtime-1',
            'read_budget_extension': {'sha256': p.extension_hash(previous), 'previous_reads': 20,
                                      'new_total_cap': 21, 'allowed_read': previous['allowed_read'],
                                      'human_message_ref': 'human-message-21'}})
        proof_path, proof = self.configure_truncation_packet(ledger)
        return ledger, proof_path, proof

    def test_truncation_preserves_history_and_allows_only_read_22(self):
        ledger, _, _ = self.truncation_packet()
        before = json.loads(ledger.read_text())['read_budget_extension']
        self.assertEqual(p.reserve_read(self.save(), ledger), 22)
        state = json.loads(ledger.read_text())
        self.assertEqual(state['read_budget_extension'], before)
        self.assertEqual(state['read_budget_truncation_extension']['human_message_ref'], 'human-message-22')
        with self.assertRaisesRegex(p.PacketError, 'exactly 21 prior reads'):
            p.reserve_read(self.save(), ledger)
        self.assertEqual(json.loads(ledger.read_text())['reads'], 22)

    def test_truncation_binds_current_and_previous_reviewer_identities(self):
        for key in ('reviewer_identity', 'previous_reviewer_identity'):
            with self.subTest(key=key):
                self.truncation_packet()
                self.data['read_budget_truncation_extension'][key] = 'other-reviewer'
                with self.assertRaisesRegex(p.PacketError, 'truncation binding mismatch: ' + key):
                    self.save()

    def test_truncation_proof_requires_current_reviewer_identity(self):
        for case in ('missing', 'mismatch'):
            with self.subTest(case=case):
                ledger, path, proof = self.truncation_packet()
                before = ledger.read_bytes()
                if case == 'missing':
                    del proof['reviewer_identity']
                else:
                    proof['reviewer_identity'] = 'other-reviewer'
                path.write_text(json.dumps(proof))
                sha = p.digest(path)
                self.data['evidence'][-1]['sha256'] = sha
                self.data['read_budget_truncation_extension']['truncation_evidence']['sha256'] = sha
                with self.assertRaisesRegex(p.PacketError, 'truncation evidence binding mismatch: reviewer_identity'):
                    p.reserve_read(self.save(), ledger)
                self.assertEqual(ledger.read_bytes(), before)

    def test_truncation_requires_allowance_for_compact_read(self):
        for case in ('missing', 'wrong_path', 'chars', 'lines'):
            with self.subTest(case=case):
                ledger, _, _ = self.truncation_packet()
                before = ledger.read_bytes()
                if case == 'missing':
                    del self.data['reviewer_delivery']
                elif case == 'wrong_path':
                    self.data['reviewer_delivery']['path'] = 'proof.txt'
                elif case == 'chars':
                    self.data['reviewer_delivery']['available_chars'] = 9
                else:
                    compact = self.root / 'compact.txt'
                    compact.write_text('REC-01\nfix')
                    target = self.data['read_budget_truncation_extension']['allowed_read']
                    target['sha256'] = p.digest(compact)
                    self.data['evidence'][-2]['sha256'] = target['sha256']
                    proof_path = self.root / 'truncation.json'
                    proof = json.loads(proof_path.read_text())
                    proof['allowed_read'] = target
                    proof_path.write_text(json.dumps(proof))
                    sha = p.digest(proof_path)
                    self.data['evidence'][-1]['sha256'] = sha
                    self.data['read_budget_truncation_extension']['truncation_evidence']['sha256'] = sha
                with self.assertRaises(p.PacketError):
                    self.save()
                self.assertEqual(ledger.read_bytes(), before)

    def test_truncation_rechecks_allowance_before_reservation(self):
        for changed in ('REC-01 fix too long', 'REC-01\nfix'):
            with self.subTest(changed=changed):
                ledger, _, _ = self.truncation_packet()
                packet = self.save()
                before = ledger.read_bytes()
                self.replace_member(self.path.parent / 'compact.txt', changed.encode('utf-8'))
                with self.assertRaises(p.PacketError):
                    p.reserve_read(packet, ledger)
                self.assertEqual(ledger.read_bytes(), before)

    def test_truncation_requires_bound_proof_and_separate_decision(self):
        for key, value in (('source_kind', 'unknown'), ('truncated', False), ('read_number', 20),
                           ('previous_reviewer_identity', 'other'), ('previous_extension_sha256', '0' * 64),
                           ('open_defect_ids', []),
                           ('missing_ranges', []), ('missing_ranges', [dict(start=2, end=1, defect_ids=['REC-01'])])):
            with self.subTest(key=key, value=value):
                _, path, proof = self.truncation_packet()
                proof[key] = value
                path.write_text(json.dumps(proof))
                ref = self.data['read_budget_truncation_extension']['truncation_evidence']
                ref['sha256'] = p.digest(path)
                self.data['evidence'][-1]['sha256'] = ref['sha256']
                with self.assertRaises(p.PacketError):
                    self.save()
        self.truncation_packet()
        self.data['read_budget_truncation_extension']['human_approval']['message_ref'] = 'human-message-21'
        with self.assertRaisesRegex(p.PacketError, 'separate human decision'):
            self.save()

    def test_truncation_rejects_changed_ledger_and_target(self):
        ledger, _, _ = self.truncation_packet()
        packet = self.save()
        self.replace_member(ledger, ledger.read_bytes() + b' ')
        with self.assertRaisesRegex(p.PacketError, 'ledger hash mismatch'):
            p.reserve_read(packet, ledger)
        _, proof_path, proof = self.truncation_packet()
        compact = self.root / 'compact.txt'
        compact.write_bytes(b'x' * 18433)
        target = dict(path=compact.name, sha256=p.digest(compact))
        self.data['evidence'][-2]['sha256'] = target['sha256']
        self.data['read_budget_truncation_extension']['allowed_read'] = target
        proof['allowed_read'] = target
        proof_path.write_text(json.dumps(proof))
        self.data['evidence'][-1]['sha256'] = p.digest(proof_path)
        self.data['read_budget_truncation_extension']['truncation_evidence']['sha256'] = p.digest(proof_path)
        with self.assertRaisesRegex(p.PacketError, '18 KiB'):
            self.save()

    def test_truncation_report_requires_original_output_ranges(self):
        ledger, path, proof = self.truncation_packet()
        proof.update(source_kind='reviewer_final_report', quote='REC-01 remains open after output truncation')
        del proof['missing_ranges'][0]['source_start']
        del proof['missing_ranges'][0]['source_end']
        path.write_text(json.dumps(proof))
        sha = p.digest(path)
        self.data['evidence'][-1]['sha256'] = sha
        self.data['read_budget_truncation_extension']['truncation_evidence']['sha256'] = sha
        before = ledger.read_bytes()
        with self.assertRaises(p.PacketError):
            p.reserve_read(self.save(), ledger)
        self.assertEqual(ledger.read_bytes(), before)
        proof['missing_ranges'][0].update(source_start=2, source_end=2)
        path.write_text(json.dumps(proof))
        sha = p.digest(path)
        self.data['evidence'][-1]['sha256'] = sha
        self.data['read_budget_truncation_extension']['truncation_evidence']['sha256'] = sha
        self.save()
        proof['quote'] = 'output truncated'
        path.write_text(json.dumps(proof))
        sha = p.digest(path)
        self.data['evidence'][-1]['sha256'] = sha
        self.data['read_budget_truncation_extension']['truncation_evidence']['sha256'] = sha
        with self.assertRaisesRegex(p.PacketError, 'quote must identify'):
            self.save()

    def test_truncation_maps_all_compact_lines_to_original_ranges(self):
        ledger, path, proof = self.truncation_packet()
        self.proof.write_bytes(b'ignored\nREC-01 fix\nskipped\nREC-02 fix\n')
        source_ref = dict(path='proof.txt', sha256=p.digest(self.proof))
        self.data['evidence'][0]['sha256'] = source_ref['sha256']
        previous = self.data['read_budget_extension']
        previous['allowed_read'] = source_ref
        state = json.loads(ledger.read_text())
        state['read_budget_extension'].update(sha256=p.extension_hash(previous), allowed_read=source_ref)
        self.set_ledger_input(ledger, state)
        extension = self.data['read_budget_truncation_extension']
        extension.update(source_read=source_ref, ledger=dict(path=ledger.name, sha256_before=p.digest(ledger)))
        compact = self.root / 'compact.txt'
        compact.write_bytes(b'REC-01 fix\nREC-02 fix\n')
        target = dict(path=compact.name, sha256=p.digest(compact))
        extension['allowed_read'] = target
        self.data['evidence'][-2]['sha256'] = target['sha256']
        self.data['reviewer_delivery'] = dict(target, available_chars=100, available_lines=2)
        proof.update(source_read=source_ref, allowed_read=target, previous_extension_sha256=p.extension_hash(previous),
                     open_defect_ids=['REC-01', 'REC-02'], missing_ranges=[
                         dict(start=1, end=1, source_start=2, source_end=2, defect_ids=['REC-01']),
                         dict(start=2, end=2, source_start=4, source_end=4, defect_ids=['REC-02'])])
        path.write_text(json.dumps(proof))
        self.data['evidence'][-1]['sha256'] = p.digest(path)
        extension['truncation_evidence']['sha256'] = p.digest(path)
        self.assertEqual(p.reserve_read(self.save(), ledger), 22)

    def test_truncation_rejects_bad_source_mappings_without_debit(self):
        for case in ('wrong_source', 'unknown_bound', 'overlap_source', 'overlap_compact', 'extra_compact', 'uncovered_defect'):
            with self.subTest(case=case):
                ledger, path, proof = self.truncation_packet()
                before = ledger.read_bytes()
                item = proof['missing_ranges'][0]
                if case == 'wrong_source':
                    item.update(source_start=1, source_end=1)
                elif case == 'unknown_bound':
                    item['source_end'] = 3
                elif case == 'overlap_source':
                    proof['missing_ranges'].append(dict(item))
                elif case == 'overlap_compact':
                    proof['missing_ranges'].append(dict(item, source_start=1, source_end=1))
                elif case == 'extra_compact':
                    compact = self.root / 'compact.txt'
                    compact.write_bytes(b'earlier line\nextra')
                    item.update(source_start=1, source_end=1)
                    ref = self.data['read_budget_truncation_extension']['allowed_read']
                    ref['sha256'] = p.digest(compact)
                    self.data['evidence'][-2]['sha256'] = ref['sha256']
                    self.data['reviewer_delivery'].update(sha256=ref['sha256'], available_chars=100, available_lines=2)
                    proof['allowed_read'] = ref
                else:
                    proof['open_defect_ids'].append('REC-02')
                path.write_text(json.dumps(proof))
                sha = p.digest(path)
                self.data['evidence'][-1]['sha256'] = sha
                self.data['read_budget_truncation_extension']['truncation_evidence']['sha256'] = sha
                with self.assertRaises(p.PacketError):
                    p.reserve_read(self.save(), ledger)
                self.assertEqual(ledger.read_bytes(), before)

    def test_truncation_rechecks_source_before_debit(self):
        ledger, _, _ = self.truncation_packet()
        packet = self.save()
        before = ledger.read_bytes()
        self.replace_member(self.path.parent / self.proof.name, b'tampered source')
        with self.assertRaisesRegex(p.PacketError, 'hash mismatch'):
            p.reserve_read(packet, ledger)
        self.assertEqual(ledger.read_bytes(), before)

    def test_truncation_rejects_wrong_reporter_and_cap_above_22(self):
        ledger, _, _ = self.truncation_packet()
        state = json.loads(ledger.read_text())
        state['reported_by'] = 'other-reviewer'
        self.set_ledger_input(ledger, state)
        self.data['read_budget_truncation_extension']['ledger']['sha256_before'] = p.digest(ledger)
        with self.assertRaisesRegex(p.PacketError, 'previous ledger report'):
            p.reserve_read(self.save(), ledger)
        self.data['read_budget'] = 23
        with self.assertRaises(p.PacketError):
            self.save()

    def test_reviewer_delivery_checks_tool_allowance_before_read(self):
        self.data['reviewer_delivery'] = dict(path='proof.txt', sha256=p.digest(self.proof), available_chars=7, available_lines=1)
        self.save()
        self.data['reviewer_delivery']['available_chars'] = 6
        with self.assertRaisesRegex(p.PacketError, 'delivery allowance'):
            self.save()

    def test_delivery_required_only_for_reservation(self):
        self.data.pop('reviewer_delivery')
        packet = self.save()
        ledger = self.path.parent / 'ledger.json'
        with self.assertRaisesRegex(p.PacketError, 'missing_context_request'):
            p.reserve_read(packet, ledger)
        self.assertFalse(ledger.exists())

    def test_delivery_byte_boundary_and_hash_recheck(self):
        self.proof.write_bytes(('é' * 9216).encode('utf-8'))
        self.data['evidence'][0]['sha256'] = p.digest(self.proof)
        self.data['reviewer_delivery'].update(sha256=p.digest(self.proof), available_chars=20000)
        packet = self.save()
        ledger = self.path.parent / 'ledger.json'
        self.assertEqual(p.reserve_read(packet, ledger), 1)
        before = ledger.read_bytes()
        self.proof.write_bytes(('é' * 9216 + 'x').encode('utf-8'))
        self.save_revision()
        with self.assertRaisesRegex(p.PacketError, 'missing_context_request'):
            p.reserve_read(packet, ledger)
        self.assertEqual(ledger.read_bytes(), before)
        self.data['evidence'][0]['sha256'] = p.digest(self.proof)
        self.data['reviewer_delivery']['sha256'] = p.digest(self.proof)
        with self.assertRaisesRegex(p.PacketError, '18 KiB'):
            self.save()

    def test_delivery_mismatch_and_allowance_never_debit(self):
        ledger = self.new_stage(state=dict(stage_id='stage-1', role='reviewer', reads=1, legacy='keep'))
        before = ledger.read_bytes()
        for field, value in (('path', 'source.txt'), ('sha256', '0' * 64),
                             ('available_chars', 6), ('available_lines', 0)):
            with self.subTest(field=field):
                original = self.data['reviewer_delivery'][field]
                self.data['reviewer_delivery'][field] = value
                with self.assertRaisesRegex(p.PacketError, 'missing_context_request'):
                    p.reserve_read(self.save(), ledger)
                self.assertEqual(ledger.read_bytes(), before)
                self.data['reviewer_delivery'][field] = original
        self.assertEqual(p.reserve_read(self.save(), ledger), 2)
        state = json.loads(ledger.read_text())
        self.assertEqual(state['legacy'], 'keep')
        self.assertEqual(state['reviewer_reads'][0]['read_number'], 2)
        self.assertEqual(state['reviewer_reads'][0]['sha256'], p.digest(self.proof))
        self.assertEqual(state['reviewer_reads'][0]['revision'], 'v1')


if __name__ == '__main__':
    unittest.main()
