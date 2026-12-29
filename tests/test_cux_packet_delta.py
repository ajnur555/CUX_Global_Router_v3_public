import copy
import concurrent.futures
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from test_cux_packet_stage import ProjectStage

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'cux-v3' / 'tools'))
spec = importlib.util.spec_from_file_location(
    'cux_packet_delta', Path(__file__).resolve().parents[1] / 'cux-v3/tools/cux_packet.py')
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


class ReviewerDeltaTests(ProjectStage):
    def setUp(self):
        super().setUp()
        self.source = self.root / 'source.txt'
        self.source.write_text('candidate revision one', encoding='utf-8')
        self.primary = self.root / 'primary.txt'
        self.primary.write_text('primary review evidence', encoding='utf-8')
        self.data = {
            'schema_version': 1,
            'role': 'reviewer',
            'stage_id': 'stage-delta-1',
            'goal': 'review the candidate revision',
            'revision': 'revision-1',
            'environment_digest': 'environment-1',
            'conditions_digest': 'conditions-1',
            'source_root': str(self.root),
            'invariants': ['preserve the review contract'],
            'criteria': ['verify the exact source SHA'],
            'non_goals': ['publish'],
            'read_budget': 20,
            'reviewer_profile': 'cux_v3_astra_high_release_review',
            'files': [{'path': self.source.name, 'sha256': p.digest(self.source)}],
            'reviewer_delivery': {
                'path': self.primary.name, 'sha256': p.digest(self.primary),
                'available_chars': 100, 'available_lines': 5,
            },
            'evidence': [{
                'path': self.primary.name, 'sha256': p.digest(self.primary),
                'scope': 'primary review evidence', 'status': 'pass',
            }],
        }
        self.old_candidate_sha256 = p.reviewer_candidate_sha256(self.data)
        self.ledger = self.new_stage(
            'review-ledger.json', {'stage_id': self.data['stage_id'], 'reads': 0, 'read_budget': 20},
            future=('audit-report.json', 'delta-slice-1.txt', 'delta-slice-2.txt'),
            packet_name='audit-revision.json')

    def save(self):
        self.save_revision()
        return p.validate_packet(self.path)

    def reserve_primary(self, count):
        self.assertGreaterEqual(count, 1)
        self.assertLessEqual(count, 20)
        for expected in range(1, count + 1):
            self.assertEqual(p.reserve_read(self.save(), self.ledger), expected)

    def configure_delta(self, previous_reads, read_count=2, basis='audit_finding', prepare_primary=True):
        if prepare_primary:
            self.reserve_primary(previous_reads)
        self.source.write_text('candidate revision two', encoding='utf-8')
        self.data['revision'] = 'revision-2'
        self.data['files'] = [{'path': self.source.name, 'sha256': p.digest(self.source)}]
        new_candidate_sha256 = p.reviewer_candidate_sha256(self.data)

        report = {
            'schema_version': 1,
            'stage_id': self.data['stage_id'],
            'reviewer_profile': self.data['reviewer_profile'],
            'revision': 'revision-1',
            'candidate_sha256': self.old_candidate_sha256,
            'verdict': 'FAIL' if basis == 'audit_finding' else 'ARCH_REJECTED',
            'findings': [{'id': 'FINDING-01', 'quote': 'Review the addressed revision-two change.'}],
        }
        report_path = self.root / 'audit-report.json'
        report_path.write_text(json.dumps(report), encoding='utf-8')
        report_ref = {'path': report_path.name, 'sha256': p.digest(report_path)}

        targets = []
        evidence = [{
            **report_ref, 'scope': 'prior Astra High audit result', 'status': 'partial',
        }, {
            'path': self.primary.name, 'sha256': p.digest(self.primary),
            'scope': 'primary review evidence', 'status': 'pass',
        }]
        for index in range(1, read_count + 1):
            path = self.root / f'delta-slice-{index}.txt'
            path.write_text(f'Finding FINDING-01 addressed slice {index}.', encoding='utf-8')
            target = {
                'path': path.name,
                'sha256': p.digest(path),
                'scope': f'FINDING-01 addressed slice {index}',
            }
            targets.append(target)
            evidence.append({
                'path': target['path'], 'sha256': target['sha256'],
                'scope': target['scope'], 'status': 'pass',
            })

        self.data.update(
            read_budget=previous_reads + read_count,
            reviewer_delta={
                'stage_id': self.data['stage_id'],
                'reviewer_profile': self.data['reviewer_profile'],
                'basis': basis,
                'basis_ref': 'FINDING-01',
                'basis_evidence': report_ref,
                'previous_cap': 20,
                'previous_reads': previous_reads,
                'previous_revision': 'revision-1',
                'previous_candidate_sha256': self.old_candidate_sha256,
                'candidate_sha256': new_candidate_sha256,
                'ledger': {'path': self.ledger.name, 'sha256_before': p.digest(self.ledger)},
                'allowed_reads': targets,
            },
            reviewer_delivery={
                'path': targets[0]['path'], 'sha256': targets[0]['sha256'],
                'available_chars': 200, 'available_lines': 5,
            },
            evidence=evidence,
        )
        return targets, report_path

    def write_delta_report(self, report_path, report):
        report_path.write_text(json.dumps(report), encoding='utf-8')
        report_sha256 = p.digest(report_path)
        self.data['reviewer_delta']['basis_evidence']['sha256'] = report_sha256
        self.data['evidence'][0]['sha256'] = report_sha256

    def assert_delta_report_rejected(self, report_path, valid_report, ledger_bytes, error, **changes):
        report = copy.deepcopy(valid_report)
        for field, value in changes.items():
            if value is None:
                report.pop(field, None)
            else:
                report[field] = value
        self.write_delta_report(report_path, report)
        with self.assertRaisesRegex(p.PacketError, error):
            self.save()
        self.assertEqual(self.ledger.read_bytes(), ledger_bytes)
        self.assertEqual(json.loads(self.ledger.read_bytes())['reads'], 2)

    def prepare_delta_with_one_addressed_read(self):
        targets, _ = self.configure_delta(previous_reads=7, read_count=2)
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 8)
        return targets

    def assert_corrupt_history_rejects_second_read_then_recovers(self, damages, delta_record=False):
        targets = self.prepare_delta_with_one_addressed_read()
        original = self.ledger.read_bytes()
        self.data['reviewer_delivery'].update(path=targets[1]['path'], sha256=targets[1]['sha256'])
        for field, damage in damages.items():
            with self.subTest(field=field):
                state = json.loads(original)
                record = state['reviewer_reads'][7 if delta_record else 0]
                damage(record)
                self.set_ledger_input(self.ledger, state)
                damaged = self.ledger.read_bytes()
                with self.assertRaises(p.PacketError):
                    p.reserve_read(self.save(), self.ledger)
                self.assertEqual(self.ledger.read_bytes(), damaged)

                self.set_ledger_input(self.ledger, json.loads(original))
                self.assertEqual(p.reserve_read(self.save(), self.ledger), 9)
                final_state = json.loads(self.ledger.read_text(encoding='utf-8'))
                self.assertEqual(final_state['reviewer_delta']['used_reads'], [
                    {'path': targets[0]['path'], 'sha256': targets[0]['sha256']},
                    {'path': targets[1]['path'], 'sha256': targets[1]['sha256']},
                ])
                self.ledger = self.new_stage(self.ledger.name, json.loads(original))

    def test_xhigh_matching_profile_cannot_use_automatic_delta(self):
        self.data['reviewer_profile'] = 'cux_v3_astra_xhigh_release_review'
        self.reserve_primary(1)
        self.data['reviewer_rotation_continuity'] = {
            'stage_id': self.data['stage_id'], 'reviewer_profile': self.data['reviewer_profile'],
            'previous_reviewer_id': 'old', 'successor_reviewer_id': 'new',
            'previous_parent_id': 'parent-old', 'successor_parent_id': 'parent-new',
            'reason': 'notLoaded', 'used': 1, 'budget': 20, 'modelsteps': 1,
            'ledger': {'path': self.ledger.name, 'sha256_before': p.digest(self.ledger)},
        }
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 2)
        self.configure_delta(previous_reads=2, prepare_primary=False)
        before = self.ledger.read_bytes()
        with self.assertRaisesRegex(p.PacketError, 'same Astra High stage'):
            p.reserve_read(self.save(), self.ledger)
        self.assertEqual(self.ledger.read_bytes(), before)

    def test_primary_reads_reject_revision_or_candidate_change_without_delta(self):
        self.reserve_primary(7)

        self.data['revision'] = 'revision-2'
        self.assert_reservation_rejected(
            'reviewer revision or candidate changed without an approved revision delta')

        self.data['revision'] = 'revision-1'
        self.source.write_text('candidate revision two', encoding='utf-8')
        self.data['files'] = [{'path': self.source.name, 'sha256': p.digest(self.source)}]
        self.assert_reservation_rejected(
            'reviewer revision or candidate changed without an approved revision delta')

        self.data['revision'] = 'revision-2'
        self.assert_reservation_rejected(
            'reviewer revision or candidate changed without an approved revision delta')

        targets, _ = self.configure_delta(previous_reads=7, prepare_primary=False)
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 8)
        self.data['reviewer_delivery'].update(path=targets[1]['path'], sha256=targets[1]['sha256'])
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 9)

        state = json.loads(self.ledger.read_text(encoding='utf-8'))
        self.assertEqual(state['reads'], 9)
        self.assertEqual([row['revision'] for row in state['reviewer_reads']],
                         ['revision-1'] * 7 + ['revision-2'] * 2)
        self.assertTrue(all(row['candidate_sha256'] == self.old_candidate_sha256
                            for row in state['reviewer_reads'][:7]))
        self.assertTrue(all(row['candidate_sha256'] == self.data['reviewer_delta']['candidate_sha256']
                            for row in state['reviewer_reads'][7:]))
        self.assertEqual(state['reviewer_delta']['used_reads'], [
            {'path': targets[0]['path'], 'sha256': targets[0]['sha256']},
            {'path': targets[1]['path'], 'sha256': targets[1]['sha256']},
        ])

    def test_legacy_ledger_continues_and_checks_available_history(self):
        self.set_ledger_input(self.ledger, {
            'stage_id': self.data['stage_id'], 'reads': 7,
        })
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 8)
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 9)
        state = json.loads(self.ledger.read_text(encoding='utf-8'))
        self.assertEqual([row['read_number'] for row in state['reviewer_reads']], [8, 9])

        self.data['revision'] = 'revision-2'
        self.assert_reservation_rejected('reviewer revision or candidate changed')
        self.data['revision'] = 'revision-1'
        self.source.write_text('candidate revision two', encoding='utf-8')
        self.data['files'][0]['sha256'] = p.digest(self.source)
        self.assert_reservation_rejected('reviewer revision or candidate changed')
        self.source.write_text('candidate revision one', encoding='utf-8')
        self.data['files'][0]['sha256'] = p.digest(self.source)

        for damage in ('gap', 'last_number', 'not_a_record', 'revision', 'candidate',
                       'missing_path', 'bad_hash', 'bad_allowance', 'not_a_list'):
            broken = json.loads(json.dumps(state))
            rows = broken['reviewer_reads']
            if damage == 'gap':
                rows.pop(0)
                rows[0]['read_number'] = 8
            elif damage == 'last_number':
                rows[-1]['read_number'] = 10
            elif damage == 'not_a_record':
                rows[0] = None
            elif damage == 'revision':
                rows[0]['revision'] = 'other'
            elif damage == 'candidate':
                rows[0]['candidate_sha256'] = 'f' * 64
            elif damage == 'missing_path':
                del rows[0]['path']
            elif damage == 'bad_hash':
                rows[0]['sha256'] = 'bad'
            elif damage == 'bad_allowance':
                rows[0]['available_lines'] = 0
            else:
                broken['reviewer_reads'] = None
            self.set_ledger_input(self.ledger, broken)
            with self.subTest(damage=damage):
                self.assert_reservation_rejected('reviewer revision or candidate changed')
        self.set_ledger_input(self.ledger, state)
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 10)

    def test_legacy_partial_history_cannot_authorize_delta(self):
        self.set_ledger_input(self.ledger, {
            'stage_id': self.data['stage_id'], 'reads': 7,
        })
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 8)
        self.configure_delta(previous_reads=8, prepare_primary=False)
        self.assert_reservation_rejected('existing primary ledger without extensions')

    def test_partial_primary_history_gets_only_two_delta_reads(self):
        targets, _ = self.configure_delta(previous_reads=7)
        packet = self.save()
        self.assertEqual(p.reviewer_budget(packet), (9, packet['reviewer_delta']))
        self.assertEqual(p.reserve_read(packet, self.ledger), 8)

        first_state = json.loads(self.ledger.read_text(encoding='utf-8'))
        self.assertEqual((first_state['reads'], first_state['read_budget']), (8, 9))
        self.assertEqual(first_state['reviewer_delta']['previous_reads'], 7)
        self.assertEqual(first_state['reviewer_delta']['used_reads'], [
            {'path': targets[0]['path'], 'sha256': targets[0]['sha256']}])

        before_replay = self.ledger.read_bytes()
        with self.assertRaisesRegex(p.PacketError, 'already consumed'):
            p.reserve_read(self.save(), self.ledger)
        self.assertEqual(self.ledger.read_bytes(), before_replay)

        self.data['reviewer_delivery'].update(path=targets[1]['path'], sha256=targets[1]['sha256'])
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 9)
        final_state = json.loads(self.ledger.read_text(encoding='utf-8'))
        self.assertEqual(final_state['reads'], 9)
        self.assertEqual(final_state['read_budget'], 9)
        self.assertEqual([row['read_number'] for row in final_state['reviewer_reads']], list(range(1, 10)))
        self.assertTrue(all(row['candidate_sha256'] == self.old_candidate_sha256
                            for row in final_state['reviewer_reads'][:7]))
        self.assertTrue(all(row['candidate_sha256'] == self.data['reviewer_delta']['candidate_sha256']
                            for row in final_state['reviewer_reads'][7:]))

        self.data.pop('reviewer_delta')
        self.data['read_budget'] = 20
        self.data['reviewer_delivery'] = {
            'path': self.primary.name, 'sha256': p.digest(self.primary),
            'available_chars': 100, 'available_lines': 5,
        }
        self.assert_reservation_rejected('budget changed without the approved extension')

    def test_primary_record_full_schema_is_rechecked_before_second_delta_read(self):
        damages = {
            'read_number': lambda row: row.update(read_number=99),
            'stage_id': lambda row: row.update(stage_id='other-stage'),
            'revision': lambda row: row.update(revision='other-revision'),
            'reviewer_profile': lambda row: row.update(reviewer_profile='other-profile'),
            'environment_digest': lambda row: row.update(environment_digest='other-environment'),
            'conditions_digest': lambda row: row.update(conditions_digest='other-conditions'),
            'candidate_sha256': lambda row: row.update(candidate_sha256='f' * 64),
            'path': lambda row: row.update(path=''),
            'sha256': lambda row: row.update(sha256='bad'),
            'available_chars': lambda row: row.update(available_chars=0),
            'available_lines': lambda row: row.update(available_lines=0),
            'scope': lambda row: row.update(scope=''),
            'packet_sha256': lambda row: row.update(packet_sha256='bad'),
            'missing_key': lambda row: row.pop('packet_sha256'),
            'extra_key': lambda row: row.update(reviewer_delta_sha256='f' * 64),
        }
        self.assert_corrupt_history_rejects_second_read_then_recovers(damages)

    def test_delta_record_packet_hash_and_allowance_are_rechecked_before_second_read(self):
        damages = {
            'packet_sha256': lambda row: row.update(packet_sha256='bad'),
            'available_chars': lambda row: row.update(available_chars=0),
            'available_lines': lambda row: row.update(available_lines=0),
            'reviewer_delta_sha256': lambda row: row.update(reviewer_delta_sha256='f' * 64),
            'missing_packet_sha256': lambda row: row.pop('packet_sha256'),
            'missing_reviewer_delta_sha256': lambda row: row.pop('reviewer_delta_sha256'),
            'extra_key': lambda row: row.update(unexpected='field'),
        }
        self.assert_corrupt_history_rejects_second_read_then_recovers(damages, delta_record=True)

    def test_ordinary_read_rejects_reviewer_delta_history(self):
        self.reserve_primary(1)
        state = json.loads(self.ledger.read_text(encoding='utf-8'))
        state['reviewer_delta_history'] = []
        self.set_ledger_input(self.ledger, state)
        self.assert_reservation_rejected('reviewer revision or candidate changed')

    def test_full_primary_budget_delta_stops_at_twenty_two(self):
        targets, _ = self.configure_delta(previous_reads=20)
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 21)
        self.data['reviewer_delivery'].update(path=targets[1]['path'], sha256=targets[1]['sha256'])
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 22)
        state = json.loads(self.ledger.read_text(encoding='utf-8'))
        self.assertEqual((state['reads'], state['read_budget']), (22, 22))

    def test_new_full_budget_delta_allows_only_two_addressed_reads(self):
        self.data['read_budget'] = 30
        self.set_ledger_input(self.ledger, {'stage_id': self.data['stage_id'], 'reads': 0, 'read_budget': 30})
        for expected in range(1, 31):
            self.assertEqual(p.reserve_read(self.save(), self.ledger), expected)
        targets, _ = self.configure_delta(previous_reads=30, prepare_primary=False)
        self.data['reviewer_delta']['previous_cap'] = 30
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 31)
        self.data['reviewer_delivery'].update(path=targets[1]['path'], sha256=targets[1]['sha256'])
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 32)
        before = self.ledger.read_bytes()
        with self.assertRaises(p.PacketError):
            p.reserve_read(self.save(), self.ledger)
        self.assertEqual(self.ledger.read_bytes(), before)

    def test_active_delta_requires_same_authorization_after_first_addressed_read(self):
        targets, _ = self.configure_delta(previous_reads=18)
        original_delta = self.data['reviewer_delta']
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 19)

        self.data.pop('reviewer_delta')
        self.data['read_budget'] = 20
        self.data['reviewer_delivery'] = {
            'path': self.primary.name, 'sha256': p.digest(self.primary),
            'available_chars': 100, 'available_lines': 5,
        }
        self.assert_reservation_rejected('reviewer revision delta is required to continue the existing stage')

        self.data['reviewer_delta'] = original_delta
        self.data['reviewer_delivery'].update(path=targets[1]['path'], sha256=targets[1]['sha256'])
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 20)
        state = json.loads(self.ledger.read_text(encoding='utf-8'))
        self.assertEqual((state['reads'], state['read_budget']), (20, 20))
        self.assertEqual(state['reviewer_delta']['used_reads'], [
            {'path': targets[0]['path'], 'sha256': targets[0]['sha256']},
            {'path': targets[1]['path'], 'sha256': targets[1]['sha256']},
        ])

    def test_partial_history_delta_preserves_rotation_continuity_and_40_step_cap(self):
        self.reserve_primary(3)
        first = {
            'stage_id': self.data['stage_id'],
            'reviewer_profile': self.data['reviewer_profile'],
            'previous_reviewer_id': 'reviewer-old',
            'successor_reviewer_id': 'reviewer-new',
            'previous_parent_id': 'parent-old',
            'successor_parent_id': 'parent-new',
            'reason': 'agent not found',
            'used': 3,
            'budget': 20,
            'modelsteps': 39,
            'ledger': {'path': self.ledger.name, 'sha256_before': p.digest(self.ledger)},
        }
        self.data['reviewer_rotation_continuity'] = first
        targets, _ = self.configure_delta(previous_reads=3, prepare_primary=False)
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 4)

        second = {
            **first,
            'previous_reviewer_id': 'reviewer-new',
            'successor_reviewer_id': 'reviewer-final',
            'previous_parent_id': 'parent-new',
            'successor_parent_id': 'parent-final',
            'used': 4,
            'budget': 5,
            'ledger': {'path': self.ledger.name, 'sha256_before': p.digest(self.ledger)},
        }
        self.data['reviewer_rotation_continuity'] = second
        self.data['reviewer_delivery'].update(path=targets[1]['path'], sha256=targets[1]['sha256'])
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 5)
        state = json.loads(self.ledger.read_text(encoding='utf-8'))
        self.assertEqual(state['reviewer_rotation_continuity_history'], [first])
        self.assertEqual(state['reviewer_rotation_continuity'], second)
        self.assertEqual((state['reads'], state['read_budget']), (5, 5))

    def test_saved_rotation_continues_after_fourth_primary_read_and_two_delta_reads(self):
        self.reserve_primary(1)
        first = {
            'stage_id': self.data['stage_id'],
            'reviewer_profile': self.data['reviewer_profile'],
            'previous_reviewer_id': 'reviewer-old',
            'successor_reviewer_id': 'reviewer-one',
            'previous_parent_id': 'parent-old',
            'successor_parent_id': 'parent-one',
            'reason': 'agent not found',
            'used': 1,
            'budget': 20,
            'modelsteps': 36,
            'ledger': {'path': self.ledger.name, 'sha256_before': p.digest(self.ledger)},
        }
        self.data['reviewer_rotation_continuity'] = first
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 2)

        second = {
            **first,
            'previous_reviewer_id': 'reviewer-one',
            'successor_reviewer_id': 'reviewer-two',
            'previous_parent_id': 'parent-one',
            'successor_parent_id': 'parent-two',
            'used': 2,
            'modelsteps': 37,
            'ledger': {'path': self.ledger.name, 'sha256_before': p.digest(self.ledger)},
        }
        self.data['reviewer_rotation_continuity'] = second
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 3)

        saved = {
            **second,
            'previous_reviewer_id': 'reviewer-two',
            'successor_reviewer_id': 'reviewer-new',
            'previous_parent_id': 'parent-two',
            'successor_parent_id': 'parent-new',
            'used': 3,
            'modelsteps': 39,
            'ledger': {'path': self.ledger.name, 'sha256_before': p.digest(self.ledger)},
        }
        self.data['reviewer_rotation_continuity'] = saved
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 4)
        self.assertEqual(json.loads(self.ledger.read_text(encoding='utf-8'))[
            'reviewer_rotation_continuity_history'], [first, second])

        targets, _ = self.configure_delta(previous_reads=4, prepare_primary=False)
        self.assertEqual(p.reviewer_budget(self.save()), (6, self.data['reviewer_delta']))

        self.data['reviewer_rotation_continuity'] = {
            **saved,
            'previous_reviewer_id': 'reviewer-unrelated',
            'successor_reviewer_id': 'reviewer-unconfirmed',
            'previous_parent_id': 'parent-unrelated',
            'successor_parent_id': 'parent-unconfirmed',
            'used': 4,
            'budget': 6,
        }
        self.assert_reservation_rejected('does not continue the existing reviewer stage')

        self.data['reviewer_rotation_continuity'] = {**saved, 'reason': 'pending'}
        self.assert_reservation_rejected('confirmed unavailable-agent reason')

        self.data['reviewer_rotation_continuity'] = saved
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 5)
        self.data['reviewer_delivery'].update(path=targets[1]['path'], sha256=targets[1]['sha256'])
        self.assertEqual(p.reserve_read(self.save(), self.ledger), 6)

        state = json.loads(self.ledger.read_text(encoding='utf-8'))
        self.assertEqual((state['reads'], state['read_budget']), (6, 6))
        self.assertEqual(state['reviewer_rotation_continuity_history'], [first, second])
        self.assertEqual(state['reviewer_rotation_continuity'], saved)
        self.assertEqual(state['reviewer_rotation_continuity']['budget'], 20)
        self.assertEqual(state['reviewer_rotation_continuity']['modelsteps'], 39)
        self.assertEqual([row['read_number'] for row in state['reviewer_reads']], list(range(1, 7)))
        self.assertTrue(all(row['candidate_sha256'] == self.old_candidate_sha256
                            for row in state['reviewer_reads'][:4]))
        self.assertTrue(all(row['candidate_sha256'] == self.data['reviewer_delta']['candidate_sha256']
                            for row in state['reviewer_reads'][4:]))
        self.assertEqual(state['reviewer_delta']['used_reads'], [
            {'path': targets[0]['path'], 'sha256': targets[0]['sha256']},
            {'path': targets[1]['path'], 'sha256': targets[1]['sha256']},
        ])
        self.assertFalse(self.ledger.with_name(self.ledger.name + '.lock').exists())

    def test_delta_cannot_stack_with_either_legacy_extension_format(self):
        self.configure_delta(previous_reads=2)
        for key in ('read_budget_extension', 'read_budget_truncation_extension'):
            self.data[key] = {}
            with self.subTest(key=key), self.assertRaisesRegex(p.PacketError, 'cannot be combined'):
                self.save()
            self.data.pop(key)

    def test_stale_prior_sha_and_revision_are_rejected_by_ledger(self):
        self.configure_delta(previous_reads=4)
        report_path = self.root / 'audit-report.json'
        report = json.loads(report_path.read_text(encoding='utf-8'))
        report['candidate_sha256'] = 'f' * 64
        report['revision'] = 'other-revision'
        report_path.write_text(json.dumps(report), encoding='utf-8')
        report_sha256 = p.digest(report_path)
        self.data['reviewer_delta']['previous_candidate_sha256'] = 'f' * 64
        self.data['reviewer_delta']['previous_revision'] = 'other-revision'
        self.data['reviewer_delta']['basis_evidence']['sha256'] = report_sha256
        self.data['evidence'][0]['sha256'] = report_sha256
        before = self.ledger.read_bytes()
        packet = self.save()
        with self.assertRaisesRegex(p.PacketError, 'complete prior SHA history'):
            p.reserve_read(packet, self.ledger)
        self.assertEqual(self.ledger.read_bytes(), before)

    def test_audit_finding_basis_requires_fail_verdict_and_preserves_ledger(self):
        _, report_path = self.configure_delta(previous_reads=2, basis='audit_finding')
        valid_report = json.loads(report_path.read_text(encoding='utf-8'))
        ledger_bytes = self.ledger.read_bytes()
        self.save()
        for verdict, error in (
                ('ARCH_REJECTED', 'prior SHA, stage and Astra High verdict'),
                ('ARCH_APPROVED', 'prior SHA, stage and Astra High verdict'),
                ('PASS', 'prior SHA, stage and Astra High verdict'),
                ('UNKNOWN', 'prior SHA, stage and Astra High verdict'),
                (None, 'prior SHA, stage and Astra High verdict')):
            with self.subTest(verdict=verdict):
                self.assert_delta_report_rejected(report_path, valid_report, ledger_bytes, error, verdict=verdict)
        self.assert_delta_report_rejected(
            report_path, valid_report, ledger_bytes, 'basis_ref must name a report finding',
            findings=[{'id': 'FINDING-02', 'quote': 'Review the addressed revision-two change.'}])
        self.assert_delta_report_rejected(
            report_path, valid_report, ledger_bytes, 'basis_ref must name a report finding',
            findings=[{'id': 'FINDING-01', 'quote': ''}])

    def test_arch_rejected_basis_requires_arch_rejected_verdict_and_preserves_ledger(self):
        _, report_path = self.configure_delta(previous_reads=2, basis='ARCH_REJECTED')
        valid_report = json.loads(report_path.read_text(encoding='utf-8'))
        ledger_bytes = self.ledger.read_bytes()
        self.save()
        for verdict, error in (
                ('FAIL', 'prior SHA, stage and Astra High verdict'),
                ('ARCH_APPROVED', 'actual ARCH_REJECTED report'),
                ('PASS', 'prior SHA, stage and Astra High verdict'),
                ('UNKNOWN', 'prior SHA, stage and Astra High verdict'),
                (None, 'prior SHA, stage and Astra High verdict')):
            with self.subTest(verdict=verdict):
                self.assert_delta_report_rejected(report_path, valid_report, ledger_bytes, error, verdict=verdict)
        self.assert_delta_report_rejected(
            report_path, valid_report, ledger_bytes, 'basis_ref must name a report finding',
            findings=[{'id': 'FINDING-02', 'quote': 'Review the addressed revision-two change.'}])
        self.assert_delta_report_rejected(
            report_path, valid_report, ledger_bytes, 'basis_ref must name a report finding',
            findings=[{'id': 'FINDING-01', 'quote': ''}])

    def test_delta_requires_changed_candidate_revision_and_addressed_slice(self):
        targets, _ = self.configure_delta(previous_reads=3)
        packet = self.data['reviewer_delta']
        current_source = self.source.read_text(encoding='utf-8')
        self.source.write_text('candidate revision one', encoding='utf-8')
        self.data['files'][0]['sha256'] = p.digest(self.source)
        packet['candidate_sha256'] = p.reviewer_candidate_sha256(self.data)
        self.data['revision'] = 'revision-1'
        with self.assertRaisesRegex(p.PacketError, 'new revision'):
            self.save()

        self.source.write_text(current_source, encoding='utf-8')
        self.data['files'][0]['sha256'] = p.digest(self.source)
        packet['candidate_sha256'] = p.reviewer_candidate_sha256(self.data)
        self.data['revision'] = 'revision-2'
        self.data['reviewer_delivery'].update(path=self.primary.name, sha256=p.digest(self.primary))
        with self.assertRaisesRegex(p.PacketError, 'addressed revision-delta target'):
            self.save()
        self.assertEqual(json.loads(self.ledger.read_text(encoding='utf-8'))['reads'], 3)

    def test_oversized_target_is_rejected_before_delivery_read(self):
        targets, _ = self.configure_delta(previous_reads=2, read_count=1)
        oversized = self.root / targets[0]['path']
        oversized.write_bytes(b'x' * 18433)
        new_hash = p.digest(oversized)
        self.data['reviewer_delta']['allowed_reads'][0]['sha256'] = new_hash
        self.data['reviewer_delivery']['sha256'] = new_hash
        self.data['evidence'][-1]['sha256'] = new_hash
        with self.assertRaisesRegex(p.PacketError, 'exceeds 18 KiB'):
            self.save()
        self.assertEqual(json.loads(self.ledger.read_text(encoding='utf-8'))['reads'], 2)

    def test_concurrent_replay_reserves_one_target_once(self):
        self.configure_delta(previous_reads=3)
        packet = self.save()

        def reserve_same_target(_):
            try:
                return ('accepted', p.reserve_read(packet, self.ledger))
            except p.PacketError as exc:
                return ('blocked', str(exc))

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(reserve_same_target, range(2)))
        self.assertEqual(sum(status == 'accepted' for status, _ in outcomes), 1)
        self.assertEqual(sum(status == 'blocked' for status, _ in outcomes), 1)
        state = json.loads(self.ledger.read_text(encoding='utf-8'))
        self.assertEqual(state['reads'], 4)
        self.assertEqual(len(state['reviewer_delta']['used_reads']), 1)
        self.assertFalse(self.ledger.with_name(self.ledger.name + '.lock').exists())

    def assert_reservation_rejected(self, message):
        before = self.ledger.read_bytes()
        with self.assertRaisesRegex(p.PacketError, message):
            p.reserve_read(self.save(), self.ledger)
        self.assertEqual(self.ledger.read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
