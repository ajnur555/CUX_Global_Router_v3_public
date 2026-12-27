"""CLI telemetry for packet gate failures."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


TOOLS = Path(__file__).resolve().parents[1] / 'cux-v3' / 'tools'


def event_path(root):
    if os.name == 'nt':
        return root / 'CUX' / 'telemetry' / 'events.jsonl'
    if sys.platform == 'darwin':
        return root / 'Library' / 'Application Support' / 'CUX' / 'telemetry' / 'events.jsonl'
    return root / 'cux' / 'telemetry' / 'events.jsonl'


class PacketTelemetryTests(unittest.TestCase):
    def test_packet_cli_block_emits_safe_packet_code(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            env = dict(os.environ)
            env.update({'LOCALAPPDATA': str(root), 'XDG_DATA_HOME': str(root), 'HOME': str(root),
                        'CODEX_HOME': str(root), 'CODEX_THREAD_ID': ''})
            result = subprocess.run(
                [sys.executable, '-I', '-B', str(TOOLS / 'cux_packet.py'), 'validate',
                 '--packet', str(root / 'missing-packet.json')],
                cwd=root, env=env, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stdout)['status'], 'blocked')
            rows = event_path(root).read_text(encoding='utf-8').splitlines()
            self.assertEqual(len(rows), 1)
            event = json.loads(rows[0])
            self.assertEqual((event['tool'], event['stage'], event['status']),
                             ('cux_packet', 'validate', 'blocked'))
            self.assertEqual(event['errors'], ['PACKET_BLOCKED'])
            self.assertNotIn(str(root), json.dumps(event))

    def test_argparse_exit_remains_nonzero_and_is_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            env = dict(os.environ)
            env.update({'LOCALAPPDATA': str(root), 'XDG_DATA_HOME': str(root), 'HOME': str(root),
                        'CODEX_HOME': str(root), 'CODEX_THREAD_ID': ''})
            result = subprocess.run(
                [sys.executable, '-I', '-B', str(TOOLS / 'cux_packet.py'), 'validate'],
                cwd=root, env=env, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertIn('usage:', result.stderr)
            rows = event_path(root).read_text(encoding='utf-8').splitlines()
            self.assertEqual(len(rows), 1)
            event = json.loads(rows[0])
            self.assertEqual((event['status'], event['errors']), ('blocked', ['PACKET_BLOCKED']))


if __name__ == '__main__':
    unittest.main()
