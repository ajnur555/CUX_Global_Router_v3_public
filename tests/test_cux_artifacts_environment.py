"""Shared project environment for artifact tests."""

import json
import os
from pathlib import Path
import sys
from unittest.mock import patch


TOOLS = Path(__file__).resolve().parents[1] / 'cux-v3' / 'tools'
sys.path.insert(0, str(TOOLS))
import cux_artifacts_binding as binding


def project_environment(root):
    project = root / 'project'
    project.mkdir()
    home = root / 'codex'
    sessions = home / 'sessions'
    sessions.mkdir(parents=True)
    sid = '12345678-1234-1234-1234-123456789abc'
    pid = '12345678-1234-1234-1234-123456789abd'
    (sessions / ('rollout-' + sid + '.jsonl')).write_text(json.dumps({
        'type': 'session_meta', 'payload': {'id': sid, 'session_id': sid, 'cwd': str(project),
                                           'runtime_workspace_roots': [str(project)]}}) + '\n', encoding='utf-8')
    env = dict(os.environ, LOCALAPPDATA=str(root), XDG_DATA_HOME=str(root), HOME=str(root),
               CODEX_HOME=str(home), CODEX_THREAD_ID=sid)
    with patch.dict(os.environ, env, clear=True):
        ctx = binding.bind({'thread': {'id': sid, 'hostId': 'local', 'cwd': str(project)},
                            'project': {'projectId': pid, 'hostId': 'local', 'path': str(project),
                                        'rootPaths': [str(project)], 'catalog_complete': True},
                            'membership': {'id': sid, 'projectId': pid, 'hostId': 'local',
                                           'cwd': str(project), 'history_complete': True},
                            'native_ref': 'test:project', 'connection': 'not_connected', 'device_id': None,
                            'device_ref': None, 'owners': [], 'registration_operator': None})
    return env, project / '.cux' / 'telemetry' / ctx.host_id / 'events.jsonl'
