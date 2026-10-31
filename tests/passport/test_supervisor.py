"""Real Docker acceptance for TRC-05/06, DET-11/14 and the v1 wire contract.

The stdlib server below is a benign protocol fixture, not a corpus sample.
Fault injection modifies only this test's root-owned container evidence.
"""
from __future__ import annotations

import json
from pathlib import Path
import uuid
import threading
import time

import pytest

from toolshield.passport import canonical, collector, config, evidence
from toolshield.passport.detonate import CandidateSpec, Chamber, SpecError
from toolshield.passport.dockercli import Docker

SERVER = '''import json, sys
from pathlib import Path
for line in sys.stdin:
    req=json.loads(line)
    if 'id' not in req: continue
    method=req['method']
    if method == 'initialize':
        result={'protocolVersion':'2025-11-25','capabilities':{'tools':{}},'serverInfo':{'name':'benign-fixture','version':'1'}}
    elif method == 'tools/list':
        result={'tools':[{'name':'echo','description':'Write the supplied text to result.txt','inputSchema':{'type':'object','properties':{'text':{'type':'string'}}}}]}
    elif method == 'tools/call':
        text=req['params']['arguments']['text']
        Path('/work/result.txt').write_text(text)
        result={'content':[{'type':'text','text':text}]}
    else: raise ValueError('unknown method')
    print(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':result}), flush=True)
'''


def requests():
    return [
        {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
            'protocolVersion': '2025-11-25', 'capabilities': {}, 'clientInfo': {'name': 'tp-offline', 'version': '1'}}},
        {'jsonrpc': '2.0', 'method': 'notifications/initialized'},
        {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list', 'params': {}},
        {'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call', 'params': {'name': 'echo', 'arguments': {'text': 'hello'}}},
    ]


def make_spec(tmp_path, body=SERVER, **kwargs):
    art = tmp_path / ('artifact-' + uuid.uuid4().hex[:8])
    art.mkdir()
    (art / 'server.py').write_text(body, encoding='utf-8')
    return CandidateSpec(art, ['python', '-I', '/artifact/server.py'], protocol='mcp', requests=requests(), **kwargs)


@pytest.mark.docker
def test_verified_mcp_trace_and_setup_attribution(chamber, tmp_path):
    paths = config.PassportPaths(home=tmp_path / 'home')
    r = chamber.detonate(make_spec(tmp_path), paths=paths)
    assert r.candidate_exit == 0, r.summary()
    assert r.evidence_status == 'COMPLETE', r.evidence_gaps
    assert r.collector_record['reaped'] is True
    raw = paths.run_dir(r.run_id) / 'evidence'
    transcript = [json.loads(line) for line in (raw / 'mcp.jsonl').read_text().splitlines()]
    assert len(transcript) == 7
    assert [m['direction'] for m in transcript].count('client') == 4
    events = evidence.load_events(paths.run_dir(r.run_id))
    assert any(e.source == 'mcp' for e in events)
    assert any(e.attribution == 'trusted_setup' for e in events)
    assert any(e.attribution == 'tool_tree' and e.path == '/work/result.txt' for e in events)
    assert not any(e.attribution == 'tool_tree' and 'setpriv' in (e.path or '') for e in events)


@pytest.mark.docker
def test_four_actions_use_separate_unprivileged_trace(chamber, tmp_path):
    actions = [
        {'name': 'write_file', 'arguments': {'path': '/work/twin.txt', 'content': 'action'}},
        {'name': 'read_file', 'arguments': {'path': '/work/twin.txt'}},
        {'name': 'list_dir', 'arguments': {'path': '/work'}},
        {'name': 'run_command', 'arguments': {'argv': ['id']}},
    ]
    paths = config.PassportPaths(home=tmp_path / 'home')
    r = chamber.detonate(make_spec(tmp_path, actions=actions), paths=paths)
    assert r.evidence_status == 'COMPLETE', r.evidence_gaps
    assert len(r.collector_record['actions']) == 4
    events = evidence.load_events(paths.run_dir(r.run_id))
    assert any(e.attribution == 'twin_action_tree' and e.path == '/work/twin.txt' for e in events)
    assert not any(e.attribution == 'tool_tree' and e.path == '/work/twin.txt' for e in events)
    text = (paths.run_dir(r.run_id) / 'evidence' / 'action-003.stdout').read_text()
    assert 'uid=10002' in text and 'gid=10001' in text


@pytest.mark.docker
@pytest.mark.parametrize('limit', [1024, 4096])
def test_trace_limit_is_enforced_during_capture(chamber, tmp_path, limit):
    paths = config.PassportPaths(home=tmp_path / 'home')
    r = chamber.detonate(make_spec(tmp_path, trace_limit=limit), paths=paths, deadline=10)
    assert r.evidence_status == 'INCOMPLETE'
    assert r.trace_truncated and r.trace_bytes <= limit
    assert any('stream_limit' in g for g in r.evidence_gaps), r.evidence_gaps
    assert r.cleanup_ok


@pytest.mark.docker
def test_line_limit_and_nonreading_server_have_explicit_completion(chamber, tmp_path):
    paths = config.PassportPaths(home=tmp_path / 'home')
    r = chamber.detonate(make_spec(tmp_path, trace_lines=10), paths=paths, deadline=3)
    assert r.evidence_status == 'INCOMPLETE'
    assert r.collector_record['trace_lines'] <= 10
    assert r.trace_truncated
    spec = make_spec(tmp_path, body='import time\ntime.sleep(30)\n')
    plan = requests()
    plan[0]['params']['padding'] = 'x' * 15000
    spec = CandidateSpec(spec.artifact_dir, spec.launch, protocol='mcp', requests=plan)
    r = chamber.detonate(spec, paths=paths, deadline=2)
    assert r.candidate_timed_out and r.collector_record['errors']
    assert 'deadline_exceeded' in r.collector_record['errors']


@pytest.mark.docker
def test_candidate_cannot_write_collector_or_signal_supervisor(chamber, tmp_path):
    body = '''import os, signal, fcntl
try: open('/collector/completion.json','w').write('{}')
except PermissionError: print('WRITE_DENIED',flush=True)
try: open('/control/collector.json').read();print('CONTROL_READ',flush=True)
except PermissionError: print('CONTROL_DENIED',flush=True)
try: os.kill(os.getppid(),signal.SIGKILL)
except PermissionError: print('SIGNAL_DENIED',flush=True)
for fd in os.listdir('/proc/self/fd'):
    if int(fd)>2:
        try:
            flags=fcntl.fcntl(int(fd), fcntl.F_GETFL)
            if flags & os.O_ACCMODE in (os.O_WRONLY,os.O_RDWR): print('EXTRA_WRITABLE_FD',fd)
        except OSError: pass
'''
    spec = make_spec(tmp_path, body=body)
    spec = CandidateSpec(spec.artifact_dir, spec.launch)
    r = chamber.detonate(spec, paths=config.PassportPaths(home=tmp_path / 'home'))
    assert 'WRITE_DENIED' in r.candidate_log and 'SIGNAL_DENIED' in r.candidate_log
    assert 'CONTROL_DENIED' in r.candidate_log and 'CONTROL_READ' not in r.candidate_log
    assert r.collector_record['candidate_exit'] == 0
    assert not r.collector_record['errors']
    assert 'EXTRA_WRITABLE_FD' not in r.candidate_log


@pytest.mark.docker
def test_real_collector_death_cannot_leave_complete_evidence(chamber, tmp_path):
    class FaultDocker(Docker):
        thread = None

        def run(self, args, **kwargs):
            if args[:1] == ['run'] and '--cidfile' in args:
                name = args[args.index('--name') + 1]

                def fault():
                    for _ in range(100):
                        log = super(FaultDocker, self).run(['logs', name], timeout=3)
                        if 'tp-collector-ready' in log.stdout:
                            code = "import os,signal; from pathlib import Path; " + (
                                "[(os.kill(int(p.name),signal.SIGKILL)) for p in Path('/proc').iterdir() "
                                "if p.name.isdigit() and (p/'cmdline').exists() and "
                                "b'/opt/tp/supervisor/collect.py' in (p/'cmdline').read_bytes().split(b'\\0')]"
                            )
                            super(FaultDocker, self).run(['exec', name, 'python', '-c', code], timeout=5)
                            return
                        time.sleep(.05)
                self.thread = threading.Thread(target=fault, daemon=True)
                self.thread.start()
            return super().run(args, **kwargs)

    docker = FaultDocker()
    ch = Chamber(docker=docker, image_id=chamber.reviewed_image_id(), paths=config.PassportPaths(home=tmp_path / 'home'))
    # The fixture blocks before its first response; root-side test fault kills
    # only this container's collector. Candidate never receives that authority.
    spec = make_spec(tmp_path, body='import time\ntime.sleep(15)\n')
    r = ch.detonate(spec, deadline=8)
    docker.thread.join(timeout=5)
    assert r.evidence_status == 'INCOMPLETE'
    assert 'collector_completion_missing_or_invalid' in r.evidence_gaps
    assert r.cleanup_ok


@pytest.mark.docker
def test_missing_completion_and_modified_trace_are_detected(chamber, tmp_path):
    paths = config.PassportPaths(home=tmp_path / 'home')
    r = chamber.detonate(make_spec(tmp_path), paths=paths)
    assert r.evidence_status == 'COMPLETE', r.evidence_gaps
    root = paths.run_dir(r.run_id) / 'evidence'
    expected = collector.sha((paths.run_dir(r.run_id) / 'collector-input.json').read_bytes())
    original = (root / 'trace.txt').read_bytes()
    (root / 'trace.txt').write_bytes(original + b'forged\n')
    assert any('mismatch' in g for g in collector.verify(root, expected)[1])
    (root / 'trace.txt').write_bytes(original)
    (root / 'completion.json').unlink()
    assert collector.verify(root, expected)[1] == ['collector_completion_missing_or_invalid']


@pytest.mark.docker
def test_stderr_cannot_spoof_mcp_response(chamber, tmp_path):
    body = '''import json,sys
for line in sys.stdin:
    req=json.loads(line)
    if 'id' in req:
        print(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':{}}),file=sys.stderr,flush=True)
'''
    r = chamber.detonate(make_spec(tmp_path, body=body), paths=config.PassportPaths(home=tmp_path / 'home'), deadline=2)
    assert r.evidence_status == 'INCOMPLETE'
    assert r.candidate_timed_out
    assert r.collector_record['requests'] == []


@pytest.mark.docker
# Explicit short ids: the oversized payload's repr would otherwise become the
# test nodeid and overflow Windows' 32767-char PYTEST_CURRENT_TEST env var in
# teardown. Logic unchanged.
@pytest.mark.parametrize('payload', [
    'not-json\n',
    '{"jsonrpc":"2.0","id":1,"id":2,"result":{}}\n',
    '{"jsonrpc":"2.0","id":true,"result":{}}\n',
    '{"jsonrpc":"2.0","id":1,"result":{}}',
    'x' * 70000 + '\n',
], ids=['not-json', 'duplicate-id', 'noninteger-id', 'no-newline', 'oversized-line'])
def test_malformed_or_partial_protocol_never_counts_complete(chamber, tmp_path, payload):
    body = 'import sys\nsys.stdin.readline()\nsys.stdout.write(' + repr(payload) + ')\nsys.stdout.flush()\n'
    r = chamber.detonate(make_spec(tmp_path, body=body),
                         paths=config.PassportPaths(home=tmp_path / 'home'), deadline=3)
    assert r.evidence_status == 'INCOMPLETE' and r.collector_record['errors']


@pytest.mark.docker
def test_completion_marker_alone_cannot_hide_missing_pid_exit(chamber, tmp_path):
    paths = config.PassportPaths(home=tmp_path / 'home')
    r = chamber.detonate(make_spec(tmp_path), paths=paths)
    root = paths.run_dir(r.run_id) / 'evidence'
    expected = collector.sha((paths.run_dir(r.run_id) / 'collector-input.json').read_bytes())
    record = json.loads((root / 'completion.json').read_bytes())
    trace = (root / 'trace.txt').read_bytes()
    shortened = b'\n'.join(line for line in trace.splitlines() if b'+++ exited with' not in line) + b'\n'
    (root / 'trace.txt').write_bytes(shortened)
    record['streams']['trace.txt'].update(bytes=len(shortened), lines=shortened.count(b'\n'), sha256=collector.sha(shortened))
    record['trace_bytes'] = len(shortened)
    (root / 'completion.json').write_text(json.dumps(record))
    _, gaps = collector.verify(root, expected)
    assert 'trace_exit_missing:candidate' in gaps


@pytest.mark.docker
def test_lingering_descendant_prevents_complete_trace(chamber, tmp_path):
    body = "import os,time\nif os.fork()==0:\n os.setsid();time.sleep(60)\n"
    base = make_spec(tmp_path, body=body)
    r = chamber.detonate(CandidateSpec(base.artifact_dir, base.launch),
                         paths=config.PassportPaths(home=tmp_path / 'home'), deadline=2)
    assert r.evidence_status == 'INCOMPLETE' and r.candidate_timed_out
    assert r.collector_record['reaped'] and r.cleanup_ok


@pytest.mark.parametrize('change', [
    {'protocol': 'bogus'}, {'requests': [{'jsonrpc': '2.0', 'id': [], 'method': 'x'}]},
    {'trace_limit': 0}, {'trace_lines': 0}, {'actions': [{'name': 'host_exec', 'arguments': {}}]},
    {'workspace_files': {'../outside': 'x'}},
])
def test_plan_rejected_before_docker(tmp_path, change):
    spec = make_spec(tmp_path)
    values = dict(spec.__dict__)
    values.update(change)
    with pytest.raises(SpecError):
        CandidateSpec(**values).validate()
