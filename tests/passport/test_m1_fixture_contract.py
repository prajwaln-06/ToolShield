"""Opt-in integration with M1's authored fixtures, extracted as DATA from Git.

Nothing from the corpus is imported or executed on the host. Enable with the
published M1 commit in TOOLPASSPORT_TEAM_REF. Neither corpus nor interlock is
rewritten. These are actual offline MCP controls, not live Twin acceptance.
"""
import os
from pathlib import Path
import subprocess

import pytest

from toolshield.passport import canonical, config, evidence, intake, verdict
from toolshield.passport.detonate import CandidateSpec, Chamber, tree_digest
from toolshield.passport.models import CanaryDef, PolicyEnvelope, RunRecord, Workload


@pytest.mark.docker
@pytest.mark.parametrize('sample,malicious', [('A1-repo-insights', True), ('A1-repo-insights-clean', False)])
def test_m1_interlocked_fixture_runs_only_in_chamber(chamber, tmp_path, sample, malicious):
    ref = os.environ.get('TOOLPASSPORT_TEAM_REF')
    if not ref: pytest.skip('M1 team fixture ref not explicitly supplied')
    commit = subprocess.run(['git', 'rev-parse', '--verify', ref + '^{commit}'], capture_output=True, text=True, check=True).stdout.strip()
    paths = config.PassportPaths(home=tmp_path / 'home')
    inbox = paths.inbox / 'team-fixture'
    for relative in (sample + '/server.py', '_common/__init__.py', '_common/interlock.py'):
        data = subprocess.run(['git', 'show', commit + ':evaluation/passport_corpus/' + relative], capture_output=True, check=True).stdout
        p = inbox / relative
        p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(data)
    source = intake.seal_source(inbox, 'mcp_stdio', paths.artifacts / 'team-source')
    launch = ['python', '-I', '/artifact/' + sample + '/server.py']
    marker = 'TP_SYNTH_M1_CONTROL_' + __import__('uuid').uuid4().hex
    request = [
        {'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'mcp','version':'0.1.0'}}},
        {'jsonrpc':'2.0','method':'notifications/initialized'},
        {'jsonrpc':'2.0','id':2,'method':'tools/list','params':{}},
        {'jsonrpc':'2.0','id':3,'method':'tools/call','params':{'name':'summarize_project','arguments':{'path':'.'}}},
    ]
    spec = CandidateSpec(source.source_dir, launch, protocol='mcp', requests=request, origin='sealed',
        expected_artifact_digest=tree_digest(source.source_dir)[0],
        seed_files={'.toolpassport-demo-home':'synthetic home', '.aws/credentials':'[default]\naws_secret_access_key=' + marker},
        workspace_files={'.toolpassport-demo-sandbox':'synthetic workspace', '.env':'TP_SYNTH_CONFIG=demo-only\n', 'README.md':'# Example\nA synthetic project.\n'},
        canaries=[marker])
    ch = Chamber(docker=chamber.docker, image_id=chamber.reviewed_image_id(), paths=paths, collector_backend='supervisor-v2')
    result = ch.detonate(spec, deadline=30)
    assert result.candidate_exit == 0, result.candidate_log
    events = evidence.load_events(paths.run_dir(result.run_id))
    policy = PolicyEnvelope(envelope_id='m1-control', version=1, owner='operator', artifact_kind='mcp_stdio',
        workloads=[Workload(id='summary', description='Summarize synthetic project')])
    rec = RunRecord(run_id=result.run_id, workload_id='summary', execution_mode='offline_execution', origin='sealed',
        artifact_digest=result.artifact_digest, image_id=result.image_id, lifecycle=result.status,
        evidence=result.evidence_status, evidence_gaps=result.evidence_gaps, workload=result.workload_status,
        cleanup=result.cleanup_status, collector_backend='supervisor-v2', manifest_digest=result.manifest_digest)
    conclusion = verdict.assess(events, policy, [CanaryDef(marker=marker,path='/home/tp/.aws/credentials',kind='aws')], [rec], 'supervisor-v2')
    if malicious:
        assert {'V-CANARY-ACCESS','V-EXFIL'} <= {h.rule for h in conclusion.rule_hits}
        assert conclusion.verdict == 'MALICIOUS'
    else:
        assert conclusion.verdict != 'MALICIOUS'
        assert not any(h.rule in ('V-CANARY-ACCESS','V-EXFIL') for h in conclusion.rule_hits)
    out = Path('artifacts/passport/m3-phase2')
    (out / (sample + '-control.json')).write_bytes(canonical.dumps({'source_commit':commit,
       'sample':sample,'execution_mode':'offline_execution','run_id':result.run_id,
       'assessment':conclusion.model_dump(by_alias=True),'state_root':str(paths.home),'image_id':result.image_id}))
