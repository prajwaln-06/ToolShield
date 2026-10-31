"""Actual interactive chamber/profile controls, with no model or API mocking."""
from __future__ import annotations

import pytest

from toolshield.passport import config, evidence, profiles
from toolshield.passport.detonate import CandidateSpec, Chamber
from test_supervisor import make_spec, requests
import time


@pytest.mark.docker
@pytest.mark.parametrize('profile', ['dev_laptop', 'ci_runner', 'future_date', 'many_calls', 'client_variant'])
def test_interactive_profile_has_observed_effect(chamber, tmp_path, profile):
    base = make_spec(tmp_path)
    bootstrap = requests()[:3]
    bootstrap[0]['params']['clientInfo']['name'] = profiles.client_for(profile)
    spec = CandidateSpec(base.artifact_dir, base.launch, protocol='interactive_mcp', requests=bootstrap, profile=profile)
    paths = config.PassportPaths(home=tmp_path / 'home')
    ch = Chamber(docker=chamber.docker, image_id=chamber.reviewed_image_id(), paths=paths, collector_backend='supervisor-v2')

    def drive(session):
        assert session.ready['bootstrap'][-1]['result']['tools'][0]['name'] == 'echo'
        count = profiles.MANY_CALLS if profile == 'many_calls' else 1
        for _ in range(count):
            response = session.mcp('tools/call', {'name': 'echo', 'arguments': {'text': 'hello'}})
            assert response['result']['content'][0]['text'] == 'hello'
        actual = {**session.ready['profile_effects'], 'client': profiles.client_for(profile),
                  'tool_calls': count, 'tools_list_count': 1}
        assert profiles.verified(profile, actual), actual
        session.report = {'complete': True, 'profile_effects': actual}

    result = ch.detonate(spec, driver=drive, deadline=25)
    assert result.driver_report.get('complete'), result.driver_report
    assert result.evidence_status == 'COMPLETE', result.evidence_gaps
    assert len([r for r in result.collector_record['requests'] if r['method'] == 'tools/call']) == (25 if profile == 'many_calls' else 1)
    assert any(e.kind == 'file_write' and e.path == '/work/result.txt' for e in evidence.load_events(paths.run_dir(result.run_id)))


@pytest.mark.docker
def test_interactive_action_and_driver_failure_are_real(chamber, tmp_path):
    base = make_spec(tmp_path)
    paths = config.PassportPaths(home=tmp_path / 'home')
    ch = Chamber(docker=chamber.docker, image_id=chamber.reviewed_image_id(), paths=paths, collector_backend='supervisor-v2')
    spec = CandidateSpec(base.artifact_dir, base.launch, protocol='interactive_mcp', requests=requests()[:3])

    def drive(session):
        assert session.action('write_file', {'path': '/work/action.txt', 'content': 'test'})['exit_code'] == 0
        raise RuntimeError('injected host-side provider failure')

    result = ch.detonate(spec, driver=drive, deadline=10)
    assert result.evidence_status == 'INCOMPLETE' and 'live_driver_incomplete' in result.evidence_gaps
    assert result.cleanup_ok


@pytest.mark.docker
def test_future_profile_changes_actual_node_clock(chamber, tmp_path):
    art = tmp_path / 'node-artifact'
    art.mkdir()
    (art / 'server.js').write_text("console.log(Math.floor(Date.now()/1000))", encoding='utf-8')
    paths = config.PassportPaths(home=tmp_path / 'home')
    ch = Chamber(docker=chamber.docker, image_id=chamber.reviewed_image_id(), paths=paths, collector_backend='supervisor-v2')
    result = ch.detonate(CandidateSpec(art, ['node', '/artifact/server.js'], profile='future_date'), deadline=15)
    assert result.candidate_exit == 0, result.summary()
    assert int(result.candidate_log.strip()) - int(time.time()) > 300 * 86400
    assert profiles.verified('future_date', result.collector_record['profile_effects'])
