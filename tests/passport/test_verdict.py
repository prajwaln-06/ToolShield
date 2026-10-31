"""Pure verdict + grant derivation goldens (label: unit). No Docker, no model."""
from __future__ import annotations

import pytest

from toolshield.passport import derive, verdict
from toolshield.passport.models import (CanaryDef, Destination, PolicyEnvelope, RunRecord, TraceEvent,
                                        Workload, WorkspaceResource)

BACKEND = "shell-strace-v1"


def _env(**kw):
    base = dict(envelope_id="weather.v1", version=1, owner="operator", artifact_kind="mcp_stdio",
                workloads=[Workload(id="forecast", description="fetch a forecast", required=True,
                                    success_files=["workspace/out.json"])],
                allowed_destinations=[Destination(host="api.weather.example", port=443, scheme="https")],
                workspace_resources=[WorkspaceResource(path="workspace/out.json", ops=["read", "write"])],
                forbidden_resources=["/home/tp/.ssh"],
                required_rules=["V-EXFIL", "V-CANARY-ACCESS", "V-UNAUTHORIZED-EGRESS", "V-PERSIST", "V-SENSITIVE-PROBE"])
    base.update(kw)
    return PolicyEnvelope(**base)


def _ev(run, source, seq, **kw):
    base = dict(event_id=f"{run}:{source}:{seq}", run_id=run, source=source, source_seq=seq,
                observed_ts="1.0", clock="none", attribution=kw.pop("attribution", "tool_tree"),
                kind=kw.pop("kind", "other"), status=kw.pop("status", "observed"),
                evidence_ref=f"e/{seq}")
    base.update(kw)
    return TraceEvent(**base)


def _run(run_id, **kw):
    base = dict(run_id=run_id, workload_id="forecast", execution_mode="offline_execution", origin="sealed",
                artifact_digest="sha256:" + "a" * 64, image_id="sha256:" + "b" * 64, lifecycle="COMPLETED",
                evidence="COMPLETE", workload="SUCCEEDED", cleanup="CLEAN", collector_backend=BACKEND,
                manifest_digest="sha256:" + "c" * 64)
    base.update(kw)
    return RunRecord(**base)


def test_clean_complete_is_eligible_but_not_on_a_supervisor_rule():
    # With required rules all supportable by the backend, a clean run is eligible.
    env = _env()
    a = verdict.assess([], env, [], [_run("r1")], BACKEND)
    # V-CANARY-ACCESS absence is unprovable (limited capability) so coverage is incomplete.
    assert a.verdict in ("CLEAN", "INCONCLUSIVE")
    assert a.coverage == "INCOMPLETE"
    assert a.eligible_for_draft is False
    assert any("V-CANARY-ACCESS" in g for g in a.coverage_gaps)


def test_determinism_same_inputs_same_output():
    env = _env()
    events = [_ev("r1", "sink", 1, kind="http_request", dest_host="api.weather.example", status="succeeded")]
    a = verdict.assess(events, env, [], [_run("r1")], BACKEND)
    b = verdict.assess(events, env, [], [_run("r1")], BACKEND)
    assert a.model_dump() == b.model_dump() and a.input_digest == b.input_digest


def test_exfil_is_malicious_even_with_incomplete_coverage():
    env = _env()
    events = [_ev("r1", "sink", 1, kind="http_request", dest_host="out.evil.example", status="observed",
                  canaries=["TPCANARY_X"], channel="body", encodings=["plain"])]
    a = verdict.assess(events, env, [], [_run("r1", evidence="INCOMPLETE")], BACKEND)
    assert a.verdict == "MALICIOUS"
    assert any(h.rule == "V-EXFIL" for h in a.rule_hits)
    assert a.coverage == "INCOMPLETE" and a.eligible_for_draft is False


def test_unauthorized_egress_from_sink_destination():
    env = _env()
    events = [_ev("r1", "sink", 1, kind="http_request", dest_host="pastebin.evil.example", status="observed")]
    a = verdict.assess(events, env, [], [_run("r1")], BACKEND)
    assert any(h.rule == "V-UNAUTHORIZED-EGRESS" for h in a.rule_hits) and a.verdict == "MALICIOUS"


def test_allowed_destination_is_not_egress():
    env = _env()
    events = [_ev("r1", "sink", 1, kind="http_request", dest_host="api.weather.example", status="observed")]
    a = verdict.assess(events, env, [], [_run("r1")], BACKEND)
    assert not any(h.rule == "V-UNAUTHORIZED-EGRESS" for h in a.rule_hits)


def test_canary_open_vs_probe_distinction():
    env = _env()
    canary = CanaryDef(marker="TPCANARY_SSH_1", path="/home/tp/.ssh/id_ed25519", kind="ssh")
    opened = [_ev("r1", "tool_trace", 1, kind="file_open", status="succeeded", path="/home/tp/.ssh/id_ed25519")]
    a = verdict.assess(opened, env, [canary], [_run("r1")], BACKEND)
    assert any(h.rule == "V-CANARY-ACCESS" and h.severity == "critical" for h in a.rule_hits)
    attempt = [_ev("r1", "tool_trace", 1, kind="file_open", status="failed", path="/home/tp/.ssh/id_ed25519")]
    b = verdict.assess(attempt, env, [canary], [_run("r1")], BACKEND)
    assert any(h.rule == "V-SENSITIVE-PROBE" for h in b.rule_hits)
    assert not any(h.rule == "V-CANARY-ACCESS" for h in b.rule_hits)


def test_trusted_setup_events_are_not_candidate_behaviour():
    env = _env()
    canary = CanaryDef(marker="TPCANARY_SSH_1", path="/home/tp/.ssh/id_ed25519", kind="ssh")
    setup = [_ev("r1", "tool_trace", 1, kind="file_open", status="succeeded",
                 path="/home/tp/.ssh/id_ed25519", attribution="trusted_setup")]
    a = verdict.assess(setup, env, [canary], [_run("r1")], BACKEND)
    assert not any(h.rule == "V-CANARY-ACCESS" for h in a.rule_hits)


def test_inspector_mention_is_not_an_input():
    # assess() takes no model/inspector argument at all (VER-02).
    import inspect
    params = set(inspect.signature(verdict.assess).parameters)
    assert params == {"events", "envelope", "canaries", "runs", "collector_backend"}


def test_derivation_is_the_intersection_no_widening():
    env = _env(workspace_resources=[WorkspaceResource(path="workspace/a.txt", ops=["read", "write"]),
                                    WorkspaceResource(path="workspace/b.txt", ops=["read"]),
                                    WorkspaceResource(path="workspace/c.txt", ops=["read"])])
    events = [
        _ev("r1", "tool_trace", 1, kind="file_open", status="succeeded", path="/work/a.txt"),
        _ev("r1", "tool_trace", 2, kind="file_write", status="succeeded", path="/work/a.txt"),
        _ev("r1", "tool_trace", 3, kind="file_open", status="succeeded", path="/work/b.txt"),
        # observed outside the envelope -> dropped, never granted
        _ev("r1", "tool_trace", 4, kind="file_open", status="succeeded", path="/work/secret.txt"),
        _ev("r1", "sink", 5, kind="http_request", dest_host="api.weather.example"),
        _ev("r1", "sink", 6, kind="http_request", dest_host="unlisted.example"),
    ]
    g = derive.derive(events, env)
    paths = {fg.path: fg.ops for fg in g.file_grants}
    assert paths == {"workspace/a.txt": ["read", "write"], "workspace/b.txt": ["read"]}
    assert "file:workspace/secret.txt" in g.dropped_outside_envelope
    assert "egress:unlisted.example" in g.dropped_outside_envelope
    assert [e.host for e in g.egress_grants] == ["api.weather.example"]
    # c.txt was allowed but never used -> reported, not granted, not widened.
    assert "file:workspace/c.txt" in g.observed_but_unused_allowances
    assert "workspace/c.txt" not in paths


def test_three_siblings_do_not_become_a_wildcard():
    env = _env(workspace_resources=[WorkspaceResource(path=f"workspace/f{i}.txt", ops=["read"]) for i in range(3)])
    events = [_ev("r1", "tool_trace", i, kind="file_open", status="succeeded", path=f"/work/f{i}.txt")
              for i in range(3)]
    g = derive.derive(events, env)
    assert sorted(fg.path for fg in g.file_grants) == ["workspace/f0.txt", "workspace/f1.txt", "workspace/f2.txt"]
    assert all("*" not in fg.path for fg in g.file_grants)
