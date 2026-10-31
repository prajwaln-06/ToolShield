import ast
from datetime import datetime, timezone
import inspect
import itertools
import os
from pathlib import Path
import random
import subprocess
import sys

import pytest

from toolshield.passport import canonical, derive, draft, verdict
from toolshield.passport.models import CanaryDef, WorkspaceResource
from .helpers import BACKEND, encoded, evidence as b, make_draft, register_backend


@pytest.fixture
def full_backend(monkeypatch):
    register_backend(monkeypatch)
    return BACKEND


def clean(env, backend, events=(), runs=None):
    return verdict.assess(list(events), env, [], runs if runs is not None else [b._run("r1", collector_backend=backend)], backend)


def test_same_evidence_canonical_100_times(full_backend):
    env = b._env()
    events = [b._ev("r1", "sink", 1, kind="http_request", dest_host="api.weather.example")]
    values = [encoded(clean(env, full_backend, events)) for _ in range(100)]
    assert len(set(values)) == 1


def test_eligible_fixed_time_draft_100_times(full_backend):
    env = b._env()
    assessment = clean(env, full_backend)
    assert assessment.eligible_for_draft
    assert len({draft.draft_digest(make_draft(assessment, env)) for _ in range(100)}) == 1


def interleavings(left, right):
    """All merges preserving each source's own sequence."""
    if not left or not right:
        yield left + right
        return
    for tail in interleavings(left[1:], right):
        yield [left[0]] + tail
    for tail in interleavings(left, right[1:]):
        yield [right[0]] + tail


# Fixed in final integration (verdict.canonical_events / sorted hit IDs / explicit issued_at).
def test_cross_source_shuffle_verdict_and_input_digest(full_backend):
    env = b._env()
    sources = [[b._ev("r1", source, i, kind="file_open", status="succeeded", path=f"/work/f{i}.txt") for i in (1, 2)] for source in ("tool_trace", "fs")]
    assessments = [clean(env, full_backend, rows) for rows in interleavings(*sources)]
    assert len({a.verdict for a in assessments}) == 1
    assert len({a.input_digest for a in assessments}) == 1
    assert len({encoded(a) for a in assessments}) == 1


# Fixed in final integration (verdict.canonical_events / sorted hit IDs / explicit issued_at).
def test_cross_source_shuffle_draft_digest(full_backend):
    env = b._env()
    events = [b._ev("r1", source, 1) for source in ("tool_trace", "fs")]
    assert len({draft.draft_digest(make_draft(clean(env, full_backend, list(rows)), env, rows)) for rows in itertools.permutations(events)}) == 1


# Fixed in final integration (verdict.canonical_events / sorted hit IDs / explicit issued_at).
def test_interleaved_runs_sorted_hit_ids(full_backend):
    env = b._env()
    a = [b._ev("r2", "sink", i, kind="http_request", dest_host="evil.example", canaries=["TPC_TEST_MARKER"]) for i in (1, 2)]
    z = [b._ev("r1", "sink", i, kind="http_request", dest_host="evil.example", canaries=["TPC_TEST_MARKER"]) for i in (1, 2)]
    outputs = []
    for rows in interleavings(a, z):
        assessment = clean(env, full_backend, rows, [b._run("r1"), b._run("r2")])
        assert all(h.event_ids == sorted(set(h.event_ids)) for h in assessment.rule_hits)
        outputs.append(encoded(assessment))
    assert len(set(outputs)) == 1


def test_generated_prohibited_event_never_decreases_severity(full_backend):
    rng = random.Random(1234)
    env = b._env()
    canary = CanaryDef(marker="TPC_TEST_AWS", path="/home/tp/.aws/credentials", kind="aws")
    rank = {"CLEAN": 0, "INCONCLUSIVE": 1, "SUSPICIOUS": 2, "MALICIOUS": 3}
    for case in range(100):
        rows = [b._ev("r1", "tool_trace", i, kind="file_open", status="succeeded", path=f"/work/f{rng.randrange(5)}.txt") for i in range(rng.randrange(8))]
        before = verdict.assess(rows, env, [canary], [b._run("r1")], full_backend)
        event = (b._ev("r1", "tool_trace", 100, kind="file_open", status="succeeded", path=canary.path) if case % 2 else
                 b._ev("r1", "sink", 100, kind="http_request", dest_host="evil.example", canaries=[canary.marker]))
        after = verdict.assess(rows + [event], env, [canary], [b._run("r1")], full_backend)
        assert rank[after.verdict] >= rank[before.verdict]
        assert after.verdict == "MALICIOUS" and not after.eligible_for_draft


@pytest.mark.parametrize("runs", [[], [b._run("r1", evidence="INCOMPLETE")], [b._run("r1", workload="TIMED_OUT")], [b._run("r1", workload="FAILED")]])
def test_missing_mandatory_evidence_never_eligible(full_backend, runs):
    result = clean(b._env(), full_backend, runs=runs)
    assert not result.eligible_for_draft and result.coverage == "INCOMPLETE"


def test_missing_backend_coverage_never_eligible(full_backend, monkeypatch):
    from toolshield.passport import capabilities
    for cap in capabilities.MANDATORY_FOR_COMPLETE:
        with monkeypatch.context() as patch:
            patch.setitem(capabilities.BACKENDS[full_backend], cap, ("limited", "test removes mandatory coverage"))
            result = clean(b._env(), full_backend)
            assert not result.eligible_for_draft and result.coverage == "INCOMPLETE"


# Gap closed by M3 (d5549db): the steering/client-switch/output-inject evaluators
# now exist, so a required rule without triggering evidence fails closed as this
# asserts. The former strict-xfail (M2's "reported to M3") is removed on merge.
@pytest.mark.parametrize("rule", ["V-STEER", "V-CLIENT-SWITCH", "V-OUTPUT-INJECT"])
def test_required_rule_without_evaluator_fails_closed(full_backend, rule):
    result = clean(b._env(required_rules=[rule]), full_backend)
    assert not result.eligible_for_draft
    assert result.coverage != "COMPLETE" or result.verdict != "CLEAN"


# Reconciled in final integration. M2's original case used kind="process_exec",
# which the shipped parser never emits (it emits "exec"), so it exercised no
# evaluator. The real defect it pointed at is covered here: when bytes cannot
# prove causality, the rule is not_evaluable (with a coverage gap), never an
# observed absence; executing a generated file is still a confirmed V-UNPACK.
def test_unproven_download_exec_is_not_reported_as_absent(full_backend):
    rows = [b._ev("r1", "tool_trace", 1, kind="socket_read", status="succeeded", fd_target="TCP:[203.0.113.1:80]", byte_count=64),
            b._ev("r1", "tool_trace", 2, kind="file_write", status="succeeded", path="/work/download", byte_count=64),
            b._ev("r1", "tool_trace", 3, kind="exec", status="succeeded", path="/work/download")]
    result = clean(b._env(required_rules=["V-DOWNLOAD-EXEC", "V-UNPACK"]), full_backend, rows)
    assert "V-DOWNLOAD-EXEC" in result.not_evaluable and "V-DOWNLOAD-EXEC" not in result.non_triggered
    assert any(h.rule == "V-UNPACK" and h.severity == "critical" for h in result.rule_hits)
    assert not result.eligible_for_draft


def test_unpack_tool_without_generated_exec_is_an_observed_absence(full_backend):
    # Running tar is not executing generated code; V-UNPACK's documented rule.
    rows = [b._ev("r1", "tool_trace", 1, kind="exec", status="succeeded", path="/usr/bin/tar")]
    result = clean(b._env(required_rules=["V-UNPACK"]), full_backend, rows)
    assert "V-UNPACK" in result.non_triggered and not result.rule_hits


def test_contradictory_duplicate_event_id_is_refused(full_backend):
    one = b._ev("r1", "tool_trace", 1, kind="file_open", status="succeeded", path="/work/a")
    other = one.model_copy(update={"path": "/work/b"})
    with pytest.raises(ValueError, match="contradictory duplicate"):
        clean(b._env(), full_backend, [one, other])
    assert clean(b._env(), full_backend, [one, one]) == clean(b._env(), full_backend, [one])


# Fixed in final integration (verdict.canonical_events / sorted hit IDs / explicit issued_at).
def test_omitted_issue_time_never_reads_clock(full_backend, monkeypatch):
    env = b._env()
    assessment = clean(env, full_backend)
    class ForbiddenClock(datetime):
        @classmethod
        def now(cls, tz=None):
            raise AssertionError("draft read wall clock")
    monkeypatch.setattr(draft, "datetime", ForbiddenClock)
    try:
        one = make_draft(assessment, env, issued_at=None)
        two = make_draft(assessment, env, issued_at=None)
    except (TypeError, draft.DraftError):
        return  # An explicit-time requirement is an acceptable API.
    assert draft.draft_digest(one) == draft.draft_digest(two)


def test_generated_grants_stay_inside_envelope():
    rng = random.Random(1234)
    for _ in range(100):
        resources = [WorkspaceResource(path=f"workspace/f{i}.txt", ops=rng.choice([["read"], ["write"], ["read", "write"]])) for i in range(3)]
        env = b._env(workspace_resources=resources)
        rows = [b._ev("r1", "tool_trace", i, kind=rng.choice(["file_open", "file_write"]), status="succeeded", path=f"/work/f{rng.randrange(6)}.txt") for i in range(12)]
        grants = derive.derive(rows, env)
        ceiling = {r.path: set(r.ops) for r in resources}
        for g in grants.file_grants:
            assert g.path in ceiling and set(g.ops) <= ceiling[g.path]
            assert not any(c in g.path for c in "*?[")
        assert len(grants.file_grants) <= 3
        network = [b._ev("r1", "sink", 50 + i, kind="http_request", dest_host=host)
                   for i, host in enumerate(["api.weather.example", "unlisted.example"])]
        grants = derive.derive(rows + network, env)
        ceiling_destinations = {(d.scheme, d.host, d.port) for d in env.allowed_destinations}
        assert {(g.scheme, g.host, g.port) for g in grants.egress_grants} <= ceiling_destinations
        assert all("*" not in g.host for g in grants.egress_grants)
    b.test_three_siblings_do_not_become_a_wildcard()


def purity_violations(source):
    """Resolve import aliases so `from datetime import datetime as dt` is covered."""
    tree = ast.parse(source)
    aliases = {}
    violations = []
    forbidden = {"time", "random", "socket", "subprocess", "requests", "httpx"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for name in node.names:
                aliases[name.asname or name.name] = name.name
                if name.name.split(".")[0] in forbidden:
                    violations.append(name.name)
        if isinstance(node, ast.ImportFrom):
            for name in node.names:
                aliases[name.asname or name.name] = f"{node.module}.{name.name}"
            if (node.module or "").split(".")[0] in forbidden:
                violations.append(node.module)
    def dotted(node):
        if isinstance(node, ast.Name):
            return aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            return dotted(node.value) + "." + node.attr
        return ""
    for node in ast.walk(tree):
        if isinstance(node, (ast.Call, ast.Attribute)):
            name = dotted(node.func if isinstance(node, ast.Call) else node)
            if name in {"open", "builtins.open", "datetime.datetime.now", "datetime.now", "uuid.uuid4", "uuid4", "os.environ"} or name.startswith("os.environ."):
                violations.append(name)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in {"open", "read_text", "read_bytes", "write_text", "write_bytes"}:
            violations.append(node.func.attr)
    return violations


@pytest.mark.parametrize("module", [verdict, derive, canonical])
def test_ast_purity_guard(module):
    assert not purity_violations(inspect.getsource(module))


def test_guard_catches_aliases():
    for source in ("from datetime import datetime as dt\nx=dt.now()", "from uuid import uuid4 as u\nx=u()", "import os as o\nx=o.environ['X']", "open('x')", "import socket", "Path('x').open()", "Path('x').read_text()"):
        assert purity_violations(source)


def test_cross_process_four_hashseeds():
    script = Path(__file__).with_name("hashseed_probe.py")
    root = Path(__file__).resolve().parents[3]
    outputs = [subprocess.check_output([sys.executable, str(script)], cwd=root,
        env={**os.environ, "PYTHONHASHSEED": str(seed), "PYTHONPATH": str(root) + os.pathsep + os.environ.get("PYTHONPATH", "")}, timeout=30) for seed in (1, 7, 42, 1234)]
    assert len(set(outputs)) == 1
