"""Integration review: no public path can turn incomplete coverage into a real
admission; fixtures are separated; suspension denies concurrent work and
promotion. Labels: unit (filesystem) and cli (real subprocess of the CLI)."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import subprocess
import sys
import threading

import pytest

from toolshield.passport import canonical, config, draft, registry, sign
from toolshield.passport.derive import DerivedGrants
from toolshield.passport.models import (ApprovedTool, Assessment, FileGrant, PolicyEnvelope, RunRecord, Subject,
                                        Workload, WorkspaceResource)
from toolshield.passport.projection import Projection
from toolshield.passport.runtime_guard import GuardDenied, PassportGuard

DIG = "sha256:" + "a" * 64
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _paths(tmp_path):
    return config.PassportPaths(home=tmp_path / "state")


def _env():
    return PolicyEnvelope(envelope_id="rev.v1", version=1, owner="op", artifact_kind="mcp_stdio",
                          workloads=[Workload(id="w", description="x")],
                          workspace_resources=[WorkspaceResource(path="workspace/out.txt", ops=["read", "write"])],
                          required_rules=["V-EXFIL"])


def _assessment(env, modes=("offline_execution",), salt=""):
    return Assessment(schema="tp-assessment/1", engine_version="v", verdict="CLEAN", coverage="COMPLETE",
                      coverage_gaps=[], rule_hits=[], non_triggered=[], not_evaluable=[], supported_channels=[],
                      execution_modes=list(modes), input_digest=canonical.digest({"salt": salt}) if salt else DIG,
                      envelope_digest=canonical.digest(env.model_dump(by_alias=True)), artifact_digest=DIG,
                      eligible_for_draft=True, ineligibility_reasons=[])


def _run(**kw):
    base = dict(run_id="r1", workload_id="w", execution_mode="offline_execution", origin="sealed",
                artifact_digest=DIG, image_id=DIG, lifecycle="COMPLETED", evidence="COMPLETE",
                workload="SUCCEEDED", cleanup="CLEAN", collector_backend="shell-strace-v1", manifest_digest=DIG)
    base.update(kw)
    return RunRecord(**base)


def _body(paths, env, assessment, pid_salt=""):
    signer = sign.Signer(paths)
    info = signer.ensure_key()
    subject = Subject(kind="mcp_stdio", source_digest=DIG, dependency_digest=DIG, artifact_digest=DIG,
                      image_id=DIG, launch_digest=DIG)
    body = draft.build_draft(assessment=assessment, grants=DerivedGrants(
        file_grants=[FileGrant(path="workspace/out.txt", ops=["read", "write"])]), envelope=env, subject=subject,
        approved_tools=[ApprovedTool(name="w" + pid_salt, client="claude_code", metadata_digest=DIG)],
        invocation_contract={"salt": pid_salt}, evidence_manifest_digests=[DIG], key_id=info.key_id,
        approved_by="op", issued_at=datetime.now(timezone.utc))
    return signer, info, body


# --- no bypass ------------------------------------------------------------------

def test_interim_backend_can_never_produce_a_real_admission(tmp_path):
    env = _env()
    a = _assessment(env)
    signer, info, body = _body(_paths(tmp_path), env, a)
    decision = draft.admission_check(body, a, [_run()], "shell-strace-v1")
    assert decision.ok is False
    assert any("cannot produce complete evidence" in r for r in decision.reasons)


@pytest.mark.parametrize('change,reason', [
    ({'evidence': 'INCOMPLETE'}, 'incomplete evidence/workload/cleanup'),
    ({'workload': 'FAILED'}, 'incomplete evidence/workload/cleanup'),
    ({'cleanup': 'FAILED'}, 'incomplete evidence/workload/cleanup'),
    ({'lifecycle': 'FAILED'}, 'incomplete evidence/workload/cleanup'),
    ({'evidence_gaps': ['missing_completion']}, 'incomplete evidence/workload/cleanup'),
    ({'image_id': 'sha256:' + 'b' * 64}, 'different image'),
    ({'manifest_digest': 'sha256:' + 'b' * 64}, 'not bound to the draft'),
])
def test_supervisor_approval_rechecks_run_facts_not_clean_label(tmp_path, change, reason):
    env = _env()
    a = _assessment(env)
    _, _, body = _body(_paths(tmp_path), env, a)
    run = _run(collector_backend='supervisor-v1', **change)
    decision = draft.admission_check(body, a, [run], 'supervisor-v1')
    assert not decision.ok
    assert any(reason in item for item in decision.reasons)


@pytest.mark.parametrize("modes,run_kw,needle", [
    (("unit_fixture",), {}, "fixture/replay cannot admit"),
    (("replay",), {"execution_mode": "replay"}, "cannot admit"),
    (("offline_execution",), {"origin": "dev_probe"}, "not a sealed artifact run"),
    (("offline_execution",), {"artifact_digest": "sha256:" + "f" * 64}, "different artifact"),
])
def test_admission_check_rejects_fixture_replay_devprobe_and_mismatch(tmp_path, modes, run_kw, needle):
    env = _env()
    a = _assessment(env, modes)
    _, _, body = _body(_paths(tmp_path), env, a)
    decision = draft.admission_check(body, a, [_run(**run_kw)], "shell-strace-v1")
    assert not decision.ok and any(needle in r for r in decision.reasons), decision.reasons


def test_register_without_admission_is_a_fixture_and_unusable_for_real(tmp_path):
    paths = _paths(tmp_path)
    env = _env()
    signer, info, body = _body(paths, env, _assessment(env))
    signed = signer.sign(body, expected_draft_digest=signer.draft_digest(body))
    reg = registry.Registry(paths)
    rec = reg.register(signed, public_key_hex=info.public_key_hex)
    assert rec.admission_class == "synthetic_fixture"
    with pytest.raises(registry.RegistryError, match="synthetic fixture"):
        reg.check_usable(body.passport_id, public_key_hex=info.public_key_hex)
    assert reg.check_usable(body.passport_id, public_key_hex=info.public_key_hex, allow_fixture=True)


def test_forged_admission_decision_rejected(tmp_path):
    paths = _paths(tmp_path)
    env = _env()
    signer, info, body = _body(paths, env, _assessment(env))
    signed = signer.sign(body, expected_draft_digest=signer.draft_digest(body))
    forged = draft.AdmissionDecision(True, [], "sha256:" + "0" * 64)
    with pytest.raises(registry.RegistryError, match="does not match"):
        registry.Registry(paths).register(signed, public_key_hex=info.public_key_hex, admission=forged)


def _cli(tmp_path, *args):
    env = {**os.environ, "TOOLPASSPORT_HOME": str(tmp_path / "state"), "PYTHONPATH": ROOT}
    env.pop("TOOLPASSPORT_REGISTRY", None)
    env.pop("TOOLPASSPORT_KEYS", None)
    return subprocess.run([sys.executable, "-m", "toolshield", "passport", *args], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=120)


def test_cli_cannot_approve_a_hand_written_body(tmp_path):
    paths = _paths(tmp_path)
    env = _env()
    signer, info, body = _body(paths, env, _assessment(env))
    # A body file on disk is not a stored draft; the CLI has no --draft path.
    (tmp_path / "evil.json").write_bytes(canonical.dumps(body.model_dump(by_alias=True)))
    res = _cli(tmp_path, "approve", "--passport-id", body.passport_id, "--digest", signer.draft_digest(body))
    assert res.returncode != 0 and "no stored draft" in (res.stdout + res.stderr)
    res = _cli(tmp_path, "approve", "--draft", str(tmp_path / "evil.json"), "--digest", "x")
    assert res.returncode != 0  # the old --draft path no longer exists


def test_cli_refuses_stored_draft_from_interim_backend(tmp_path):
    paths = _paths(tmp_path)
    env = _env()
    a = _assessment(env)
    signer, info, body = _body(paths, env, a)
    draft.save_draft(paths, body, a, [_run()], "shell-strace-v1")
    res = _cli(tmp_path, "approve", "--passport-id", body.passport_id, "--digest", signer.draft_digest(body))
    assert res.returncode == 6, res.stdout + res.stderr
    out = json.loads(res.stdout)
    assert out["approved"] is False and any("complete evidence" in r for r in out["reasons"])
    assert not (paths.registry / "passports" / f"{body.passport_id}.passport.json").exists()


# --- suspension vs concurrent calls and promotion ------------------------------------

def _active_fixture(paths, salt):
    env = _env()
    signer, info, body = _body(paths, env, _assessment(env, salt=salt), pid_salt=salt)
    signed = signer.sign(body, expected_draft_digest=signer.draft_digest(body))
    reg = registry.Registry(paths)
    reg.register(signed, public_key_hex=info.public_key_hex)
    return reg, info, body


def test_suspension_denies_new_calls_and_inflight_promotion_but_not_other_passports(tmp_path):
    paths = _paths(tmp_path)
    reg, info, body = _active_fixture(paths, "a")
    _, _, other = _active_fixture(paths, "b")
    guard = PassportGuard(reg, body.passport_id, public_key_hex=info.public_key_hex, allow_fixture=True)
    other_guard = PassportGuard(reg, other.passport_id, public_key_hex=info.public_key_hex, allow_fixture=True)

    host = tmp_path / "host"
    host.mkdir()
    (host / "out.txt").write_text("old", encoding="utf-8")
    proj = Projection(tmp_path / "proj", host, [FileGrant(path="workspace/out.txt", ops=["read", "write"])])
    proj.materialize()

    inflight = guard.begin_call()  # call A starts while Active
    (proj.workspace / "out.txt").write_text("written by in-flight call", encoding="utf-8")

    # Concurrent suspension from another thread.
    t = threading.Thread(target=lambda: reg.suspend(body.passport_id, "violation"))
    t.start()
    t.join()

    with pytest.raises(GuardDenied):
        guard.begin_call()  # new work refused (RUN-19)
    report = proj.promote(guard=guard.promotion_guard(inflight))
    item = next(i for i in report.items if i.vpath == "workspace/out.txt")
    assert item.decision == "held_passport_status"
    assert (host / "out.txt").read_text() == "old"  # nothing reached the host
    assert inflight.denials

    # AT-16: a different passport is unaffected.
    tok = other_guard.begin_call()
    other_guard.end_call(tok)


def test_many_concurrent_calls_after_revocation_all_denied(tmp_path):
    paths = _paths(tmp_path)
    reg, info, body = _active_fixture(paths, "c")
    guard = PassportGuard(reg, body.passport_id, public_key_hex=info.public_key_hex, allow_fixture=True)
    reg.revoke(body.passport_id, "operator revoked")
    results = []

    def attempt():
        try:
            guard.begin_call()
            results.append("allowed")
        except GuardDenied:
            results.append("denied")

    threads = [threading.Thread(target=attempt) for _ in range(16)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert results.count("denied") == 16


def test_guard_has_no_restore_path():
    assert not any(hasattr(PassportGuard, n) for n in ("restore", "activate", "resume", "unsuspend"))
    assert not any(hasattr(registry.Registry, n) for n in ("restore", "activate", "resume", "unsuspend"))
