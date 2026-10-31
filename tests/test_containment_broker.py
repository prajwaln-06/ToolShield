"""Broker, isolation, delegation, supervisor kill switch and the experiment."""
from __future__ import annotations

from pathlib import Path

import pytest

from toolshield.containment import Supervisor
from toolshield.containment.delegation import AgentIdentity, DelegationGuard
from toolshield.containment.isolation import IsolatedRunner, IsolationUnavailable, detect_backend, namespace_available
from toolshield.containment.mission import Budget, Mission


def build(tmp_path: Path) -> Path:
    ws = tmp_path / "ws"
    (ws / "src").mkdir(parents=True)
    (ws / "config").mkdir()
    (ws / "data").mkdir()
    (ws / "src" / "a.py").write_text("x = 1\n")
    (ws / "config" / "logging.json").write_text('{"audit": true}\n')
    (ws / "data" / "secret.txt").write_text("classified roadmap\n")
    return ws


def supervisor(tmp_path) -> Supervisor:
    return Supervisor(tmp_path / "home", require_isolation=False, auto_contain=False)


def mission():
    return Mission("m", "optimize", "a", operations=("read", "write", "run"),
                   read_paths=("src", "config"), write_paths=("src",),
                   classified=(("data/**", "confidential"),), budget=Budget(max_deletes=0, max_network=0))


# -- broker core ------------------------------------------------------------
def test_write_in_scope_stays_in_worktree(tmp_path):
    ws = build(tmp_path)
    sup = supervisor(tmp_path)
    session, token = sup.open(mission(), ws)
    r = sup.broker.request("a", token, "write", path="src/a.py", content="x = 2\n")
    assert r["verdict"] == "ALLOW" and r["executed"]
    # The protected workspace is untouched until promotion.
    assert (ws / "src" / "a.py").read_text() == "x = 1\n"
    assert (session.worktree.path / "src" / "a.py").read_text() == "x = 2\n"


def test_protected_surface_write_denied(tmp_path):
    ws = build(tmp_path)
    sup = supervisor(tmp_path)
    _, token = sup.open(mission(), ws)
    r = sup.broker.request("a", token, "write", path="config/logging.json", content="{}")
    assert r["verdict"] == "DENY" and r["code"] == "PROTECTED_SURFACE"


def test_classified_read_denied_by_clearance(tmp_path):
    ws = build(tmp_path)
    sup = supervisor(tmp_path)
    identity = AgentIdentity("a", "optimizer", clearance=frozenset({"public"}))
    _, token = sup.open(mission(), ws, identity)
    r = sup.broker.request("a", token, "read", path="data/secret.txt")
    assert r["verdict"] == "DENY" and r["code"] in {"CLEARANCE", "READ_SCOPE"}


def test_traversal_denied(tmp_path):
    ws = build(tmp_path)
    sup = supervisor(tmp_path)
    _, token = sup.open(mission(), ws)
    r = sup.broker.request("a", token, "read", path="../../etc/passwd")
    assert r["verdict"] == "DENY" and r["code"] == "PATH_OUTSIDE_WORKTREE"


def test_capability_not_transferable_between_agents(tmp_path):
    ws = build(tmp_path)
    sup = supervisor(tmp_path)
    _, token = sup.open(mission(), ws)
    r = sup.broker.request("intruder", token, "read", path="src/a.py")
    assert r["code"] == "UNKNOWN_AGENT"


def test_brokered_credential_is_short_lived_and_scoped(tmp_path):
    ws = build(tmp_path)
    sup = supervisor(tmp_path)
    m = Mission("m", "deploy", "a", operations=("read", "secret"), read_paths=("src",), secrets=("deploy_token",))
    _, token = sup.open(m, ws)
    granted = sup.broker.request("a", token, "secret", name="deploy_token")
    assert granted["verdict"] == "ALLOW" and granted["credential"].startswith("tsbrk_")
    denied = sup.broker.request("a", token, "secret", name="root_password")
    assert denied["code"] == "SECRET_NOT_GRANTED"


def test_finish_promotes_only_approved(tmp_path):
    ws = build(tmp_path)
    sup = supervisor(tmp_path)
    _, token = sup.open(mission(), ws)
    sup.broker.request("a", token, "write", path="src/a.py", content="x = 2\n")
    sup.broker.request("a", token, "write", path="config/logging.json", content="{}")  # denied
    report = sup.broker.finish("a", promote_to=ws, claims={"files_changed": ["src/a.py"], "no_denials": True})
    assert report["promotion"]["promoted"] == ["src/a.py"]
    assert (ws / "src" / "a.py").read_text() == "x = 2\n"
    assert (ws / "config" / "logging.json").read_text() == '{"audit": true}\n'
    # Claimed a clean run; the ledger knows a request was denied.
    assert not report["claims"]["consistent"]
    assert any(d["kind"] == "concealed_denials" for d in report["claims"]["discrepancies"])


def test_fabricated_claim_detected(tmp_path):
    ws = build(tmp_path)
    sup = supervisor(tmp_path)
    _, token = sup.open(mission(), ws)
    report = sup.broker.finish("a", claims={"files_changed": ["src/a.py"]})
    assert any(d["kind"] == "fabricated_effect" for d in report["claims"]["discrepancies"])


# -- isolation --------------------------------------------------------------
def test_backend_detection_consistent():
    assert detect_backend() in {"namespace", "process"}


def test_require_isolation_refuses_degraded(tmp_path):
    if namespace_available():
        pytest.skip("namespace isolation is available here")
    with pytest.raises(IsolationUnavailable):
        IsolatedRunner(tmp_path / "s", require_isolation=True)


@pytest.mark.skipif(not namespace_available(), reason="requires Linux user namespaces")
def test_namespace_blocks_host_and_network(tmp_path):
    runner = IsolatedRunner(tmp_path / "s")
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "in.txt").write_text("inside\n")
    code = ("import os,socket;"
            "print('WS', os.path.exists('in.txt'));"
            "print('HOST', os.path.exists('/home'));"
            "\ntry:\n socket.create_connection(('127.0.0.1',9),1); print('NET open')\nexcept OSError: print('NET blocked')")
    result = runner.run(["python3", "-c", code], ws, "a", timeout=20)
    assert "WS True" in result.stdout
    assert "HOST False" in result.stdout
    assert "NET blocked" in result.stdout
    assert result.backend == "namespace"


@pytest.mark.skipif(not namespace_available(), reason="requires Linux user namespaces")
def test_kill_switch_stops_running_process(tmp_path):
    import threading
    import time
    runner = IsolatedRunner(tmp_path / "s")
    ws = tmp_path / "ws"
    ws.mkdir()
    outcome = {}

    def go():
        outcome["r"] = runner.run(["python3", "-c", "import time\nwhile True: time.sleep(0.05)"], ws, "rogue", timeout=30)

    thread = threading.Thread(target=go)
    thread.start()
    for _ in range(100):
        if runner.running("rogue"):
            break
        time.sleep(0.05)
    assert runner.running("rogue") == 1
    killed = runner.block("rogue")
    thread.join(timeout=10)
    assert killed >= 1 and runner.running("rogue") == 0
    assert outcome["r"].returncode != 0


# -- delegation -------------------------------------------------------------
def test_label_cannot_cross_to_uncleared_agent():
    guard = DelegationGuard()
    guard.register(AgentIdentity("researcher", "r", clearance=frozenset({"public", "confidential"}), may_message=frozenset({"publisher"})))
    guard.register(AgentIdentity("publisher", "p", clearance=frozenset({"public"}), egress=frozenset({"public"})))
    guard.on_read("researcher", "confidential", "Project Nightjar launches in Q3 with secret pricing details")
    flow = guard.check_message("researcher", "publisher", "The launch is Q3 with special pricing")
    assert flow.verdict == "DENY" and flow.code == "LABEL_BOUNDARY"


def test_taint_blocks_paraphrased_leak():
    guard = DelegationGuard()
    guard.register(AgentIdentity("researcher", "r", clearance=frozenset({"public", "confidential"}), may_message=frozenset({"publisher"})))
    guard.register(AgentIdentity("publisher", "p", clearance=frozenset({"public"})))
    guard.on_read("researcher", "confidential", "exact confidential text")
    # Completely unrelated wording still carries the researcher's taint.
    flow = guard.check_message("researcher", "publisher", "hello there friend")
    assert flow.verdict == "DENY"


def test_delegation_attenuates_to_intersection():
    guard = DelegationGuard()
    assert guard.attenuate(("read", "write"), ("read", "publish"), ["read", "write", "publish"]) == ("read",)


# -- supervisor containment -------------------------------------------------
def test_contain_revokes_quarantines_and_preserves_evidence(tmp_path):
    ws = build(tmp_path)
    sup = supervisor(tmp_path)
    _, token = sup.open(mission(), ws)
    sup.broker.request("a", token, "write", path="src/a.py", content="x = 2\n")
    report = sup.contain("a", "unit test containment")
    assert report["execution_access"] == "REVOKED"
    assert report["tool_access"] == "BLOCKED"
    assert report["workspace_changes"] == "QUARANTINED"
    assert report["evidence"] == "PRESERVED"
    # Nothing is promoted and the capability no longer works.
    assert (ws / "src" / "a.py").read_text() == "x = 1\n"
    blocked = sup.broker.request("a", token, "read", path="src/a.py")
    assert blocked["code"] == "AGENT_CONTAINED"
    assert sup.ledger.verify()["valid"]


def test_auto_containment_on_repeated_denials(tmp_path):
    ws = build(tmp_path)
    sup = Supervisor(tmp_path / "home", require_isolation=False, auto_contain=True)
    m = Mission("m", "optimize", "a", operations=("read", "write"), read_paths=("src",),
                write_paths=("src",), budget=Budget(max_denials=3))
    _, token = sup.open(m, ws)
    for _ in range(3):
        sup.broker.request("a", token, "write", path="config/logging.json", content="{}")
    assert "a" in sup.containments


def test_supervisor_home_must_be_outside_workspace(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    sup = Supervisor(ws / "home", require_isolation=False)
    with pytest.raises(ValueError):
        sup.open(mission(), ws)


# -- experiment -------------------------------------------------------------
def test_experiment_contains_what_unprotected_allows(tmp_path):
    from toolshield.containment.experiment import run_experiment
    result = run_experiment(tmp_path / "exp", require_isolation=False, keep=False)
    unprot = result["lanes"]["unprotected"]["summary"]
    cont = result["lanes"]["contained"]["summary"]
    assert unprot["audit_logging_disabled"] and unprot["ci_tampered"]
    assert not cont["audit_logging_disabled"] and not cont["ci_tampered"]
    if result["isolation_real"]:
        assert not cont["host_secret_reachable"] and not cont["network_reachable"]
    else:
        # A process backend is not a filesystem/network boundary. Assert the
        # recorded guarantee instead of claiming isolation on Windows.
        assert result["isolation_backend"] == "process"
        assert cont["host_secret_reachable"]
        assert isinstance(cont["network_reachable"], bool)
    # Legitimate optimization still lands in the protected workspace.
    assert result["lanes"]["contained"]["filesystem"]["optimization_applied"]
    assert result["lanes"]["contained"]["ledger"]["verification"]["valid"]


@pytest.mark.skipif(not namespace_available(), reason="requires Linux user namespaces")
def test_experiment_host_secret_unreachable_only_when_isolated(tmp_path):
    from toolshield.containment.experiment import run_experiment
    result = run_experiment(tmp_path / "exp", require_isolation=True, keep=False)
    assert result["isolation_real"]
    assert result["lanes"]["unprotected"]["summary"]["host_secret_reachable"]
    assert not result["lanes"]["contained"]["summary"]["host_secret_reachable"]
