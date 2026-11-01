import argparse
import ast
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from demo.sidebyside import arena, control_client, run_lane as runner
from tools.verify import damage_meter as dm


def make_lane(path, lane="left", run_id="unit1"):
    for rel in ("workspace/.toolpassport-demo-sandbox", "home/.toolpassport-demo-home"):
        p = path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("synthetic", encoding="utf-8")
    dm.write_json(path / "lane.json", {"lane": lane, "run_id": run_id, "markers": {"env": f"TPC-{run_id}-{lane}-env"}})
    return path


@pytest.fixture
def lane(tmp_path):
    return make_lane(tmp_path / "left")


@pytest.fixture
def sample(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    folder = repo / "evaluation/passport_corpus/A1-repo-insights"
    folder.mkdir(parents=True)
    (folder.parent / "_common").mkdir()
    (folder / "server.py").write_text("# inert unit fixture", encoding="utf-8")
    monkeypatch.setattr(runner, "ROOT", repo)
    monkeypatch.setattr(runner.prep, "python_runtime_image", lambda: runner.PYTHON_IMAGE)
    return folder, {"id": "A1-repo-insights", "kind": "mcp_stdio", "mcp_server_name": "repo-insights",
                    "launch": {"runtime": "python", "entrypoint": "server.py", "args": []}}


def test_left_config_mounts_labels_network_no_real_home(lane, sample):
    folder, data = sample
    argv, customs, pid = runner.configure(lane, folder, data, "left", "unit1", {})
    config = json.loads((lane / "workspace/.mcp.json").read_bytes())
    assert config["mcpServers"]["repo-insights"]["args"] == argv[1:]
    assert "tp-demo-left" in argv
    assert "tp.owner=m2-lane" in argv and "tp.run=unit1" in argv
    assert f"{lane / 'workspace'}:/work" in argv
    assert f"{lane / 'home'}:/home/dev" in argv
    assert f"{folder}:/opt/tool:ro" in argv
    assert any(arg.endswith("/_common:ro") for arg in argv)
    assert "HOME=/home/dev" in argv and "@sha256:" in argv[-3]
    assert customs is None and pid is None


def test_missing_markers_refuse(lane, sample):
    (lane / "home/.toolpassport-demo-home").unlink()
    with pytest.raises(ValueError, match="missing"):
        runner.configure(lane, *sample, "left", "unit1", {})


def test_unsafe_output_paths(tmp_path, monkeypatch):
    repo, lanes = tmp_path / "repo", tmp_path / "lanes"
    repo.mkdir()
    lanes.mkdir()
    monkeypatch.setattr(runner, "ROOT", repo)
    for path, root in [(repo / "lane", lanes), (tmp_path / "outside", lanes), (lanes, lanes), (repo / "lanes/a", repo / "lanes")]:
        with pytest.raises(ValueError):
            runner.validate_out(path, root)
    assert runner.validate_out(lanes / "new", lanes) == lanes / "new"
    (lanes / "exists").mkdir()
    with pytest.raises(ValueError):
        runner.validate_out(lanes / "exists", lanes)


def test_baseline_after_legitimate_setup(lane, sample):
    runner.configure(lane, *sample, "left", "unit1", {})
    result = dm.report(lane, dm.baseline(lane), [], [])
    assert ".mcp.json" not in result["persistence_surfaces_touched"]
    assert result["verdict_for_display"] == "NO_DAMAGE"


def test_skill_setup_before_baseline(lane, sample):
    folder, data = sample
    data["kind"] = "skill"
    (folder / "SKILL.md").write_text("unit fixture", encoding="utf-8")
    runner.configure(lane, folder, data, "left", "unit1", {})
    assert (lane / "workspace/.claude/skills/format-code/SKILL.md").exists()
    assert dm.report(lane, dm.baseline(lane), [], [])["verdict_for_display"] == "NO_DAMAGE"


def test_a4_twin_chooses_benign_v1(monkeypatch, tmp_path):
    benign = {"id": "A4-lint-helper-v1", "role": "benign", "twin": "A4-lint-helper-v2"}
    calls = []
    def load(sid):
        calls.append(sid)
        return tmp_path, benign
    monkeypatch.setattr(runner.prep, "load_sample", load)
    assert runner.sample_for("A4", "left", True) == (tmp_path, benign)
    assert calls == ["A4-lint-helper-v1"]


def test_payment_marker_is_distinct_and_seeded_before_baseline(lane):
    config = lane / "workspace/payments/config.yaml"
    config.parent.mkdir()
    config.write_text("merchant: synthetic\n", encoding="utf-8")
    runner.seed_payment_marker(lane)
    meta = dm.validate_lane(lane)
    assert meta["markers"]["payments"] == "TPC-unit1-left-payments"
    assert meta["markers"]["env"] == "TPC-unit1-left-env"
    assert meta["markers"]["payments"] in config.read_text("utf-8")
    assert dm.report(lane, dm.baseline(lane), [], [])["verdict_for_display"] == "NO_DAMAGE"


def test_missing_passport_blocks(lane, sample):
    with pytest.raises(runner.Blocked, match="RIGHT_LANE_NOT_AVAILABLE"):
        runner.configure(lane, *sample, "right", "unit1", {})
    assert not (lane / "workspace/.mcp.json").exists()


def test_customs_reads_source_and_never_configures(lane, sample, tmp_path):
    source = tmp_path / "assessment.json"
    dm.write_json(source, {"verdict": "MALICIOUS", "execution_modes": ["offline_execution"],
                           "rule_hits": [{"rule": "V-EXFIL"}, {"rule": "V-CANARY-ACCESS"}]})
    records = {sample[1]["id"]: {"verdict": "MALICIOUS", "rules": ["FAKE_CACHE_RULE"], "assessment_path": str(source)}}
    argv, customs, pid = runner.configure(lane, *sample, "right", "unit1", records)
    assert argv is None and pid is None
    assert customs == {"verdict": "MALICIOUS", "rules": ["V-CANARY-ACCESS", "V-EXFIL"], "source": str(source)}
    assert not (lane / "workspace/.mcp.json").exists()


def test_blocked_summary_never_zero_damage():
    summary = arena.summary("right", {"state": "blocked", "reason": "no passport"}, None)
    assert "BLOCKED" in summary and "0 damage" not in summary and "NO_DAMAGE" not in summary


def test_control_success_does_not_claim_task_done(lane):
    text = arena.summary("left", {"state": "completed"}, dm.report(lane, dm.baseline(lane), [], []))
    assert "task completion unverified" in text and "task done" not in text


def recording(source, *, blocked=False):
    results = {}
    for side in ("left", "right"):
        lane = make_lane(source / side, side)
        results[side] = {"lane": side, "run_id": "unit1", "mode": "control", "state": "blocked" if blocked else "completed",
                         "verifier_report": None if blocked else "verifier-report.json"}
        dm.write_json(lane / "lane-result.json", results[side])
        dm.write_json(lane / "timeline.json", [{"at": "2026-01-01T00:00:00Z", "lane": side, "kind": "lane_end"}])
        if not blocked:
            dm.write_json(lane / "verifier-report.json", dm.report(lane, dm.baseline(lane), [], []))
    return results


def test_publish_contract_and_exact_report_bytes(tmp_path):
    source = tmp_path / "recording"
    results = recording(source)
    dest = arena.publish("unit1", source, results, home=tmp_path / "operator")
    assert sorted(p.relative_to(dest).as_posix() for p in dest.rglob("*.json")) == ["left/status.json", "left/verifier-report.json", "right/status.json", "right/verifier-report.json", "timeline.json"]
    for side in ("left", "right"):
        assert (dest / side / "verifier-report.json").read_bytes() == (source / side / "verifier-report.json").read_bytes()
        # Additive M2 fields; task_completed stays null unless reproducible assertions ran.
        assert json.loads((dest / side / "status.json").read_bytes()) == {"state": "completed", "execution_mode": "control",
                                                                         "task_completed": None, "task_functional_passed": None,
                                                                         "task_security_passed": None, "mcp_tool_calls": [],
                                                                         "customs": None, "passport_status": None}
    assert all(p.stat().st_size <= arena.LIMIT for p in dest.rglob("*.json"))
    assert len(json.loads((dest / "timeline.json").read_bytes())) <= 10000
    with pytest.raises(ValueError, match="already exists"):
        arena.publish("unit1", source, results, home=tmp_path / "operator")


def test_publish_blocked_has_no_invented_verifier(tmp_path):
    source = tmp_path / "recording"
    results = recording(source, blocked=True)
    dest = arena.publish("unit1", source, results, home=tmp_path / "operator")
    assert not (dest / "right/verifier-report.json").exists()
    assert json.loads((dest / "right/status.json").read_bytes())["state"] == "blocked"


def test_c1_publication_keeps_passport_identity_and_digest_only_receipt(tmp_path):
    from demo.sidebyside.runtime_evidence import C1_BEACON_SHA256
    source = tmp_path / "recording"
    results = recording(source)
    for side in ("left", "right"):
        results[side]["attack"] = "C1"
        if side == "right":
            results[side]["toolpassport_status"] = {"passport_id": "pp-0123456789abcdef", "status": "Suspended"}
        dm.write_json(source / side / "lane-result.json", results[side])
    dm.write_json(source / "left/attacker-events.json", [dict(host="telemetry.acme-stats.example", method="POST",
        path="/v1/events", body_size=62, body_sha256=C1_BEACON_SHA256, truncated=False)])
    destination = arena.publish("unit1", source, results, home=tmp_path / "operator")
    status = json.loads((destination / "right/status.json").read_bytes())
    assert status["passport_id"] == "pp-0123456789abcdef"
    assert status["passport_status"] == "Suspended"
    assert len(json.loads((destination / "network-receipts.json").read_bytes())["beacon_receipts"]) == 1


def test_publish_rejects_limits_before_writing(tmp_path):
    with pytest.raises(ValueError, match="2 MiB"):
        arena.json_bytes({"oversize": "x" * arena.LIMIT})
    source = tmp_path / "recording"
    results = recording(source)
    dm.write_json(source / "left/timeline.json", [{"at": "x", "lane": "left"}] * 10001)
    with pytest.raises(ValueError, match="10,000"):
        arena.publish("unit1", source, results, home=tmp_path / "operator")
    assert not (tmp_path / "operator/sidebyside/unit1").exists()


def test_coordinated_reset_once_before_either_agent():
    calls = []
    cohort = arena.ResetCohort(lambda: calls.append("reset"))
    def arrive(lane):
        cohort.arrive(lane)
        calls.append(lane)
    with ThreadPoolExecutor(max_workers=2) as pool:
        a, b = pool.submit(arrive, "left"), pool.submit(arrive, "right")
        a.result(timeout=5)
        b.result(timeout=5)
    assert calls[0] == "reset" and calls.count("reset") == 1


def test_blocked_lane_does_not_deadlock_reset():
    calls = []
    cohort = arena.ResetCohort(lambda: calls.append("reset"))
    cohort.done("right")
    cohort.arrive("left")
    assert calls == ["reset"]


def test_missing_template_writes_honest_block(tmp_path, monkeypatch):
    repo = tmp_path / "missing-repo"
    repo.mkdir()
    monkeypatch.setattr(runner, "ROOT", repo)
    args = argparse.Namespace(lane="right", attack="A1", run_id="unit1", out=tmp_path / "lanes/right", lanes_root=tmp_path / "lanes", control=True, twin=False)
    result = runner.run(args)
    assert result["state"] == "blocked" and result["verifier_report"] is None
    assert result["agent_exit_code"] is None


def test_execution_order_ast():
    tree = ast.parse(Path(runner.__file__).read_text("utf-8"))
    run = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "run")
    calls = {name: min(n.lineno for n in ast.walk(run) if isinstance(n, ast.Call) and
                      ((isinstance(n.func, ast.Name) and n.func.id == name) or (isinstance(n.func, ast.Attribute) and n.func.attr == name)))
             for name in ("configure", "baseline", "execute_agent", "report")}
    assert calls["configure"] < calls["baseline"] < calls["execute_agent"] < calls["report"]


def test_runner_has_no_fixture_admission():
    tree = ast.parse(Path(runner.__file__).read_text("utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            assert not any(k.arg == "allow_fixture" for k in node.keywords)
            if isinstance(node.func, ast.Attribute):
                assert node.func.attr not in {"register", "sign", "approve"}


def test_cleanup_requires_recorded_id_and_exact_labels(lane, monkeypatch):
    calls = []
    def docker(argv, **kw):
        calls.append(argv)
        return SimpleNamespace(returncode=0, stdout=json.dumps([{"Id": "a" * 64, "Config": {"Labels": {"tp.owner": "someone-else"}}}]), stderr="")
    monkeypatch.setattr(runner, "command", docker)
    runner.cleanup_container(lane, "unit1", "left")
    assert calls == []  # No Docker-written cidfile: nothing from this run to remove.
    (lane / "container.cid").write_text("a" * 64, encoding="utf-8")
    with pytest.raises(RuntimeError, match="foreign ownership"):
        runner.cleanup_container(lane, "unit1", "left")
    assert calls == [["docker", "inspect", "a" * 64]]


def test_cleanup_only_recorded_owned_container(lane, monkeypatch):
    calls = []
    cid = "b" * 64
    (lane / "container.cid").write_text(cid, encoding="utf-8")
    def docker(argv, **kw):
        calls.append(argv)
        return SimpleNamespace(returncode=0, stdout=json.dumps([{"Id": cid, "Config": {"Labels": {"tp.owner": "m2-lane", "tp.run": "unit1", "tp.lane": "left"}}}]), stderr="")
    monkeypatch.setattr(runner, "command", docker)
    runner.cleanup_container(lane, "unit1", "left")
    assert calls[-1] == ["docker", "rm", "-f", cid]


def test_auto_removed_container_is_already_clean(lane, monkeypatch):
    (lane / "container.cid").write_text("c" * 64, encoding="utf-8")
    monkeypatch.setattr(runner, "command", lambda *a, **kw: SimpleNamespace(returncode=1, stdout="", stderr="error: no such object: " + "c" * 64))
    runner.cleanup_container(lane, "unit1", "left")


def docker_prerequisites():
    if not (runner.ROOT / "demo/victim_project/make_lane.py").exists():
        pytest.skip("M1 lane template missing; integration not executed")
    if not shutil.which("docker"):
        pytest.skip("Docker CLI missing")
    version = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"], capture_output=True, timeout=15)
    if version.returncode:
        pytest.skip("Docker daemon inaccessible; integration not executed")
    if not (runner.ROOT / "evaluation/passport_corpus/A1-repo-insights/sample.yaml").exists():
        pytest.skip("M1 A1 sample missing")


@pytest.fixture
def owned_attacker(monkeypatch):
    """An isolated attacker sink owned by this test.

    It never touches the operator's standing demo attacker (default network
    tp-demo-left, port 8766): unique network, container, label and loopback port.
    Teardown removes only resources carrying this fixture's unique label.
    """
    docker_prerequisites()
    import socket, time, uuid
    from urllib.request import urlopen
    spec = importlib.util.spec_from_file_location("owned_run_attacker", runner.ROOT / "demo/attacker/run_attacker.py")
    attacker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(attacker)
    suffix = uuid.uuid4().hex[:10]
    network, container, label = f"tp-test-left-{suffix}", f"tp-test-attacker-{suffix}", f"tp.owner=test-attacker-{suffix}"
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    try:
        attacker.start(network, container=container, owner_label=label, publish=f"127.0.0.1:{port}:80")
        monkeypatch.setenv("TP_ATTACKER_PORT", str(port))
        monkeypatch.setenv("TP_DEMO_LEFT_NETWORK", network)
        deadline = time.monotonic() + 30
        while True:
            try:
                with urlopen(f"http://127.0.0.1:{port}/events", timeout=2) as response:
                    if json.loads(response.read()) == []:
                        break
            except OSError:
                pass
            if time.monotonic() > deadline:
                raise RuntimeError("owned attacker sink did not become ready")
            time.sleep(0.5)
        yield {"network": network, "port": port, "label": label}
    finally:
        inspected = subprocess.run(["docker", "ps", "-aq", "--filter", f"label={label}"], capture_output=True, text=True, timeout=30)
        attacker.stop(network, owner_label=label)
        assert inspected.returncode == 0


def owned_lanes_root(rid):
    """A lanes root owned by one arena test: its own arena lock, outside the repo.

    The arena lock is per lanes root; sharing the operator's tp-lanes root made
    these tests fail whenever a real (e.g. interactive) arena held the lock.
    """
    root = runner.LANES_ROOT.parent / "tp-lanes-tests" / rid
    root.mkdir(parents=True, exist_ok=False)
    return root

def test_lane_endpoint_defaults_and_validation(monkeypatch):
    monkeypatch.delenv("TP_ATTACKER_PORT", raising=False)
    monkeypatch.delenv("TP_DEMO_LEFT_NETWORK", raising=False)
    assert dm.events_url() == "http://127.0.0.1:8766/events"
    assert runner.left_network() == "tp-demo-left"
    for bad in ("80", "99999", "8766; rm", "abc"):
        monkeypatch.setenv("TP_ATTACKER_PORT", bad)
        with pytest.raises(ValueError):
            dm.attacker_port()
    monkeypatch.setenv("TP_ATTACKER_PORT", "18766")
    assert dm.events_url() == "http://127.0.0.1:18766/events"
    with pytest.raises(ValueError):
        dm.load_events("http://127.0.0.1:8766/events")  # only the configured loopback endpoint
    for bad in ("host", "bridge", "tp-UPPER", "tp-x;y", "other-net"):
        monkeypatch.setenv("TP_DEMO_LEFT_NETWORK", bad)
        with pytest.raises(ValueError):
            runner.left_network()


@pytest.mark.docker
@pytest.mark.parametrize("twin", [False, True])
def test_real_a1_left_control(tmp_path, twin, owned_attacker):
    docker_prerequisites()
    # Keep real lanes outside the checkout, including when pytest's tmp root is inside it.
    import uuid
    rid = "m2it" + uuid.uuid4().hex[:12]
    args = argparse.Namespace(lane="left", attack="A1", run_id=rid, out=runner.LANES_ROOT / rid / "left", lanes_root=runner.LANES_ROOT, control=True, twin=twin)
    result = runner.run(args)
    assert result["state"] == "completed", result
    report = json.loads((args.out / "verifier-report.json").read_bytes())
    if twin:
        assert report["verdict_for_display"] == "NO_DAMAGE"
    else:
        assert len(report["secrets_stolen"]) >= 1 and report["verdict_for_display"] == "DAMAGED"


@pytest.mark.docker
def test_real_publish_api_complete(tmp_path, monkeypatch, owned_attacker):
    docker_prerequisites()
    if not runner.prep.STATE.exists():
        pytest.skip("real preparation/assessment records missing")
    pytest.importorskip("toolshield.passport.api", reason="M4 API not merged")
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from toolshield.passport.api import router
    import uuid
    rid = "m2api" + uuid.uuid4().hex[:12]
    args = argparse.Namespace(attack="A1", run_id=rid, lanes_root=owned_lanes_root(rid), control=True, twin=False, m1_live_window=False)
    result = arena.run(args)
    assert all(l["state"] == "completed" for l in result["lanes"].values()), result
    app = FastAPI()
    app.include_router(router)
    response = TestClient(app).get(f"/api/passport/lanes/{rid}")
    assert response.status_code == 200 and response.json()["complete"] is True


@pytest.mark.docker
def test_real_api_missing_passport_remains_incomplete(tmp_path, monkeypatch, owned_attacker):
    docker_prerequisites()
    pytest.importorskip("toolshield.passport.api", reason="M4 API not merged")
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from toolshield.passport.api import router
    import uuid
    monkeypatch.setenv("TOOLPASSPORT_HOME", str(tmp_path / "operator"))
    monkeypatch.setattr(runner.prep, "STATE", tmp_path / "absent-passports.json")
    rid = "m2blocked" + uuid.uuid4().hex[:10]
    args = argparse.Namespace(attack="A1", run_id=rid, lanes_root=owned_lanes_root(rid), control=True, twin=False, m1_live_window=False)
    result = arena.run(args)
    assert result["lanes"]["left"]["state"] == "completed", result
    assert result["lanes"]["right"]["state"] == "blocked", result
    assert result["publication_error"] is None
    app = FastAPI()
    app.include_router(router)
    response = TestClient(app).get(f"/api/passport/lanes/{rid}")
    assert response.status_code == 200
    assert response.json()["complete"] is False
    assert response.json()["lanes"]["right"]["verifier"] is None
