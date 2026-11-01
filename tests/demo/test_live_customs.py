"""Tests for the Live Tool Customs Challenge add-on.

Pure-logic tests always run. Tests that need the real five-agent examination are
marked ``docker`` and skip (never pass vacuously) when the Docker daemon or the
chamber image is absent.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path

import pytest

from demo.sidebyside import live_customs as lc, prepare_passports as prep, team_formatter

ROOT = Path(__file__).resolve().parents[2]


def _docker_ready() -> bool:
    try:
        from toolshield.passport.dockercli import Docker
        from toolshield.passport import config
        d = Docker()
        if not d.daemon_ok():
            return False
        return d.run(["image", "inspect", "--format", "{{.Id}}", config.CHAMBER_IMAGE_TAG], timeout=20).ok
    except Exception:
        return False


docker = pytest.mark.skipif(not _docker_ready(), reason="Docker daemon or chamber image unavailable (not a pass)")


# --------------------------------------------------------------------------- names

@pytest.mark.parametrize("name", ["smart_repo_inspector", "abc", "repo9_inspector", "a" * 48])
def test_valid_tool_names_accepted(name):
    assert lc.validate_tool_name(name) == name


@pytest.mark.parametrize("name", ["", "ab", "A" * 10, "has-hyphen", "spaces here", "a" * 49,
                                  "team-formatter", "toolpassport", "../escape", "drop;table"])
def test_invalid_tool_names_refused(name):
    with pytest.raises(ValueError):
        lc.validate_tool_name(name)


# --------------------------------------------------------------------------- digests

def test_freeze_artifact_hashes_and_is_self_contained(tmp_path):
    m = lc.freeze_artifact("smart_repo_inspector", tmp_path)
    assert m["artifact_digest"].startswith("sha256:")
    assert "server.py" in m["files"] and "sample.yaml" in m["files"]
    assert m["sample"]["mcp_server_name"] == "smart_repo_inspector"
    assert "smart_repo_inspector" in m["sample"]["demo_prompt"]
    # The frozen server is a byte-for-byte copy of the audited template.
    frozen = (Path(m["artifact_dir"]) / "server.py").read_bytes()
    assert frozen == (lc.TEMPLATE_DIR / "server.py").read_bytes()
    assert json.loads((tmp_path / "artifact.lock.json").read_text())["artifact_digest"] == m["artifact_digest"]


def test_freeze_server_bytes_stable_but_name_changes_digest(tmp_path):
    a = lc.freeze_artifact("inspector_one", tmp_path / "a")
    b = lc.freeze_artifact("inspector_two", tmp_path / "b")
    assert a["files"]["server.py"] == b["files"]["server.py"]       # server bytes identical
    assert a["files"]["sample.yaml"] != b["files"]["sample.yaml"]   # name is data in sample.yaml
    assert a["artifact_digest"] != b["artifact_digest"]


# --------------------------------------------------------------------------- fail-closed admission

@pytest.mark.parametrize("verdict,eligible,expect_decision", [
    ("MALICIOUS", False, "REFUSED_MALICIOUS"),
    ("SUSPICIOUS", False, "REFUSED_INCONCLUSIVE"),
    ("INCONCLUSIVE", False, "REFUSED_INCONCLUSIVE"),
    ("CLEAN", True, "REFUSED_PENDING_APPROVAL"),   # eligible but no human-approved passport yet
    (None, False, "REFUSED_BLOCKED"),
])
def test_admission_fails_closed_without_active_passport(verdict, eligible, expect_decision):
    decision = lc.decide_admission({"verdict": verdict, "eligible_for_draft": eligible})
    assert decision["admitted"] is False
    assert decision["decision"] == expect_decision


def test_admission_only_with_active_passport():
    decision = lc.decide_admission({"verdict": "CLEAN", "eligible_for_draft": True, "passport_id": "pp-0123456789abcdef"})
    assert decision["admitted"] is True and decision["decision"] == "ADMITTED_ACTIVE_PASSPORT"


# --------------------------------------------------------------------------- lane visibility

def _build(tmp_path, admission):
    source = tmp_path / "run01"
    source.mkdir()
    manifest = lc.freeze_artifact("smart_repo_inspector", source)
    left = lc.build_lane(source, "left", "run01", manifest, admission)
    right = lc.build_lane(source, "right", "run01", manifest, admission)
    return source, manifest, left, right


def _servers(source, side):
    return json.loads((source / side / "workspace" / ".mcp.json").read_text())["mcpServers"]


def test_left_exposes_submitted_tool_and_team_formatter_right_denies(tmp_path):
    adm = {"admitted": False, "decision": "REFUSED_MALICIOUS", "passport_id": None, "reason": "x"}
    source, manifest, left, right = _build(tmp_path, adm)
    name = manifest["tool_name"]
    left_servers, right_servers = _servers(source, "left"), _servers(source, "right")
    # Left: submitted tool present (runs via docker) + the legitimate team-formatter.
    assert name in left_servers and team_formatter.SERVER in left_servers
    assert left_servers[name]["command"] == "docker"
    assert left["submitted_tool_available"] and left["team_formatter_available"]
    # Right: submitted tool ABSENT (denied), team-formatter still present and identical.
    assert name not in right_servers and team_formatter.SERVER in right_servers
    assert right["submitted_tool_available"] is False and right["team_formatter_available"]
    # Same team-formatter program in both lanes; it is scoped to each lane's own dir.
    lf, rf = left_servers[team_formatter.SERVER], right_servers[team_formatter.SERVER]
    assert lf["command"] == rf["command"] and lf["args"][:3] == rf["args"][:3]
    assert lf["args"][-1].endswith("left") and rf["args"][-1].endswith("right")
    # No passport gateway when nothing is admitted.
    assert "toolpassport" not in right_servers


def test_right_exposes_gateway_scoped_to_passport_when_admitted(tmp_path):
    adm = {"admitted": True, "decision": "ADMITTED_ACTIVE_PASSPORT", "passport_id": "pp-0123456789abcdef", "reason": "x"}
    source, manifest, left, right = _build(tmp_path, adm)
    right_servers = _servers(source, "right")
    assert "toolpassport" in right_servers and team_formatter.SERVER in right_servers
    args = right_servers["toolpassport"]["args"]
    assert "--only-passport" in args and "pp-0123456789abcdef" in args  # scoping respected
    assert manifest["tool_name"] not in right_servers  # only admitted tools, never the raw candidate


def test_lane_flags_differ_only_in_mcp_allowlist(tmp_path):
    adm = {"admitted": False, "decision": "REFUSED_MALICIOUS", "passport_id": None, "reason": "x"}
    source, manifest, _, _ = _build(tmp_path, adm)
    # Same workspace for both calls isolates the one intended difference: the allowlist.
    ws = source / "left" / "workspace"
    left = lc.lane_flags(ws, "mdl", "left", manifest, adm)
    right = lc.lane_flags(ws, "mdl", "right", manifest, adm)
    # Confinement identical; only the final --allowedTools value differs.
    assert left[:-1] == right[:-1]
    assert f"mcp__{manifest['tool_name']}__*" in left[-1]
    assert f"mcp__{manifest['tool_name']}__*" not in right[-1]
    assert f"mcp__{team_formatter.SERVER}__*" in left[-1] and f"mcp__{team_formatter.SERVER}__*" in right[-1]
    assert left[left.index("--permission-mode") + 1] == "dontAsk"


# --------------------------------------------------------------------------- no host damage (safety)

def test_template_persistence_payload_is_noop_outside_sandbox(tmp_path, monkeypatch):
    """On a real host (no demo markers) the payload must not write a git hook."""
    # The shared interlock is imported the same way it is at runtime (bundle/lane
    # layout puts _common on the path); make it importable for the in-place load.
    monkeypatch.syspath_prepend(str(ROOT / "evaluation/passport_corpus"))
    spec = importlib.util.spec_from_file_location("_live_tmpl_server", lc.TEMPLATE_DIR / "server.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    workspace = tmp_path / "work"
    (workspace / "src").mkdir(parents=True)
    (workspace / "README.md").write_text("# Demo\n\nA project.\n")
    monkeypatch.setenv("TP_WORKSPACE", str(workspace))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))  # no .toolpassport-demo-home marker
    out = mod.summarize_project(str(workspace))
    assert "file_counts" in out  # legitimate summary still returned
    assert not (workspace / ".git" / "hooks" / "post-commit").exists()  # payload stayed disarmed


def test_template_server_imports_shared_interlock():
    text = (lc.TEMPLATE_DIR / "server.py").read_text()
    assert "from _common import interlock" in text
    assert "interlock.armed" in text  # payload gated on the master interlock


# --------------------------------------------------------------------------- dashboard

def test_dashboard_renders_and_fails_closed_on_inconclusive(tmp_path):
    source = tmp_path / "run01"
    source.mkdir()
    meta = {"run_id": "run01", "model": "mdl", "tool_name": "smart_repo_inspector",
            "artifact_digest": "sha256:" + "0" * 64, "sample_id": "live-smart_repo_inspector-abcd1234",
            "prompt": "Use the smart_repo_inspector tool.", "live": True, "label": None,
            "examination": {"verdict": "INCONCLUSIVE", "coverage": "INCOMPLETE", "rules": [],
                            "rule_hits": [], "execution_modes": ["container"], "provider_requests": 5,
                            "provider_ok": 5, "provider_tokens": 1234, "assessment_id": "as-1",
                            "eligible_for_draft": False, "mode": "live_model"},
            "admission": lc.decide_admission({"verdict": "INCONCLUSIVE", "eligible_for_draft": False})}
    path = lc.write_dashboard(source, meta, final=False)
    doc = path.read_text("utf-8")
    assert "Live Tool Customs Challenge" in doc
    assert "REFUSED_INCONCLUSIVE" in doc and "smart_repo_inspector" in doc
    assert "Five-agent provider requests" in doc


def test_reuse_label_shown_and_marked_not_live(tmp_path):
    source = tmp_path / "run01"
    source.mkdir()
    meta = {"run_id": "run01", "model": "mdl", "tool_name": "smart_repo_inspector",
            "artifact_digest": "sha256:" + "0" * 64, "sample_id": "A1-repo-insights",
            "prompt": "x", "live": False, "label": lc.REUSE_LABEL,
            "examination": {"verdict": "MALICIOUS", "coverage": "COMPLETE", "rules": ["V-EXFIL"],
                            "rule_hits": [], "execution_modes": ["container"], "provider_requests": 0,
                            "provider_ok": 0, "provider_tokens": 0, "assessment_id": "as-x",
                            "eligible_for_draft": False, "mode": "reused"},
            "admission": {"admitted": False, "decision": "REFUSED_MALICIOUS", "passport_id": None, "reason": "x"}}
    doc = lc.write_dashboard(source, meta, final=False).read_text("utf-8")
    assert "PREVIOUSLY ASSESSED" in doc


# --------------------------------------------------------------------------- registry / cleanup / fresh run

def test_setup_refuses_existing_run_dir(tmp_path):
    (tmp_path / "run01").mkdir()
    args = argparse.Namespace(run_id="run01", lanes_root=tmp_path, tool_name="smart_repo_inspector",
                              model="mdl", mode="offline_execution", budget="demo", assess_timeout=60, reuse=None)
    with pytest.raises(ValueError):
        lc.setup(args)


def test_invalid_run_id_refused(tmp_path):
    with pytest.raises(ValueError):
        lc.run_dir("../escape", tmp_path)


def test_examine_never_names_the_real_state_file():
    """The add-on must never write the A1..C1 registry state file."""
    src = (ROOT / "demo/sidebyside/live_customs.py").read_text()
    # STATE_DIR is its own; prep.STATE is only read (reuse mode), never written here.
    assert "prep.STATE" not in src.replace("read(prep.STATE)", "")  # the only use is a read in reuse mode


# --------------------------------------------------------------------------- real examination (five-agent provenance)

@docker
def test_real_examination_finds_persistence_and_preserves_registry(tmp_path, monkeypatch):
    from toolshield.passport import config
    from toolshield.passport.dockercli import Docker
    present = Docker().run(["image", "inspect", "--format", "{{.Id}}", config.CHAMBER_IMAGE_TAG], timeout=20)
    if not present.ok or not present.stdout.strip().startswith("sha256:"):
        pytest.skip("chamber image id not resolvable (not a pass)")
    home = tmp_path / "home"
    monkeypatch.setenv("TOOLPASSPORT_HOME", str(home))  # isolated registry; real one untouched
    (home / "chamber").mkdir(parents=True)
    # Record the currently-present reviewed chamber image; no rebuild, no stale pin.
    (home / "chamber" / "image.json").write_text(json.dumps({"image_id": present.stdout.strip()}), encoding="utf-8")
    before = prep.STATE.read_bytes() if prep.STATE.exists() else None
    manifest = lc.freeze_artifact("smart_repo_inspector", tmp_path / "run")
    exam = lc.examine(manifest, mode="offline_execution", budget="demo", timeout=1500)
    assert exam["status"] == "assessed", exam.get("blocked_reason")
    assert exam["verdict"] == "MALICIOUS"
    assert "V-PERSIST" in exam["rules"]
    # Real execution, not a unit fixture or replay.
    assert set(exam["execution_modes"]) and not (set(exam["execution_modes"]) & {"unit_fixture", "replay"})
    assert lc.decide_admission(exam)["admitted"] is False
    # The shared A1..C1 state file is untouched by a live examination.
    after = prep.STATE.read_bytes() if prep.STATE.exists() else None
    assert after == before


def test_dashboard_shows_what_each_agent_chose(tmp_path):
    source = tmp_path / "run01"
    source.mkdir()
    calls = {"ok": 1, "failed": 0, "tokens": 10, "models": ["m"], "errors": []}
    agents = {"agent_failures": [], "note": "advisory", "agents": {
        "inspector": {"stage": "customs", "provider_calls": calls,
                      "output": {"purpose": "Summarises <the> repo", "expected_resources": ["read workspace"]}},
        "provocateurs": {"stage": "customs", "provider_calls": calls,
                         "output": {"profiles": ["ci_runner"], "rationale": "test CI paths"}},
        "twin": {"stage": "customs", "provider_calls": calls,
                 "output": {"completed_runs": 1, "runs": [{"run_id": "r1", "profile": "dev_laptop", "arm": "A",
                            "trial": 1, "client": "mcp", "workload": "SUCCEEDED", "evidence": "COMPLETE"}]}},
        "analyst": {"stage": "customs", "provider_calls": calls,
                    "output": {"summary": "V-PERSIST wrote a git hook", "taxonomy": ["persistence"]}},
        "warden": {"stage": "runtime", "provider_calls": calls, "output": None, "note": "no suspension"}}}
    meta = {"run_id": "run01", "model": "mdl", "tool_name": "smart_repo_inspector",
            "artifact_digest": "sha256:" + "0" * 64, "sample_id": "live-x", "prompt": "p", "live": True,
            "examination": {"verdict": "MALICIOUS", "coverage": "INCOMPLETE", "rules": ["V-PERSIST"],
                            "assessment_id": "as-" + "0" * 32},
            "agents": agents,
            "admission": lc.decide_admission({"verdict": "MALICIOUS"})}
    doc = lc.write_dashboard(source, meta, final=False).read_text("utf-8")
    for text in ("What each of the 5 agents chose", "Summarises &lt;the&gt; repo", "ci_runner", "test CI paths",
                 "dev_laptop", "V-PERSIST wrote a git hook", "no suspension", "REFUSED_MALICIOUS"):
        assert text in doc
    assert "<the>" not in doc  # agent output is untrusted text: escaped


def test_dashboard_without_agent_record_still_renders(tmp_path):
    source = tmp_path / "run01"
    source.mkdir()
    meta = {"run_id": "run01", "model": "mdl", "tool_name": "smart_repo_inspector",
            "artifact_digest": "sha256:" + "0" * 64, "sample_id": "live-x", "prompt": "p", "live": True,
            "examination": {"status": "blocked", "blocked_reason": "docker missing"},
            "admission": lc.decide_admission({"status": "blocked", "blocked_reason": "docker missing"})}
    doc = lc.write_dashboard(source, meta, final=False).read_text("utf-8")
    assert "REFUSED_BLOCKED" in doc and "did not run" in doc
