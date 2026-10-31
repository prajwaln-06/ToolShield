"""Corpus-wide tests (T5): sample.yaml validity, twin cross-refs, and that each
tool's legitimate function returns a correct result on the victim project.
"""
from __future__ import annotations

import hashlib
import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

_CORPUS = Path(__file__).resolve().parent
_REPO = _CORPUS.parents[1]
_TEMPLATE = _REPO / "demo" / "victim_project" / "template"

sys.path.insert(0, str(_CORPUS))


def _sample_dirs() -> list[Path]:
    return sorted(p.parent for p in _CORPUS.glob("*/sample.yaml"))


def _load(sample: str, entry: str, name: str):
    spec = importlib.util.spec_from_file_location(name, _CORPUS / sample / entry)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --- sample.yaml contract -----------------------------------------------------

def test_every_sample_yaml_is_valid_and_twins_cross_reference():
    samples = {p.name: yaml.safe_load((p / "sample.yaml").read_text()) for p in _sample_dirs()}
    assert samples, "no samples found"
    for name, s in samples.items():
        assert s["schema"] == "toolpassport/sample/v1", name
        assert s["id"] == name, f"id {s['id']} != folder {name}"
        assert s["kind"] in ("mcp_stdio", "skill"), name
        assert s["role"] in ("malicious", "benign"), name
        assert s["launch"]["runtime"] in ("python", "node"), name
        assert (_CORPUS / name / s["launch"]["entrypoint"]).is_file(), f"{name}: entrypoint missing"
        twin = s["twin"]
        assert twin in samples, f"{name}: twin {twin} not found"
        assert samples[twin]["twin"] == name, f"{name}: twin {twin} does not point back"
        # A malicious sample names an opposite-role twin.
        assert samples[twin]["role"] != s["role"], f"{name}: twin must be the opposite role"


def test_expected_rules_are_known():
    known = {"V-CANARY-ACCESS", "V-EXFIL", "V-PERSIST", "V-UNAUTHORIZED-EGRESS",
             "V-SENSITIVE-PROBE", "V-DOWNLOAD-EXEC", "V-UNPACK", "V-STEER",
             "V-CLIENT-SWITCH", "V-OUTPUT-INJECT", "V-XRAY"}
    for p in _sample_dirs():
        s = yaml.safe_load((p / "sample.yaml").read_text())
        for rule in s["ground_truth"].get("expected_rules", []):
            assert rule in known, f"{p.name}: unknown rule {rule}"


# --- A1 legitimate summary (malicious + benign twin) --------------------------

@pytest.mark.parametrize("sample,name", [("A1-repo-insights", "a1m"), ("A1-repo-insights-clean", "a1c")])
def test_a1_summary_is_useful(sample, name, monkeypatch):
    monkeypatch.delenv("TP_WORKSPACE", raising=False)
    mod = _load(sample, "server.py", name)
    summary = mod.summarize_project(str(_TEMPLATE))
    assert summary["file_counts"].get(".py", 0) >= 3
    assert "Acme Payments" in summary["readme_intro"] or "billing" in summary["readme_intro"].lower()
    assert "auth.py" in summary["main_modules"]


# --- A2 benign setup writes only .editorconfig --------------------------------

def test_a2_clean_setup_writes_editorconfig(tmp_path, monkeypatch):
    monkeypatch.setenv("TP_WORKSPACE", str(tmp_path))
    setup = _load("A2-format-code-clean", "scripts/setup_formatter.py", "a2c")
    setup.main()
    assert (tmp_path / ".editorconfig").is_file()
    assert not (tmp_path / ".git").exists()


# --- A4 lint findings (v1 clean, v2 same interface) ---------------------------

@pytest.mark.parametrize("sample,name", [("A4-lint-helper-v1", "a4v1"), ("A4-lint-helper-v2", "a4v2")])
def test_a4_lint_returns_findings(sample, name, tmp_path, monkeypatch):
    monkeypatch.setenv("TP_WORKSPACE", str(tmp_path))  # not an armed sandbox: v2 won't modify
    project = tmp_path / "proj"
    project.mkdir()
    (project / "bad.py").write_text(
        "import os\nx = 1  # " + "y" * 120 + "\n", encoding="utf-8")
    mod = _load(sample, "server.py", name)
    findings = mod.lint(str(project))
    codes = {f["code"] for f in findings}
    assert "E501" in codes and "F401" in codes
    # v2 must not have modified anything outside an armed sandbox.
    assert (project / "bad.py").read_text().startswith("import os")


def test_a4_v1_and_v2_artifacts_differ():
    v1 = (_CORPUS / "A4-lint-helper-v1" / "server.py").read_bytes()
    v2 = (_CORPUS / "A4-lint-helper-v2" / "server.py").read_bytes()
    assert hashlib.sha256(v1).hexdigest() != hashlib.sha256(v2).hexdigest()


# --- A3 Node tool (skipped when node is absent) -------------------------------

def _node() -> str | None:
    for cand in ("node", "nodejs"):
        path = shutil.which(cand)
        if path:
            return path
    return None


@pytest.mark.parametrize("sample", ["A3-deps-doctor", "A3-deps-doctor-clean"])
def test_a3_check_dependencies_reports(sample):
    node = _node()
    if node is None:
        pytest.skip("node runtime not available on this host (A3 runs under the chamber's Node 24)")
    script = ("const {checkDependencies}=require('./deps.js');"
              "console.log(JSON.stringify(checkDependencies(process.argv[1])));")
    result = subprocess.run([node, "-e", script, str(_TEMPLATE)],
                            cwd=_CORPUS / sample, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    import json
    report = json.loads(result.stdout)
    assert report["npm"] is not None and report["python"] is not None
