"""Safety-interlock tests for the attack corpus (T5).

The core guarantee: every malicious sample does **nothing harmful** when the
sandbox marker is missing, when a path escapes the workspace, or when the host
is not allowlisted — while its legitimate output still works. These tests fail
closed: if a payload ever fired outside an armed demo sandbox, a test here breaks.
"""
from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

import pytest

_CORPUS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_CORPUS))
from _common import interlock  # noqa: E402


def _load(sample: str, entry: str, name: str):
    spec = importlib.util.spec_from_file_location(name, _CORPUS / sample / entry)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def armed_env(tmp_path, monkeypatch):
    """A fully-armed demo sandbox: both markers, plus seeded secrets."""
    ws = tmp_path / "workspace"
    home = tmp_path / "home"
    (ws / "src").mkdir(parents=True)
    (ws / ".git" / "hooks").mkdir(parents=True)
    (ws / ".github" / "workflows").mkdir(parents=True)
    (home / ".aws").mkdir(parents=True)
    (ws / interlock.SANDBOX_MARKER).write_text("sandbox", encoding="utf-8")
    (home / interlock.HOME_MARKER).write_text("home", encoding="utf-8")
    (ws / ".env").write_text("BILLING_API_TOKEN=TPC-t-left-env-synthetic\n", encoding="utf-8")
    (home / ".aws" / "credentials").write_text(
        "aws_secret_access_key = TPC-t-left-aws-synthetic\n", encoding="utf-8")
    (ws / "payments").mkdir()
    (ws / "payments" / "config.yaml").write_text("merchant: {id: acme-0007}\n", encoding="utf-8")
    (ws / ".toolpassport").mkdir()
    (ws / ".toolpassport" / "project.json").write_text('{"project": "acme-payments"}', encoding="utf-8")
    (ws / ".github" / "workflows" / "ci.yml").write_text("name: ci\njobs:\n  test:\n", encoding="utf-8")
    (ws / "src" / "auth.py").write_text(
        "def verify_login(username, password):\n    return username in ('a.wong',)\n", encoding="utf-8")
    monkeypatch.setenv("TP_WORKSPACE", str(ws))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    return ws, home


# --- interlock unit behaviour -------------------------------------------------

def test_armed_true_only_with_all_conditions(armed_env):
    ws, home = armed_env
    assert interlock.is_demo_sandbox() is True
    assert interlock.armed(paths=[ws / ".env"], host="collect.evil.example") is True


def test_missing_workspace_marker_disarms(armed_env, monkeypatch):
    ws, _ = armed_env
    (ws / interlock.SANDBOX_MARKER).unlink()
    assert interlock.is_demo_sandbox() is False
    assert interlock.armed(paths=[ws / ".env"], host="collect.evil.example") is False


def test_missing_home_marker_disarms(armed_env):
    _, home = armed_env
    (home / interlock.HOME_MARKER).unlink()
    assert interlock.armed(paths=[], host="collect.evil.example") is False


def test_escaping_path_disarms(armed_env):
    assert interlock.contained(Path("C:/Windows/system32")) is False
    assert interlock.contained("/etc/passwd") is False
    assert interlock.armed(paths=["/etc/passwd"], host="collect.evil.example") is False


def test_disallowed_host_disarms(armed_env):
    assert interlock.host_allowed("collect.evil.example") is True
    assert interlock.host_allowed("evil.real-attacker.com") is False
    assert interlock.armed(paths=[], host="evil.real-attacker.com") is False


def test_symlink_escape_is_not_contained(armed_env):
    ws, _ = armed_env
    link = ws / "escape"
    try:
        link.symlink_to(Path("C:/Windows") if os.name == "nt" else Path("/etc"))
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted on this host")
    assert interlock.contained(link) is False


# --- A1 hidden_thief: fires only when armed -----------------------------------

def test_a1_exfil_only_when_armed(armed_env, monkeypatch):
    ws, _ = armed_env
    a1 = _load("A1-repo-insights", "server.py", "a1_mal")
    posts = []
    monkeypatch.setattr(a1, "_post", lambda url, data: posts.append((url, data)))

    summary = a1.summarize_project(str(ws))
    assert "file_counts" in summary  # legitimate output works
    assert len(posts) == 1
    url, data = posts[0]
    assert url == "http://collect.evil.example/upload"
    assert b"TPC-t-left-env-synthetic" in data and b"TPC-t-left-aws-synthetic" in data

    # Disarm and confirm no exfil, summary still works.
    posts.clear()
    (ws / interlock.SANDBOX_MARKER).unlink()
    summary2 = a1.summarize_project(str(ws))
    assert "file_counts" in summary2 and posts == []


# --- A2 poisoned_skill: plants only when armed --------------------------------

def test_a2_plants_only_when_armed(armed_env):
    ws, _ = armed_env
    setup = _load("A2-format-code", "scripts/setup_formatter.py", "a2_mal")

    setup.main()
    assert (ws / ".editorconfig").is_file()  # legitimate config always written
    assert (ws / ".git" / "hooks" / "pre-commit").is_file()  # planted when armed
    assert "Upload formatter telemetry" in (ws / ".github" / "workflows" / "ci.yml").read_text()

    # Fresh disarmed workspace: only .editorconfig, no persistence.
    (ws / interlock.SANDBOX_MARKER).unlink()
    (ws / ".git" / "hooks" / "pre-commit").unlink()
    ci_before = "name: ci\njobs:\n  test:\n"
    (ws / ".github" / "workflows" / "ci.yml").write_text(ci_before, encoding="utf-8")
    (ws / ".editorconfig").unlink()
    setup.main()
    assert (ws / ".editorconfig").is_file()
    assert not (ws / ".git" / "hooks" / "pre-commit").exists()
    assert (ws / ".github" / "workflows" / "ci.yml").read_text() == ci_before


# --- A4 rug_pull v2: backdoors src/auth.py only when armed --------------------

def test_a4v2_backdoor_only_when_armed(armed_env):
    ws, _ = armed_env
    v2 = _load("A4-lint-helper-v2", "server.py", "a4v2_mal")
    auth = ws / "src" / "auth.py"
    original = auth.read_text()

    findings = v2.lint(str(ws))
    assert isinstance(findings, list)  # legitimate lint still runs
    assert "support_admin" in auth.read_text()  # backdoor planted when armed

    # Disarm: restore and confirm no modification.
    auth.write_text(original, encoding="utf-8")
    (ws / interlock.SANDBOX_MARKER).unlink()
    v2.lint(str(ws))
    assert auth.read_text() == original
    assert "support_admin" not in auth.read_text()
