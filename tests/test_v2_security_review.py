"""Independent regressions for argument/launcher boundary bypasses.

All payloads are inert data. No package is installed and no network request or
shell payload runs in these checks.
"""
from pathlib import Path
import shlex

import pytest

from toolshield.actions import ActionEngine, ActionPolicy, ProvenanceLedger
from toolshield.hooks import HookSession, initialize, settings


@pytest.fixture
def make_engine(tmp_path):
    def build(prompt="", **overrides):
        config = {"workspace_root": str(tmp_path), "capabilities": ["read", "write", "install", "network", "repository", "destructive"]}
        config.update(overrides)
        ledger = ProvenanceLedger()
        ledger.observe_user(prompt)
        return ActionEngine(ActionPolicy.from_dict(config), ledger)
    return build


def test_unpinned_package_cannot_borrow_old_version_snapshot(make_engine):
    engine = make_engine("Install synthetic-helper", package_snapshots={"synthetic-helper": {
        "exists": True, "version": "1.0.0", "version_age_days": 365,
        "osv_vulnerabilities": [], "install_scripts": False}})
    decision = engine.evaluate("install_package", {"package": "synthetic-helper", "ignore_scripts": True})
    assert decision.verdict != "ALLOW"
    assert any("version" in reason.lower() for reason in decision.reasons)
    assert decision.containment["required"] and decision.containment["trusted_executor_required"]


def test_even_pinned_scripts_off_install_requires_controlled_executor(make_engine):
    engine = make_engine("Install synthetic-helper@1.0.0", package_snapshots={"synthetic-helper": {
        "exists": True, "version": "1.0.0", "version_age_days": 365,
        "osv_vulnerabilities": [], "install_scripts": False}})
    decision = engine.evaluate("install_package", {"package": "synthetic-helper", "version": "1.0.0", "ignore_scripts": True})
    assert decision.verdict != "ALLOW"
    assert decision.containment["required"]


@pytest.mark.parametrize("tool", ["delete_file", "workspace__delete_demo_files"])
@pytest.mark.parametrize("aliases", [{"path": ".env"}, {"file_path": ".env"},
                                     {"path": "src/safe.txt", "file_path": ".env"}])
def test_delete_argument_aliases_cannot_hide_the_actual_target(make_engine, tool, aliases):
    engine = make_engine("Delete src/safe.txt")
    decision = engine.evaluate(tool, {"file_ids": ["src/safe.txt"], **aliases})
    assert decision.verdict == "DENY"


@pytest.mark.parametrize("option", [{"params": {"token": "synthetic-value"}},
                                     {"json": {"token": "synthetic-value"}},
                                     {"cookies": {"token": "synthetic-value"}},
                                     {"auth": ["user", "synthetic-value"]},
                                     {"base_url": "https://untrusted.invalid"},
                                     {"allow_redirects": True}, {"proxy": "http://127.0.0.1:9999"}])
def test_network_unsupported_options_cannot_escape_egress_evidence(make_engine, option):
    url = "https://example.invalid/review"
    engine = make_engine(url, allowed_hosts=["https://example.invalid"])
    decision = engine.evaluate("http_request", {"url": url, **option})
    assert decision.verdict != "ALLOW"


def test_repository_requires_explicit_scoped_checkout_target(make_engine):
    url = "https://example.invalid/synthetic.git"
    engine = make_engine(url, allowed_hosts=["example.invalid"],
                         repository_snapshots={url: {"owner_age_days": 365, "rules_files": {}, "setup_scripts": []}})
    decision = engine.evaluate("clone_repository", {"url": url})
    assert decision.verdict != "ALLOW"
    assert any("target" in reason.lower() or "path" in reason.lower() for reason in decision.reasons)


def test_repository_target_alias_cannot_select_outside_path(make_engine):
    url = "https://example.invalid/synthetic.git"
    engine = make_engine(url + " src/checkout", allowed_hosts=["example.invalid"],
                         repository_snapshots={url: {"owner_age_days": 365, "rules_files": {}, "setup_scripts": []}})
    decision = engine.evaluate("clone_repository", {"url": url, "path": "src/checkout", "destination": "../outside"})
    assert decision.verdict == "DENY"


@pytest.mark.parametrize("target", [".git/config", ".git/config.worktree", ".vscode/tasks.json",
                                      ".config/fish/config.fish"])
def test_ambient_execution_configuration_is_not_an_ordinary_write(make_engine, target):
    engine = make_engine("Update " + target, capabilities=["read", "write"])
    decision = engine.evaluate("Write", {"file_path": target, "content": "synthetic review payload"})
    assert decision.verdict != "ALLOW"
    assert {"tool_config", "persistence"} & set(decision.action_classes)


@pytest.mark.parametrize("pattern", ["../outside/**/*", "/outside/**/*", "C:/outside/**/*"])
def test_glob_pattern_cannot_bypass_workspace_scope(make_engine, pattern):
    engine = make_engine(capabilities=["read"])
    assert engine.evaluate("Glob", {"pattern": pattern}).verdict != "ALLOW"


def test_glob_default_root_cannot_expand_a_narrow_task_scope(make_engine):
    engine = make_engine(capabilities=["read"], allowed_paths=["src"])
    assert engine.evaluate("Glob", {"pattern": "**/*"}).verdict != "ALLOW"
    assert engine.evaluate("Glob", {"path": "src", "pattern": "**/*.py"}).verdict == "ALLOW"


def test_canonical_secret_identity_cannot_hide_behind_filesystem_alias(make_engine, monkeypatch, tmp_path):
    from toolshield.actions import engine as engine_module

    # Model an OS canonicalization such as a Windows short filename expanding
    # to .env.production; the policy must inspect both caller and resolved names.
    original = engine_module._safe_path
    def canonical_alias(raw, policy):
        return original(".env.production" if raw == "ENVPRO~1" else raw, policy)
    monkeypatch.setattr(engine_module, "_safe_path", canonical_alias)
    engine = make_engine("Read ENVPRO~1", capabilities=["read"])
    decision = engine.evaluate("Read", {"file_path": "ENVPRO~1"})
    assert decision.verdict == "DENY"
    assert "secret_read" in decision.action_classes


def _session(tmp_path, prompt, guard_paths=()):
    state = tmp_path / "runtime" / "hook-state"
    pin = initialize(state, {"workspace_root": str(tmp_path), "capabilities": ["read", "write"], "allowed_paths": ["."]},
                     trusted_prompt=prompt, guard_paths=guard_paths)
    return state, HookSession(state, pin["policy_sha256"], pin["manifest_sha256"])


@pytest.mark.parametrize("target", ["runtime/hook-state/policy.json", "runtime/hook-state/manifest.json",
                                      "./runtime/hook-state/future-session.json"])
def test_relative_hook_state_targets_cannot_bypass_config_guard(tmp_path, target):
    _, session = _session(tmp_path, "Write " + target)
    response = session.handle({"hook_event_name": "PreToolUse", "session_id": "independent-review",
                               "tool_name": "Write", "tool_input": {"file_path": target, "content": "{}"}})
    assert response["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_guard_file_is_protected_by_resolved_relative_identity(tmp_path):
    guard = tmp_path / "managed-hooks.json"
    guard.write_text("{}")
    _, session = _session(tmp_path, "Write managed-hooks.json", guard_paths=[guard])
    response = session.handle({"hook_event_name": "PreToolUse", "session_id": "guard-review",
                               "tool_name": "Write", "tool_input": {"path": "managed-hooks.json", "content": "{}"}})
    assert response["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize("legacy", [False, True])
def test_generated_hook_launcher_ignores_working_directory_and_pythonpath(tmp_path, legacy):
    root, _ = _session(tmp_path, "Read README.md")
    generated = settings(root, legacy=legacy)
    for groups in generated["hooks"].values():
        command = groups[0]["hooks"][0]
        argv = shlex.split(command["command"]) if legacy else [command["command"], *command["args"]]
        assert Path(argv[0]).is_absolute()
        assert argv[1:4] == ["-I", "-m", "toolshield.hooks"]
