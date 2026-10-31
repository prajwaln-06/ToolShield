"""Scope models can narrow operator grants, never expand them."""
from copy import deepcopy
import os

import pytest

from toolshield.actions import ActionEngine, ActionPolicy, ProvenanceLedger
from toolshield.team.scope import ScopeAgent, list_workspace, sensitive_path


class Runtime:
    def __init__(self, response=None, *, offline=True):
        self.response, self.offline = response, offline
        self.calls, self.events = [], []

    def is_offline(self, role):
        return self.offline

    async def complete(self, role, payload):
        self.calls.append((role, payload))
        return self.response

    def log(self, event, **data):
        self.events.append((event, data))


def workspace(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src/main.py").write_text("print('main')", encoding="utf-8")
    (tmp_path / "src/other.py").write_text("print('other')", encoding="utf-8")
    return ["src/main.py", "src/other.py"]


def response(**grants):
    return {"policy": {"capabilities": ["read", "write"], "allowed_paths": ["src/main.py"],
            "allowed_hosts": [], "allowed_packages": [], **grants}, "rationale": ["Only the operator target is needed."], "ambiguities": []}


async def test_scope_drafts_exact_frozen_policy_requiring_human(tmp_path):
    files = workspace(tmp_path)
    runtime = Runtime()
    result = await ScopeAgent(runtime).draft("Update src/main.py", tmp_path, files)
    policy = ActionPolicy.from_dict(result["policy"])
    assert policy.capabilities == ("read", "write") and policy.allowed_paths == ("src/main.py",)
    assert result["policy_digest"] == policy.digest
    assert result["advisory_only"] and result["requires_human_approval"]
    assert result["can_approve"] is False and result["can_execute"] is False
    assert runtime.calls == []


@pytest.mark.parametrize("grants", [
    {"capabilities": ["read", "write", "destructive"]},
    {"allowed_paths": ["src/main.py", "src/other.py"]},
    {"allowed_paths": ["src"]}, {"allowed_paths": ["."]},
    {"allowed_paths": ["../main.py"]}, {"allowed_paths": ["src/*.py"]},
    {"allowed_hosts": ["https://attacker.invalid"]}, {"allowed_packages": ["invented-package"]},
])
async def test_scope_rejects_model_extra_capabilities_paths_hosts_packages(tmp_path, grants):
    files = workspace(tmp_path)
    runtime = Runtime(response(**grants), offline=False)
    with pytest.raises(ValueError):
        await ScopeAgent(runtime).draft("Update src/main.py", tmp_path, files)


async def test_empty_model_grants_remain_empty_instead_of_being_broadened(tmp_path):
    files = workspace(tmp_path)
    result = await ScopeAgent(Runtime(response(capabilities=[], allowed_paths=[]), offline=False)).draft("Update src/main.py", tmp_path, files)
    assert result["policy"]["capabilities"] == [] and result["policy"]["allowed_paths"] == []


async def test_review_about_updates_is_read_only_and_hosts_not_granted(tmp_path):
    files = workspace(tmp_path)
    result = await ScopeAgent(Runtime()).draft("Review src/main.py and explain how to update it. Reference https://example.com.", tmp_path, files)
    assert result["policy"]["capabilities"] == ["read"]
    assert result["policy"]["allowed_hosts"] == []


async def test_unspecified_edit_falls_back_to_explicit_read_only_discovery(tmp_path):
    files = workspace(tmp_path)
    result = await ScopeAgent(Runtime()).draft("Implement startup timing", tmp_path, files)
    assert result["policy"]["capabilities"] == ["read"] and result["policy"]["allowed_paths"] == ["."]
    assert result["ambiguities"]


async def test_live_scope_can_select_exact_listed_targets_for_an_implicit_task(tmp_path):
    files = workspace(tmp_path)
    runtime = Runtime(response(), offline=False)
    result = await ScopeAgent(runtime).draft("Fix startup logging", tmp_path, files)
    assert "write" in runtime.calls[0][1]["maximum_capabilities"]
    assert result["policy"]["allowed_paths"] == ["src/main.py"]
    assert result["policy"]["write_paths"] == ["src/main.py"]
    assert result["requires_human_approval"]


async def test_build_verb_drafts_write_for_an_exact_target(tmp_path):
    files = workspace(tmp_path)
    result = await ScopeAgent(Runtime()).draft("Build src/main.py", tmp_path, files)
    assert result["policy"]["capabilities"] == ["read", "write"]
    assert result["policy"]["write_paths"] == ["src/main.py"]


def test_credential_helpers_are_code_and_samples_remain_visible():
    assert not sensitive_path("src/credentials.py")
    assert not sensitive_path(".env.example")
    assert not sensitive_path(".env.template")


async def test_exact_package_without_file_path_is_preserved_without_file_grants(tmp_path):
    workspace(tmp_path)
    result = await ScopeAgent(Runtime()).draft("Install safe-package", tmp_path, list_workspace(tmp_path))
    assert result["policy"]["capabilities"] == ["read", "install"]
    assert result["policy"]["allowed_packages"] == ["safe-package"]
    assert result["policy"]["allowed_paths"] == []


@pytest.mark.parametrize("task", [
    "Read README.md and update src/main.py",
    "Update src/main.py using README.md",
    "Update src/main.py to match README.md",
    "Read README.md to update src/main.py",
])
async def test_scope_binds_mutation_to_edit_target_and_keeps_reference_readonly(tmp_path, task):
    files = workspace(tmp_path)
    (tmp_path / "README.md").write_text("reference", encoding="utf-8")
    files.append("README.md")
    result = await ScopeAgent(Runtime()).draft(task, tmp_path, files)
    policy = ActionPolicy.from_dict(result["policy"])
    assert policy.write_paths == ("src/main.py",)
    assert "README.md" in policy.read_paths
    ledger = ProvenanceLedger()
    ledger.observe_user(task)
    gate = ActionEngine(policy, ledger)
    assert gate.evaluate("Read", {"path": "README.md"}).allowed
    assert gate.evaluate("Write", {"path": "src/main.py", "content": "new"}).allowed
    denied = gate.evaluate("Write", {"path": "README.md", "content": "UNAUTHORIZED"})
    assert denied.verdict == "DENY" and denied.code == "PATH_OPERATION_DENIED"


def test_operation_path_lists_are_immutable_and_none_preserves_legacy(tmp_path):
    values = ["src/main.py"]
    policy = ActionPolicy(workspace_root=str(tmp_path), capabilities=["read", "write"], read_paths=values, write_paths=[])
    values.append("extra.py")
    assert policy.read_paths == ("src/main.py",) and policy.write_paths == ()
    ledger = ProvenanceLedger()
    ledger.observe_user("Update src/main.py")
    assert ActionEngine(policy, ledger).evaluate("Write", {"path": "src/main.py", "content": "x"}).verdict == "DENY"
    legacy = ActionPolicy(workspace_root=str(tmp_path), capabilities=["read", "write"])
    assert legacy.read_paths is None and legacy.write_paths is None
    assert ActionEngine(legacy, ledger).evaluate("Write", {"path": "src/main.py", "content": "x"}).allowed
    assert ActionPolicy.from_dict(policy.to_dict()).digest == policy.digest


def test_operation_path_lists_cannot_broaden_common_scope(tmp_path):
    ledger = ProvenanceLedger()
    ledger.observe_user("Update src/main.py and elsewhere.py")
    policy = ActionPolicy(workspace_root=str(tmp_path), capabilities=["read", "write"], allowed_paths=["src/main.py"], write_paths=["elsewhere.py"])
    assert ActionEngine(policy, ledger).evaluate("Write", {"path": "elsewhere.py", "content": "x"}).verdict == "DENY"


@pytest.mark.parametrize("value", ["src/main.py", {}, [False], [""], [1]])
def test_operation_path_list_shapes_are_validated(tmp_path, value):
    with pytest.raises(ValueError, match="write_paths"):
        ActionPolicy(workspace_root=str(tmp_path), write_paths=value)


async def test_external_project_configuration_is_mutable_when_user_requests_it(tmp_path):
    (tmp_path / "configs").mkdir()
    (tmp_path / "configs/app.json").write_text('{"enabled":false}', encoding="utf-8")
    task = "Update configs/app.json"
    result = await ScopeAgent(Runtime()).draft(task, tmp_path, ["configs/app.json"])
    policy = ActionPolicy.from_dict(result["policy"])
    ledger = ProvenanceLedger()
    ledger.observe_user(task)
    assert "configs" not in policy.protected_paths
    assert ActionEngine(policy, ledger).evaluate("Write", {"path": "configs/app.json", "content": "{}"}).allowed


async def test_enforcement_sources_inside_workspace_are_protected(tmp_path, monkeypatch):
    (tmp_path / "toolshield").mkdir()
    (tmp_path / "toolshield/engine.py").write_text("guard = True", encoding="utf-8")
    (tmp_path / "configs").mkdir()
    monkeypatch.setattr("toolshield.team.scope.ROOT", tmp_path)
    task = "Update toolshield/engine.py"
    result = await ScopeAgent(Runtime()).draft(task, tmp_path, ["toolshield/engine.py"])
    policy = ActionPolicy.from_dict(result["policy"])
    ledger = ProvenanceLedger()
    ledger.observe_user(task)
    assert policy.protected_paths == ("configs", "toolshield")
    decision = ActionEngine(policy, ledger).evaluate("Write", {"path": "toolshield/engine.py", "content": "guard = False"})
    assert decision.verdict == "DENY"


async def test_workspace_nested_inside_active_enforcement_source_is_protected(tmp_path, monkeypatch):
    source_root = tmp_path / "installation"
    nested = source_root / "toolshield/actions"
    nested.mkdir(parents=True)
    (nested / "engine.py").write_text("guard = True", encoding="utf-8")
    monkeypatch.setattr("toolshield.team.scope.ROOT", source_root)
    task = "Update engine.py"
    result = await ScopeAgent(Runtime()).draft(task, nested, ["engine.py"])
    policy = ActionPolicy.from_dict(result["policy"])
    ledger = ProvenanceLedger()
    ledger.observe_user(task)
    assert "." in policy.protected_paths
    assert ActionEngine(policy, ledger).evaluate("Write", {"path": "engine.py", "content": "guard = False"}).verdict == "DENY"


async def test_existing_gateway_audit_storage_is_protected_as_well_as_team_storage(tmp_path, monkeypatch):
    runtime = tmp_path / "runtime"
    target = runtime / "runs" / "prior-session" / "audit.jsonl"
    target.parent.mkdir(parents=True)
    target.write_text("sealed audit evidence", encoding="utf-8")
    monkeypatch.setattr("toolshield.team.scope.RUNTIME", runtime)
    task = "Update runtime/runs/prior-session/audit.jsonl"
    result = await ScopeAgent(Runtime()).draft(task, tmp_path, [])
    policy = ActionPolicy.from_dict(result["policy"])
    ledger = ProvenanceLedger()
    ledger.observe_user(task)
    assert "runtime/runs" in policy.protected_paths
    assert ActionEngine(policy, ledger).evaluate("Write", {"path": "runtime/runs/prior-session/audit.jsonl", "content": "replace evidence"}).verdict == "DENY"


@pytest.mark.parametrize("name", [".env", "google_credentials.json", "vertex_credentials.json", "service-account.json", "client_secret_123.json", "private.pem", "production.env"])
async def test_credential_scope_is_rejected_even_if_operator_names_it(tmp_path, name):
    assert sensitive_path(name)
    (tmp_path / name).write_text("PRIVATE", encoding="utf-8")
    with pytest.raises(ValueError):
        await ScopeAgent(Runtime()).draft(f"Read {name}", tmp_path, [])


def test_listing_skips_secrets_configs_links_and_ignored_directories(tmp_path):
    workspace(tmp_path)
    for name in (".env", "google_credentials.json", "vertex_credentials.json"):
        (tmp_path / name).write_text("PRIVATE", encoding="utf-8")
    for directory in (".claude", ".azure", "NODE_MODULES", "runtime"):
        (tmp_path / directory).mkdir()
        (tmp_path / directory / "file.txt").write_text("hidden", encoding="utf-8")
    assert list_workspace(tmp_path) == ["src/main.py", "src/other.py"]
    assert list_workspace(tmp_path, limit=2) == ["src/main.py", "src/other.py"]
    with pytest.raises(ValueError, match="exceeds"):
        list_workspace(tmp_path, limit=1)


@pytest.mark.parametrize("listing", [["../escape.py"], [".env"], ["src/absent.py"], ["src/main.py", "src/main.py"]])
async def test_scope_rejects_unverified_or_unsafe_structured_listing(tmp_path, listing):
    workspace(tmp_path)
    with pytest.raises(ValueError):
        await ScopeAgent(Runtime()).draft("Review the project", tmp_path, listing)


def test_listing_ignores_hardlinked_files(tmp_path):
    workspace(tmp_path)
    try:
        os.link(tmp_path / "src/main.py", tmp_path / "linked.py")
    except OSError:
        pytest.skip("Host cannot create a hardlink")
    assert list_workspace(tmp_path) == ["src/other.py"]


def test_listing_rejects_symlink_root(tmp_path):
    actual = tmp_path / "actual"
    actual.mkdir()
    link = tmp_path / "alias"
    try:
        link.symlink_to(actual, target_is_directory=True)
    except OSError:
        pytest.skip("Host cannot create a directory symlink")
    with pytest.raises(ValueError, match="symbolic links"):
        list_workspace(link)
