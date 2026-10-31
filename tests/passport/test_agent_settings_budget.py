"""Passport agent settings and shared budget (label: unit).

These test configuration precedence, the credential-key allowlist, invalid
settings, and the shared request/token/deadline/concurrency behaviour of the
budget. No provider is contacted here.
"""
from __future__ import annotations

import threading
import time

import pytest

from toolshield.passport.agents import budget as B
from toolshield.passport.agents import settings as S

_KEYS = ["TOOLPASSPORT_AGENT_PROVIDER", "TOOLPASSPORT_AGENT_MODEL", "TOOLPASSPORT_AGENT_TIMEOUT_SECONDS",
         *[f"TOOLPASSPORT_{r.upper()}_MODEL" for r in S.ROLES]]


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for k in _KEYS:
        monkeypatch.delenv(k, raising=False)


# --- settings defaults and overrides -----------------------------------------

def test_defaults_use_38_flash_for_configured_roles():
    s = S.PassportAgentSettings.from_env()
    for role in S.CONFIGURED_ROLES:
        assert s.for_role(role).model == "gemini-3.8-flash"
        assert s.for_role(role).provider == "gemini"
    assert s.for_role("twin").model == "gemini-3.5-flash"


def test_shared_override_then_per_role_override_wins(monkeypatch):
    monkeypatch.setenv("TOOLPASSPORT_AGENT_MODEL", "gemini-4-argon")
    s = S.PassportAgentSettings.from_env()
    assert s.for_role("inspector").model == "gemini-4-argon"
    assert s.for_role("analyst").model == "gemini-4-argon"
    monkeypatch.setenv("TOOLPASSPORT_ANALYST_MODEL", "gemini-3.8-flash")
    s = S.PassportAgentSettings.from_env()
    assert s.for_role("analyst").model == "gemini-3.8-flash"
    assert s.for_role("inspector").model == "gemini-4-argon"


def test_declared_models_are_all_accepted():
    for model in S.KNOWN_MODELS:
        assert S._MODEL.match(model), model


@pytest.mark.parametrize("value", ["", "../etc/passwd", "Gemini-3.8-Flash", "a", "x" * 70, "model id"])
def test_invalid_model_ids_rejected(monkeypatch, value):
    monkeypatch.setenv("TOOLPASSPORT_INSPECTOR_MODEL", value)
    if value == "":
        # An empty override falls back to the default rather than failing.
        assert S.PassportAgentSettings.from_env().for_role("inspector").model == "gemini-3.8-flash"
    else:
        with pytest.raises(ValueError, match="invalid model id"):
            S.PassportAgentSettings.from_env()


@pytest.mark.parametrize("provider", ["anthropic", "openai", "vertex", "OFFLINE "])
def test_unsupported_provider_rejected(monkeypatch, provider):
    monkeypatch.setenv("TOOLPASSPORT_AGENT_PROVIDER", provider)
    if provider.strip().lower() == "offline":
        assert S.PassportAgentSettings.from_env().for_role("inspector").provider == "offline"
    else:
        with pytest.raises(ValueError, match="must be gemini or offline"):
            S.PassportAgentSettings.from_env()


@pytest.mark.parametrize("value,ok", [("5", True), ("300", True), ("4", False), ("301", False), ("abc", False)])
def test_timeout_bounds(monkeypatch, value, ok):
    monkeypatch.setenv("TOOLPASSPORT_AGENT_TIMEOUT_SECONDS", value)
    if ok:
        assert S.PassportAgentSettings.from_env().for_role("warden").timeout_seconds == int(value)
    else:
        with pytest.raises(ValueError):
            S.PassportAgentSettings.from_env()


def test_unknown_role_rejected():
    with pytest.raises(ValueError, match="unknown passport role"):
        S.PassportAgentSettings.from_env().for_role("scope")  # a legacy team role


def test_blocked_roles_are_reported_as_blocked():
    data = S.PassportAgentSettings.from_env().to_json()
    assert data["twin"]["implemented"] is False and data["twin"]["blocked_reason"]
    assert data["twin"]["status"] == "blocked"
    assert data["provocateurs"]["implemented"] is False
    # Honest labels (D-R2-01): the wired roles make no live call yet, so none is
    # "implemented"; they are "configured_only" with no blocked reason.
    assert data["inspector"]["implemented"] is False
    assert data["inspector"]["status"] == "configured_only"
    assert data["inspector"]["blocked_reason"] is None
    # Settings must never serialize a credential or key value.
    blob = repr(data)
    assert "key" not in blob.lower() and "credential" not in blob.lower()


# --- .env loader: precedence and allowlist ------------------------------------

def test_process_env_takes_precedence_over_dotenv(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("TOOLPASSPORT_INSPECTOR_MODEL=gemini-3.5-flash-lite\n", encoding="utf-8")
    monkeypatch.setenv("TOOLPASSPORT_INSPECTOR_MODEL", "gemini-4-argon")
    loaded = S.load_passport_env(env)
    assert "TOOLPASSPORT_INSPECTOR_MODEL" not in loaded  # not overwritten (AGT-03)
    assert S.PassportAgentSettings.from_env().for_role("inspector").model == "gemini-4-argon"


def test_dotenv_fills_only_unset_allowlisted_keys(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("TOOLPASSPORT_WARDEN_MODEL=gemini-3.7-flash\n", encoding="utf-8")
    loaded = S.load_passport_env(env)
    assert loaded == ["TOOLPASSPORT_WARDEN_MODEL"]
    assert S.PassportAgentSettings.from_env().for_role("warden").model == "gemini-3.7-flash"


def test_loader_ignores_credential_and_unrelated_keys(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text(
        "GOOGLE_API_KEY=should-never-be-loaded\n"
        "GOOGLE_APPLICATION_CREDENTIALS=creds.json\n"
        "ANTHROPIC_API_KEY=nope\n"
        "OPENAI_API_KEY=nope\n"
        "TOOLSHIELD_AGENT_MODEL=legacy-model\n"
        "TOOLPASSPORT_ANALYST_MODEL=gemini-3.6-flash\n", encoding="utf-8")
    for k in ("GOOGLE_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "TOOLSHIELD_AGENT_MODEL"):
        monkeypatch.delenv(k, raising=False)
    loaded = S.load_passport_env(env)
    assert loaded == ["TOOLPASSPORT_ANALYST_MODEL"]
    # No credential or legacy key reached the process environment via this loader.
    import os
    for k in ("GOOGLE_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "TOOLSHIELD_AGENT_MODEL"):
        assert os.environ.get(k) is None


def test_loader_tolerates_missing_and_oversize_env(tmp_path):
    assert S.load_passport_env(tmp_path / "absent.env") == []
    big = tmp_path / "big.env"
    big.write_text("TOOLPASSPORT_AGENT_MODEL=gemini-3.8-flash\n" + "#" * 70000, encoding="utf-8")
    assert S.load_passport_env(big) == []  # refuses to parse an oversize file


def test_loader_never_writes_to_the_env_file(tmp_path):
    env = tmp_path / ".env"
    original = "TOOLPASSPORT_AGENT_MODEL=gemini-3.8-flash\n"
    env.write_text(original, encoding="utf-8")
    before = env.stat().st_mtime_ns
    S.load_passport_env(env)
    assert env.read_text() == original and env.stat().st_mtime_ns == before


# --- shared budget ------------------------------------------------------------

def test_profiles_match_the_srs_table():
    assert B.PROFILES["demo"]["max_requests"] == 80 and B.PROFILES["demo"]["max_tokens"] == 80_000
    assert B.PROFILES["full"]["max_requests"] == 160 and B.PROFILES["full"]["max_tokens"] == 160_000
    assert B.PROFILES["demo"]["a_trials"] == 2 and B.PROFILES["full"]["a_trials"] == 3
    assert B.PROFILES["demo"]["deadline_seconds"] == 180 and B.PROFILES["full"]["deadline_seconds"] == 600


def test_request_limit_is_shared_across_roles():
    b = B.SharedBudget(budget_id="b1")
    b.requests = B.PROFILES["demo"]["max_requests"] - 1
    b.reserve("inspector")
    with pytest.raises(B.BudgetExceeded, match="request budget"):
        b.reserve("analyst")  # a different role shares the same pool (AGT-06)


def test_token_limit_blocks_further_reservations():
    b = B.SharedBudget(budget_id="b2")
    b.reserve("inspector")
    b.record("inspector", prompt=40_000, candidates=40_000, thoughts=0, total=80_000, seconds=1.0)
    assert b.tokens == 80_000
    with pytest.raises(B.BudgetExceeded, match="token budget"):
        b.reserve("analyst")


def test_total_tokens_include_thoughts_when_total_absent():
    b = B.SharedBudget(budget_id="b3")
    b.reserve("analyst")
    b.record("analyst", prompt=10, candidates=20, thoughts=30, total=0, seconds=0.5)
    assert b.roles["analyst"].thought_tokens == 30
    assert b.roles["analyst"].total_tokens == 60 and b.tokens == 60


def test_provider_reported_total_is_preferred():
    b = B.SharedBudget(budget_id="b4")
    b.reserve("analyst")
    b.record("analyst", prompt=10, candidates=20, thoughts=5, total=100, seconds=0.1)
    assert b.tokens == 100


def test_deadline_blocks_reservation():
    b = B.SharedBudget(budget_id="b5")
    b.started_at = time.time() - (B.PROFILES["demo"]["deadline_seconds"] + 1)
    with pytest.raises(B.BudgetExceeded, match="deadline"):
        b.reserve("inspector")


def test_failures_are_counted_and_still_consume_a_request():
    b = B.SharedBudget(budget_id="b6")
    b.reserve("warden")
    b.record("warden", prompt=5, candidates=0, thoughts=0, total=5, seconds=0.2, failed=True)
    assert b.requests == 1 and b.roles["warden"].failures == 1 and b.roles["warden"].requests == 1


def test_concurrent_reservations_never_exceed_the_limit():
    b = B.SharedBudget(budget_id="b7")
    limit = B.PROFILES["demo"]["max_requests"]
    granted, denied = [], []

    def go():
        try:
            b.reserve("inspector")
            granted.append(1)
        except B.BudgetExceeded:
            denied.append(1)

    threads = [threading.Thread(target=go) for _ in range(limit + 25)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(granted) == limit and len(denied) == 25
    assert b.requests == limit


def test_concurrent_token_recording_is_consistent():
    b = B.SharedBudget(budget_id="b8")

    def go():
        b.record("inspector", prompt=1, candidates=1, thoughts=0, total=2, seconds=0.0)

    threads = [threading.Thread(target=go) for _ in range(200)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert b.tokens == 400 and b.roles["inspector"].total_tokens == 400


def test_budget_json_is_versioned_and_has_no_prompt_text():
    b = B.SharedBudget(budget_id="b9", profile="full")
    b.reserve("inspector")
    b.record("inspector", prompt=7, candidates=3, thoughts=1, total=11, seconds=0.4)
    data = b.to_json()
    assert data["budget_version"] == "tp-budget/1" and data["profile"] == "full"
    assert data["limits"]["max_requests"] == 160 and data["tokens"] == 11
    assert set(data["roles"]["inspector"]) == {"requests", "failures", "prompt_tokens", "candidate_tokens",
                                               "thought_tokens", "total_tokens", "seconds"}
