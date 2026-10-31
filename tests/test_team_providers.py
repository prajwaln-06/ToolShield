"""No network: exercise provider contracts and the boundaries around model data."""
import asyncio
import json
from types import SimpleNamespace

import pytest

from toolshield.config import ENV_KEYS, load_env
from toolshield.team.prompts import PROMPTS
from toolshield.team.providers import AgentBudgetError, AgentRuntime, TeamProviderError, parse_json_object
from toolshield.team.settings import ROLES, RoleSettings, TeamSettings


@pytest.fixture(autouse=True)
def clean_configuration(monkeypatch):
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def configured(provider="anthropic", model="test-model", max_requests=128, max_concurrency=6):
    return TeamSettings({role: RoleSettings(provider, model) for role in ROLES}, max_requests, max_concurrency)


def test_defaults_do_not_need_credentials_and_settings_are_immutable():
    settings = TeamSettings.from_env()
    assert all(settings.for_role(role).provider == "offline" for role in ROLES)
    with pytest.raises(TypeError):
        settings.roles["scope"] = RoleSettings()
    assert set(PROMPTS) == set(ROLES)
    assert "Human" in PROMPTS["patch"]


def test_per_role_model_overrides_and_placeholders(monkeypatch):
    monkeypatch.setenv("TOOLSHIELD_AGENT_PROVIDER", "gemini")
    monkeypatch.setenv("TOOLSHIELD_AGENT_MODEL", "test-google-model")
    monkeypatch.setenv("TOOLSHIELD_SCOPE_PROVIDER", "anthropic")
    monkeypatch.setenv("TOOLSHIELD_SCOPE_MODEL", "test-anthropic-model")
    settings = TeamSettings.from_env()
    assert settings.for_role("coding").model == "test-google-model"
    assert settings.for_role("scope").provider == "anthropic"
    monkeypatch.setenv("TOOLSHIELD_PATCH_MODEL", "<MODEL_ID>")
    with pytest.raises(ValueError, match="placeholder"):
        TeamSettings.from_env()


def test_env_loader_accepts_role_settings_but_never_home_or_path(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    path.write_text("TOOLSHIELD_REDTEAM_PROVIDER=gemini\nTOOLSHIELD_REDTEAM_MODEL=test-redteam\n"
                    "GOOGLE_API_KEY=test-not-a-real-key\nTOOLSHIELD_PATCH_IMAGE=sha256:test\n"
                    "TOOLSHIELD_HOME=bad\nPATH=bad\n", encoding="utf-8")
    monkeypatch.setenv("TOOLSHIELD_HOME", "operator-value")
    monkeypatch.setenv("PATH", "operator-path")
    load_env(path)
    import os
    assert os.environ["TOOLSHIELD_REDTEAM_MODEL"] == "test-redteam"
    assert os.environ["GOOGLE_API_KEY"] == "test-not-a-real-key"
    assert os.environ["TOOLSHIELD_HOME"] == "operator-value"
    assert os.environ["PATH"] == "operator-path"


@pytest.mark.parametrize("invalid", ['[]', 'null', '{"a":1,"a":2}', '{"a":NaN}', '```json\n{}\n```', 'prefix {}'])
def test_model_json_is_not_repaired_or_interpreted(invalid):
    with pytest.raises(TeamProviderError):
        parse_json_object(invalid)


@pytest.mark.asyncio
async def test_shared_request_budget_is_reserved_before_swarm_awaits(monkeypatch):
    runtime = AgentRuntime(configured(max_requests=2))
    async def request(role, content):
        await asyncio.sleep(0)
        return '{"ok":true}', 4, 2
    monkeypatch.setattr(runtime, "_request", request)
    results = await asyncio.gather(*(runtime.complete("redteam", {"index": i}) for i in range(4)), return_exceptions=True)
    assert sum(isinstance(result, AgentBudgetError) for result in results) == 2
    assert sum(result == {"ok": True} for result in results if isinstance(result, dict)) == 2
    assert runtime.usage["requests"] == 2
    assert runtime.usage["roles"]["redteam"]["input_tokens"] == 8


@pytest.mark.asyncio
async def test_provider_failure_and_audit_do_not_expose_payload_or_sdk_error(monkeypatch):
    records = []
    runtime = AgentRuntime(configured(), audit=lambda event, **data: records.append({"event": event, **data}))
    async def request(role, content):
        raise RuntimeError("provider echoed sk-live-credential-internal")
    monkeypatch.setattr(runtime, "_request", request)
    with pytest.raises(TeamProviderError) as error:
        await runtime.complete("coding", {"untrusted_text": "private-content-not-to-log"})
    serialized = json.dumps(records) + str(error.value)
    assert "sk-live-credential-internal" not in serialized
    assert "private-content-not-to-log" not in serialized
    assert runtime.usage["roles"]["coding"]["failures"] == 1


@pytest.mark.asyncio
async def test_offline_runtime_never_calls_network(monkeypatch):
    runtime = AgentRuntime(TeamSettings())
    async def unexpected(*args):
        pytest.fail("Offline execution called a model")
    monkeypatch.setattr(runtime, "_request", unexpected)
    with pytest.raises(TeamProviderError, match="Offline"):
        await runtime.complete("scope", {})
    assert runtime.usage["requests"] == 0


@pytest.mark.asyncio
async def test_anthropic_adapter_uses_system_contract_and_checks_stop_reason(monkeypatch):
    import anthropic
    seen = []
    class Client:
        def __init__(self, **kwargs):
            self.messages = self
        async def __aenter__(self):
            return self
        async def __aexit__(self, *args):
            pass
        async def create(self, **kwargs):
            seen.append(kwargs)
            return SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(type="text", text='{"narrative":"verified"}')],
                                   usage=SimpleNamespace(input_tokens=11, output_tokens=7))
    monkeypatch.setattr(anthropic, "AsyncAnthropic", Client)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-not-a-key")
    runtime = AgentRuntime(configured())
    assert await runtime.complete("forensics", {"verified_facts": []}) == {"narrative": "verified"}
    assert seen[0]["system"] == PROMPTS["forensics"]
    assert seen[0]["model"] == "test-model"
    assert "temperature" not in seen[0]
    assert runtime.usage["roles"]["forensics"]["output_tokens"] == 7


@pytest.mark.asyncio
async def test_google_adapter_uses_json_mode_and_releases_client(monkeypatch):
    from toolshield.agents import gemini
    seen = []
    class AsyncClient:
        def __init__(self):
            self.models = self
            self.closed = False
        async def __aenter__(self):
            return self
        async def __aexit__(self, *args):
            self.closed = True
        async def generate_content(self, **kwargs):
            seen.append(kwargs)
            return SimpleNamespace(text='{"action":"finish","summary":"done","completed":true}',
                candidates=[SimpleNamespace(finish_reason="STOP")],
                usage_metadata=SimpleNamespace(prompt_token_count=8, candidates_token_count=5))
    client = AsyncClient()
    monkeypatch.setattr(gemini, "create_client", lambda: SimpleNamespace(aio=client))
    runtime = AgentRuntime(configured("gemini", "test-google"))
    result = await runtime.complete("coding", {"task": "review"})
    assert result["completed"] is True and client.closed
    assert seen[0]["config"].response_mime_type == "application/json"
    assert seen[0]["config"].system_instruction == PROMPTS["coding"]


@pytest.mark.parametrize("backend,env,expected", [
    ("auto", {"GOOGLE_API_KEY": "test"}, {"vertexai": False, "api_key": "test"}),
    ("vertex", {"GOOGLE_API_KEY": "test"}, {"vertexai": True, "api_key": "test"}),
    ("vertex", {"GOOGLE_CLOUD_PROJECT": "test-project"}, {"vertexai": True, "project": "test-project", "location": "global"}),
])
def test_google_auth_modes_never_require_opening_service_account(backend, env, expected, monkeypatch):
    from google import genai
    from toolshield.agents.gemini import create_client
    monkeypatch.setenv("TOOLSHIELD_GOOGLE_BACKEND", backend)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(genai, "Client", lambda **kwargs: kwargs)
    assert create_client() == expected
