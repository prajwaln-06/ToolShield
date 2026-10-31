"""Unit-only failure injections. Physical/live acceptance lives in other files."""
import json
import time
from types import SimpleNamespace

import pytest

from toolshield.passport.agents.budget import SharedBudget, BudgetExceeded
from toolshield.passport.agents.runtime import PassportRuntime, AgentError
from toolshield.passport.agents.twin import safe_schema
from toolshield.passport.agents.settings import PassportAgentSettings
from toolshield.passport.collector_scheduler import slot
from toolshield.passport.config import PassportPaths


def test_concurrent_token_reservations_include_all_roles(monkeypatch):
    from toolshield.passport.agents import budget as b
    monkeypatch.setitem(b.PROFILES, 'demo', {**b.PROFILES['demo'], 'max_tokens': 50})
    budget = SharedBudget('reserved')
    first = budget.reserve_call('twin', 40)
    with pytest.raises(BudgetExceeded): budget.reserve_call('inspector', 20)
    assert budget.requests == 1
    budget.finish_call(first, 'twin', prompt=10, candidates=20, thoughts=0, total=30, seconds=0)
    budget.reserve_call('inspector', 20)
    assert budget.tokens == 30 and budget.requests == 2


@pytest.mark.parametrize('schema', [
    {'$ref': 'http://metadata.example/schema'}, {'$ref': '#'},
    {'type': 'string', 'pattern': '(a+)+$'},
    {'$defs': {'loop': {'$ref': '#/$defs/loop'}}, '$ref': '#/$defs/loop'},
])
def test_untrusted_schema_cannot_fetch_urls_or_run_regex(schema):
    with pytest.raises(AgentError): safe_schema(schema)


def test_advisory_schema_repair_is_bounded_and_cannot_grant():
    from google.genai import types
    class Client:
        calls = 0
        def __init__(self): self.models = self
        def generate_content(self, **kwargs):
            self.calls += 1
            text = json.dumps({'approve': True, 'grants': ['*']})
            return types.GenerateContentResponse(candidates=[types.Candidate(content=types.Content(parts=[types.Part(text=text)]))],
                   usage_metadata=types.GenerateContentResponseUsageMetadata(prompt_token_count=10, candidates_token_count=10, total_token_count=20))
        def close(self): pass
    client = Client()
    budget = SharedBudget('repair')
    runtime = PassportRuntime(budget, settings=PassportAgentSettings.from_env(), client=client)
    with pytest.raises(AgentError, match='schema validation'): runtime.advisory('analyst', {}, allowed_refs=[])
    assert client.calls == budget.requests == 2
    assert budget.tokens == 40


def test_provider_error_is_redacted_and_accounted():
    class Client:
        def __init__(self): self.models = self
        def generate_content(self, **kwargs): raise RuntimeError('api_key=DO_NOT_LOG')
        def close(self): pass
    runtime = PassportRuntime(SharedBudget('failure'), client=Client(), settings=PassportAgentSettings.from_env())
    with pytest.raises(AgentError) as error: runtime.generate('inspector', 'test')
    assert 'DO_NOT_LOG' not in str(error.value) and 'DO_NOT_LOG' not in repr(runtime.records)
    assert runtime.budget.roles['inspector'].failures == 1
    assert runtime.budget.tokens >= 2048  # unknown usage consumes its reservation


def test_warden_rejects_before_provider_when_not_suspended():
    class Registry:
        def read(self, _): return SimpleNamespace(status='Active')
    runtime = PassportRuntime(SharedBudget('warden-order'), client=object(), settings=PassportAgentSettings.from_env())
    with pytest.raises(AgentError, match='already suspended'):
        runtime.explain_suspended(Registry(), 'pp-id', {'deterministic': True})
    assert not runtime.records and runtime.budget.requests == 0


def test_two_global_slots_and_deadline_fail_closed(tmp_path):
    paths = PassportPaths(home=tmp_path / 'home')
    with slot(paths, lambda: 1), slot(paths, lambda: 1):
        start = time.monotonic()
        with pytest.raises(BudgetExceeded):
            with slot(paths, lambda: .1 - (time.monotonic() - start)): pass
    assert not list((paths.registry / 'examination-slots').glob('*.lease'))
