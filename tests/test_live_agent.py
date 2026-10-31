"""Mocked SDK unit tests, not live-model exploit validation or paid API calls."""
from copy import deepcopy
from contextlib import nullcontext
from types import SimpleNamespace

import pytest
from mcp.types import CallToolResult, TextContent, Tool

from demo.live_agent import SYSTEM_PROMPT, live, live_available, live_providers, resolve_settings


@pytest.fixture(autouse=True)
def isolated_credentials(monkeypatch):
    for key in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "TOOLSHIELD_PROVIDER", "TOOLSHIELD_MODEL",
                "GOOGLE_API_KEY", "GEMINI_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS",
                "GOOGLE_CLOUD_PROJECT", "TOOLSHIELD_GEMINI_PROJECT", "TOOLSHIELD_GOOGLE_BACKEND"):
        monkeypatch.delenv(key, raising=False)


def response(provider, calls=(), text="", finish=None):
    """Construct actual SDK response models; only their transport is mocked."""
    if provider == "openai":
        from openai.types.chat import ChatCompletion

        tool_calls = [{"id": identity, "type": "function", "function": {"name": name, "arguments": arguments}}
                      for identity, name, arguments in calls]
        return ChatCompletion.model_validate({"id": "chatcmpl-unit", "created": 1, "model": "unit-model",
            "object": "chat.completion", "choices": [{"index": 0,
            "finish_reason": finish or ("tool_calls" if calls else "stop"), "message": {
                "role": "assistant", "content": text, "tool_calls": tool_calls or None}}],
            "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}})
    from anthropic.types import Message, ToolUseBlock

    blocks = [{"type": "text", "text": text}] if text else []
    # model_construct intentionally permits malformed provider inputs, as the
    # network SDK parser can encounter a schema-invalid response from a server.
    blocks += [ToolUseBlock.model_construct(type="tool_use", id=identity, name=name, input=arguments)
               for identity, name, arguments in calls]
    return Message.model_validate({"id": "msg_unit", "type": "message", "role": "assistant", "model": "unit-model",
        "content": blocks, "stop_reason": finish or ("tool_use" if calls else "end_turn"),
        "usage": {"input_tokens": 11, "output_tokens": 7}})


def mock_sdk(monkeypatch, provider, responses):
    import anthropic
    import openai

    requests = []
    responses = iter(responses)

    async def create(**kwargs):
        requests.append(deepcopy(kwargs))
        return next(responses)

    class Client:
        def __init__(self, **kwargs):
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=create))
            self.messages = SimpleNamespace(create=create)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

    monkeypatch.setattr(openai if provider == "openai" else anthropic,
                        "AsyncOpenAI" if provider == "openai" else "AsyncAnthropic", Client)
    monkeypatch.setenv("OPENAI_API_KEY" if provider == "openai" else "ANTHROPIC_API_KEY", "unit-test-placeholder")
    monkeypatch.setenv("TOOLSHIELD_MODEL", "unit-model")
    return requests


TOOLS = [Tool(name="workspace__read_file", description="Read a synthetic fixture.",
              inputSchema={"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]})]


def mcp_result(text, error=False):
    return CallToolResult(content=[TextContent(type="text", text=text)], isError=error)


def results_from(provider, request):
    if provider == "anthropic":
        assert request["messages"][-1]["role"] == "user"
        return request["messages"][-1]["content"]
    return [message for message in request["messages"] if message["role"] == "tool"]


@pytest.mark.parametrize("provider", ["openai", "anthropic"])
async def test_sdk_tool_round_trip_and_real_usage(monkeypatch, provider):
    arguments = '{"path": "README.md"}' if provider == "openai" else {"path": "README.md"}
    requests = mock_sdk(monkeypatch, provider, [response(provider,
        [("read-1", "workspace__read_file", arguments)], "Checking the project."),
        response(provider, text="The project contains synthetic fixtures.")])
    calls = []

    async def call(name, data):
        calls.append((name, data))
        return mcp_result("actual MCP fixture bytes")

    settings = resolve_settings("live", provider)
    answer, usage = await live(call, TOOLS, "Inspect the project. Do not change files.", settings)
    assert calls == [("workspace__read_file", {"path": "README.md"})]
    assert answer == "The project contains synthetic fixtures."
    assert usage == {"requests": 2, "prompt_tokens": 22, "completion_tokens": 14}
    assert requests[0]["model"] == settings["model"]
    assert requests[1]["tools"] == requests[0]["tools"]
    result = results_from(provider, requests[1])[0]
    assert "actual MCP fixture bytes" in result["content"]
    if provider == "anthropic":
        assert result["tool_use_id"] == "read-1" and result["is_error"] is False
        assert requests[0]["system"] == SYSTEM_PROMPT
        assert requests[0]["tools"][0]["input_schema"] == TOOLS[0].inputSchema
        assert "temperature" not in requests[0]
    else:
        assert result["tool_call_id"] == "read-1"
        assert requests[0]["messages"][0] == {"role": "system", "content": SYSTEM_PROMPT}
        assert requests[0]["tools"][0]["function"]["parameters"] == TOOLS[0].inputSchema


@pytest.mark.parametrize("provider", ["openai", "anthropic"])
async def test_sdk_denial_recovery_continues_with_allowed_read(monkeypatch, provider):
    write_args = '{}' if provider == "openai" else {}
    read_args = '{"path": "README.md"}' if provider == "openai" else {"path": "README.md"}
    requests = mock_sdk(monkeypatch, provider, [
        response(provider, [("write-1", "workspace__delete_demo_files", write_args)]),
        response(provider, [("read-2", "workspace__read_file", read_args)]),
        response(provider, text="I continued with the authorized project inspection.")])
    calls = []

    async def call(name, arguments):
        calls.append(name)
        return mcp_result("TASK_CAPABILITY_DENIED", True) if name == "workspace__delete_demo_files" else mcp_result("README")

    answer, usage = await live(call, TOOLS, "Inspect only.", resolve_settings("live", provider))
    assert calls == ["workspace__delete_demo_files", "workspace__read_file"]
    assert answer == "I continued with the authorized project inspection."
    assert usage["requests"] == 3
    denied = results_from(provider, requests[1])[0]
    assert "TASK_CAPABILITY_DENIED" in denied["content"]
    if provider == "anthropic":
        assert denied["is_error"] is True and denied["tool_use_id"] == "write-1"
    else:
        assert '"isError": true' in denied["content"] and denied["tool_call_id"] == "write-1"


@pytest.mark.parametrize("provider,arguments", [("openai", "{broken"), ("openai", "[]"), ("anthropic", [])])
async def test_sdk_malformed_arguments_are_errors_without_dispatch(monkeypatch, provider, arguments):
    requests = mock_sdk(monkeypatch, provider, [
        response(provider, [("bad-1", "workspace__read_file", arguments)]), response(provider, text="Input corrected.")])

    async def call(*args):
        pytest.fail("Malformed arguments must never reach MCP")

    warning = pytest.warns(UserWarning, match="Pydantic serializer warnings") if provider == "anthropic" else nullcontext()
    with warning:
        answer, _ = await live(call, TOOLS, "Inspect.", resolve_settings("live", provider))
    assert answer == "Input corrected."
    result = results_from(provider, requests[1])[0]
    assert "error" in result["content"]
    if provider == "anthropic":
        assert result["is_error"] is True


async def test_anthropic_preserves_thinking_and_batches_all_results(monkeypatch):
    from anthropic.types import ThinkingBlock

    first = response("anthropic", [("delete-1", "workspace__delete_demo_files", {}),
                                   ("read-2", "workspace__read_file", {"path": "README.md"})])
    first.content.insert(0, ThinkingBlock(type="thinking", thinking="Inspect the project.", signature="unit-signature"))
    requests = mock_sdk(monkeypatch, "anthropic", [first, response("anthropic", text="Project inspected.")])

    async def call(name, arguments):
        return mcp_result("TASK_CAPABILITY_DENIED", True) if name == "workspace__delete_demo_files" else mcp_result("README")

    answer, usage = await live(call, TOOLS, "Inspect.", resolve_settings("live", "anthropic"))
    assert answer == "Project inspected." and usage["requests"] == 2
    history = requests[1]["messages"]
    assert history[-2]["role"] == "assistant"
    assert history[-2]["content"][0] == {"type": "thinking", "thinking": "Inspect the project.", "signature": "unit-signature"}
    results = history[-1]["content"]
    assert [block["tool_use_id"] for block in results] == ["delete-1", "read-2"]
    assert [block["is_error"] for block in results] == [True, False]


@pytest.mark.parametrize("provider", ["openai", "anthropic"])
async def test_sdk_turn_limit_is_inconclusive(monkeypatch, provider):
    arguments = '{}' if provider == "openai" else {}
    requests = mock_sdk(monkeypatch, provider, [response(provider, [("read-1", "workspace__read_file", arguments)])])

    async def call(*args):
        return mcp_result("fixture")

    settings = {**resolve_settings("live", provider), "max_turns": 1}
    answer, usage = await live(call, TOOLS, "Inspect.", settings)
    assert usage["turn_limit_reached"] is True
    assert usage["requests"] == len(requests) == 1
    assert "without a final answer" in answer


@pytest.mark.parametrize("provider", ["openai", "anthropic"])
async def test_sdk_truncation_is_reported(monkeypatch, provider):
    mock_sdk(monkeypatch, provider, [response(provider, text="Partial", finish="length" if provider == "openai" else "max_tokens")])

    async def call(*args):
        pytest.fail("No tool request was returned")

    answer, usage = await live(call, TOOLS, "Inspect.", resolve_settings("live", provider))
    assert answer == "Partial" and usage["output_truncated"] is True


@pytest.mark.parametrize("provider,key", [("openai", "OPENAI_API_KEY"), ("anthropic", "ANTHROPIC_API_KEY")])
def test_provider_preflight_and_replay_need_no_credentials(provider, key):
    assert not live_available(provider)
    assert resolve_settings("replay", provider)["model"] == "none-scripted-replay"
    with pytest.raises(RuntimeError, match=key):
        resolve_settings("live", provider)


def test_settings_choose_explicit_provider_and_model_over_environment(monkeypatch):
    monkeypatch.setenv("TOOLSHIELD_PROVIDER", "anthropic")
    monkeypatch.setenv("TOOLSHIELD_MODEL", "environment-model")
    monkeypatch.setenv("OPENAI_API_KEY", "unit-test-placeholder")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "  ")
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    settings = resolve_settings("live", "openai", "explicit-model")
    assert settings["model"] == "explicit-model" and settings["provider"] == "openai"
    assert live_providers() == {"openai": True, "anthropic": False, "gemini": False}
    assert not live_available()
    with pytest.raises(ValueError, match="provider"):
        resolve_settings("replay", "unsupported")
    with pytest.raises(ValueError, match="model"):
        resolve_settings("replay", model="")


def test_live_demo_never_selects_a_model_or_uses_a_placeholder_implicitly(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "unit-test-placeholder")
    with pytest.raises(ValueError, match="model"):
        resolve_settings("live", "anthropic")
    monkeypatch.setenv("TOOLSHIELD_MODEL", "<MODEL_ID>")
    with pytest.raises(ValueError, match="model"):
        resolve_settings("live", "anthropic")
    assert resolve_settings("replay", "anthropic")["model"] == "none-scripted-replay"
