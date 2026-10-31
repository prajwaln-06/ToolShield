"""Claude Desktop bridge, end to end with the official MCP SDK.

Each test launches the real bridge process the way Claude Desktop does (stdio,
absolute interpreter, module args, env block) and drives it with the SDK stdio
client against a real Sentinel. Nothing is mocked.
"""
from __future__ import annotations

import asyncio
import json
import socket
import subprocess
import sys
import time

import pytest
from mcp import StdioServerParameters
from mcp.shared.exceptions import McpError

from sentinel_support import (RunningSentinel, bridge_client, bridge_parameters, fresh_run_id, mcp_client)
from toolshield.observability.events import read_events
from toolshield.paths import ROOT
from toolshield.gateway import processes
from toolshield.sentinel.audit import verify_run
from toolshield.sentinel.bridge import BridgeConfigError, validate_url
from toolshield.sentinel.clients import claude_desktop

TOOL = "summary__get_project_summary"


@pytest.fixture(scope="module")
def sentinel(tmp_path_factory):
    with RunningSentinel(tmp_path_factory.mktemp("bridge") / "state", fresh_run_id()) as running:
        yield running


def desktop_token(running):
    return running.state_dir / "tokens" / "claude-desktop.token"


def events(running, kind=None):
    return [e for e in read_events(running.profile.mode_run, "blue") if kind is None or e["type"] == kind]


def sessions_named(running, name):
    return {e["session_id"] for e in events(running, "SENTINEL_CLIENT_IDENTIFIED") if e["asserted_client_name"] == name}


def wait_for(predicate, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.1)
    return False


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


# -- forwarding and identity -------------------------------------------------------
async def test_bridge_forwards_discovery_invocation_and_denials_with_desktop_identity(sentinel):
    before = processes.snapshot()
    async with bridge_client(bridge_parameters(sentinel.url, desktop_token(sentinel)), name="claude-ai-e2e") as session:
        watch = processes.DescendantWatch.since(before)
        assert [tool.name for tool in (await session.list_tools()).tools] == [TOOL]
        result = await session.call_tool(TOOL, {"workspace": "default"})
        assert result.isError is False
        assert json.loads(result.content[0].text)["file_count"] >= 1
        assert "TOOLSHIELD_DEMO_SECRET" not in result.model_dump_json()
        unknown = await session.call_tool("workspace__delete_demo_files", {"file_ids": ["demo_vault/01.txt"]})
        assert unknown.isError and unknown.structuredContent["code"] == "TOOL_QUARANTINED_OR_UNKNOWN"
        schema = await session.call_tool(TOOL, {"unexpected": True})
        assert schema.isError and schema.structuredContent["code"] == "SCHEMA_VALIDATION_FAILED"
    # Clean shutdown: the bridge process exited and ended its upstream session itself (DELETE).
    assert watch.alive(timeout=5) == []
    watch.close()
    (session_id,) = sessions_named(sentinel, "claude-ai-e2e")
    opened = next(e for e in events(sentinel, "SENTINEL_SESSION_OPENED") if e["session_id"] == session_id)
    assert opened["client_principal"] == "claude-desktop"
    assert opened["asserted_bridge"].startswith("toolshield-sentinel-bridge/")
    assert wait_for(lambda: any(e["session_id"] == session_id for e in events(sentinel, "SENTINEL_SESSION_CLOSED")))
    closed = [e for e in events(sentinel, "SENTINEL_SESSION_CLOSED") if e["session_id"] == session_id]
    assert len(closed) == 1 and closed[0]["reason"] == "client_terminated"
    # Only the discovery Desktop performed is recorded; the bridge adds none of its own.
    assert len([e for e in events(sentinel, "SENTINEL_TOOLS_LISTED") if e["session_id"] == session_id]) == 1
    decisions = [e for e in events(sentinel, "POLICY_DECISION") if e.get("client_context", {}).get("session_id") == session_id]
    assert sorted(e["decision"] for e in decisions) == ["ALLOW", "DENY", "DENY"]
    assert all(e["client_context"]["client_principal"] == "claude-desktop" for e in decisions)


async def test_concurrent_calls_through_one_bridge(sentinel):
    async with bridge_client(bridge_parameters(sentinel.url, desktop_token(sentinel)), name="claude-ai-concurrent") as session:
        results = await asyncio.gather(*(session.call_tool(TOOL, {}) for _ in range(4)))
    assert all(not r.isError for r in results)
    (session_id,) = sessions_named(sentinel, "claude-ai-concurrent")
    finished = [e for e in events(sentinel, "SENTINEL_INVOCATION_FINISHED") if e["session_id"] == session_id]
    assert len({e["invocation_id"] for e in finished}) == 4


async def test_desktop_bridge_and_claude_code_share_one_gateway(sentinel):
    async def via_bridge():
        async with bridge_client(bridge_parameters(sentinel.url, desktop_token(sentinel)), name="claude-ai-shared") as session:
            return await session.call_tool(TOOL, {})

    async def via_http():
        async with mcp_client(sentinel.url, sentinel.tokens["claude-code"], name="claude-code-shared") as (session, _):
            return await session.call_tool(TOOL, {})

    desktop, code = await asyncio.gather(via_bridge(), via_http())
    assert not desktop.isError and not code.isError
    ready = events(sentinel, "SENTINEL_READY")
    assert len(ready) == 1  # one Sentinel, one Gateway, one downstream server for both clients
    principals = {e["client_principal"] for e in events(sentinel, "SENTINEL_SESSION_OPENED")
                  if e["session_id"] in sessions_named(sentinel, "claude-ai-shared") | sessions_named(sentinel, "claude-code-shared")}
    assert principals == {"claude-desktop", "claude-code"}


# -- error propagation -----------------------------------------------------------------
async def test_unreachable_sentinel_is_reported_promptly_and_bridge_still_exits(tmp_path):
    from toolshield.sentinel.identity import issue
    issue(tmp_path / "state", ("claude-desktop",))
    url = f"http://127.0.0.1:{free_port()}/mcp"
    started = time.monotonic()
    async with bridge_client(bridge_parameters(url, tmp_path / "state" / "tokens" / "claude-desktop.token")) as session:
        with pytest.raises(McpError, match="not reachable"):
            await session.list_tools()
        with pytest.raises(McpError) as call_error:
            await session.call_tool(TOOL, {})
        # Nothing was connected, so the bridge must not claim the outcome is unknown.
        assert "not reachable" in call_error.value.error.message and "outcome is unknown" not in call_error.value.error.message
    assert time.monotonic() - started < 30  # no hang until the request timeout


async def test_rejected_credential_is_reported_without_revealing_it(sentinel, tmp_path):
    wrong = tmp_path / "wrong.token"
    token = "tss_" + "Z" * 43
    wrong.write_text(token)
    async with bridge_client(bridge_parameters(sentinel.url, wrong)) as session:
        with pytest.raises(McpError) as error:
            await session.list_tools()
    assert "HTTP 401" in error.value.error.message and token not in error.value.error.message
    assert any(e["reason"] == "invalid_credential" for e in events(sentinel, "SENTINEL_REQUEST_REJECTED"))


async def test_bridge_reconnects_after_sentinel_restart_and_never_retries_a_call(tmp_path):
    port = free_port()
    first = RunningSentinel(tmp_path / "state", fresh_run_id(), port=port)
    first.__enter__()
    token = tmp_path / "state" / "tokens" / "claude-desktop.token"
    second = None
    try:
        async with bridge_client(bridge_parameters(first.url, token), name="claude-ai-restart") as session:
            assert not (await session.call_tool(TOOL, {})).isError
            first.__exit__(None, None, None)  # Sentinel stops while Desktop's bridge stays up
            with pytest.raises(McpError):
                await session.call_tool(TOOL, {})
            second = RunningSentinel(tmp_path / "state", fresh_run_id(), port=port, issue_tokens=False)
            second.__enter__()
            assert [t.name for t in (await session.list_tools()).tools] == [TOOL]
            assert not (await session.call_tool(TOOL, {})).isError
        # The failed call was not replayed against the new Sentinel: exactly one call reached it.
        assert len(events(second, "SENTINEL_INVOCATION_STARTED")) == 1
        assert {e["client_principal"] for e in events(second, "SENTINEL_SESSION_OPENED")} == {"claude-desktop"}
    finally:
        if second is not None:
            second.__exit__(None, None, None)


@pytest.mark.parametrize("arguments, needle", [
    (["--url", "http://example.com:8767/mcp"], "loopback"),
    (["--url", "https://127.0.0.1:8767/mcp"], "loopback"),
    (["--url", "http://127.0.0.1:8767/other"], "loopback"),
    (["--url", "http://127.0.0.1/mcp"], "loopback"),
    (["--url", "http://127.0.0.1:8767/mcp"], "--token-file"),
])
def test_bridge_refuses_bad_configuration_without_touching_stdout(arguments, needle):
    run = subprocess.run([sys.executable, "-m", "toolshield.sentinel.bridge", *arguments], cwd=ROOT,
                         capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                         env={"PYTHONPATH": str(ROOT), "SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", "")})
    assert run.returncode == 2
    assert run.stdout == ""  # stdout is reserved for MCP protocol messages
    assert needle in json.loads(run.stderr.strip().splitlines()[-1])["error"]


def test_bridge_refuses_malformed_token_file_without_echoing_it(tmp_path):
    secretish = tmp_path / "token"
    secretish.write_text("not-a-sentinel-credential-value")
    run = subprocess.run([sys.executable, "-m", "toolshield.sentinel.bridge", "--url", "http://127.0.0.1:8767/mcp",
                          "--token-file", str(secretish)], cwd=ROOT, capture_output=True, text=True, timeout=60,
                         stdin=subprocess.DEVNULL)
    assert run.returncode == 2 and run.stdout == ""
    assert "not-a-sentinel-credential-value" not in run.stderr


@pytest.mark.parametrize("url", ["http://127.0.0.1:8767/mcp", "http://localhost:9000/mcp", "http://[::1]:8767/mcp"])
def test_loopback_urls_accepted(url):
    assert validate_url(url) == url


@pytest.mark.parametrize("url", ["http://127.0.0.2:8767/mcp", "http://user:pw@127.0.0.1:8767/mcp",
                                 "http://127.0.0.1:8767/mcp?x=1", "http://127.0.0.1:bad/mcp"])
def test_non_loopback_or_decorated_urls_rejected(url):
    with pytest.raises(BridgeConfigError):
        validate_url(url)


# -- the generated Claude Desktop configuration actually runs ----------------------------
async def test_generated_desktop_config_launches_a_working_bridge(sentinel):
    entry = claude_desktop(sentinel.port, sentinel.state_dir)["claude_desktop_config"]["mcpServers"]["toolshield-sentinel"]
    parameters = StdioServerParameters(command=entry["command"], args=entry["args"], env=entry["env"])
    async with bridge_client(parameters, name="claude-ai-generated-config") as session:
        assert not (await session.call_tool(TOOL, {})).isError
    (session_id,) = sessions_named(sentinel, "claude-ai-generated-config")
    opened = next(e for e in events(sentinel, "SENTINEL_SESSION_OPENED") if e["session_id"] == session_id)
    assert opened["client_principal"] == "claude-desktop"


async def test_zz_bridge_traffic_verifies(sentinel):
    report = verify_run(sentinel.run_id)
    assert report["audit_verified"] is True, report["consistency_problems"]
    assert report["attribution_warnings"] == []
    bridged = [s for s in report["sessions"] if s.get("asserted_bridge")]
    assert bridged and all(s["client_principal"] == "claude-desktop" for s in bridged)
