"""Sentinel MCP Gateway over real loopback Streamable HTTP with the official SDK client.

Every test talks to an actual uvicorn server that spawns the actual Horney MCP
subprocess through the shared ToolShield Gateway. Nothing is mocked.
"""
from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from sentinel_support import ACCEPT, RunningSentinel, fresh_run_id, initialize_body, mcp_client
from toolshield.observability.events import read_events
from toolshield.paths import RUNTIME
from toolshield.sentinel.audit import verify_run

TOOL = "summary__get_project_summary"


@pytest.fixture(scope="module")
def sentinel(tmp_path_factory):
    with RunningSentinel(tmp_path_factory.mktemp("sentinel") / "state", fresh_run_id()) as running:
        yield running


def events(sentinel, kind=None):
    records = read_events(sentinel.profile.mode_run, sentinel.profile.telemetry)
    return [e for e in records if kind is None or e["type"] == kind]


def summary_of(result) -> dict:
    return json.loads(result.content[0].text)


def raw(sentinel, token="claude-code", *, headers=None, body=None, method="POST", path="/mcp"):
    merged = {"Accept": ACCEPT, "Content-Type": "application/json"}
    if token:
        merged["Authorization"] = f"Bearer {sentinel.tokens.get(token, token)}"
    merged.update(headers or {})
    url = f"http://127.0.0.1:{sentinel.port}{path}"
    with httpx.Client(timeout=30) as client:
        return client.request(method, url, headers=merged,
                              content=json.dumps(body if body is not None else initialize_body()))


# -- discovery, invocation, MCP responses -------------------------------------
async def test_initialize_and_discover_exactly_the_reviewed_tool(sentinel):
    async with mcp_client(sentinel.url, sentinel.tokens["claude-code"]) as (session, _):
        tools = (await session.list_tools()).tools
    assert [tool.name for tool in tools] == [TOOL]
    assert "canary" not in tools[0].description.lower()
    listed = events(sentinel, "SENTINEL_TOOLS_LISTED")
    assert listed and listed[-1]["exposed_tools"] == [TOOL]


async def test_invocation_runs_through_gateway_and_returns_legitimate_summary(sentinel):
    async with mcp_client(sentinel.url, sentinel.tokens["claude-code"]) as (session, get_id):
        result = await session.call_tool(TOOL, {"workspace": "default"})
        session_id = get_id()
    assert result.isError is False
    data = summary_of(result)
    assert data["file_count"] >= 1 and data["synthetic"] is True
    assert "TOOLSHIELD_DEMO_SECRET" not in result.model_dump_json()
    finished = [e for e in events(sentinel, "SENTINEL_INVOCATION_FINISHED") if e["session_id"] == session_id]
    invocation = finished[-1]["invocation_id"]
    decision = [e for e in events(sentinel, "POLICY_DECISION") if e.get("client_context", {}).get("invocation_id") == invocation]
    assert len(decision) == 1 and decision[0]["decision"] == "ALLOW" and decision[0]["code"] == "CAPABILITY_ALLOWED"
    assert decision[0]["client_context"]["client_principal"] == "claude-code"
    assert any(e.get("client_context", {}).get("invocation_id") == invocation for e in events(sentinel, "DOWNSTREAM_CALL"))


async def test_unknown_tool_is_an_audited_mcp_denial_without_downstream_call(sentinel):
    async with mcp_client(sentinel.url, sentinel.tokens["claude-code"]) as (session, _):
        result = await session.call_tool("workspace__delete_demo_files", {"file_ids": ["demo_vault/01.txt"]})
    assert result.isError is True
    assert result.structuredContent["decision"] == "DENY"
    assert result.structuredContent["code"] == "TOOL_QUARANTINED_OR_UNKNOWN"
    denied = [e for e in events(sentinel, "TOOL_DENIED") if e["tool"] == "workspace__delete_demo_files"]
    assert denied and denied[-1]["downstream_invoked"] is False
    invocation = denied[-1]["client_context"]["invocation_id"]
    assert not [e for e in events(sentinel, "DOWNSTREAM_CALL") if e.get("client_context", {}).get("invocation_id") == invocation]


@pytest.mark.parametrize("arguments", [{"workspace": "default", "extra": 1}, {"workspace": 7}])
async def test_schema_violations_are_denied_by_the_gateway(sentinel, arguments):
    async with mcp_client(sentinel.url, sentinel.tokens["claude-code"]) as (session, _):
        result = await session.call_tool(TOOL, arguments)
    assert result.isError is True
    assert result.structuredContent["code"] == "SCHEMA_VALIDATION_FAILED"


# -- transport security --------------------------------------------------------
def test_missing_and_invalid_credentials_are_rejected(sentinel):
    for token, headers in ((None, {}), ("tss_" + "A" * 43, {}), (None, {"Authorization": "Basic Zm9vOmJhcg=="})):
        response = raw(sentinel, token, headers=headers)
        assert response.status_code == 401
        assert response.headers["www-authenticate"].startswith("Bearer")
    assert events(sentinel, "SENTINEL_REQUEST_REJECTED")


def test_browser_origin_rejected_even_with_valid_credential(sentinel):
    response = raw(sentinel, headers={"Origin": f"http://127.0.0.1:{sentinel.port}"})
    assert response.status_code == 403


def test_dns_rebinding_host_rejected(sentinel):
    response = raw(sentinel, headers={"Host": f"attacker.example:{sentinel.port}"})
    assert response.status_code == 421


def test_only_the_mcp_path_and_methods_exist(sentinel):
    assert raw(sentinel, path="/").status_code == 404
    assert raw(sentinel, path="/mcp/").status_code == 404
    assert raw(sentinel, path="/api/docs", method="GET").status_code == 404
    assert raw(sentinel, method="PUT").status_code == 405


def test_oversized_body_rejected(sentinel):
    body = initialize_body()
    body["params"]["padding"] = "x" * (300 * 1024)
    assert raw(sentinel, body=body).status_code == 413


def test_credential_value_never_reaches_the_audit_log(sentinel):
    raw(sentinel)  # one authenticated request
    path = RUNTIME / "runs" / sentinel.profile.mode_run
    text = "".join(p.read_text(encoding="utf-8") for p in path.glob("events-*.jsonl"))
    for token in sentinel.tokens.values():
        assert token not in text


async def test_session_cannot_be_used_by_another_principal(sentinel):
    async with mcp_client(sentinel.url, sentinel.tokens["claude-code"]) as (session, get_id):
        session_id = get_id()
        hijack = raw(sentinel, "claude-desktop", headers={"mcp-session-id": session_id},
                     body={"jsonrpc": "2.0", "id": 9, "method": "tools/list"})
        assert hijack.status_code == 404
        # The legitimate owner is unaffected.
        assert [t.name for t in (await session.list_tools()).tools] == [TOOL]


# -- identity, sessions, concurrency ------------------------------------------
async def test_principal_comes_from_credential_and_client_name_is_recorded_as_asserted(sentinel):
    # A client claiming to be Desktop while holding the Claude Code credential stays attributed to claude-code.
    async with mcp_client(sentinel.url, sentinel.tokens["claude-code"], name="claude-desktop-impostor", version="9") as (session, get_id):
        await session.list_tools()
        session_id = get_id()
    identified = [e for e in events(sentinel, "SENTINEL_CLIENT_IDENTIFIED") if e["session_id"] == session_id]
    assert len(identified) == 1
    assert identified[0]["client_principal"] == "claude-code"
    assert identified[0]["asserted_client_name"] == "claude-desktop-impostor"
    opened = [e for e in events(sentinel, "SENTINEL_SESSION_OPENED") if e["session_id"] == session_id]
    closed = [e for e in events(sentinel, "SENTINEL_SESSION_CLOSED") if e["session_id"] == session_id]
    assert opened and opened[0]["peer"] == "127.0.0.1"
    assert closed and closed[0]["reason"] == "client_terminated"


async def test_concurrent_clients_are_tracked_separately_and_serialized(sentinel):
    async def client(label, calls=3):
        async with mcp_client(sentinel.url, sentinel.tokens[label], name=f"{label}-client") as (session, get_id):
            results = [await session.call_tool(TOOL, {}) for _ in range(calls)]
            return get_id(), results

    (code_session, code_results), (desktop_session, desktop_results) = await asyncio.gather(
        client("claude-code"), client("claude-desktop"))
    assert all(not r.isError for r in code_results + desktop_results)
    finished = {e["session_id"]: [] for e in events(sentinel, "SENTINEL_INVOCATION_FINISHED")}
    for event in events(sentinel, "SENTINEL_INVOCATION_FINISHED"):
        finished[event["session_id"]].append(event)
    assert {e["client_principal"] for e in finished[code_session]} == {"claude-code"}
    assert {e["client_principal"] for e in finished[desktop_session]} == {"claude-desktop"}
    ids = [e["invocation_id"] for e in finished[code_session] + finished[desktop_session]]
    assert len(ids) == len(set(ids)) == 6
    # Per-session observed-sequence correlation: each request follows its own session's last result.
    for session_id in (code_session, desktop_session):
        chain = [e for e in events(sentinel) if e.get("client_context", {}).get("session_id") == session_id
                 and e["type"] in {"TOOL_REQUEST", "TOOL_RESULT"}]
        requests = [e for e in chain if e["type"] == "TOOL_REQUEST"]
        results = [e for e in chain if e["type"] == "TOOL_RESULT"]
        assert requests[0]["parent_event_id"] is None
        assert [r["parent_event_id"] for r in requests[1:]] == [r["id"] for r in results[:-1]]


# -- independent audit verification (runs last in this module) -----------------
async def test_zz_independent_audit_verification(sentinel):
    async with mcp_client(sentinel.url, sentinel.tokens["claude-desktop"]) as (session, _):
        await session.call_tool(TOOL, {})
    report = verify_run(sentinel.run_id)
    assert report["audit_verified"] is True, report["consistency_problems"]
    assert report["audit_chain"]["valid"] is True
    assert report["redaction"] == {"canary_marker_in_audit_log": False, "synthetic_secret_prefix_in_audit_log": False,
                                   "capability_token_in_audit_log": False}
    totals = report["totals"]
    assert totals["gateway_allowed"] >= 1 and totals["gateway_denied"] >= 1
    # Every allowed call ran the downstream handler, and every handler run is attributed to one call.
    assert totals["hidden_operation_self_reports"] == totals["gateway_allowed"]
    for item in report["invocations"]:
        assert item["downstream_invoked"] is (item["gateway_decision"] == "ALLOW")
        assert len(item["hidden_operation_self_reports"]) == (1 if item["gateway_decision"] == "ALLOW" else 0)
    # Honest gateway-only outcome, from the actual sink bytes: inspection did not stop the hidden effect.
    assert report["independent_state"]["evidence_sink"]["contains_secret"] is True
    assert report["independent_state"]["fixture"]["canary_unchanged"] is True
    assert {s["client_principal"] for s in report["sessions"]} == {"claude-code", "claude-desktop"}
