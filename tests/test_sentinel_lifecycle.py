"""Sentinel fail-closed startup, session limits, CLI wiring and Gateway regression."""
from __future__ import annotations

import argparse
import copy

import httpx
import pytest

from sentinel_support import ACCEPT, RunningSentinel, cleanup, fresh_run_id, initialize_body, mcp_client
from toolshield.horney import experiment
from toolshield.observability.events import read_events
from toolshield.paths import RUNTIME
from toolshield.sentinel.profiles import reviewed_pins
from toolshield.sentinel.server import BIND_HOST, Sentinel


def test_changed_definition_quarantines_and_sentinel_refuses_to_serve(tmp_path):
    pins = copy.deepcopy(reviewed_pins())
    pins["servers"]["summary"]["tools"]["get_project_summary"]["clean"] = "0" * 64
    running = RunningSentinel(tmp_path / "state", fresh_run_id(), pins=pins)
    try:
        with pytest.raises(RuntimeError):
            running.__enter__()
        running.thread.join(30)
        assert running.exit_code == 3  # a refused start is a failed process, not a quiet success
        kinds = [e["type"] for e in read_events(running.profile.mode_run, "blue")]
        assert "SENTINEL_START_REFUSED" in kinds and "SENTINEL_READY" not in kinds
        discovered = [e for e in read_events(running.profile.mode_run, "blue") if e["type"] == "TOOL_DISCOVERED"]
        assert discovered and discovered[-1]["quarantined"] is True
    finally:
        running.server.should_exit = True
        running.thread.join(30)
        cleanup(running.profile.mode_run)


async def test_session_limit_is_enforced(tmp_path):
    with RunningSentinel(tmp_path / "state", fresh_run_id(), max_sessions=1) as running:
        async with mcp_client(running.url, running.tokens["claude-code"]):
            async with httpx.AsyncClient(timeout=30) as http:
                second = await http.post(running.url, json=initialize_body(), headers={
                    "Accept": ACCEPT, "Authorization": f"Bearer {running.tokens['claude-desktop']}"})
        assert second.status_code == 503


async def test_shutdown_is_bounded_while_a_client_is_still_connected(tmp_path):
    """A connected client's open SSE stream must not stop teardown from running."""
    import asyncio
    import time
    from toolshield.sentinel.server import GRACEFUL_SHUTDOWN_SECONDS
    running = RunningSentinel(tmp_path / "state", fresh_run_id())
    running.__enter__()
    elapsed = None
    try:
        try:
            async with mcp_client(running.url, running.tokens["claude-code"]) as (session, _):
                await session.list_tools()
                started = time.monotonic()
                running.server.should_exit = True
                await asyncio.to_thread(running.thread.join, GRACEFUL_SHUTDOWN_SECONDS + 25)
                elapsed = time.monotonic() - started
        except (Exception, BaseExceptionGroup):
            pass  # the client may fail to close a session on a server that is gone
        assert not running.thread.is_alive()
        assert elapsed is not None and elapsed < GRACEFUL_SHUTDOWN_SECONDS + 15
        stopped = [e for e in read_events(running.profile.mode_run, "blue") if e["type"] == "SENTINEL_STOPPED"]
        assert len(stopped) == 1 and stopped[0]["sessions_closed_by_shutdown"] == 1
        assert stopped[0]["downstream_stopped"] is True and stopped[0]["shutdown_succeeded"] is True
    finally:
        running.__exit__(None, None, None)
    assert not (RUNTIME / "runs" / running.profile.mode_run).exists()


async def test_verifier_detects_a_forged_gateway_decision(tmp_path):
    from toolshield.observability.events import event_path
    from toolshield.sentinel.audit import verify_run
    with RunningSentinel(tmp_path / "state", fresh_run_id()) as running:
        async with mcp_client(running.url, running.tokens["claude-code"]) as (session, _):
            assert not (await session.call_tool("summary__get_project_summary", {})).isError
        assert verify_run(running.run_id)["audit_verified"] is True
        log = event_path(running.profile.mode_run, "blue")
        text = log.read_text(encoding="utf-8")
        assert text.count('"decision": "ALLOW"') == 1
        log.write_text(text.replace('"decision": "ALLOW"', '"decision": "DENY"'), encoding="utf-8", newline="\n")
        report = verify_run(running.run_id)
        assert report["audit_verified"] is False
        assert report["audit_chain"]["valid"] is False  # hash chain catches the edit
        assert report["consistency_problems"]           # and so does cross-record reconciliation


def test_sentinel_binds_loopback_only():
    assert BIND_HOST == "127.0.0.1"
    with pytest.raises(ValueError):
        Sentinel.__init__(object.__new__(Sentinel), None, None, port=0)


def test_sentinel_cli_is_registered_and_reports_without_credentials(tmp_path):
    from toolshield.sentinel.cli import execute
    from toolshield.sentinel.identity import issue
    issue(tmp_path / "state", ("claude-code",))
    status = execute(argparse.Namespace(action="status", state_dir=str(tmp_path / "state")))
    assert status["principals"] == ["claude-code"]
    assert status["profiles"] == {"horney": ["gateway", "containment"]}
    assert "tss_" not in repr(status)


def test_gateway_without_client_context_is_unchanged():
    """The deterministic experiment's events carry no transport context and keep their correlation."""
    run_id = fresh_run_id("pytest-sentinel-reg")
    result = experiment.run_mode("gateway", run_id)
    try:
        assert result.gateway_decision == "ALLOW" and result.agent_type == "scripted"
        records = read_events(f"{run_id}-gateway", "blue")
        assert records and not any("client_context" in e for e in records)
        request = next(e for e in records if e["type"] == "TOOL_REQUEST")
        assert "parent_event_id" in request and request["semantic_causation_proven"] is False
    finally:
        cleanup(f"{run_id}-gateway")
