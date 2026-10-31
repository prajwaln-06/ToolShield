"""Session lifecycle audit: every session end is recorded once, with an accurate reason.

Also guards the private SDK contract (``_discard_session``) that the recording
depends on, the shutdown ordering, downstream-exit verification, transport
rejection auditing, interrupted invocations and in-memory pruning.
"""
from __future__ import annotations

import asyncio
import inspect
import subprocess
import sys
import time

import httpx
import pytest

from sentinel_support import ACCEPT, RunningSentinel, fresh_run_id, initialize_body, mcp_client
from toolshield.observability.events import event_path, read_events
from toolshield.sentinel import server as sentinel_server
from toolshield.sentinel.audit import verify_run

TOOL = "summary__get_project_summary"


def events(running, kind=None):
    records = read_events(running.profile.mode_run, "blue")
    return [e for e in records if kind is None or e["type"] == kind]


def chain_order(running):
    """Records in hash-chain order (timestamps can tie)."""
    import json
    lines = event_path(running.profile.mode_run, "blue").read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines]


def wait_for(predicate, timeout=20.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.1)
    return False


def headers(running, label, session=None):
    result = {"Accept": ACCEPT, "Content-Type": "application/json", "Authorization": f"Bearer {running.tokens[label]}"}
    if session:
        result["mcp-session-id"] = session
    return result


def raw_session(running, label="claude-code") -> str:
    """Open and initialize a session without a GET stream (so the SDK idle timer can run)."""
    with httpx.Client(timeout=30) as client:
        response = client.post(running.url, headers=headers(running, label), json=initialize_body())
        assert response.status_code == 200
        session = response.headers["mcp-session-id"]
        ack = client.post(running.url, headers=headers(running, label, session),
                          json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        assert ack.status_code == 202
    return session


def stop(running):
    running.server.should_exit = True
    running.thread.join(60)
    assert not running.thread.is_alive()


def closes(running, session):
    return [e for e in events(running, "SENTINEL_SESSION_CLOSED") if e["session_id"] == session]


# -- private SDK contract --------------------------------------------------------
def test_private_sdk_contract_is_still_what_sentinel_relies_on():
    from importlib.metadata import version
    from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
    assert version("mcp") == "1.30.0", "Re-review AuditedSessionManager before changing the pinned SDK."
    method = StreamableHTTPSessionManager._discard_session
    assert inspect.iscoroutinefunction(method)
    assert list(inspect.signature(method).parameters) == ["self", "session_id", "transport"]
    assert issubclass(sentinel_server.AuditedSessionManager, StreamableHTTPSessionManager)


# -- close reasons -----------------------------------------------------------------
async def test_explicit_delete_records_exactly_one_close_and_prunes_memory(tmp_path):
    with RunningSentinel(tmp_path / "state", fresh_run_id()) as running:
        async with mcp_client(running.url, running.tokens["claude-code"]) as (session, get_id):
            assert not (await session.call_tool(TOOL, {})).isError
            session_id = get_id()
            assert session_id in running.sentinel.sessions
            assert session_id in running.sentinel.gateway.session_results
        assert wait_for(lambda: closes(running, session_id))
        time.sleep(0.5)  # the SDK discards a DELETEd session twice; the second must be a no-op
        recorded = closes(running, session_id)
        assert len(recorded) == 1
        assert recorded[0]["reason"] == "client_terminated"
        assert recorded[0]["client_principal"] == "claude-code"
        assert recorded[0]["observed_via"] == "sdk_session_discard"
        # Pruned from memory...
        assert session_id not in running.sentinel.sessions
        assert session_id not in running.sentinel.gateway.session_results
        # ...without weakening verification, which reads only the log.
        report = verify_run(running.run_id)
        assert report["audit_verified"] is True, report["consistency_problems"]
        audited = next(s for s in report["sessions"] if s["session_id"] == session_id)
        assert audited["closed"] is True and audited["close_reason"] == "client_terminated"
        assert [i["outcome"] for i in report["invocations"]] == ["completed"]


def test_idle_timeout_records_exactly_one_close_and_late_use_is_audited(tmp_path):
    with RunningSentinel(tmp_path / "state", fresh_run_id(), session_idle_seconds=1) as running:
        session_id = raw_session(running)
        assert wait_for(lambda: closes(running, session_id), timeout=15)
        time.sleep(1.5)  # allow the SDK's second discard of the same session
        recorded = closes(running, session_id)
        assert len(recorded) == 1 and recorded[0]["reason"] == "idle_timeout"
        assert session_id not in running.sentinel.sessions
        with httpx.Client(timeout=30) as client:
            late = client.post(running.url, headers=headers(running, "claude-code", session_id),
                               json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert late.status_code == 404
        rejected = [e for e in events(running, "SENTINEL_REQUEST_REJECTED") if e.get("presented_session_id") == session_id]
        assert rejected and rejected[-1]["reason"] == "session_closed" and rejected[-1]["stage"] == "transport"
        assert verify_run(running.run_id)["audit_verified"] is True


async def test_shutdown_closes_every_session_before_stopped_and_verifies_downstream_exit(tmp_path):
    running = RunningSentinel(tmp_path / "state", fresh_run_id())
    running.__enter__()
    try:
        raw = raw_session(running, "claude-desktop")
        try:
            async with mcp_client(running.url, running.tokens["claude-code"]) as (session, get_id):
                await session.list_tools()
                live = get_id()
                await asyncio.to_thread(stop, running)
        except (Exception, BaseExceptionGroup):
            pass  # the client cannot DELETE on a server that is gone
        ordered = chain_order(running)
        stopped_at = next(n for n, e in enumerate(ordered) if e["type"] == "SENTINEL_STOPPED")
        for session_id, principal in ((raw, "claude-desktop"), (live, "claude-code")):
            positions = [n for n, e in enumerate(ordered)
                         if e["type"] == "SENTINEL_SESSION_CLOSED" and e["session_id"] == session_id]
            assert len(positions) == 1 and positions[0] < stopped_at
            assert ordered[positions[0]]["reason"] == "server_shutdown"
            assert ordered[positions[0]]["client_principal"] == principal
        stopped = ordered[stopped_at]
        assert stopped["ready"] is True and stopped["shutdown_error"] is None
        assert stopped["sessions_closed_by_shutdown"] == 2 and stopped["sessions_swept"] == 0
        assert stopped["downstream_exit_clean"] is True
        assert stopped["downstream_processes_tracked"] >= 1 and stopped["downstream_processes_alive"] == 0
        assert stopped["downstream_stopped"] is True and stopped["shutdown_succeeded"] is True
        assert stopped_at == len(ordered) - 1  # nothing is recorded after the stop
        report = verify_run(running.run_id)
        assert report["audit_verified"] is True, report["consistency_problems"]
        assert report["server_stop"]["downstream_stopped"] is True
    finally:
        running.__exit__(None, None, None)


def test_downstream_that_survives_shutdown_is_reported_not_hidden(tmp_path):
    """A real process started during Gateway startup that outlives teardown must make
    downstream_stopped false; the OS check, not the clean context exit, decides."""
    running = RunningSentinel(tmp_path / "state", fresh_run_id())
    pool = running.sentinel.gateway.pool
    original = pool.__aenter__
    stuck: list[subprocess.Popen] = []

    async def enter_and_leak():
        result = await original()
        stuck.append(subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"]))
        return result

    pool.__aenter__ = enter_and_leak
    running.__enter__()
    try:
        stop(running)
        stopped = events(running, "SENTINEL_STOPPED")[-1]
        assert stopped["downstream_exit_clean"] is True       # the SDK's teardown returned normally...
        assert stopped["downstream_processes_alive"] >= 1     # ...but a tracked process is still running
        assert stopped["downstream_stopped"] is False and stopped["shutdown_succeeded"] is False
    finally:
        for process in stuck:
            process.kill()
            process.wait(10)
        running.__exit__(None, None, None)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows Job Object shutdown evidence")
def test_unconfirmed_final_job_sweep_is_not_reported_as_a_clean_stop(tmp_path):
    """Windows: if the final kernel job count cannot be taken, the stop is unverifiable.
    Process handles reporting exit are not enough: they cannot see untracked job members."""
    running = RunningSentinel(tmp_path / "state", fresh_run_id())
    pool = running.sentinel.gateway.pool
    original = pool.__aenter__
    pids: list[int] = []

    def query_fails(wait):
        raise OSError("simulated: job query failed")

    async def enter_then_break_the_sweep():
        result = await original()
        pids.extend(pid for watch in pool.processes.values() for pid in watch.pids)
        for job in pool._all_jobs:
            job.terminate = query_fails
        return result

    pool.__aenter__ = enter_then_break_the_sweep
    running.__enter__()
    try:
        stop(running)
        stopped = events(running, "SENTINEL_STOPPED")[-1]
        assert stopped["downstream_exit_clean"] is True and stopped["downstream_job_active_after"] is None
        assert stopped["downstream_stopped"] is None and stopped["shutdown_succeeded"] is False
        report = verify_run(running.run_id)
        assert report["server_stop"]["downstream_stopped"] is None
        assert report["server_stop"]["shutdown_succeeded"] is False
        # Physically the processes still end: closing the job handle kills its members.
        running_now = lambda: [pid for pid in pids if f'"{pid}"' in subprocess.run(  # noqa: E731
            ["tasklist", "/FI", f"PID eq {pid}", "/NH", "/FO", "CSV"], capture_output=True, text=True).stdout]
        assert pids and wait_for(lambda: not running_now(), timeout=15)
    finally:
        running.__exit__(None, None, None)


# -- authenticated transport rejections -------------------------------------------
async def test_session_hijack_attempt_is_audited_with_both_principals(tmp_path):
    with RunningSentinel(tmp_path / "state", fresh_run_id()) as running:
        async with mcp_client(running.url, running.tokens["claude-code"]) as (session, get_id):
            session_id = get_id()
            async with httpx.AsyncClient(timeout=30) as http:
                hijack = await http.post(running.url, headers=headers(running, "claude-desktop", session_id),
                                         json={"jsonrpc": "2.0", "id": 5, "method": "tools/list"})
            assert hijack.status_code == 404
        rejected = [e for e in events(running, "SENTINEL_REQUEST_REJECTED") if e.get("presented_session_id") == session_id]
        assert len(rejected) == 1
        assert rejected[0]["reason"] == "session_owned_by_other_principal"
        assert rejected[0]["client_principal"] == "claude-desktop" and rejected[0]["http_status"] == 404
        report = verify_run(running.run_id)
        assert report["rejections"].get("transport:session_owned_by_other_principal") == 1
        assert report["audit_verified"] is True


async def test_oversized_body_and_session_cap_are_audited(tmp_path):
    with RunningSentinel(tmp_path / "state", fresh_run_id(), max_sessions=1) as running:
        body = initialize_body()
        body["params"]["padding"] = "x" * (300 * 1024)
        async with httpx.AsyncClient(timeout=30) as http:
            assert (await http.post(running.url, headers=headers(running, "claude-code"), json=body)).status_code == 413
            async with mcp_client(running.url, running.tokens["claude-code"]):
                capped = await http.post(running.url, headers=headers(running, "claude-desktop"), json=initialize_body())
                assert capped.status_code == 503
        by_reason = {e["reason"]: e for e in events(running, "SENTINEL_REQUEST_REJECTED")}
        assert by_reason["body_too_large"]["client_principal"] == "claude-code"
        assert by_reason["body_too_large"]["http_status"] == 413
        assert by_reason["session_limit"]["client_principal"] == "claude-desktop"
        assert by_reason["session_limit"]["http_status"] == 503
        raw_log = event_path(running.profile.mode_run, "blue").read_text(encoding="utf-8")
        assert "x" * 1000 not in raw_log and running.tokens["claude-code"] not in raw_log


def test_rejection_counters_are_per_reason(tmp_path, monkeypatch):
    monkeypatch.setattr(sentinel_server, "REJECTION_EVENTS_PER_REASON", 2)
    with RunningSentinel(tmp_path / "state", fresh_run_id()) as running:
        with httpx.Client(timeout=30) as client:
            for _ in range(5):
                assert client.post(running.url, headers={"Accept": ACCEPT}, json=initialize_body()).status_code == 401
            # A different reason after the first one is saturated is still recorded.
            origin = client.post(running.url, headers={**headers(running, "claude-code"), "Origin": "http://x.test"},
                                 json=initialize_body())
            assert origin.status_code == 403
        rejected = events(running, "SENTINEL_REQUEST_REJECTED")
        assert [e["rejection_number"] for e in rejected if e["reason"] == "missing_credential"] == [1, 2]
        assert [e["reason"] for e in events(running, "SENTINEL_REJECTION_LOGGING_SUPPRESSED")] == ["missing_credential"]
        assert [e["reason"] for e in rejected if e["reason"] == "origin_header_present"] == ["origin_header_present"]


# -- interrupted invocations -------------------------------------------------------
async def test_call_cancelled_by_shutdown_is_reported_as_interrupted(tmp_path):
    running = RunningSentinel(tmp_path / "state", fresh_run_id())
    pool = running.sentinel.gateway.pool

    async def never_returns(kind, name, arguments):
        await asyncio.sleep(3600)  # a downstream call still in flight at shutdown

    pool.call = never_returns
    running.sentinel.gateway.cancel_settle_seconds = 1.0  # it never answers: force the termination path
    running.__enter__()
    try:
        async def call():
            async with mcp_client(running.url, running.tokens["claude-code"]) as (session, _):
                await session.call_tool(TOOL, {})

        task = asyncio.create_task(call())
        assert await asyncio.to_thread(wait_for, lambda: events(running, "DOWNSTREAM_CALL"))
        await asyncio.to_thread(stop, running)
        with pytest.raises((Exception, BaseExceptionGroup)):
            await asyncio.wait_for(task, 30)
        finished = events(running, "SENTINEL_INVOCATION_FINISHED")
        assert len(finished) == 1
        assert finished[0]["response_kind"] == "cancelled" and finished[0]["interrupted"] is True
        assert finished[0]["server_stopping"] is True
        # The in-flight downstream operation was settled -- here by terminating the real
        # Horney server and confirming its exit -- before the cancellation was reported.
        terminated = events(running, "DOWNSTREAM_TERMINATED")
        assert len(terminated) == 1 and terminated[0]["confirmed_exited"] is True
        assert terminated[0]["client_context"]["invocation_id"] == finished[0]["invocation_id"]
        report = verify_run(running.run_id)
        assert report["audit_verified"] is True, report["consistency_problems"]
        assert report["totals"]["interrupted"] == 1
        assert report["invocations"][0]["outcome"] == "interrupted_during_downstream_call"
        assert report["invocations"][0]["settlement"] == "terminated_confirmed"
        assert report["server_stop"]["shutdown_succeeded"] is True
        assert report["server_stop"]["downstream_stopped"] is True
    finally:
        running.__exit__(None, None, None)


# -- anomalies and tampering -------------------------------------------------------
async def test_duplicate_session_id_is_recorded_as_anomaly_not_merged(tmp_path):
    with RunningSentinel(tmp_path / "state", fresh_run_id()) as running:
        async with mcp_client(running.url, running.tokens["claude-code"]) as (session, get_id):
            session_id = get_id()
            # The SDK never reissues an ID; simulate it at the only place Sentinel learns of one.
            running.sentinel.session_opened(session_id, "claude-desktop", "127.0.0.1")
            assert running.sentinel.sessions[session_id]["principal"] == "claude-code"
        opened = [e for e in events(running, "SENTINEL_SESSION_OPENED") if e["session_id"] == session_id]
        anomaly = events(running, "SENTINEL_SESSION_ANOMALY")
        assert len(opened) == 1
        assert anomaly[0]["anomaly"] == "duplicate_session_id" and anomaly[0]["client_principal"] == "claude-desktop"
        report = verify_run(running.run_id)
        assert report["session_anomalies"][0]["session_id"] == session_id
        # Reuse of a recently closed (already pruned) ID is flagged too.
        running.sentinel.session_opened(session_id, "claude-code", "127.0.0.1")
        assert len(events(running, "SENTINEL_SESSION_ANOMALY")) == 2


async def test_removing_a_close_record_is_detected(tmp_path):
    running = RunningSentinel(tmp_path / "state", fresh_run_id())
    running.__enter__()
    try:
        raw_session(running)
        stop(running)
        assert verify_run(running.run_id)["audit_verified"] is True
        log = event_path(running.profile.mode_run, "blue")
        lines = log.read_text(encoding="utf-8").splitlines(keepends=True)
        log.write_text("".join(l for l in lines if '"SENTINEL_SESSION_CLOSED"' not in l), encoding="utf-8", newline="\n")
        report = verify_run(running.run_id)
        assert report["audit_verified"] is False
        assert report["audit_chain"]["valid"] is False
        assert any("not closed before SENTINEL_STOPPED" in p for p in report["consistency_problems"])
    finally:
        running.__exit__(None, None, None)
