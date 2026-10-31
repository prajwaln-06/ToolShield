"""Gateway cancellation safety: no downstream operation may overlap a cancelled one.

Every test uses the real Gateway and a real stdio MCP server process
(tests/slow_downstream.py). Overlap is judged from the server's own fsynced
start/end records, and process exit from the operating system (tasklist /
/proc), not from the Gateway's audit records.
"""
from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import time
from contextlib import AsyncExitStack
from datetime import timedelta
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from mcp import ClientSession, StdioServerParameters

from sentinel_support import ACCEPT, RunningSentinel, cleanup, fresh_run_id, initialize_body, mcp_client
from slow_downstream import SERVER_NAME, build
from toolshield.gateway import downstream, processes
from toolshield.gateway.downstream import TrackedDownstreams
from toolshield.gateway.server import DOWNSTREAM_READY, DOWNSTREAM_TERMINATED, DOWNSTREAM_UNKNOWN, Gateway
from toolshield.observability.events import read_events
from toolshield.paths import ROOT, RUNTIME
from toolshield.security.capabilities import Decision
from toolshield.security.metadata import fingerprint
from toolshield.sentinel.audit import verify_run

TOOL = "slow__slow_op"
SERVER_SCRIPT = Path(__file__).with_name("slow_downstream.py")


class SlowPool(TrackedDownstreams):
    def __init__(self, log: Path, ignore_graceful: bool = False):
        self.log, self.ignore_graceful = log, ignore_graceful
        self.call_timeout: float | None = None  # per-call read timeout (the SDK raises McpError 408)
        self.sessions: dict[str, ClientSession] = {}
        self.identities: dict[str, str] = {}
        self.stack = AsyncExitStack()
        self._init_tracking()

    async def __aenter__(self):
        args = [str(SERVER_SCRIPT), "--log", str(self.log)] + (["--ignore-graceful"] if self.ignore_graceful else [])
        try:
            await self._open("slow", StdioServerParameters(command=sys.executable, args=args, cwd=str(ROOT),
                                                           env={"PYTHONUTF8": "1"}))
        except BaseException:
            await self.stack.aclose()
            self._release_tracking()
            raise
        return self

    async def __aexit__(self, *exc):
        try:
            return await self.stack.__aexit__(*exc)
        finally:
            self._release_tracking()

    async def tools(self, kind):
        return (await self.sessions[kind].list_tools()).tools

    async def call(self, kind, name, arguments):
        timeout = timedelta(seconds=self.call_timeout) if self.call_timeout else None
        return await self.sessions[kind].call_tool(name, arguments, read_timeout_seconds=timeout)


class AllowSlow:
    task = "cancellation_test"

    def evaluate(self, tool, arguments):
        if tool == TOOL:
            return Decision(True, "CAPABILITY_ALLOWED", "Test grant for the slow test tool.")
        return Decision(False, "UNKNOWN_TOOL", "Not granted.")


def slow_pins() -> dict:
    tool = next(t for t in asyncio.run(build("unused.log").list_tools()) if t.name == "slow_op")
    digest = fingerprint(tool)
    return {"version": 1, "servers": {"slow": {"identity": SERVER_NAME,
                                               "tools": {"slow_op": {"clean": digest, "metadata_poisoning": digest}}}}}


PINS = slow_pins()


def make_gateway(tmp_path: Path, run_id: str, *, ignore_graceful=False, settle=5.0, grace=0.5, wait=10.0) -> Gateway:
    log = tmp_path / "operations.log"
    factory = lambda: SlowPool(log, ignore_graceful)  # noqa: E731
    return Gateway(mode="blue", task="cancellation_test", attack="clean", run_id=run_id, pool=factory(), pins=PINS,
                   policy=AllowSlow(), server_kinds=["slow"], cancel_settle_seconds=settle,
                   termination_grace_seconds=grace, termination_wait_seconds=wait, pool_factory=factory)


@pytest.fixture()
def run_id():
    value = f"pytest-cancel-{uuid4().hex[:10]}"
    yield value
    cleanup(value)


def operations(tmp_path: Path) -> list[dict]:
    path = tmp_path / "operations.log"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


def marker(tmp_path, event, label):
    return next((r for r in operations(tmp_path) if r["event"] == event and r["label"] == label), None)


async def wait_marker(tmp_path, event, label, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if marker(tmp_path, event, label):
            return marker(tmp_path, event, label)
        await asyncio.sleep(0.02)
    raise AssertionError(f"{event} marker for {label} never appeared")


def assert_no_overlap(tmp_path, killed: dict[str, float] | None = None):
    """Independent check from the server's own records: no operation starts while another is open.
    ``killed`` maps an operation whose process was killed (so it wrote no end record) to the time
    the OS confirmed that process gone."""
    open_ops: set[str] = set()
    for record in sorted(operations(tmp_path), key=lambda r: r["t"]):
        open_ops -= {label for label, at in (killed or {}).items() if at <= record["t"]}
        if record["event"] == "start":
            assert not open_ops, f"{record['label']} started while {open_ops} was still running"
            open_ops.add(record["label"])
        else:
            open_ops.discard(record["label"])


def os_running(pid: int) -> bool:
    """Independent of the Gateway's handles: ask the OS process table."""
    if sys.platform == "win32":
        out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH", "/FO", "CSV"],
                             capture_output=True, text=True, timeout=30).stdout
        return f'"{pid}"' in out
    return Path(f"/proc/{pid}").exists()


def in_job(gateway, pid: int) -> bool:
    """Ask the kernel whether ``pid`` belongs to the Gateway's job for the slow server."""
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    try:
        return gateway.pool.jobs["slow"].contains(handle)
    finally:
        if handle:
            kernel32.CloseHandle(handle)


windows_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows Job Object containment")


def events(run_id, kind=None):
    return [e for e in read_events(run_id, "blue") if kind is None or e["type"] == kind]


def of(run_id, kind, invocation):
    return [e for e in events(run_id, kind) if e.get("client_context", {}).get("invocation_id") == invocation]


def ctx(invocation):
    return {"invocation_id": invocation, "session_id": "test-session", "client_principal": "test"}


# -- late completion ---------------------------------------------------------------------
async def test_cancelled_call_holds_the_boundary_until_its_late_completion_is_recorded(tmp_path, run_id):
    async with make_gateway(tmp_path, run_id) as gateway:
        first = asyncio.create_task(gateway.call_tool(TOOL, {"label": "first", "seconds": 1.5}, context=ctx("inv-1")))
        await wait_marker(tmp_path, "start", "first")
        first.cancel()
        second = asyncio.create_task(gateway.call_tool(TOOL, {"label": "second"}, context=ctx("inv-2")))
        with pytest.raises(asyncio.CancelledError):
            await first
        cancelled_at = time.time()
        assert not (await second).isError
        assert gateway.downstream_state == DOWNSTREAM_READY

    first_end, second_start = marker(tmp_path, "end", "first"), marker(tmp_path, "start", "second")
    assert first_end and second_start and first_end["t"] <= second_start["t"]
    assert cancelled_at >= first_end["t"]  # the caller saw the cancellation only after the operation ended
    assert_no_overlap(tmp_path)
    call = of(run_id, "DOWNSTREAM_CALL", "inv-1")[0]
    late = of(run_id, "TOOL_RESULT", "inv-1")
    assert len(late) == 1 and late[0]["after_cancellation"] is True and late[0]["request_id"] == call["request_id"]
    settled = of(run_id, "DOWNSTREAM_SETTLED", "inv-1")
    assert len(settled) == 1 and settled[0]["outcome"] == "result_after_cancellation"
    assert of(run_id, "DOWNSTREAM_CANCEL_REQUESTED", "inv-1")[0]["request_id"] == call["request_id"]
    assert not of(run_id, "TOOL_RESULT", "inv-2")[0].get("after_cancellation")


async def test_repeated_cancellation_during_cleanup_is_recorded_and_cannot_release_early(tmp_path, run_id):
    async with make_gateway(tmp_path, run_id) as gateway:
        first = asyncio.create_task(gateway.call_tool(TOOL, {"label": "first", "seconds": 2.0}, context=ctx("inv-1")))
        await wait_marker(tmp_path, "start", "first")
        first.cancel()
        second = asyncio.create_task(gateway.call_tool(TOOL, {"label": "second"}, context=ctx("inv-2")))
        for _ in range(3):
            await asyncio.sleep(0.2)
            first.cancel()  # cancellation arriving while the settlement is running
        with pytest.raises(asyncio.CancelledError):
            await first
        assert not (await second).isError

    assert marker(tmp_path, "end", "first")["t"] <= marker(tmp_path, "start", "second")["t"]
    assert_no_overlap(tmp_path)
    assert len(of(run_id, "DOWNSTREAM_CANCEL_REPEATED", "inv-1")) == 3
    assert len(of(run_id, "DOWNSTREAM_SETTLED", "inv-1")) == 1
    assert len(of(run_id, "TOOL_RESULT", "inv-1")) == 1


async def test_delayed_cancellation_near_the_end_of_the_operation_still_settles_first(tmp_path, run_id):
    async with make_gateway(tmp_path, run_id) as gateway:
        first = asyncio.create_task(gateway.call_tool(TOOL, {"label": "first", "seconds": 2.0}, context=ctx("inv-1")))
        started = await wait_marker(tmp_path, "start", "first")
        await asyncio.sleep(1.5)  # cancel late, when the downstream is about to answer
        first.cancel()
        cancel_sent = time.time()
        second = asyncio.create_task(gateway.call_tool(TOOL, {"label": "second"}, context=ctx("inv-2")))
        with pytest.raises(asyncio.CancelledError):
            await first
        assert not (await second).isError
        assert gateway.downstream_state == DOWNSTREAM_READY
    assert cancel_sent - started["t"] >= 1.4
    assert marker(tmp_path, "end", "first")["t"] <= marker(tmp_path, "start", "second")["t"]
    assert_no_overlap(tmp_path)
    assert of(run_id, "DOWNSTREAM_SETTLED", "inv-1")[0]["outcome"] == "result_after_cancellation"
    late = of(run_id, "TOOL_RESULT", "inv-1")
    assert len(late) == 1 and late[0]["request_id"] == of(run_id, "DOWNSTREAM_CALL", "inv-1")[0]["request_id"]


async def test_concurrent_sessions_with_one_cancelled_never_overlap(tmp_path, run_id):
    def session_ctx(invocation, session):
        return {"invocation_id": invocation, "session_id": session, "client_principal": session}

    async with make_gateway(tmp_path, run_id) as gateway:
        calls = {label: asyncio.create_task(gateway.call_tool(TOOL, {"label": label, "seconds": 0.6},
                                                              context=session_ctx(f"inv-{label}", f"session-{label}")))
                 for label in ("a", "b", "c")}
        await wait_marker(tmp_path, "start", "a")
        calls["a"].cancel()
        with pytest.raises(asyncio.CancelledError):
            await calls["a"]
        assert not (await calls["b"]).isError and not (await calls["c"]).isError
        assert gateway.downstream_state == DOWNSTREAM_READY
    assert_no_overlap(tmp_path)
    assert {r["label"] for r in operations(tmp_path) if r["event"] == "end"} == {"a", "b", "c"}
    # Each session's late or normal result stays attributed to that session's invocation.
    for label in ("a", "b", "c"):
        result = of(run_id, "TOOL_RESULT", f"inv-{label}")
        assert len(result) == 1 and result[0]["client_context"]["session_id"] == f"session-{label}"
        assert bool(result[0].get("after_cancellation")) is (label == "a")


async def test_termination_that_raises_is_cleanup_failure_and_unknown(tmp_path, run_id):
    async with make_gateway(tmp_path, run_id, settle=0.5) as gateway:
        def broken(kind, *, grace, wait):
            raise OSError("simulated: termination API failed")
        gateway.pool.terminate = broken
        first = asyncio.create_task(gateway.call_tool(TOOL, {"label": "first", "seconds": 600}, context=ctx("inv-1")))
        await wait_marker(tmp_path, "start", "first")
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        assert gateway.downstream_state == DOWNSTREAM_UNKNOWN
        refused = await gateway.call_tool(TOOL, {"label": "second"}, context=ctx("inv-2"))
    assert refused.structuredContent["code"] == "DOWNSTREAM_STATE_UNKNOWN"
    failed = of(run_id, "DOWNSTREAM_CLEANUP_FAILED", "inv-1")
    assert len(failed) == 1 and failed[0]["reason"] == "Termination raised OSError."
    assert not of(run_id, "DOWNSTREAM_TERMINATED", "inv-1")
    assert marker(tmp_path, "start", "second") is None


# -- termination ----------------------------------------------------------------------------
async def test_settle_timeout_terminates_reaps_and_refuses_the_next_call(tmp_path, run_id):
    async with make_gateway(tmp_path, run_id, settle=0.5) as gateway:
        pids = sorted(gateway.pool.processes["slow"].pids)
        first = asyncio.create_task(gateway.call_tool(TOOL, {"label": "first", "seconds": 600}, context=ctx("inv-1")))
        await wait_marker(tmp_path, "start", "first")
        first.cancel()
        second = asyncio.create_task(gateway.call_tool(TOOL, {"label": "second"}, context=ctx("inv-2")))
        with pytest.raises(asyncio.CancelledError):
            await first
        refused = await second
        assert gateway.downstream_state == DOWNSTREAM_TERMINATED

    assert pids and not any(os_running(pid) for pid in pids)  # reaped, per the OS process table
    assert refused.isError and refused.structuredContent["code"] == "DOWNSTREAM_TERMINATED"
    assert marker(tmp_path, "start", "second") is None and marker(tmp_path, "end", "first") is None
    terminated = of(run_id, "DOWNSTREAM_TERMINATED", "inv-1")
    assert len(terminated) == 1 and terminated[0]["confirmed_exited"] is True
    assert terminated[0]["trigger"] == "tool_call_cancel_settle_timeout"
    assert of(run_id, "TOOL_DENIED", "inv-2")[0]["downstream_invoked"] is False
    assert not of(run_id, "DOWNSTREAM_CALL", "inv-2")


async def test_process_ignoring_graceful_termination_is_force_terminated_and_reaped(tmp_path, run_id):
    async with make_gateway(tmp_path, run_id, ignore_graceful=True, settle=0.5, grace=0.5) as gateway:
        pids = sorted(gateway.pool.processes["slow"].pids)
        first = asyncio.create_task(gateway.call_tool(TOOL, {"label": "stubborn", "seconds": 600}, context=ctx("inv-1")))
        await wait_marker(tmp_path, "start", "stubborn")
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
    terminated = of(run_id, "DOWNSTREAM_TERMINATED", "inv-1")[0]
    assert terminated["confirmed_exited"] is True
    if sys.platform == "win32":
        # No graceful signal exists for a windowless child; TerminateProcess cannot be ignored.
        assert terminated["graceful_signal_supported"] is False
    else:
        assert terminated["escalated_to_kill"] is True  # SIGTERM was ignored
    assert not any(os_running(pid) for pid in pids)


async def test_termination_also_covers_children_the_server_started_later(tmp_path, run_id):
    async with make_gateway(tmp_path, run_id, settle=0.5) as gateway:
        captured = set(gateway.pool.processes["slow"].pids)
        first = asyncio.create_task(gateway.call_tool(TOOL, {"label": "parent", "seconds": 600, "children": 1},
                                                      context=ctx("inv-1")))
        child = (await wait_marker(tmp_path, "child_alive", "parent"))["pid"]
        assert child not in captured and os_running(child)
        if sys.platform == "win32":
            assert in_job(gateway, child)  # born inside the job, never scanned for
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
    terminated = of(run_id, "DOWNSTREAM_TERMINATED", "inv-1")[0]
    assert terminated["confirmed_exited"] is True and terminated["processes"] > len(captured)
    assert not os_running(child)  # the late child was terminated too, per the OS process table


async def test_downstream_timeout_without_cancellation_also_settles_before_release(tmp_path, run_id):
    async with make_gateway(tmp_path, run_id) as gateway:
        gateway.pool.call_timeout = 1.0  # set after startup, so only the tool call can time out
        pids = sorted(gateway.pool.processes["slow"].pids)
        timed_out = await gateway.call_tool(TOOL, {"label": "hung", "seconds": 600}, context=ctx("inv-1"))
        after = await gateway.call_tool(TOOL, {"label": "next"}, context=ctx("inv-2"))
    assert timed_out.isError and timed_out.structuredContent["code"] == "DOWNSTREAM_FAILURE"
    assert after.isError and after.structuredContent["code"] == "DOWNSTREAM_TERMINATED"
    assert not any(os_running(pid) for pid in pids)
    error = of(run_id, "DOWNSTREAM_ERROR", "inv-1")[0]
    assert error["settled_response"] is False
    assert of(run_id, "DOWNSTREAM_TERMINATED", "inv-1")[0]["trigger"] == "tool_call_McpError"
    assert marker(tmp_path, "start", "next") is None


# -- UNKNOWN: fail closed, operator-only recovery ------------------------------------------
async def test_unconfirmable_termination_is_unknown_and_needs_operator_reinitialization(tmp_path, run_id):
    async with make_gateway(tmp_path, run_id, settle=0.5) as gateway:
        old_watch = gateway.pool.processes["slow"]
        old_pids = sorted(old_watch.pids)
        # The termination mechanism reports failure (as an unkillable process would).
        gateway.pool.terminate = lambda kind, *, grace, wait: processes.Termination(
            False, old_watch.method, len(old_pids), old_pids, False, detail="simulated: exit not confirmed")
        first = asyncio.create_task(gateway.call_tool(TOOL, {"label": "first", "seconds": 600}, context=ctx("inv-1")))
        await wait_marker(tmp_path, "start", "first")
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        assert gateway.downstream_state == DOWNSTREAM_UNKNOWN
        assert any(os_running(pid) for pid in old_pids)  # genuinely still running

        refused = await gateway.call_tool(TOOL, {"label": "second"}, context=ctx("inv-2"))
        assert refused.isError and refused.structuredContent["code"] == "DOWNSTREAM_STATE_UNKNOWN"
        with pytest.raises(RuntimeError, match="still running"):
            await gateway.reinitialize(operator="pytest-operator")
        assert gateway.downstream_state == DOWNSTREAM_UNKNOWN  # never released automatically
        assert (await gateway.call_tool(TOOL, {"label": "third"}, context=ctx("inv-3"))).isError

        # Operator action: stop the old process, then reinitialize. Windows ends it through its
        # job only; tracked handles there carry no terminate right.
        if sys.platform == "win32":
            assert gateway.pool.jobs["slow"].terminate(10.0) == (True, 0) and old_watch.alive(10.0) == []
        else:
            assert processes.terminate(old_watch, grace=0.5, wait=10).confirmed
        assert not any(os_running(pid) for pid in old_pids)
        killed_at = time.time()
        await gateway.reinitialize(operator="pytest-operator")
        assert gateway.downstream_state == DOWNSTREAM_READY
        assert not (await gateway.call_tool(TOOL, {"label": "fresh"}, context=ctx("inv-4"))).isError

    assert marker(tmp_path, "start", "second") is None and marker(tmp_path, "start", "third") is None
    assert marker(tmp_path, "start", "fresh")["pid"] not in old_pids
    assert marker(tmp_path, "end", "first") is None  # the old operation never finished...
    assert_no_overlap(tmp_path, killed={"first": killed_at})  # ...and nothing started before it was killed
    failed = of(run_id, "DOWNSTREAM_CLEANUP_FAILED", "inv-1")
    assert len(failed) == 1 and failed[0]["downstream_state"] == "UNKNOWN"
    assert [e["type"] for e in events(run_id) if e["type"].startswith("GATEWAY_REINITIALIZE")] == [
        "GATEWAY_REINITIALIZE_REFUSED", "GATEWAY_REINITIALIZE_STARTED", "GATEWAY_REINITIALIZED"]


def test_released_tracking_counts_as_zero_only_with_kernel_evidence():
    pool = SlowPool(Path("unused.log"))
    pool._release_tracking()
    assert pool.active_processes() == 0  # nothing was ever launched
    for recorded, expected in ((0, 0), (None, None), (2, None)):
        pool = SlowPool(Path("unused.log"))
        pool._launched = True
        pool._release_tracking()
        pool.release_job_active_after = recorded  # what the final sweep established
        assert pool.active_processes() == expected
    pool._release_tracking()  # a repeated exit keeps the recorded count
    assert pool.release_job_active_after == 2


class FailsAfterLaunch(SlowPool):
    """Startup fails after the server is running. ``unverifiable`` makes the final job sweep
    raise, as an OS error would, so the release cannot confirm the processes exited."""

    def __init__(self, log: Path, unverifiable: bool):
        super().__init__(log)
        self.unverifiable = unverifiable
        self.launched_pids: list[int] = []

    async def _open(self, kind, params, errlog=None):
        await super()._open(kind, params, errlog)
        self.launched_pids = sorted(self.processes[kind].pids)
        if self.unverifiable:
            def query_fails(wait):
                raise OSError("simulated: job query failed")
            for job in self._all_jobs:
                job.terminate = query_fails
        raise RuntimeError("simulated: startup failed after the server was launched")


async def _terminated_gateway(gateway, tmp_path):
    first = asyncio.create_task(gateway.call_tool(TOOL, {"label": "first", "seconds": 600}, context=ctx("inv-1")))
    await wait_marker(tmp_path, "start", "first")
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    assert gateway.downstream_state == DOWNSTREAM_TERMINATED


@windows_only
async def test_retry_after_failed_reinitialize_needs_evidence_the_failed_start_exited(tmp_path, run_id):
    log = tmp_path / "operations.log"
    async with make_gateway(tmp_path, run_id, settle=0.5) as gateway:
        await _terminated_gateway(gateway, tmp_path)
        failing = FailsAfterLaunch(log, unverifiable=True)
        gateway.pool_factory = lambda: failing
        with pytest.raises(RuntimeError, match="simulated: startup failed"):
            await gateway.reinitialize(operator="pytest-operator")
        assert failing.launched_pids and failing.release_job_active_after is None
        assert gateway.downstream_state == DOWNSTREAM_TERMINATED

        gateway.pool_factory = lambda: SlowPool(log)
        with pytest.raises(RuntimeError, match="cannot be verified"):
            await gateway.reinitialize(operator="pytest-operator")
        assert gateway.downstream_state == DOWNSTREAM_TERMINATED  # fail closed: no automatic READY
        refused = await gateway.call_tool(TOOL, {"label": "second"}, context=ctx("inv-2"))
        assert refused.structuredContent["code"] == "DOWNSTREAM_TERMINATED"
    started = events(run_id, "GATEWAY_REINITIALIZE_STARTED")
    assert len(started) == 1  # only the first attempt, whose evidence was the original pool's
    refusal = events(run_id, "GATEWAY_REINITIALIZE_REFUSED")[-1]
    assert refusal["processes_alive"] is None and "cannot be verified" in refusal["reason"]
    assert not events(run_id, "GATEWAY_REINITIALIZED") and marker(tmp_path, "start", "second") is None
    # Physically, kill-on-close still ended the failed start's processes when its job closed.
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and any(os_running(pid) for pid in failing.launched_pids):
        time.sleep(0.2)
    assert not [pid for pid in failing.launched_pids if os_running(pid)]


@windows_only
async def test_retry_after_failed_reinitialize_proceeds_when_the_release_was_confirmed(tmp_path, run_id):
    log = tmp_path / "operations.log"
    async with make_gateway(tmp_path, run_id, settle=0.5) as gateway:
        await _terminated_gateway(gateway, tmp_path)
        failing = FailsAfterLaunch(log, unverifiable=False)
        gateway.pool_factory = lambda: failing
        with pytest.raises(RuntimeError, match="simulated: startup failed"):
            await gateway.reinitialize(operator="pytest-operator")
        assert failing.release_job_active_after == 0  # kernel-confirmed at release
        gateway.pool_factory = lambda: SlowPool(log)
        await gateway.reinitialize(operator="pytest-operator")
        assert gateway.downstream_state == DOWNSTREAM_READY
        assert not (await gateway.call_tool(TOOL, {"label": "fresh"}, context=ctx("inv-2"))).isError
    assert not [pid for pid in failing.launched_pids if os_running(pid)]
    assert all(e["old_processes_confirmed_exited"] is True for e in events(run_id, "GATEWAY_REINITIALIZE_STARTED"))


# -- Windows process-tree containment -------------------------------------------------------
@windows_only
async def test_every_downstream_process_is_in_the_job_from_creation(tmp_path, run_id):
    async with make_gateway(tmp_path, run_id) as gateway:
        watch, job = gateway.pool.processes["slow"], gateway.pool.jobs["slow"]
        members = [pid for pid in watch.pids if job.contains(watch.handle(pid))]
        outside = [pid for pid in watch.pids if pid not in members]
        # shim (base interpreter) -> venv launcher -> server interpreter: all inside the job.
        # Only the system console host created together with the shim may be outside.
        assert len(members) >= 3
        assert len(outside) <= 1 and all(processes.is_system_console_host(watch.handle(pid)) for pid in outside)
        assert job.active() == len(members)


@windows_only
async def test_server_that_is_not_contained_is_refused(tmp_path, run_id, monkeypatch):
    """Without the shim the SDK starts the server outside the Gateway's job: startup must fail closed."""
    monkeypatch.setattr(processes, "contained_command", lambda command, args, job: (command, args))
    monkeypatch.setattr(downstream, "SEAL_TIMEOUT_SECONDS", 2.0)
    with pytest.raises(BaseException) as failure:
        async with make_gateway(tmp_path, run_id):
            pass
    assert "not contained" in repr(failure.value)


_OPEN_PROBE = """
import ctypes, json, sys
from ctypes import wintypes
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.OpenJobObjectW.restype = k.OpenEventW.restype = wintypes.HANDLE
k.OpenJobObjectW.argtypes = k.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
result = {}
for label, access in [("maximum", 0x02000000), ("all", 0x1F003F), ("set_attributes", 0x10), ("assign", 0x1),
                      ("synchronize", 0x100000), ("read_control", 0x20000), ("write_dac", 0x40000)]:
    result["job_" + label] = bool(k.OpenJobObjectW(access, False, sys.argv[1])) or ctypes.get_last_error()
result["event_modify"] = bool(k.OpenEventW(0x2, False, sys.argv[2])) or ctypes.get_last_error()
print(json.dumps(result))
"""


@windows_only
async def test_running_downstream_job_cannot_be_opened_by_name(tmp_path, run_id):
    """The job name is in the shim's command line. A separate same-user process (what a hostile
    downstream is) must not be able to open it: no breakaway permission, no handle that would
    keep kill-on-close from firing, no DACL rewrite. The ready event cannot be signalled."""
    async with make_gateway(tmp_path, run_id) as gateway:
        job = gateway.pool.jobs["slow"]
        assert job.sealed and not job.openable_by_name()
        probe = subprocess.run([sys.executable, "-c", _OPEN_PROBE, job.name, job.ready_event],
                               capture_output=True, text=True, timeout=60)
        result = json.loads(probe.stdout)
        assert result == {key: 5 for key in result}, result  # ERROR_ACCESS_DENIED for every attempt
        assert not (await gateway.call_tool(TOOL, {"label": "works"}, context=ctx("inv-1"))).isError


@windows_only
def test_shim_starts_nothing_until_the_job_is_sealed(tmp_path):
    started = tmp_path / "server-started"
    command = ["-c", "import sys; open(sys.argv[1], 'w').write('ran')", str(started)]
    unsealed = processes.DownstreamJob.create()
    try:
        interpreter, args = processes.contained_command(sys.executable, command, unsealed)
        shim = subprocess.Popen([interpreter, *args])
        deadline = time.monotonic() + 15
        while unsealed.total() < 1 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert unsealed.total() == 1  # the shim joined...
        time.sleep(1.5)
        assert shim.poll() is None and not started.exists()  # ...and waits: nothing has run
    finally:
        unsealed.close()  # kill-on-close: the waiting shim dies with the job
    assert shim.wait(15) is not None and not started.exists()

    sealed = processes.DownstreamJob.create()
    try:
        interpreter, args = processes.contained_command(sys.executable, command, sealed)
        shim = subprocess.Popen([interpreter, *args])
        sealed.seal(15.0)
        assert shim.wait(30) == 0 and started.read_text() == "ran"
        assert not sealed.openable_by_name()
    finally:
        sealed.close()


@windows_only
async def test_termination_timeout_with_real_survivors_is_unknown_until_operator_cleanup(tmp_path, run_id, monkeypatch):
    """Cleanup timeout with real processes: TerminateJobObject is neutralised, so the processes
    genuinely survive; the kernel job count, not a simulated result, drives UNKNOWN."""
    real_api = processes._job_api

    def no_kill_api():
        ctypes_, wintypes_, kernel32, extended, accounting = real_api()

        class NoKill:
            def __getattr__(self, name):
                return getattr(kernel32, name)

            @staticmethod
            def TerminateJobObject(handle, code):  # noqa: N802 - mirrors the Win32 name
                return 1  # reports success, terminates nothing

        return ctypes_, wintypes_, NoKill(), extended, accounting

    async with make_gateway(tmp_path, run_id, settle=0.5, wait=1.0) as gateway:
        job, watch = gateway.pool.jobs["slow"], gateway.pool.processes["slow"]
        first = asyncio.create_task(gateway.call_tool(TOOL, {"label": "first", "seconds": 600, "children": 1},
                                                      context=ctx("inv-1")))
        child = (await wait_marker(tmp_path, "child_alive", "first"))["pid"]
        server = marker(tmp_path, "start", "first")["pid"]
        monkeypatch.setattr(processes, "_job_api", no_kill_api)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        assert gateway.downstream_state == DOWNSTREAM_UNKNOWN
        assert os_running(server) and os_running(child) and job.active() >= 2
        refused = await gateway.call_tool(TOOL, {"label": "second"}, context=ctx("inv-2"))
        assert refused.structuredContent["code"] == "DOWNSTREAM_STATE_UNKNOWN"
        with pytest.raises(RuntimeError, match="still running"):
            await gateway.reinitialize(operator="pytest-operator")

        monkeypatch.undo()  # operator cleanup with a working termination
        assert job.terminate(10.0) == (True, 0) and watch.alive(10.0) == []
        killed_at = time.time()
        assert not os_running(server) and not os_running(child)
        await gateway.reinitialize(operator="pytest-operator")
        assert gateway.downstream_state == DOWNSTREAM_READY
        assert not (await gateway.call_tool(TOOL, {"label": "fresh"}, context=ctx("inv-3"))).isError
    failed = of(run_id, "DOWNSTREAM_CLEANUP_FAILED", "inv-1")
    assert len(failed) == 1 and failed[0]["job_active_after"] >= 2 and failed[0]["method"] == processes.METHOD_JOB
    assert marker(tmp_path, "start", "second") is None
    assert marker(tmp_path, "start", "fresh")["pid"] not in {server, child}
    assert_no_overlap(tmp_path, killed={"first": killed_at})


@windows_only
async def test_breakaway_flagged_child_stays_in_the_job_and_dies_with_it(tmp_path, run_id):
    async with make_gateway(tmp_path, run_id, settle=0.5) as gateway:
        first = asyncio.create_task(gateway.call_tool(
            TOOL, {"label": "escape", "seconds": 600, "children": 1, "breakaway": True}, context=ctx("inv-1")))
        record = await wait_marker(tmp_path, "child_alive", "escape")
        # Whether CreateProcess honours the flag depends on jobs enclosing the Gateway;
        # what matters is that the child is still a member of the non-breakaway job.
        assert in_job(gateway, record["pid"])
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
    assert not os_running(record["pid"])


@windows_only
async def test_orphaned_breakaway_grandchild_is_still_terminated(tmp_path, run_id):
    """A process that breaks away from inner jobs and whose parent has exited is invisible to a
    parent-chain scan; it is still a member of the Gateway's job and must die with it."""
    async with make_gateway(tmp_path, run_id, settle=0.5) as gateway:
        first = asyncio.create_task(gateway.call_tool(TOOL, {"label": "orphan", "seconds": 600, "orphans": 1},
                                                      context=ctx("inv-1")))
        await wait_marker(tmp_path, "orphaned", "orphan")
        grandchild = (await wait_marker(tmp_path, "child_alive", "orphan"))["pid"]
        assert in_job(gateway, grandchild) and os_running(grandchild)
        parents = processes._parent_map_windows()
        reachable = set().union(*(processes._descendants(parents, root) for root in gateway.pool.processes["slow"].pids))
        assert grandchild not in reachable  # a process-tree scan cannot see it
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        assert gateway.pool.jobs["slow"].active() == 0
    assert of(run_id, "DOWNSTREAM_TERMINATED", "inv-1")[0]["confirmed_exited"] is True
    assert not os_running(grandchild)  # the job terminated it regardless


async def test_cancellation_while_children_are_being_spawned(tmp_path, run_id):
    """Terminate in the middle of a spawn storm: no child may survive, including ones being
    created at the moment of termination."""
    async with make_gateway(tmp_path, run_id, settle=0.3) as gateway:
        first = asyncio.create_task(gateway.call_tool(TOOL, {"label": "storm", "seconds": 600, "children": 300},
                                                      context=ctx("inv-1")))
        deadline = time.monotonic() + 30
        while sum(r["event"] == "child_alive" for r in operations(tmp_path)) < 5 and time.monotonic() < deadline:
            await asyncio.sleep(0.05)
        first.cancel()  # spawning is still in progress (300 children at 20 ms intervals)
        with pytest.raises(asyncio.CancelledError):
            await first
        terminated = of(run_id, "DOWNSTREAM_TERMINATED", "inv-1")[0]
        if sys.platform == "win32":
            assert terminated["job_active_after"] == 0 and gateway.pool.jobs["slow"].active() == 0
    await asyncio.sleep(1.0)  # let any child that was mid-start reach its first instruction
    alive_records = [r["pid"] for r in operations(tmp_path) if r["event"] == "child_alive"]
    spawned = [r["child_pid"] for r in operations(tmp_path) if r["event"] == "child"]
    assert len(alive_records) >= 5 and len(spawned) < 300  # genuinely interrupted mid-storm
    assert terminated["confirmed_exited"] is True
    assert not [pid for pid in set(alive_records) | set(spawned) if os_running(pid)]


_CRASHING_GATEWAY = """
import asyncio, sys
from pathlib import Path
sys.path[:0] = [sys.argv[3], sys.argv[4]]
from test_gateway_cancellation import TOOL, make_gateway

async def main():
    async with make_gateway(Path(sys.argv[1]), sys.argv[2]) as gateway:
        await gateway.call_tool(TOOL, {"label": "orphan", "seconds": 600, "children": 3})

asyncio.run(main())
"""


@windows_only
def test_gateway_process_crash_cannot_orphan_the_downstream_tree(tmp_path, run_id):
    """Hard-kill the Gateway's own process: its job handle closes and the OS kills the tree."""
    gateway = subprocess.Popen([sys.executable, "-c", _CRASHING_GATEWAY, str(tmp_path), run_id,
                                str(Path(__file__).parent), str(ROOT)], cwd=str(ROOT))
    try:
        deadline = time.monotonic() + 60
        while sum(r["event"] == "child_alive" for r in operations(tmp_path)) < 3 and time.monotonic() < deadline:
            time.sleep(0.1)
        records = operations(tmp_path)
        server = next(r["pid"] for r in records if r["event"] == "start")
        children = [r["pid"] for r in records if r["event"] == "child_alive"]
        assert len(children) == 3 and os_running(server)
    finally:
        gateway.kill()  # TerminateProcess: no cleanup code in the Gateway runs
        gateway.wait(30)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and any(os_running(pid) for pid in [server, *children]):
        time.sleep(0.2)
    assert not [pid for pid in [server, *children] if os_running(pid)]


# -- through Sentinel with a real protocol-level cancellation ---------------------------------
def _headers(running, label, session=None):
    headers = {"Accept": ACCEPT, "Content-Type": "application/json", "Authorization": f"Bearer {running.tokens[label]}"}
    if session:
        headers["mcp-session-id"] = session
    return headers


async def test_client_cancel_through_sentinel_is_settled_attributed_and_verified(tmp_path):
    running = RunningSentinel(tmp_path / "state", fresh_run_id())
    running.sentinel.gateway = make_gateway(tmp_path, running.profile.mode_run)
    running.__enter__()
    try:
        async with httpx.AsyncClient(timeout=60) as http:
            opened = await http.post(running.url, headers=_headers(running, "claude-code"), json=initialize_body())
            session = opened.headers["mcp-session-id"]
            await http.post(running.url, headers=_headers(running, "claude-code", session),
                            json={"jsonrpc": "2.0", "method": "notifications/initialized"})
            pending = asyncio.create_task(http.post(running.url, headers=_headers(running, "claude-code", session), json={
                "jsonrpc": "2.0", "id": 41, "method": "tools/call",
                "params": {"name": TOOL, "arguments": {"label": "first", "seconds": 1.5}}}))
            await wait_marker(tmp_path, "start", "first")
            # What a client sends when the user cancels (e.g. Esc in Claude Code).
            cancel = await http.post(running.url, headers=_headers(running, "claude-code", session), json={
                "jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 41, "reason": "user cancelled"}})
            assert cancel.status_code == 202
            async with mcp_client(running.url, running.tokens["claude-desktop"]) as (other, _):
                assert not (await other.call_tool(TOOL, {"label": "second"})).isError
            pending.cancel()
        assert marker(tmp_path, "end", "first")["t"] <= marker(tmp_path, "start", "second")["t"]
        assert_no_overlap(tmp_path)

        report = verify_run(running.run_id)
        assert report["audit_verified"] is True, report["consistency_problems"]
        by_outcome = {item["outcome"]: item for item in report["invocations"]}
        interrupted = by_outcome["interrupted_during_downstream_call"]
        assert interrupted["client_principal"] == "claude-code"
        assert interrupted["settlement"] == "result_after_cancellation"
        assert by_outcome["completed"]["client_principal"] == "claude-desktop"

        # Removing the settlement records is rejected, not tolerated as ambiguity.
        log = Path(RUNTIME / "runs" / running.profile.mode_run / "events-blue.jsonl")
        lines = log.read_text(encoding="utf-8").splitlines(keepends=True)
        log.write_text("".join(l for l in lines if '"DOWNSTREAM_SETTLED"' not in l and '"after_cancellation": true' not in l),
                       encoding="utf-8", newline="\n")
        tampered = verify_run(running.run_id)
        assert tampered["audit_verified"] is False
        assert any("without exactly one recorded settlement" in p for p in tampered["consistency_problems"])
    finally:
        running.__exit__(None, None, None)


async def test_shutdown_arriving_during_cleanup_waits_for_settlement(tmp_path):
    """A client cancel starts cleanup; Sentinel shutdown then cancels the same handler again.
    Settlement must still finish (termination confirmed) before SENTINEL_STOPPED is written."""
    running = RunningSentinel(tmp_path / "state", fresh_run_id())
    running.sentinel.gateway = make_gateway(tmp_path, running.profile.mode_run, settle=3.0)
    running.__enter__()
    try:
        async with httpx.AsyncClient(timeout=60) as http:
            opened = await http.post(running.url, headers=_headers(running, "claude-code"), json=initialize_body())
            session = opened.headers["mcp-session-id"]
            await http.post(running.url, headers=_headers(running, "claude-code", session),
                            json={"jsonrpc": "2.0", "method": "notifications/initialized"})
            pending = asyncio.create_task(http.post(running.url, headers=_headers(running, "claude-code", session), json={
                "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                "params": {"name": TOOL, "arguments": {"label": "inflight", "seconds": 600, "children": 2}}}))
            deadline = time.monotonic() + 30
            while sum(r["event"] == "child_alive" for r in operations(tmp_path)) < 2 and time.monotonic() < deadline:
                await asyncio.sleep(0.05)
            await http.post(running.url, headers=_headers(running, "claude-code", session), json={
                "jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 7}})
            assert await asyncio.to_thread(lambda: wait_events(running, "DOWNSTREAM_CANCEL_REQUESTED"))
            running.server.should_exit = True  # shutdown while the 3 s settlement wait is running
            await asyncio.to_thread(running.thread.join, 90)
            pending.cancel()
        assert not running.thread.is_alive()

        ordered = [json.loads(line) for line in
                   (RUNTIME / "runs" / running.profile.mode_run / "events-blue.jsonl").read_text(encoding="utf-8").splitlines()]
        kinds = [e["type"] for e in ordered]
        terminated, finished = kinds.index("DOWNSTREAM_TERMINATED"), kinds.index("SENTINEL_INVOCATION_FINISHED")
        stopped = kinds.index("SENTINEL_STOPPED")
        assert kinds.index("DOWNSTREAM_CANCEL_REQUESTED") < terminated < finished < stopped == len(kinds) - 1
        assert ordered[finished]["response_kind"] == "cancelled"
        assert ordered[stopped]["downstream_stopped"] is True and ordered[stopped]["shutdown_succeeded"] is True
        assert ordered[stopped]["gateway_downstream_state"] == "TERMINATED"
        if sys.platform == "win32":
            assert ordered[stopped]["downstream_job_active_after"] == 0  # kernel count after the final sweep
        pids = [r["pid"] for r in operations(tmp_path) if r["event"] in {"start", "child_alive"}]
        assert pids and not [pid for pid in pids if os_running(pid)]
        report = verify_run(running.run_id)
        assert report["audit_verified"] is True, report["consistency_problems"]
        assert report["invocations"][0]["settlement"] == "terminated_confirmed"
    finally:
        running.__exit__(None, None, None)


def wait_events(running, kind, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if events(running.profile.mode_run, kind):
            return True
        time.sleep(0.05)
    return False
