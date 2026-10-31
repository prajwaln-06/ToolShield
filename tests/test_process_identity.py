"""Windows process identity: a stale parent-PID record must never make an unrelated process
look like a Gateway descendant, and nothing outside the Gateway's job is ever terminated.

Toolhelp and the kernel keep a process's *creator* PID forever; after the creator exits,
Windows reuses that PID. These tests use real processes. Where a stale record is needed,
only the recorded parent PID number is substituted (exactly what goes stale in reality);
creation and exit times always come from the kernel through real handles.
"""
from __future__ import annotations

import asyncio
import ctypes
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

import pytest

from test_gateway_cancellation import TOOL, ctx, make_gateway, of, os_running, wait_marker
from sentinel_support import cleanup
from toolshield.gateway import processes
from toolshield.observability.events import read_events

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows process identity")

BASE = getattr(sys, "_base_executable", None) or sys.executable  # no venv launcher in front
SLEEPER = "import time; time.sleep(600)"
_SPAWN_ORPHAN = ("import subprocess, sys\n"
                 "p = subprocess.Popen([sys.executable, '-c', sys.argv[2]], creationflags=0x00000008 | 0x00000200,"
                 " stdin=-3, stdout=-3, stderr=-3)\n"
                 "open(sys.argv[1], 'w').write(str(p.pid))\n")


REAL_PARENT_MAP, REAL_PARENT_PID, REAL_TIMES = processes._parent_map_windows, processes._parent_pid, processes._times


def pid_of(handle) -> int:
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.GetProcessId.argtypes = [wintypes.HANDLE]
    return kernel32.GetProcessId(handle)


def created_of(pid: int) -> int | None:
    """Creation time read through a query-only handle (closed again), or None."""
    _, kernel32, _, _ = processes._win32()
    handle = kernel32.OpenProcess(processes._TRACK_ACCESS, False, pid)
    if not handle:
        return None
    try:
        times = REAL_TIMES(handle)
        return times[0] if times else None
    finally:
        kernel32.CloseHandle(handle)


class Process:
    """A process this test owns, held by handle so its identity and liveness are exact."""

    def __init__(self, pid: int):
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        self.pid = pid
        self.handle = kernel32.OpenProcess(0x00100000 | 0x1000 | 0x0001, False, pid)
        assert self.handle, f"cannot open test process {pid}"

    def running(self) -> bool:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.WaitForSingleObject.restype = wintypes.DWORD
        kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        return kernel32.WaitForSingleObject(self.handle, 0) == 0x102

    def created(self) -> int:
        return processes._times(self.handle)[0]

    def kill(self) -> None:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.TerminateProcess(self.handle, 1)
        kernel32.CloseHandle(self.handle)


def spawn_unrelated(tmp_path: Path, name: str) -> Process:
    """A long-lived process outside this process's tree: its creator exits at once, so no live
    ancestor links it to the test (like OneDrive.Sync.Service.exe in the observed failure)."""
    pidfile = tmp_path / f"{name}.pid"
    subprocess.run([BASE, "-c", _SPAWN_ORPHAN, str(pidfile), SLEEPER], check=True, timeout=60)
    return Process(int(pidfile.read_text()))


@pytest.fixture()
def unrelated(tmp_path):
    process = spawn_unrelated(tmp_path, "unrelated")
    yield process
    process.kill()


def stale_parent(monkeypatch, victim: Process, target) -> None:
    """Make ``victim``'s recorded parent PID equal ``target()`` (when it returns a PID), in both
    the toolhelp table and the kernel's per-process record, as after PID reuse."""
    def parent_map():
        parents = REAL_PARENT_MAP()
        pid = target()
        if pid is not None:
            parents[victim.pid] = pid
        return parents

    def parent_pid(handle, pid):
        if pid == victim.pid and target() is not None:
            return target()
        return REAL_PARENT_PID(handle, pid)

    monkeypatch.setattr(processes, "_parent_map_windows", parent_map)
    monkeypatch.setattr(processes, "_parent_pid", parent_pid)


# -- the identification rules, on real processes ----------------------------------------------
def test_stale_record_naming_a_newer_process_is_rejected_by_creation_time(unrelated, monkeypatch):
    child = subprocess.Popen([BASE, "-c", SLEEPER])
    try:
        assert unrelated.created() < created_of(child.pid)  # the "parent" is newer than the victim
        stale_parent(monkeypatch, unrelated, lambda: child.pid)
        naive = processes._descendants(processes._parent_map_windows(), processes.os.getpid())
        assert unrelated.pid in naive  # a parent-chain scan alone is fooled
        found = {pid for pid, _ in processes.snapshot()}
        assert child.pid in found and unrelated.pid not in found
    finally:
        child.kill()
        child.wait(10)


def test_child_created_after_its_parent_exited_belongs_to_the_pid_reuser(tmp_path, monkeypatch):
    """Exit-time rule: P starts C and exits. A process created after P's exit that names P's
    PID as parent cannot be P's child; C, created while P was alive, is still accepted."""
    pidfile = tmp_path / "c.pid"
    parent = subprocess.Popen([BASE, "-c", _SPAWN_ORPHAN, str(pidfile), SLEEPER])
    parent_handle = int(parent._handle)  # Popen's own handle pins P's identity after it exits
    parent.wait(30)
    real_child = Process(int(pidfile.read_text()))
    late = spawn_unrelated(tmp_path, "late")
    try:
        stale_parent(monkeypatch, late, lambda: parent.pid)
        found = processes._verified_descendants({parent.pid: parent_handle})
        assert real_child.pid in found and late.pid not in found
        for _, handle in found.values():
            ctypes.WinDLL("kernel32").CloseHandle(wintypes.HANDLE(handle))
    finally:
        real_child.kill()
        late.kill()


def test_unverifiable_process_metadata_is_never_claimed(monkeypatch):
    child = subprocess.Popen([BASE, "-c", SLEEPER])
    try:
        assert child.pid in {pid for pid, _ in processes.snapshot()}
        # Creation/exit times unreadable for it: not claimed.
        monkeypatch.setattr(processes, "_times",
                            lambda handle: None if pid_of(handle) == child.pid else REAL_TIMES(handle))
        assert child.pid not in {pid for pid, _ in processes.snapshot()}
        monkeypatch.undo()
        # Its kernel parent record unreadable: not claimed.
        monkeypatch.setattr(processes, "_parent_pid",
                            lambda handle, pid: None if pid == child.pid else REAL_PARENT_PID(handle, pid))
        assert child.pid not in {pid for pid, _ in processes.snapshot()}
    finally:
        child.kill()
        child.wait(10)


def test_tracked_handles_cannot_terminate_and_windows_terminate_kills_nothing(unrelated):
    child = subprocess.Popen([BASE, "-c", SLEEPER])
    try:
        before = processes.snapshot() - {(child.pid, created_of(child.pid))}
        watch = processes.DescendantWatch.since(before)
        assert child.pid in watch.pids
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        assert not kernel32.TerminateProcess(watch.handle(child.pid), 1)  # no terminate right
        assert ctypes.get_last_error() == 5  # ERROR_ACCESS_DENIED
        result = processes.terminate(watch, grace=0.5, wait=1.0)
        assert result.confirmed is False and "Job Object" in result.detail
        assert child.poll() is None and unrelated.running()
        watch.close()
    finally:
        child.kill()
        child.wait(10)


# -- through the real Gateway ------------------------------------------------------------------
def newest_launcher(after: Process):
    """The first live direct child of this process created after ``after`` (a downstream
    launcher once the Gateway starts one), remembered while it lives; None before that."""
    chosen: list[int] = []
    me, threshold = processes.os.getpid(), after.created()

    def pick():
        if chosen and created_of(chosen[0]) is not None:
            return chosen[0]
        chosen.clear()
        for pid, parent in REAL_PARENT_MAP().items():
            when = created_of(pid) if parent == me and pid != after.pid else None
            if when is not None and when > threshold:
                chosen.append(pid)
                return pid
        return None
    return pick


async def test_gateway_lifecycle_never_claims_or_kills_an_unrelated_process(tmp_path, run_id, unrelated, monkeypatch):
    """The unrelated process is named as the child of the Gateway's newest downstream launcher in
    every scan: startup, a cancellation that terminates the downstream, and shutdown."""
    stale_parent(monkeypatch, unrelated, newest_launcher(unrelated))
    async with make_gateway(tmp_path, run_id, settle=0.5) as gateway:
        watch = gateway.pool.processes["slow"]
        naive = processes._descendants(processes._parent_map_windows(), processes.os.getpid())
        assert unrelated.pid in naive  # the stale record is live: an ancestry scan alone claims it
        assert unrelated.pid not in watch.pids and len(watch.pids) >= 3  # legit tree still tracked
        assert all(gateway.pool.jobs["slow"].contains(watch.handle(pid)) or
                   processes.is_system_console_host(watch.handle(pid)) for pid in watch.pids)
        first = asyncio.create_task(gateway.call_tool(TOOL, {"label": "first", "seconds": 600, "children": 1},
                                                      context=ctx("inv-1")))
        child = (await wait_marker(tmp_path, "child_alive", "first"))["pid"]
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        terminated = of(run_id, "DOWNSTREAM_TERMINATED", "inv-1")[0]
        assert terminated["confirmed_exited"] is True and not os_running(child)
        assert unrelated.running()
    assert unrelated.running()  # never terminated, per a handle the test holds


@pytest.fixture()
def run_id():
    from uuid import uuid4
    value = f"pytest-identity-{uuid4().hex[:10]}"
    yield value
    cleanup(value)


async def test_refused_startup_terminates_only_job_members(tmp_path, run_id, unrelated, monkeypatch):
    """Force the containment refusal while the stale record is present: the downstream tree ends
    (job + SDK teardown + kill-on-close), the unrelated process is untouched."""
    stale_parent(monkeypatch, unrelated, newest_launcher(unrelated))
    monkeypatch.setattr(processes.DownstreamJob, "contains", lambda self, handle: False)
    monkeypatch.setattr(processes, "is_system_console_host", lambda handle: False)
    captured: list[set[int]] = []
    fooled: list[bool] = []
    real_since = processes.DescendantWatch.since.__func__

    def since(cls, before):
        watch = real_since(cls, before)
        captured.append(set(watch.pids))
        fooled.append(unrelated.pid in processes._descendants(processes._parent_map_windows(),
                                                              processes.os.getpid()))
        return watch

    monkeypatch.setattr(processes.DescendantWatch, "since", classmethod(since))
    with pytest.raises(BaseException) as failure:
        async with make_gateway(tmp_path, run_id):
            pass
    assert "not contained" in repr(failure.value)
    downstream = captured[-1]
    assert fooled[-1]  # at capture time an ancestry scan alone would have claimed (and killed) it
    assert downstream and unrelated.pid not in downstream
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and any(os_running(pid) for pid in downstream):
        time.sleep(0.2)
    assert not [pid for pid in downstream if os_running(pid)]
    assert unrelated.running()
    assert not [e for e in read_events(run_id, "blue") if e["type"] == "GATEWAY_READY"]
