"""OS-level tracking, termination and exit confirmation for downstream processes.

The SDK's stdio teardown can only run in the task that started a server, and
asyncio cancellation never stops a downstream subprocess. This module therefore
keeps its own operating-system handle on each downstream server's processes so
the Gateway can (a) confirm they exited and (b) terminate them from any task,
confirming the exit before reporting it. Descendants of this process that
appear while a server starts are captured.

* Windows: a process is captured only after its parentage is verified through a
  handle opened on it (kernel parent PID plus creation and exit times), because
  toolhelp parent PIDs go stale when PIDs are reused. Holding the handle keeps
  the PID from being reused, so the later liveness check cannot be fooled by an
  unrelated process. Handles carry no terminate right: termination is by Job
  Object only. Standard-library ctypes only.
* Linux: /proc parent links and ``/proc/<pid>/stat`` state. PID reuse within
  the short shutdown window is possible in principle and not excluded.
* Elsewhere: reported as unavailable; nothing is claimed.
"""
from __future__ import annotations

import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

METHOD_WINDOWS = "windows_process_handles"
METHOD_PROC = "linux_proc"


def _parent_map_windows() -> dict[int, int]:
    import ctypes
    from ctypes import wintypes

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wintypes.DWORD),
                    ("cntThreads", wintypes.DWORD), ("th32ParentProcessID", wintypes.DWORD),
                    ("pcPriClassBase", wintypes.LONG), ("dwFlags", wintypes.DWORD),
                    ("szExeFile", wintypes.WCHAR * 260)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    snapshot = kernel32.CreateToolhelp32Snapshot(0x2, 0)  # TH32CS_SNAPPROCESS
    if snapshot in (None, wintypes.HANDLE(-1).value):
        raise OSError(ctypes.get_last_error(), "CreateToolhelp32Snapshot failed")
    parents: dict[int, int] = {}
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while ok:
            parents[entry.th32ProcessID] = entry.th32ParentProcessID
            ok = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return parents


def _parent_map_proc() -> dict[int, int]:
    parents: dict[int, int] = {}
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit():
            try:
                stat = (entry / "stat").read_text()
                parents[int(entry.name)] = int(stat[stat.rindex(")") + 2:].split()[1])
            except (OSError, ValueError, IndexError):
                continue
    return parents


def _method() -> str | None:
    if sys.platform == "win32":
        return METHOD_WINDOWS
    if sys.platform.startswith("linux") and Path("/proc/self/stat").exists():
        return METHOD_PROC
    return None


def _descendants(parents: dict[int, int], root: int) -> set[int]:
    found, frontier = set(), {root}
    while frontier:
        children = {pid for pid, parent in parents.items() if parent in frontier and pid not in found and pid != root}
        found |= children
        frontier = children
    return found


# -- Windows: verified ancestry ---------------------------------------------------------------
# The toolhelp parent PID is the creator's PID at creation time and is never updated: once
# the creator exits, Windows can reuse that PID for an unrelated process. A parent record can
# therefore point at a process that is not the parent at all. Toolhelp is used only to
# propose candidates; each is opened first (the handle pins its identity), then accepted only
# if, read through that handle, the kernel names the expected parent PID AND the candidate
# was created strictly after that parent (a process is never older than its real parent).
_SYNCHRONIZE = 0x00100000
_QUERY_LIMITED = 0x1000  # PROCESS_QUERY_LIMITED_INFORMATION
_TRACK_ACCESS = _SYNCHRONIZE | _QUERY_LIMITED  # deliberately no PROCESS_TERMINATE


def _win32():
    import ctypes
    from ctypes import wintypes

    class BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [("ExitStatus", ctypes.c_long), ("PebBaseAddress", ctypes.c_void_p),
                    ("AffinityMask", ctypes.c_size_t), ("BasePriority", ctypes.c_long),
                    ("UniqueProcessId", ctypes.c_size_t), ("InheritedFromUniqueProcessId", ctypes.c_size_t)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(ctypes.c_uint64)] * 4
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    ntdll.NtQueryInformationProcess.restype = ctypes.c_long
    ntdll.NtQueryInformationProcess.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.ULONG,
                                                ctypes.POINTER(wintypes.ULONG)]
    return ctypes, kernel32, ntdll, BASIC_INFORMATION


def _times(handle) -> tuple[int, int | None] | None:
    """(creation time, exit time or None while running) of the process behind ``handle``."""
    ctypes, kernel32, _, _ = _win32()
    created, exited, kernel, user = (ctypes.c_uint64() for _ in range(4))
    if not kernel32.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(exited), ctypes.byref(kernel),
                                    ctypes.byref(user)) or not created.value:
        return None
    running = kernel32.WaitForSingleObject(handle, 0) == 0x102  # WAIT_TIMEOUT: exit time is undefined
    return int(created.value), None if running else int(exited.value)


def _parent_pid(handle, pid: int) -> int | None:
    """The parent PID the kernel recorded for the process behind ``handle`` (may be stale)."""
    ctypes, _, ntdll, BASIC_INFORMATION = _win32()
    info = BASIC_INFORMATION()
    if ntdll.NtQueryInformationProcess(handle, 0, ctypes.byref(info), ctypes.sizeof(info), None) != 0:
        return None
    if info.UniqueProcessId != pid:
        return None
    return int(info.InheritedFromUniqueProcessId)


def _verified_descendants(roots: dict[int, int]) -> dict[int, tuple[int, int]]:
    """Processes descended from ``roots`` (pid -> a handle pinning that process), as
    pid -> (creation time, open handle). A child is accepted only if it was created after its
    parent and, when the parent has exited, no later than that exit (a later one is a child of
    whoever reused the parent's PID). Anything whose identity or parentage cannot be verified
    is left out: an unverifiable process is never claimed, so never counted as contained."""
    _, kernel32, _, _ = _win32()
    children: dict[int, list[int]] = {}
    for pid, parent in _parent_map_windows().items():
        if pid and pid != parent:
            children.setdefault(parent, []).append(pid)
    found: dict[int, tuple[int, int]] = {}
    frontier = []
    for pid, handle in roots.items():
        times = _times(handle)
        if times is not None:  # a root whose times cannot be read contributes no children
            frontier.append((pid, *times))
    try:
        while frontier:
            parent, parent_created, parent_exited = frontier.pop()
            for pid in children.get(parent, ()):
                if pid in found or pid in roots:
                    continue
                handle = kernel32.OpenProcess(_TRACK_ACCESS, False, pid)
                if not handle:
                    continue  # exited, or not accessible: unverifiable
                times = _times(handle)
                if (times is None or _parent_pid(handle, pid) != parent or times[0] <= parent_created
                        or (parent_exited is not None and times[0] > parent_exited)):
                    kernel32.CloseHandle(handle)  # stale parent record, or unverifiable
                    continue
                found[pid] = (times[0], handle)
                frontier.append((pid, *times))
    except BaseException:
        for _, handle in found.values():
            kernel32.CloseHandle(handle)
        raise
    return found


def _self_root() -> dict[int, int]:
    _, kernel32, _, _ = _win32()
    return {os.getpid(): kernel32.GetCurrentProcess()}  # pseudo-handle: always this process


def snapshot() -> set[tuple[int, int | None]] | None:
    """Current descendants of this process as (pid, creation time) identities, or None if this
    platform is unsupported. On Windows only verified descendants are included."""
    method = _method()
    if method is None:
        return None
    if method == METHOD_WINDOWS:
        _, kernel32, _, _ = _win32()
        found = _verified_descendants(_self_root())
        for _, handle in found.values():
            kernel32.CloseHandle(handle)
        return {(pid, created) for pid, (created, _) in found.items()}
    return {(pid, None) for pid in _descendants(_parent_map_proc(), os.getpid())}


class DescendantWatch:
    """Processes that appeared between ``before`` and now, tracked until closed."""

    def __init__(self, method: str | None, pids: set[int], handles: dict[int, int] | None = None,
                 created: dict[int, int] | None = None):
        self.method = method
        self.pids = pids
        self._handles = handles or {}
        self._created = created or {}

    @classmethod
    def since(cls, before: set[tuple[int, int | None]] | None) -> "DescendantWatch":
        method = _method()
        if method is None or before is None:
            return cls(None, set())
        if method == METHOD_WINDOWS:
            _, kernel32, _, _ = _win32()
            found = _verified_descendants(_self_root())
            handles, created = {}, {}
            for pid, (when, handle) in found.items():
                if (pid, when) in before:  # compared by identity, so a reused PID is not aliased
                    kernel32.CloseHandle(handle)
                else:
                    handles[pid], created[pid] = handle, when
            return cls(method, set(handles), handles, created)
        new = {pid for pid, _ in (snapshot() or set()) - before}
        return cls(method, new)

    def include_descendants(self) -> int:
        """Also track processes the tracked ones started after capture, so termination
        covers a downstream server's own children. Returns how many were added."""
        if self.method is None or not self.pids:
            return 0
        if self.method == METHOD_WINDOWS:
            found = _verified_descendants({pid: self._handles[pid] for pid in self.pids})
            for pid, (when, handle) in found.items():
                self._handles[pid], self._created[pid] = handle, when
            self.pids |= set(found)
            return len(found)
        parents = _parent_map_proc()
        found: set[int] = set()
        for root in self.pids:
            found |= _descendants(parents, root)
        new = found - self.pids
        self.pids |= new
        return len(new)

    def handle(self, pid: int):
        return self._handles.get(pid)

    def _alive_windows(self, pid: int, wait_ms: int) -> bool:
        import ctypes
        from ctypes import wintypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.WaitForSingleObject.restype = wintypes.DWORD
        kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        return kernel32.WaitForSingleObject(self._handles[pid], wait_ms) == 0x102  # WAIT_TIMEOUT

    @staticmethod
    def _alive_proc(pid: int) -> bool:
        try:
            stat = Path(f"/proc/{pid}/stat").read_text()
        except OSError:
            return False
        return stat[stat.rindex(")") + 2:].split()[0] not in {"Z", "X"}

    def alive(self, timeout: float = 3.0) -> list[int] | None:
        """PIDs still running after waiting up to ``timeout`` seconds; None if unverifiable."""
        if self.method is None:
            return None
        deadline = time.monotonic() + timeout
        remaining = set(self.pids)
        while True:
            for pid in sorted(remaining):
                running = (self._alive_windows(pid, 0) if self.method == METHOD_WINDOWS else self._alive_proc(pid))
                if not running:
                    remaining.discard(pid)
            if not remaining or time.monotonic() >= deadline:
                return sorted(remaining)
            time.sleep(0.05)

    def close(self) -> None:
        if self._handles:
            import ctypes
            from ctypes import wintypes
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            for handle in self._handles.values():
                kernel32.CloseHandle(handle)
            self._handles.clear()


@dataclass
class Termination:
    """Outcome of an OS-level termination. ``confirmed`` is true only when every
    tracked process is verified to have exited; nothing is assumed."""
    confirmed: bool
    method: str | None
    processes: int
    alive: list[int] | None
    graceful_signal_supported: bool
    escalated_to_kill: bool = False
    detail: str | None = None
    pids: list[int] = field(default_factory=list)
    job_active_after: int | None = None  # kernel count of live processes left in the job


def terminate(watch: DescendantWatch, *, grace: float, wait: float) -> Termination:
    """Terminate every tracked process and confirm each exited.

    Windows: nothing is terminated here. Tracked handles carry no terminate right, and a
    downstream is ended only through its own Job Object (kernel membership, not ancestry),
    so a misidentified process can never be killed; the result is unconfirmed. Linux:
    SIGTERM, ``grace`` seconds, then SIGKILL for anything still running.
    """
    if watch.method is None:
        return Termination(False, None, 0, None, False, detail="Process tracking is unavailable on this platform.")
    if watch.method == METHOD_WINDOWS:
        return Termination(False, watch.method, len(watch.pids), watch.alive(0), False, pids=sorted(watch.pids),
                           detail="Windows downstreams are terminated only through their Job Object.")
    try:
        watch.include_descendants()  # children the server started after it was captured
    except OSError:
        return Termination(False, watch.method, len(watch.pids), None, watch.method == METHOD_PROC,
                           detail="Could not enumerate the downstream's child processes.", pids=sorted(watch.pids))
    pids = sorted(watch.pids)
    if not pids:
        return Termination(False, watch.method, 0, None, watch.method == METHOD_PROC,
                           detail="No downstream process was tracked; termination cannot be confirmed.")
    escalated = False
    try:
        import signal
        for pid in pids:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        alive = watch.alive(grace)
        if alive:
            escalated = True
            for pid in alive:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            alive = watch.alive(wait)
    except OSError as error:
        return Termination(False, watch.method, len(pids), None, watch.method == METHOD_PROC, escalated,
                           detail=f"Termination failed: {type(error).__name__}", pids=pids)
    return Termination(alive == [], watch.method, len(pids), alive, watch.method == METHOD_PROC, escalated,
                       detail=None if alive == [] else "Processes still running after termination.", pids=pids)


# -- Windows Job Objects ------------------------------------------------------------------
METHOD_JOB = "windows_job_object"
JOB_SHIM = Path(__file__).with_name("jobshim.py")
_KILL_ON_JOB_CLOSE = 0x00002000
_ERROR_ALREADY_EXISTS = 183
_DACL_SECURITY_INFORMATION = 0x4
# OWNER RIGHTS (OW) ACEs replace the owner's implicit READ_CONTROL and WRITE_DAC, so a
# process running as the same user cannot rewrite these DACLs to regain access.
_SDDL_JOB_ASSIGN_ONLY = "D:P(A;;0x1;;;OW)"         # JOB_OBJECT_ASSIGN_PROCESS: the shim's one use
_SDDL_JOB_SEALED = "D:P(D;;GA;;;OW)"               # nothing can be opened by name any more
_SDDL_EVENT_WAIT_ONLY = "D:P(A;;0x100000;;;OW)"    # SYNCHRONIZE: wait, never signal
_MAXIMUM_ALLOWED = 0x02000000


def _job_api():
    import ctypes
    from ctypes import wintypes

    class BASIC_LIMIT(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD)]

    class IO_COUNTERS(ctypes.Structure):
        _fields_ = [(name, ctypes.c_uint64) for name in ("ReadOperationCount", "WriteOperationCount",
                    "OtherOperationCount", "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class EXTENDED_LIMIT(ctypes.Structure):
        _fields_ = [("BasicLimitInformation", BASIC_LIMIT), ("IoInfo", IO_COUNTERS),
                    ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

    class ACCOUNTING(ctypes.Structure):
        _fields_ = [("TotalUserTime", ctypes.c_int64), ("TotalKernelTime", ctypes.c_int64),
                    ("ThisPeriodTotalUserTime", ctypes.c_int64), ("ThisPeriodTotalKernelTime", ctypes.c_int64),
                    ("TotalPageFaultCount", wintypes.DWORD), ("TotalProcesses", wintypes.DWORD),
                    ("ActiveProcesses", wintypes.DWORD), ("TotalTerminatedProcesses", wintypes.DWORD)]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateEventW.restype = wintypes.HANDLE
    k32.CreateEventW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    k32.SetEvent.argtypes = [wintypes.HANDLE]
    k32.OpenJobObjectW.restype = wintypes.HANDLE
    k32.OpenJobObjectW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    k32.CreateJobObjectW.restype = wintypes.HANDLE
    k32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
    k32.QueryInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
                                              wintypes.LPVOID]
    k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    k32.IsProcessInJob.argtypes = [wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    return ctypes, wintypes, k32, EXTENDED_LIMIT, ACCOUNTING


class DownstreamJob:
    """A kill-on-close Windows Job Object that a downstream server joins from its creation.

    * Breakaway is not permitted (neither JOB_OBJECT_LIMIT_BREAKAWAY_OK nor
      SILENT_BREAKAWAY_OK), so a process created by a job member cannot leave it.
    * The Gateway holds the only handle: if the Gateway exits or crashes, the OS
      kills every process still in the job.
    * Termination uses TerminateJobObject and is confirmed by the kernel's own
      ActiveProcesses count, which does not depend on PIDs or a process-table scan.
    * The job is named only so the shim can join it, and its name is visible in the
      shim's command line. Until sealed, its DACL lets the owner open it for
      JOB_OBJECT_ASSIGN_PROCESS only. ``seal`` runs after the shim joins and before
      the shim may start anything: the job then cannot be opened by name at all, so
      the downstream can neither permit breakaway nor hold a handle that would keep
      kill-on-close from firing. The shim waits on ``ready_event`` for this.

    Not contained: processes started on a job member's behalf by an out-of-process
    broker (WMI, Task Scheduler, services, COM servers), and a downstream that
    attacks the Gateway process itself (same OS user, so it can open the Gateway
    and duplicate the job handle). An elevated downstream holding
    SeTakeOwnershipPrivilege can also take ownership of the job and rewrite its DACL.
    """

    def __init__(self, handle, name: str, ready=None, ready_event: str | None = None):
        self._handle = handle
        self.name = name
        self._ready = ready
        self.ready_event = ready_event
        self.sealed = False

    @classmethod
    def create(cls) -> "DownstreamJob":
        from uuid import uuid4
        ctypes, wintypes, k32, EXTENDED_LIMIT, _ = _job_api()
        name = "Local\\toolshield-downstream-" + uuid4().hex
        handle = k32.CreateJobObjectW(None, name)
        if not handle:
            raise OSError(ctypes.get_last_error(), "CreateJobObjectW failed")
        if ctypes.get_last_error() == _ERROR_ALREADY_EXISTS:
            k32.CloseHandle(handle)
            raise OSError(_ERROR_ALREADY_EXISTS, "A job with this name already exists; refusing to share it.")
        job = cls(handle, name)
        try:
            info = EXTENDED_LIMIT()
            info.BasicLimitInformation.LimitFlags = _KILL_ON_JOB_CLOSE
            if not k32.SetInformationJobObject(handle, 9, ctypes.byref(info), ctypes.sizeof(info)):  # ExtendedLimitInformation
                raise OSError(ctypes.get_last_error(), "SetInformationJobObject failed")
            # Restricted after creation, not at it: the creation handle keeps the full access
            # (including WRITE_DAC) the later seal needs. No downstream process exists yet.
            _set_dacl(handle, _SDDL_JOB_ASSIGN_ONLY)
            job.ready_event = name + "-ready"
            job._ready = k32.CreateEventW(None, True, False, job.ready_event)  # manual reset, unsignalled
            if not job._ready:
                raise OSError(ctypes.get_last_error(), "CreateEventW failed")
            if ctypes.get_last_error() == _ERROR_ALREADY_EXISTS:
                raise OSError(_ERROR_ALREADY_EXISTS, "The ready event already exists; refusing to share it.")
            _set_dacl(job._ready, _SDDL_EVENT_WAIT_ONLY)
        except BaseException:
            job.close()
            raise
        return job

    def openable_by_name(self) -> bool:
        """Whether this process -- so any process of the same user -- can open the job by name."""
        _, _, k32, _, _ = _job_api()
        handle = k32.OpenJobObjectW(_MAXIMUM_ALLOWED, False, self.name)
        if handle:
            k32.CloseHandle(handle)
            return True
        return False

    def seal(self, timeout: float) -> None:
        """Wait for the shim to join, close the job to every open-by-name, then let the shim start
        the server. Raises (and the shim never starts anything) unless exactly one process -- the
        shim -- has joined and the job verifiably can no longer be opened by name."""
        _, _, k32, _, _ = _job_api()
        deadline = time.monotonic() + timeout
        while self.total() < 1:
            if time.monotonic() >= deadline:
                raise OSError("The downstream launcher never joined its job; refusing to start the server.")
            time.sleep(0.01)
        if self.total() != 1 or self.active() != 1:
            raise OSError(f"Unexpected job membership before the server started (total {self.total()}, "
                          f"active {self.active()}); refusing to start it.")
        _set_dacl(self._handle, _SDDL_JOB_SEALED)
        if self.openable_by_name():
            raise OSError("The job is still openable by name after sealing; refusing to start the server.")
        self.sealed = True
        if not k32.SetEvent(self._ready):
            raise OSError("Could not signal the downstream launcher.")

    def _accounting(self):
        ctypes, _, k32, _, ACCOUNTING = _job_api()
        data = ACCOUNTING()
        if not k32.QueryInformationJobObject(self._handle, 1, ctypes.byref(data), ctypes.sizeof(data), None):
            raise OSError(ctypes.get_last_error(), "QueryInformationJobObject failed")
        return data

    def active(self) -> int:
        return int(self._accounting().ActiveProcesses)

    def total(self) -> int:
        return int(self._accounting().TotalProcesses)

    def contains(self, process_handle) -> bool:
        ctypes, wintypes, k32, _, _ = _job_api()
        result = wintypes.BOOL()
        if not process_handle or not k32.IsProcessInJob(process_handle, self._handle, ctypes.byref(result)):
            return False
        return bool(result.value)

    def terminate(self, wait: float) -> tuple[bool, int]:
        """Terminate every process in the job; confirmed only when the kernel reports none
        active. Repeats TerminateJobObject in case a member was mid-creation of a child."""
        _, _, k32, _, _ = _job_api()
        deadline = time.monotonic() + wait
        while True:
            k32.TerminateJobObject(self._handle, 1)
            active = self.active()
            if active == 0 or time.monotonic() >= deadline:
                return active == 0, active
            time.sleep(0.05)

    def close(self) -> None:
        _, _, k32, _, _ = _job_api()
        if self._ready:
            k32.CloseHandle(self._ready)
            self._ready = None
        if self._handle:
            k32.CloseHandle(self._handle)  # KILL_ON_JOB_CLOSE: anything left in the job dies now
            self._handle = None


def _set_dacl(handle, sddl: str) -> None:
    import ctypes
    from ctypes import wintypes
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.LPVOID), wintypes.LPVOID]
    advapi32.SetKernelObjectSecurity.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID]
    kernel32.LocalFree.argtypes = [wintypes.LPVOID]
    descriptor = wintypes.LPVOID()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(descriptor), None):
        raise OSError(ctypes.get_last_error(), "Invalid security descriptor")
    try:
        if not advapi32.SetKernelObjectSecurity(handle, _DACL_SECURITY_INFORMATION, descriptor):
            raise OSError(ctypes.get_last_error(), "SetKernelObjectSecurity failed")
    finally:
        kernel32.LocalFree(descriptor)


def process_image(process_handle) -> str | None:
    """Full image path of a process, from the kernel (not from its command line)."""
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                                    ctypes.POINTER(wintypes.DWORD)]
    if not process_handle:
        return None
    image = ctypes.create_unicode_buffer(1024)
    size = wintypes.DWORD(len(image))
    if not kernel32.QueryFullProcessImageNameW(process_handle, 0, image, ctypes.byref(size)):
        return None
    return image.value


def is_system_console_host(process_handle) -> bool:
    """True only for the operating system's own console host image (System32\\conhost.exe).

    Windows creates a console host together with a console process, so the one
    belonging to the shim exists before the shim can join the job. It runs no
    downstream code; it is still tracked and must exit before termination is
    confirmed. Any other process outside the job fails containment."""
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetSystemDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    image = process_image(process_handle)
    system = ctypes.create_unicode_buffer(512)
    if image is None or not kernel32.GetSystemDirectoryW(system, len(system)):
        return False
    return os.path.normcase(image) == os.path.normcase(os.path.join(system.value, "conhost.exe"))


def contained_command(command: str, args: list[str], job: DownstreamJob) -> tuple[str, list[str]]:
    """Run ``command`` through the job shim with the base interpreter (no venv launcher in
    front, so the shim itself is the first process and joins the job before starting anything)."""
    interpreter = getattr(sys, "_base_executable", None) or sys.executable
    if not Path(interpreter).is_file():
        raise OSError("The base Python interpreter is unavailable; cannot start a contained downstream server.")
    return interpreter, ["-I", "-S", str(JOB_SHIM), "--job", job.name, "--ready", job.ready_event, "--",
                         command, *args]
