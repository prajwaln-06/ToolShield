"""Join a Windows Job Object, then run a downstream MCP server inside it.

Run by the Gateway as
``<base python> -I -S jobshim.py --job <name> --ready <event> -- <command> [args...]``.
Standard library only, isolated mode, nothing read from or written to stdout: the
server inherits this process's stdin/stdout/stderr directly and speaks MCP on them.

The shim assigns *itself* to the job before it starts anything, so the server and
every process it ever creates are born inside the job (breakaway is not permitted
by the job). It then waits for the Gateway's ready event: the Gateway signals it
only after sealing the job so it can no longer be opened by name. If the job
cannot be joined or the event never arrives, nothing is started and the shim
exits with a non-zero code, which makes the Gateway's startup fail closed.
"""
import ctypes
import subprocess
import sys
from ctypes import wintypes

JOB_OBJECT_ASSIGN_PROCESS = 0x0001
SYNCHRONIZE = 0x00100000
CREATE_NO_WINDOW = 0x08000000
WAIT_OBJECT_0 = 0
READY_WAIT_MS = 30_000


def main(argv: list[str]) -> int:
    if len(argv) < 6 or argv[0] != "--job" or argv[2] != "--ready" or argv[4] != "--":
        sys.stderr.write("jobshim: usage: --job <name> --ready <event> -- <command> [args...]\n")
        return 64
    name, ready, command = argv[1], argv[3], argv[5:]
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenJobObjectW.restype = wintypes.HANDLE
    kernel32.OpenJobObjectW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.OpenEventW.restype = wintypes.HANDLE
    kernel32.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    job = kernel32.OpenJobObjectW(JOB_OBJECT_ASSIGN_PROCESS, False, name)
    if not job:
        sys.stderr.write(f"jobshim: cannot open job (error {ctypes.get_last_error()}); not starting the server\n")
        return 70
    try:
        if not kernel32.AssignProcessToJobObject(job, kernel32.GetCurrentProcess()):
            sys.stderr.write(f"jobshim: cannot join job (error {ctypes.get_last_error()}); not starting the server\n")
            return 71
    finally:
        kernel32.CloseHandle(job)  # the Gateway's handle alone controls the job's lifetime
    event = kernel32.OpenEventW(SYNCHRONIZE, False, ready)
    if not event:
        sys.stderr.write(f"jobshim: cannot open ready event (error {ctypes.get_last_error()}); not starting the server\n")
        return 72
    try:
        if kernel32.WaitForSingleObject(event, READY_WAIT_MS) != WAIT_OBJECT_0:
            sys.stderr.write("jobshim: the gateway did not seal the job; not starting the server\n")
            return 73
    finally:
        kernel32.CloseHandle(event)
    # Nothing was started before this point: every descendant is created inside the sealed job.
    child = subprocess.Popen(command, stdin=0, stdout=1, stderr=2, creationflags=CREATE_NO_WINDOW)
    while True:
        try:
            return child.wait()
        except KeyboardInterrupt:
            continue


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
