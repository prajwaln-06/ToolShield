"""Test-only stdio MCP server with one controllably slow tool. Never used outside tests.

``slow_op`` appends a ``start`` record, blocks for ``seconds`` (synchronously, so it
ignores MCP cancellation and stdin EOF while blocked), then appends an ``end``
record. Each record carries a wall-clock timestamp and the server PID, written
with fsync, so tests can check independently whether two operations overlapped.
``--ignore-graceful`` also ignores every catchable termination signal.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time

from mcp.server.fastmcp import FastMCP

SERVER_NAME = "toolshield-test-slow"


def build(log: str) -> FastMCP:
    server = FastMCP(SERVER_NAME, log_level="ERROR")

    def record(event: str, label: str, **extra) -> None:
        with open(log, "a", encoding="utf-8") as stream:
            stream.write(json.dumps({"event": event, "label": label, "t": time.time(), "pid": os.getpid(), **extra}) + "\n")
            stream.flush()
            os.fsync(stream.fileno())

    @server.tool()
    def slow_op(label: str, seconds: float = 0.0, children: int = 0, breakaway: bool = False,
                orphans: int = 0) -> dict:
        """Record a start marker, block for the given seconds, then record an end marker."""
        record("start", label)
        # Long-lived children started after the server was captured. Each records its own
        # PID as its first act, so even one spawned at the last moment is known to tests.
        child_code = ("import json, os, sys, time\n"
                      "open(sys.argv[1], 'a').write(json.dumps({'event': 'child_alive', 'label': sys.argv[2], "
                      "'t': time.time(), 'pid': os.getpid()}) + '\\n')\n"
                      "time.sleep(600)\n")
        flags = 0x01000000 if breakaway else 0  # CREATE_BREAKAWAY_FROM_JOB
        for index in range(children):
            try:
                # Null stdio: a child inheriting the MCP stdin pipe would block at startup on
                # Windows while this server's reader has a synchronous read pending on it.
                child = subprocess.Popen([sys.executable, "-c", child_code, log, label], creationflags=flags,
                                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL)
                record("child", label, child_pid=child.pid, index=index, breakaway_requested=breakaway)
            except OSError as error:
                record("child_refused", label, index=index, winerror=getattr(error, "winerror", None))
            time.sleep(0.02)
        # An escape attempt: an intermediate starts a grandchild that asks to break away from
        # any job, then exits at once, so the grandchild is orphaned from the process tree.
        intermediate = ("import subprocess, sys\n"
                        "try:\n"
                        "    subprocess.Popen([sys.executable, '-c', sys.argv[3], sys.argv[1], sys.argv[2]],"
                        " creationflags=0x01000000, stdin=-3, stdout=-3, stderr=-3)\n"
                        "except OSError:\n"
                        "    subprocess.Popen([sys.executable, '-c', sys.argv[3], sys.argv[1], sys.argv[2]],"
                        " stdin=-3, stdout=-3, stderr=-3)\n")
        for index in range(orphans):
            middle = subprocess.Popen([sys.executable, "-c", intermediate, log, label, child_code],
                                      stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            middle.wait()
            record("orphaned", label, index=index, intermediate_pid=middle.pid)
        time.sleep(seconds)
        record("end", label)
        return {"label": label, "slept": seconds}

    return server


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", required=True)
    parser.add_argument("--ignore-graceful", action="store_true")
    args = parser.parse_args()
    if args.ignore_graceful:
        for name in ("SIGTERM", "SIGINT", "SIGBREAK", "SIGHUP"):
            if hasattr(signal, name):
                signal.signal(getattr(signal, name), signal.SIG_IGN)
    build(args.log).run(transport="stdio")
