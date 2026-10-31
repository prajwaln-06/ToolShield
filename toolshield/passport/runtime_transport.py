"""Trusted bounded bridge between Docker attach and the SDK's stdio parser.

Only Docker runs here on the host. Candidate code stays in its container. The
SDK's line buffer is unbounded, so reject oversized frames before exposing them
to the SDK. Never merge candidate stderr into MCP stdout.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import threading

MAX_FRAME = 1024 * 1024
MAX_SESSION_BYTES = 32 * MAX_FRAME
MAX_STDERR = 1024 * 1024


def main():
    from toolshield.passport.config import DOCKER_ENDPOINT
    from toolshield.passport.dockercli import docker_path
    if len(sys.argv) != 3 or not re.fullmatch(r"tp-cell-mcp-[0-9a-f]{16}", sys.argv[2]):
        raise SystemExit("invalid bounded transport arguments")
    executable = docker_path(sys.argv[1])
    env = {k: v for k, v in os.environ.items() if k.upper() in
           {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE"}}
    proc = subprocess.Popen([executable, "--host", DOCKER_ENDPOINT, "start", "-a", "-i", sys.argv[2]],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
    exceeded = threading.Event()

    def abort():
        exceeded.set()
        try: proc.kill()
        except OSError: pass

    def inbound():
        total = 0
        try:
            while True:
                line = sys.stdin.buffer.readline(MAX_FRAME + 1)
                if not line: break
                total += len(line)
                if len(line) > MAX_FRAME or not line.endswith(b"\n") or total > MAX_SESSION_BYTES:
                    abort(); break
                proc.stdin.write(line)
                proc.stdin.flush()
        except (OSError, ValueError):
            pass
        finally:
            try: proc.stdin.close()
            except OSError: pass

    def stderr():
        total = 0
        while True:
            chunk = proc.stderr.read1(8192)
            if not chunk: break
            total += len(chunk)
            if total > MAX_STDERR:
                abort(); break

    threading.Thread(target=inbound, daemon=True).start()
    threading.Thread(target=stderr, daemon=True).start()
    pending = bytearray()
    total = 0
    try:
        while True:
            chunk = proc.stdout.read1(8192)
            if not chunk: break
            total += len(chunk)
            if total > MAX_SESSION_BYTES:
                abort(); break
            pending.extend(chunk)
            while b"\n" in pending:
                line, _, rest = pending.partition(b"\n")
                if len(line) + 1 > MAX_FRAME:
                    abort(); break
                sys.stdout.buffer.write(line + b"\n")
                sys.stdout.buffer.flush()
                pending = bytearray(rest)
            if exceeded.is_set(): break
            if len(pending) > MAX_FRAME:
                abort(); break
        if pending:
            abort()  # Unterminated protocol output is never silently accepted.
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)
    if exceeded.is_set():
        sys.stderr.write("bounded MCP transport refused candidate output\n")
        sys.stderr.flush()
    # Pipe-draining daemon threads may still be blocked on host stdin. Their
    # buffered locks must not stall interpreter finalization after a refusal.
    sys.stdout.buffer.flush()
    os._exit(1 if exceeded.is_set() else (proc.returncode or 0))


if __name__ == "__main__":
    main()
