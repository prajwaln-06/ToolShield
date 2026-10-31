"""Thin, local-only Docker CLI wrapper for the chamber. Mirrors the hardened
patterns in ``toolshield.sandbox``: bounded output, a stalled-process kill, and
a fixed local endpoint so DOCKER_HOST / DOCKER_CONTEXT can never redirect a
chamber operation to a remote daemon (ENV-07). Only trusted orchestration calls
this; candidate argv is never passed to it as a host command (§6).
"""
from __future__ import annotations

import os
import shutil
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path

from toolshield.passport.config import DOCKER_ENDPOINT, OUTPUT_LIMIT


class DockerError(RuntimeError):
    pass


@dataclass(frozen=True)
class Result:
    returncode: int
    stdout: str = ""
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out


def docker_path(executable: str | None = None) -> str | None:
    found = executable or shutil.which("docker")
    if not found:
        return None
    path = Path(found)
    if not path.is_absolute() or not path.is_file():
        raise DockerError("Docker executable must resolve to an existing absolute file")
    if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()):
        raise DockerError("Supply the reviewed Docker binary itself, not a symlink/junction")
    return str(path)


def _prefix(executable: str) -> list[str]:
    return [executable, "--host", DOCKER_ENDPOINT]


class Docker:
    """Local Docker client bound to the fixed endpoint. ``available`` is False
    when no docker binary is found; callers decide how to degrade (never into an
    unconfined fallback — SEC-11)."""

    def __init__(self, executable: str | None = None, output_limit: int = OUTPUT_LIMIT):
        self.executable = docker_path(executable)
        self.output_limit = output_limit

    @property
    def available(self) -> bool:
        return self.executable is not None

    def run(self, args: list[str], *, timeout: int, stdin: bytes | None = None) -> Result:
        if not self.available:
            raise DockerError("Docker is unavailable")
        argv = [*_prefix(self.executable), *args]
        flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        # Strip DOCKER_* so no ambient variable overrides the fixed endpoint.
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("DOCKER_")}
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                creationflags=flags, env=env)
        chunks: list[bytes] = []
        count = 0

        def drain():
            nonlocal count
            assert proc.stdout is not None
            while True:
                data = proc.stdout.read(8192)
                if not data:
                    break
                if count < self.output_limit:
                    take = data[: self.output_limit - count]
                    chunks.append(take)
                    count += len(take)

        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        if stdin is not None and proc.stdin is not None:
            try:
                proc.stdin.write(stdin)
            finally:
                proc.stdin.close()
        timed_out = False
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            proc.wait(timeout=5)
        reader.join(timeout=5)
        if proc.stdout is not None:
            proc.stdout.close()
        return Result(proc.returncode, b"".join(chunks).decode("utf-8", "replace"), timed_out)

    def check(self, args: list[str], *, timeout: int, label: str) -> Result:
        result = self.run(args, timeout=timeout)
        if not result.ok:
            raise DockerError(f"{label} failed (rc={result.returncode}, timed_out={result.timed_out}): {result.stdout[:400]}")
        return result

    def daemon_ok(self) -> bool:
        if not self.available:
            return False
        try:
            return self.run(["version", "--format", "{{.Server.Version}}"], timeout=15).ok
        except DockerError:
            return False
