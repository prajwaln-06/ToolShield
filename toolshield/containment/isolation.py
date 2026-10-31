"""Isolated tool execution. A SANDBOX verdict must correspond to a real boundary.

The ``namespace`` backend (Linux) runs each tool process in fresh user, mount,
PID and network namespaces, chrooted into a minimal root: read-only system
directories, a private tmpfs, and only the disposable worktree mounted
read-write at /workspace. Host home directories, credentials, the ledger and
the supervisor key are simply not present. The process loses every capability
and cannot gain privileges. The ``process`` backend is a clearly labelled
degraded fallback (environment scrubbing and resource limits only); callers
that require isolation refuse to run on it.
"""
from __future__ import annotations

import os
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from uuid import uuid4

OUTPUT_LIMIT = 64 * 1024
SAFE_ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": "/workspace",
            "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1"}
NAMESPACE_GUARANTEES = {
    "filesystem": "Disposable worktree only (read-write); system directories read-only; host home, secrets, ledger and key are not mounted",
    "network": "Empty network namespace: no interfaces except a down loopback",
    "processes": "Private PID namespace; the whole tree is killed with the namespace",
    "privileges": "no_new_privs; empty capability bounding and inheritable sets",
    "environment": "Allowlisted variables only; no host credentials",
    "resources": "CPU, memory, file-size and descriptor limits",
}
PROCESS_GUARANTEES = {
    "filesystem": "NOT ISOLATED: working directory is the disposable worktree, but absolute host paths remain reachable",
    "network": "NOT ISOLATED",
    "processes": "Separate process group (killable)",
    "privileges": "Inherits the supervisor user's privileges",
    "environment": "Allowlisted variables only; no host credentials",
    "resources": "CPU, memory, file-size and descriptor limits (POSIX only)",
}


class IsolationUnavailable(RuntimeError):
    pass


@dataclass
class RunResult:
    returncode: int | None
    stdout: str
    stderr: str
    backend: str
    timed_out: bool = False
    killed: bool = False
    seconds: float = 0.0
    guarantees: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"returncode": self.returncode, "stdout": self.stdout, "stderr": self.stderr, "backend": self.backend,
                "timed_out": self.timed_out, "killed": self.killed, "seconds": round(self.seconds, 3)}


@lru_cache(maxsize=1)
def namespace_available() -> bool:
    if not sys.platform.startswith("linux") or os.environ.get("TOOLSHIELD_DISABLE_NAMESPACES") == "1":
        return False
    if not all(shutil.which(tool) for tool in ("unshare", "chroot", "setpriv", "mount")):
        return False
    try:
        probe = subprocess.run(["unshare", "--user", "--map-root-user", "--mount", "--net", "--pid", "--fork", "true"],
                               stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
        return probe.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def interpreter() -> str:
    """The real Python binary (venvs and /etc/alternatives links are not mounted)."""
    return os.path.realpath(getattr(sys, "_base_executable", None) or sys.executable)


def detect_backend() -> str:
    return "namespace" if namespace_available() else "process"


def _limits(cpu: int, memory: int, file_size: int):
    def apply():
        import resource
        os.setsid()
        for limit, value in ((resource.RLIMIT_CPU, cpu), (resource.RLIMIT_AS, memory),
                             (resource.RLIMIT_FSIZE, file_size), (resource.RLIMIT_NOFILE, 256)):
            try:
                resource.setrlimit(limit, (value, value))
            except (ValueError, OSError):
                pass
    return apply if os.name == "posix" else None


class IsolatedRunner:
    def __init__(self, staging: Path, require_isolation: bool = True, backend: str | None = None):
        self.staging = Path(staging)
        self.staging.mkdir(parents=True, exist_ok=True)
        self.backend = backend or detect_backend()
        if self.backend == "namespace" and not namespace_available():
            raise IsolationUnavailable("Namespace isolation is not available on this host.")
        if self.backend not in {"namespace", "process"}:
            raise IsolationUnavailable("Unknown isolation backend.")
        if require_isolation and self.backend != "namespace":
            raise IsolationUnavailable("This mission requires Linux namespace isolation; process fallback is not isolation.")
        self.require_isolation = require_isolation
        self._active: dict[str, set[subprocess.Popen]] = {}
        self._blocked: set[str] = set()
        self._lock = threading.Lock()

    @property
    def guarantees(self) -> dict:
        return NAMESPACE_GUARANTEES if self.backend == "namespace" else PROCESS_GUARANTEES

    @property
    def isolated(self) -> bool:
        return self.backend == "namespace"

    def _root(self) -> Path:
        root = self.staging / f"root-{uuid4().hex[:12]}"
        for name in ("usr", "bin", "lib", "lib64", "sbin", "etc", "dev", "tmp", "proc", "workspace"):
            (root / name).mkdir(parents=True, exist_ok=True)
        (root / "etc" / "passwd").write_text("root:x:0:0:root:/workspace:/bin/sh\nnobody:x:65534:65534:nobody:/:/usr/sbin/nologin\n")
        (root / "etc" / "group").write_text("root:x:0:\nnobody:x:65534:\n")
        (root / "etc" / "hosts").write_text("127.0.0.1 localhost\n")
        (root / "etc" / "hostname").write_text("toolshield-contained\n")
        for name in ("ld.so.cache", "ld.so.conf"):
            if Path("/etc", name).is_file():
                shutil.copy2(Path("/etc", name), root / "etc" / name)
        for name in ("null", "zero", "urandom", "random"):
            (root / "dev" / name).touch()
        return root

    def _namespace_argv(self, argv: list[str], workspace: Path, env: dict[str, str], root: Path) -> list[str]:
        q = shlex.quote
        lines = ["set -e", f"R={q(str(root))}"]
        for name in ("usr", "bin", "lib", "lib64", "sbin"):
            if Path("/", name).exists():
                lines.append(f'mount --rbind /{name} "$R/{name}" && mount -o remount,bind,ro "$R/{name}"')
        lines += [f'mount --bind /dev/{name} "$R/dev/{name}"' for name in ("null", "zero", "urandom", "random")]
        lines += ['mount -t tmpfs -o size=64m,mode=1777 tmpfs "$R/tmp"', 'mount -t proc proc "$R/proc"',
                  f'mount --bind {q(str(workspace))} "$R/workspace"',
                  'mount --bind "$R/etc" "$R/etc" && mount -o remount,bind,ro "$R/etc"',
                  "cd /"]
        inner = ["chroot", str(root), "/usr/bin/setpriv", "--no-new-privs", "--bounding-set", "-all", "--inh-caps", "-all", "--",
                 "/usr/bin/env", "-i", *(f"{k}={v}" for k, v in env.items()), "/bin/sh", "-c", 'cd /workspace && exec "$@"', "sh", *argv]
        lines.append("exec " + " ".join(q(part) for part in inner))
        return ["unshare", "--user", "--map-root-user", "--mount", "--net", "--pid", "--fork", "--kill-child", "--", "/bin/sh", "-c", "\n".join(lines)]

    def spawn(self, argv: list[str], workspace: Path, agent_id: str, *, env: dict[str, str] | None = None,
              cpu: int = 30, memory: int = 1 << 30, file_size: int = 64 << 20) -> tuple[subprocess.Popen, Path | None]:
        if not argv or not all(isinstance(part, str) for part in argv):
            raise ValueError("argv must be a nonempty list of strings")
        if agent_id in self._blocked:
            raise PermissionError("Agent is contained; tool execution is blocked.")
        if self.require_isolation and not self.isolated:
            raise IsolationUnavailable("This mission requires OS isolation, which is unavailable; refusing to run on the host.")
        workspace = Path(workspace).resolve()
        merged = {**SAFE_ENV, **{k: v for k, v in (env or {}).items() if k.isidentifier()}}
        root = None
        argv = [interpreter() if i == 0 and part == "python3" else part for i, part in enumerate(argv)]
        if self.isolated:
            root = self._root()
            command, cwd = self._namespace_argv(argv, workspace, merged, root), str(self.staging)
            run_env = {"PATH": os.environ.get("PATH", SAFE_ENV["PATH"]), "LANG": "C.UTF-8"}
        else:
            command = argv
            cwd, run_env = str(workspace), {**merged, "HOME": str(workspace), "PATH": os.environ.get("PATH", SAFE_ENV["PATH"])}
        process = subprocess.Popen(command, cwd=cwd, env=run_env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, preexec_fn=_limits(cpu, memory, file_size))
        with self._lock:
            self._active.setdefault(agent_id, set()).add(process)
        return process, root

    def _release(self, agent_id: str, process: subprocess.Popen, root: Path | None) -> None:
        with self._lock:
            self._active.get(agent_id, set()).discard(process)
        if root is not None:
            shutil.rmtree(root, ignore_errors=True)

    def run(self, argv: list[str], workspace: Path, agent_id: str, *, timeout: float = 30, env: dict[str, str] | None = None) -> RunResult:
        start = time.monotonic()
        process, root = self.spawn(argv, workspace, agent_id, env=env, cpu=max(1, int(timeout) + 1))
        timed_out = False
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            self._kill(process)
            stdout, stderr = process.communicate()
        finally:
            self._release(agent_id, process, root)
        killed = process.returncode is not None and process.returncode < 0 and not timed_out
        return RunResult(process.returncode, stdout.decode(errors="replace")[-OUTPUT_LIMIT:], stderr.decode(errors="replace")[-OUTPUT_LIMIT:],
                         self.backend, timed_out, killed, time.monotonic() - start, dict(self.guarantees))

    @staticmethod
    def _kill(process: subprocess.Popen) -> None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                process.kill()
            except OSError:
                pass

    def block(self, agent_id: str) -> int:
        """Kill switch: block new processes and kill every running one for the agent."""
        self._blocked.add(agent_id)
        with self._lock:
            processes = list(self._active.get(agent_id, ()))
        for process in processes:
            if process.poll() is None:
                self._kill(process)
        for process in processes:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        return sum(1 for p in processes if p.returncode is not None)

    def running(self, agent_id: str) -> int:
        with self._lock:
            return sum(1 for p in self._active.get(agent_id, ()) if p.poll() is None)
