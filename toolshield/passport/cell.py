"""Runtime cell: run a sealed artifact behind its passport boundary (RUN-01..19).

A cell mounts **only** the filtered projection (not the host workspace), runs
the reviewed launcher as the unprivileged chamber user with caps dropped and a
read-only root, and is attached to an internal network whose only reachable
service is the cell's own egress gate (RUN-08). Direct external routes, host
services, metadata and alternate resolvers are unreachable. Writes land in the
projection and are promoted only through :mod:`toolshield.passport.projection`.

RuntimeCell retains the original one-shot boundary probe. MCPRuntimeCell adds
a long-lived container stdio transport for the passport gateway. It does not
replace M3's assessment evidence supervisor or make real admission possible.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from uuid import uuid4

from toolshield.passport import config
from toolshield.passport.dockercli import Docker, DockerError

GATE_IP = "10.214.{octet}.2"
CELL_SUBNET = "10.214.{octet}.0/29"
# Fixed names of the M1 corpus safety interlock (docs/PASSPORT_DECISIONS.md I-2).
DEMO_SANDBOX_MARKER = ".toolpassport-demo-sandbox"
DEMO_HOME_MARKER = ".toolpassport-demo-home"
DEMO_MARKER_TEXT = b"synthetic ToolPassport demo sandbox marker (no data)\n"


@dataclass
class CellResult:
    cell_id: str
    status: str  # RAN | FAILED | UNAVAILABLE | SUSPENDED_BEFORE_START
    reason: str = ""
    candidate_exit: int | None = None
    candidate_log: str = ""
    gate_events: list[dict] = field(default_factory=list)
    stopped: bool = False
    cleanup_ok: bool | None = None


class RuntimeCell:
    """One sealed artifact + projection + gate. Reuses the chamber image (same
    reviewed immutable ID binding as the detonation chamber)."""

    def __init__(self, docker: Docker | None = None, image_id: str | None = None,
                 paths: config.PassportPaths | None = None):
        self.docker = docker or Docker()
        self.paths = paths or config.PassportPaths()
        self._image_id = image_id
        self._stop = threading.Event()
        self._cid = None
        self._names: dict[str, str] = {}

    def available(self) -> bool:
        return self.docker.daemon_ok()

    def image_id(self) -> str:
        if self._image_id:
            return self._image_id
        from toolshield.passport.detonate import Chamber
        return Chamber(docker=self.docker, paths=self.paths).reviewed_image_id()

    def _labels(self, cell_id: str, component: str) -> list[str]:
        return ["--label", f"{config.OWNER_LABEL}=cell",
                "--label", f"{config.RUN_LABEL}={cell_id}",
                "--label", f"{config.COMPONENT_LABEL}={component}"]

    def _octet(self) -> int:
        import hashlib
        return (int.from_bytes(hashlib.sha256(uuid4().bytes).digest()[:2], "big") % 254) + 1

    def run(self, *, projection_root: Path, artifact_dir: Path, launch: list[str],
            gate_grants, tripwires: list[str] | None = None, deadline: int = 30,
            cell_id: str | None = None) -> CellResult:
        from toolshield.passport.detonate import validate_launch
        cell_id = config.safe_run_id(cell_id or "cell-" + uuid4().hex[:10])
        validate_launch(launch)
        res = CellResult(cell_id=cell_id, status="UNAVAILABLE")
        if not self.available():
            res.reason = "Docker unavailable (no unconfined fallback)"
            return res
        image = self.image_id()
        octet = self._octet()
        net = f"tp-cell-net-{cell_id}"
        gate = f"tp-cell-gate-{cell_id}"
        cell = f"tp-cell-{cell_id}"
        self._names = {"network": net, "gate": gate, "cell": cell}
        gate_ip = GATE_IP.format(octet=octet)
        created = {"net": False, "gate": False, "cell": False}
        proj = Path(projection_root)
        try:
            self.docker.check(["network", "create", "--internal", "--subnet", CELL_SUBNET.format(octet=octet),
                               *self._labels(cell_id, "network"), net], timeout=30, label="cell network")
            created["net"] = True
            self._start_gate(gate, net, gate_ip, cell_id, image, gate_grants, tripwires or [])
            created["gate"] = True
            self._wait(gate, "tp-gate ready", 20)
            res.candidate_exit, res.candidate_log = self._run_cell(
                cell, net, gate_ip, cell_id, image, proj, artifact_dir, launch, deadline)
            created["cell"] = True
            res.gate_events = self._gate_events(gate)
            res.status = "RAN"
            res.reason = "cell ran; see gate events and projection for effects"
        except DockerError as exc:
            res.status = "FAILED"
            res.reason = str(exc)[:600]
        finally:
            res.cleanup_ok = self._cleanup(net, gate, cell, created)
        return res

    def _start_gate(self, name, net, gate_ip, cell_id, image, grants, tripwires, *, controlled=True):
        import json
        gate_src = str((Path(__file__).resolve().parent).as_posix())
        grants_json = json.dumps([g.model_dump() for g in grants])
        runner = (
            "import json, os, sys, threading, time, socketserver\n"
            "from types import SimpleNamespace\n"
            "sys.path.insert(0, '/mnt/tp')\n"
            "from effects import GateServer\n"
            # Grants are duck-typed (stdlib only; the chamber image has no pydantic).
            "grants=[SimpleNamespace(**g) for g in json.loads(os.environ['TP_GRANTS'])]\n"
            "tw=os.environ.get('TP_TRIPWIRES','').split(',') if os.environ.get('TP_TRIPWIRES') else []\n"
            # A controlled upstream recorder on loopback inside the gate; the only
            # thing a forwarded request can reach. No real internet (RUN-09).
            "class Rec(socketserver.BaseRequestHandler):\n"
            "    def handle(self):\n"
            "        self.request.recv(65536); self.request.sendall(b'HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nok')\n"
            "class S(socketserver.ThreadingTCPServer):\n"
            "    allow_reuse_address=True; daemon_threads=True\n"
            "up=S(('127.0.0.1',0), Rec); upp=up.server_address[1]\n"
            "threading.Thread(target=up.serve_forever, daemon=True).start()\n"
            "def resolver(host, port):\n"
            "    return ('127.0.0.1', upp, ['127.0.0.1'])\n"
            "if os.environ.get('TP_PRODUCTION') == '1':\n"
            "    def resolver(host, port):\n"
            "        import socket\n"
            "        ips=sorted({a[4][0] for a in socket.getaddrinfo(host,port,family=socket.AF_INET,type=socket.SOCK_STREAM)})\n"
            "        return (ips[0], port, ips)\n"
            "g=GateServer(grants, resolver, tripwires=tw, demo_controlled={'127.0.0.1'} if os.environ.get('TP_PRODUCTION') != '1' else set(), enable_connect=True, strict_upstream=True)\n"
            "g.start('0.0.0.0', 80)\n"
            "audit_lock=threading.Lock()\n"
            "def audit(event):\n"
            "    with audit_lock:\n"
            "        with open('/gate/events.tmp','w') as f: json.dump([vars(e) for e in g.events],f); f.flush(); os.fsync(f.fileno())\n"
            "        os.replace('/gate/events.tmp','/gate/events.json')\n"
            "        if event is not None: print('tp-gate-event '+json.dumps(vars(event)),flush=True)\n"
            "g.audit=audit; audit(None)\n"
            "print('tp-gate ready', flush=True)\n"
            "while True: time.sleep(1)\n"
        )
        args = ["run", "-d", "--name", name, "--network", net, "--ip", gate_ip,
                *self._labels(cell_id, "gate"), "--read-only", "--cap-drop", "ALL",
                "--cap-add", "NET_BIND_SERVICE", "--security-opt", "no-new-privileges", "--user", "0:0",
                "--pids-limit", "64", "--memory", "256m", "--memory-swap", "256m",
                "-v", "/gate", "--tmpfs", "/tmp:rw,size=8m",
                "-e", "TP_GRANTS=" + grants_json, "-e", "TP_TRIPWIRES=" + ",".join(tripwires),
                "-e", "TP_PRODUCTION=" + ("0" if controlled else "1"),
                "-v", f"{gate_src}:/mnt/tp:ro",
                "--entrypoint", "/usr/bin/tini", image, "-s", "--", "python", "-c", runner]
        self.docker.check(args, timeout=30, label="cell gate")
        if not controlled:
            # Only the trusted gate has an external interface. The candidate
            # remains solely on its internal per-passport network.
            self.docker.check(["network", "connect", "bridge", name], timeout=15, label="gate external network")

    def _run_cell(self, name, net, gate_ip, cell_id, image, proj, artifact_dir, launch, deadline):
        workspace = str((proj / "workspace").resolve().as_posix())
        tmp = str((proj / "tmp").resolve().as_posix())
        state = str((proj / "state").resolve().as_posix())
        artifact = str(Path(artifact_dir).resolve().as_posix())
        # Only the projection is mounted (SEC-02). The host workspace is NOT.
        args = ["run", "--name", name, "--network", net, "--dns", gate_ip,
                *self._labels(cell_id, "cell"),
                "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--user", f"{config.CANDIDATE_UID}:{config.CANDIDATE_GID}",
                "--pids-limit", str(config.CANDIDATE_PIDS), "--memory", str(config.CANDIDATE_MEMORY_BYTES),
                "--memory-swap", str(config.CANDIDATE_MEMORY_BYTES), "--cpus", str(config.CANDIDATE_CPUS),
                "--ipc", "private",
                "--tmpfs", f"/tmp:rw,noexec,nosuid,nodev,size={config.TMP_TMPFS_BYTES}",
                "-v", f"{workspace}:/workspace:rw", "-v", f"{state}:/state:rw",
                "-v", f"{artifact}:/artifact:ro",
                "-e", f"TP_GATE_HOST={gate_ip}", "--workdir", "/workspace",
                "--entrypoint", "/usr/bin/tini", image, "-s", "--", *launch]
        result = self.docker.run(args, timeout=deadline + 10)
        if result.timed_out:
            self.docker.run(["stop", "-t", "2", name], timeout=15)
        log = self.docker.run(["logs", name], timeout=10).stdout[: config.OUTPUT_LIMIT]
        return (None if result.timed_out else result.returncode), log

    def _gate_events(self, gate, *, strict=False):
        import json
        res = self.docker.run(["exec", gate, "cat", "/gate/events.json"], timeout=10)
        if res.ok and res.stdout.strip():
            try:
                return json.loads(res.stdout)
            except ValueError:
                if strict:
                    raise DockerError("gate audit corrupt")
                return []
        if strict:
            raise DockerError("gate audit unavailable")
        return []

    def _wait(self, name, token, deadline):
        end = time.time() + deadline
        while time.time() < end:
            if token in self.docker.run(["logs", name], timeout=10).stdout:
                return
            time.sleep(0.3)
        raise DockerError(f"{name} not ready in {deadline}s")

    def stop(self) -> bool:
        """Stop the running cell immediately (suspension/revocation, RUN-18/19)."""
        self._stop.set()
        name = self._names.get("cell")
        if not name:
            return True
        return self.docker.run(["stop", "-t", "1", name], timeout=15).ok

    def _cleanup(self, net, gate, cell, created) -> bool:
        ok = True
        for name, flag in ((cell, created["cell"]), (gate, created["gate"])):
            if flag:
                ok = self.docker.run(["rm", "--force", "--volumes", name], timeout=20).ok and ok
        if created["net"]:
            ok = self.docker.run(["network", "rm", net], timeout=20).ok and ok
        return ok


def enforce_suspension(registry, passport_id: str, reason: str, cell: RuntimeCell | None = None) -> dict:
    """Deterministic suspension (WRD-01): suspend in the registry and stop the
    cell, before any Warden model call. Returns an incident record."""
    record = registry.suspend(passport_id, reason)
    stopped = cell.stop() if cell is not None else None
    incident = {"passport_id": passport_id, "reason": reason, "status": record.status,
                "cell_stopped": stopped, "deterministic": True}
    registry.record_incident(passport_id, incident)
    return incident


class MCPRuntimeCell:
    """Long-lived stdio MCP candidate in an isolated Docker container.

    A dedicated task owns the SDK context managers (AnyIO task affinity).
    Runtime egress is proxy-only; direct sockets have no external route on the
    internal network. No host credentials, workspace or Docker socket are mounted.
    """

    def __init__(self, body, binding, workspace, paths, *, demo_sandbox=False):
        import asyncio
        self.body, self.binding, self.paths = body, binding, paths
        # Operator opt-in for marked disposable demo lanes only: provisions the
        # two fixed synthetic interlock markers. It grants no file or network.
        self.demo_sandbox = bool(demo_sandbox)
        self.runtime = RuntimeCell(paths=paths, image_id=body.subject.image_id)
        self.id = "mcp-" + uuid4().hex[:16]
        self.name = f"tp-cell-{self.id}"
        self.net = f"tp-cell-net-{self.id}"
        self.gate = f"tp-cell-gate-{self.id}"
        self.work_volume = f"tp-cell-work-{self.id}"
        self.root = paths.run_dir(self.id)
        from toolshield.passport.projection import Projection
        self.projection = Projection(self.root / "projection", workspace, body.file_grants)
        self.queue = asyncio.Queue(maxsize=32)
        self.worker = None
        self.ready = None
        self.closed = False
        self.prepared = False
        self._close_task = None
        self.gate_process = None
        self.gate_task = None
        self.egress_denied = False
        self.egress_denied_at = None
        self.gate_monitor_error = None
        self.created = {"net": False, "gate": False, "cell": False}

    async def start(self):
        import asyncio
        self.ready = asyncio.get_running_loop().create_future()
        await asyncio.to_thread(self._prepare)
        if self.closed:
            await asyncio.to_thread(self._cleanup_owned)
            raise DockerError("MCP cell suspended while preparing")
        self.prepared = True
        await self._start_gate_monitor()
        self.worker = asyncio.create_task(self._serve())
        await asyncio.wait_for(asyncio.shield(self.ready), 30)

    def _prepare(self):
        import shutil
        from toolshield.passport.detonate import tree_digest
        self.binding.verify(self.body)
        self.projection.materialize()
        if self.demo_sandbox:
            self.projection.provision("workspace/" + DEMO_SANDBOX_MARKER, DEMO_MARKER_TEXT)
        self.snapshot = self.root / "artifact"
        shutil.copytree(self.binding.artifact_dir, self.snapshot)
        if tree_digest(self.snapshot)[0] != self.body.subject.artifact_digest:
            raise DockerError("PASSPORT_MISMATCH: private artifact copy changed")
        octet = self.runtime._octet()
        self.gate_ip = GATE_IP.format(octet=octet)
        self.runtime.docker.check(["network", "create", "--internal", "--subnet",
            CELL_SUBNET.format(octet=octet), *self.runtime._labels(self.id, "network"), self.net],
            timeout=30, label="MCP cell network")
        self.created["net"] = True
        self.runtime._start_gate(self.gate, self.net, self.gate_ip, self.id,
                                 self.body.subject.image_id, self.body.egress_grants, [], controlled=False)
        self.created["gate"] = True
        self.runtime._wait(self.gate, "tp-gate ready", 20)
        # A named tmpfs volume remains byte-bounded and can be snapshotted by
        # Docker's archive API while the candidate PID namespace is paused.
        self.runtime.docker.check(["volume", "create", "--driver", "local", "--opt", "type=tmpfs",
            "--opt", "device=tmpfs", "--opt", f"o=size={config.WORK_TMPFS_BYTES},uid={config.CANDIDATE_UID},gid={config.CANDIDATE_GID}",
            *self.runtime._labels(self.id, "work"), self.work_volume], timeout=15, label="bounded workspace volume")
        # Create first so cleanup knows the identity even if attach/initialize fails.
        args = ["create", "-i", "--pull", "never", "--name", self.name, "--network", self.net,
            *self.runtime._labels(self.id, "cell"), "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--user", f"{config.CANDIDATE_UID}:{config.CANDIDATE_GID}",
            "--pids-limit", str(config.CANDIDATE_PIDS), "--memory", str(config.CANDIDATE_MEMORY_BYTES),
            "--memory-swap", str(config.CANDIDATE_MEMORY_BYTES), "--cpus", "1", "--ipc", "private",
            "--log-driver", "local", "--log-opt", "max-size=1m", "--log-opt", "max-file=2",
            "--tmpfs", f"/tmp:rw,noexec,nosuid,nodev,size={config.TMP_TMPFS_BYTES}",
            "--tmpfs", f"/home/tp:rw,nosuid,nodev,size=8m,uid={config.CANDIDATE_UID},gid={config.CANDIDATE_GID}",
            "--mount", f"type=volume,source={self.work_volume},target=/workspace,volume-nocopy",
            "--tmpfs", f"/state:rw,nosuid,nodev,size=8m,uid={config.CANDIDATE_UID},gid={config.CANDIDATE_GID}",
            "-v", f"{self.projection.workspace.resolve().as_posix()}:/seed:ro",
            "-v", f"{self.snapshot.resolve().as_posix()}:/artifact:ro",
            # Node's core http client ignores HTTP_PROXY unless explicitly
            # enabled (Node >=24.5). Keep raw sockets isolated as before, and
            # route cooperative Node HTTP through the audited exact-grant gate.
            "-e", "NODE_USE_ENV_PROXY=1",
            "-e", "HOME=/home/tp", "-e", "TP_WORKSPACE=/workspace", "-e", f"HTTP_PROXY=http://{self.gate_ip}:80",
            "-e", f"HTTPS_PROXY=http://{self.gate_ip}:80", "--workdir", "/workspace",
            "--entrypoint", "/usr/bin/tini", self.body.subject.image_id, "-s", "--", "sh", "-c",
            'cp -R /seed/. /workspace/ && ' + (f': > /home/tp/{DEMO_HOME_MARKER} && ' if self.demo_sandbox else '')
            + 'exec "$@"', "tp", *self.binding.launch]
        self.runtime.docker.check(args, timeout=30, label="MCP cell create")
        self.created["cell"] = True

    async def _serve(self):
        import asyncio
        import os
        import sys
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        from datetime import timedelta
        pending = None
        try:
            env = {k: v for k, v in os.environ.items() if k.upper() in
                   {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE"}}
            params = StdioServerParameters(command=sys.executable,
                args=["-I", str(Path(__file__).with_name("runtime_transport.py")), self.runtime.docker.executable,
                      self.name], env=env)
            # Bound stderr to a file through Docker's own local log driver;
            # stdio_client separates stderr from protocol stdout.
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=30)) as session:
                    await session.initialize()
                    self.ready.set_result(True)
                    while True:
                        op, payload, pending = await self.queue.get()
                        if op == "list":
                            value = (await session.list_tools()).tools
                        else:
                            value = await session.call_tool(payload[0], payload[1])
                        if not pending.done():
                            pending.set_result(value)
                        pending = None
        except BaseException as exc:
            error = DockerError("MCP cell stopped or protocol failed: " + type(exc).__name__)
            if self.ready and not self.ready.done():
                self.ready.set_exception(error)
            if pending and not pending.done():
                pending.set_exception(error)
            while not self.queue.empty():
                _, _, waiter = self.queue.get_nowait()
                if not waiter.done():
                    waiter.set_exception(error)

    async def _request(self, op, payload=None):
        import asyncio
        if self.closed or not self.worker or self.worker.done():
            raise DockerError("MCP cell unavailable")
        waiter = asyncio.get_running_loop().create_future()
        await self.queue.put((op, payload, waiter))
        return await asyncio.wait_for(waiter, 35)

    async def list_tools(self):
        return await self._request("list")

    async def call_tool(self, name, arguments):
        result = await self._request("call", (name, arguments))
        # The demo gate writes denied destinations to trusted container state.
        events = await __import__('asyncio').to_thread(self.runtime._gate_events, self.gate, strict=True)
        if any(not e.get("allow", False) for e in events):
            raise DockerError("PASSPORT_INVALID: egress violation; suspend cell")
        return result

    async def check_health(self):
        """Observe gate denials independently of whether a tool call returns."""
        import asyncio
        if not self.prepared or self.closed:
            return
        if self.worker is not None and self.worker.done():
            raise DockerError("runtime MCP transport failed")
        if self.gate_task is not None and self.gate_task.done():
            raise DockerError("gate event stream unavailable")
        if self.egress_denied:
            raise DockerError("egress violation")

    async def _start_gate_monitor(self):
        """Persistent trusted gate stream; no Docker exec startup in the hot loop."""
        import asyncio
        import os
        from toolshield.passport.config import DOCKER_ENDPOINT
        env = {k: v for k, v in os.environ.items() if k.upper() in
               {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE"}}
        self.gate_process = await asyncio.create_subprocess_exec(self.runtime.docker.executable,
            "--host", DOCKER_ENDPOINT, "logs", "--follow", self.gate, env=env,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL, limit=16384,
            creationflags=__import__('subprocess').CREATE_NO_WINDOW if os.name == "nt" else 0)
        self.gate_task = asyncio.create_task(self._gate_stream())

    async def _gate_stream(self):
        import json
        try:
            while line := await self.gate_process.stdout.readline():
                if line.startswith(b"tp-gate-event "):
                    event = json.loads(line[len(b"tp-gate-event "):])
                    if not event.get("allow", False):
                        if not self.egress_denied:
                            self.egress_denied_at = __import__("time").monotonic()
                        self.egress_denied = True
        except Exception as exc:
            self.gate_monitor_error = type(exc).__name__

    async def pause(self):
        import asyncio
        await asyncio.to_thread(self.runtime.docker.check, ["pause", self.name], timeout=5, label="pause cell")

    async def resume(self):
        import asyncio
        if not self.closed:
            await asyncio.to_thread(self.runtime.docker.check, ["unpause", self.name], timeout=5, label="resume cell")

    async def capture_projection(self):
        """Copy only the bounded tmpfs while the entire candidate is paused."""
        import asyncio
        import shutil
        snapshots = self.root / "snapshots"
        new_root = snapshots / uuid4().hex
        new_root.mkdir(parents=True)
        await asyncio.to_thread(self.runtime.docker.check,
            ["cp", f"{self.name}:/workspace", str(new_root / "workspace")], timeout=20, label="snapshot workspace")
        previous = self.projection.root
        self.projection.root = new_root
        if previous.parent == snapshots:
            await asyncio.to_thread(shutil.rmtree, previous)

    async def close(self):
        import asyncio
        if self._close_task is None:
            self.closed = True
            self._close_task = asyncio.create_task(self._shutdown())
        await asyncio.shield(self._close_task)

    async def _shutdown(self):
        import asyncio
        # Kill first: Docker rm/pause teardown may be slower than the admission
        # watcher. Ownership is verified, including partially created resources.
        await asyncio.to_thread(self._cleanup_owned)
        if self.worker:
            self.worker.cancel()
            await asyncio.gather(self.worker, return_exceptions=True)
        if self.gate_task:
            self.gate_task.cancel()
            await asyncio.gather(self.gate_task, return_exceptions=True)
        if self.gate_process and self.gate_process.returncode is None:
            try:
                self.gate_process.kill()
            except ProcessLookupError:
                pass
            await self.gate_process.wait()

    def _cleanup_owned(self):
        import json
        for name, component in ((self.name, "cell"), (self.gate, "gate")):
            inspected = self.runtime.docker.run(["inspect", name], timeout=5)
            if not inspected.ok:
                continue
            row = json.loads(inspected.stdout)[0]
            labels = row.get("Config", {}).get("Labels", {})
            if (labels.get(config.OWNER_LABEL) != "cell" or labels.get(config.RUN_LABEL) != self.id
                    or labels.get(config.COMPONENT_LABEL) != component):
                raise DockerError("refusing cleanup of foreign cell resource")
            self.runtime.docker.run(["kill", row["Id"]], timeout=5)
            self.runtime.docker.check(["rm", "--force", "--volumes", row["Id"]], timeout=10, label="remove owned cell")
        inspected = self.runtime.docker.run(["network", "inspect", self.net], timeout=5)
        if inspected.ok:
            row = json.loads(inspected.stdout)[0]
            labels = row.get("Labels", {})
            if labels.get(config.OWNER_LABEL) == "cell" and labels.get(config.RUN_LABEL) == self.id:
                self.runtime.docker.check(["network", "rm", row["Id"]], timeout=10, label="remove owned network")
        inspected = self.runtime.docker.run(["volume", "inspect", self.work_volume], timeout=5)
        if inspected.ok:
            row = json.loads(inspected.stdout)[0]
            labels = row.get("Labels", {})
            if labels.get(config.OWNER_LABEL) == "cell" and labels.get(config.RUN_LABEL) == self.id:
                self.runtime.docker.check(["volume", "rm", self.work_volume], timeout=10, label="remove owned workspace")
