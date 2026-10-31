"""Runtime cell: run a sealed artifact behind its passport boundary (RUN-01..19).

A cell mounts **only** the filtered projection (not the host workspace), runs
the reviewed launcher as the unprivileged chamber user with caps dropped and a
read-only root, and is attached to an internal network whose only reachable
service is the cell's own egress gate (RUN-08). Direct external routes, host
services, metadata and alternate resolvers are unreachable. Writes land in the
projection and are promoted only through :mod:`toolshield.passport.projection`.

MCP stdio transport into the cell and per-call gateway validation depend on the
in-chamber supervisor, which is BLOCKED (see docs/PASSPORT_DECISIONS.md D5). So
this P0 cell proves the *enforcement boundary* with a direct-syscall workload,
not an MCP-driven tool loop. Suspension/revocation stop the cell and deny new
work via the registry; that logic is here and supervisor-independent.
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

    def _start_gate(self, name, net, gate_ip, cell_id, image, grants, tripwires):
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
            "g=GateServer(grants, resolver, tripwires=tw, demo_controlled={'127.0.0.1'})\n"
            "g.start('0.0.0.0', 80)\n"
            "def dump():\n"
            "    while True:\n"
            "        open('/gate/events.json','w').write(json.dumps([vars(e) for e in g.events])); time.sleep(0.3)\n"
            "threading.Thread(target=dump, daemon=True).start()\n"
            "print('tp-gate ready', flush=True)\n"
            "while True: time.sleep(1)\n"
        )
        args = ["run", "-d", "--name", name, "--network", net, "--ip", gate_ip,
                *self._labels(cell_id, "gate"), "--read-only", "--cap-drop", "ALL",
                "--cap-add", "NET_BIND_SERVICE", "--security-opt", "no-new-privileges", "--user", "0:0",
                "--pids-limit", "64", "--memory", "256m", "--memory-swap", "256m",
                "-v", "/gate", "--tmpfs", "/tmp:rw,size=8m",
                "-e", "TP_GRANTS=" + grants_json, "-e", "TP_TRIPWIRES=" + ",".join(tripwires),
                "-v", f"{gate_src}:/mnt/tp:ro",
                "--entrypoint", "/usr/bin/tini", image, "-s", "--", "python", "-c", runner]
        self.docker.check(args, timeout=30, label="cell gate")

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

    def _gate_events(self, gate):
        import json
        res = self.docker.run(["exec", gate, "cat", "/gate/events.json"], timeout=10)
        if res.ok and res.stdout.strip():
            try:
                return json.loads(res.stdout)
            except ValueError:
                return []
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
