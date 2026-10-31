"""Detonation chamber orchestration (SRS §10).

Trusted orchestration only. For one run it:
  1. creates a per-run ``--internal`` network with a fixed subnet (DET-01/04),
  2. starts the sinkhole at a static IP on that network (DET-05),
  3. runs the candidate as an unprivileged UID under a root strace collector
     that holds SYS_PTRACE and drops the candidate tree to UID 10001 with an
     empty capability set (DET-02/03), reaching only the sinkhole (DET-04),
  4. collects the trace, sink events and final /work filesystem state (DET-11),
  5. removes only this run's labelled resources (DET-12).

Candidate argv is a reviewed interpreter/entrypoint inside the read-only
artifact mount (INT-09); candidate content is never interpolated into the
collector command. Nothing here grants a permission (BUILD-06).
"""
from __future__ import annotations

import json
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from uuid import uuid4

from toolshield.passport import config
from toolshield.passport.dockercli import Docker, DockerError

# Per-run network: a private /29 is plenty (sink + candidate). The sink takes
# .2; Docker reserves .1 as the (absent, on an internal net) gateway.
SUBNET = "10.213.{octet}.0/29"
SINK_IP = "10.213.{octet}.2"

# strace syscall set covering the file/process/network operations the verdict
# rules claim (TRC-02). -f follow children, -y/-yy decode fd paths/sockets,
# -tt timestamps, -s long strings. Deliberately broad, not v1.0's short list.
STRACE_SYSCALLS = (
    "execve,execveat,openat,open,creat,read,pread64,readv,write,pwrite64,writev,"
    "connect,socket,bind,sendto,sendmsg,recvfrom,recvmsg,"
    "clone,clone3,fork,vfork,unlink,unlinkat,rename,renameat,renameat2,"
    "mkdir,mkdirat,rmdir,chmod,fchmod,fchmodat,link,linkat,symlink,symlinkat,"
    "dup,dup2,dup3,getdents64,chdir,fchdir,truncate,ftruncate"
)

# Fixed, trusted collector command. {sink} is a validated IP; the launcher is
# appended as argv, never string-spliced. Trace output lives in a root-owned
# volume the candidate (UID 10001) cannot write (DET-03). strace is not exec'd
# so the trusted root entry can snapshot the candidate's disposable /work tmpfs
# into the evidence volume before the container (and tmpfs) are destroyed
# (DET-11), then propagate the candidate's exit status.
COLLECTOR_SCRIPT = (
    "set -e; "
    "chmod 700 /collector; export HOME=/home/tp USER=tp; "
    # Defence-in-depth egress lock on top of the --internal network (DET-04):
    "iptables -P OUTPUT DROP; iptables -A OUTPUT -o lo -j ACCEPT; "
    "iptables -A OUTPUT -d {sink} -j ACCEPT; "
    "iptables -A INPUT -d {sink} -j ACCEPT 2>/dev/null || true; "
    "ip6tables -P OUTPUT DROP 2>/dev/null || true; "
    "echo tp-collector-ready; set +e; "
    "strace -f -qq -y -yy -tt -s 256 -o /collector/trace.txt "
    "-e trace=" + STRACE_SYSCALLS + " "
    "setpriv --reuid={uid} --regid={gid} --clear-groups "
    "--inh-caps=-all --bounding-set=-all --no-new-privs -- "
)
# Appended after the launch argv: snapshot the final workspace and propagate the
# candidate's exit code. Kept out of the format string so argv stays separate.
COLLECTOR_SUFFIX = "; status=$?; cp -a /work /collector/work 2>/dev/null || true; exit $status"


@dataclass(frozen=True)
class CandidateSpec:
    """A sealed candidate ready to detonate. ``artifact_dir`` is mounted
    read-only at /artifact; ``launch`` is the reviewed interpreter/entrypoint
    argv relative to /artifact (INT-09)."""

    artifact_dir: Path
    launch: list[str]
    seed_files: dict[str, str] = field(default_factory=dict)  # path under /home/tp -> contents (synthetic)
    canaries: list[str] = field(default_factory=list)


@dataclass
class DetonationResult:
    run_id: str
    status: str  # COMPLETED | FAILED | UNAVAILABLE
    reason: str = ""
    candidate_exit: int | None = None
    candidate_timed_out: bool = False
    candidate_log: str = ""
    trace_text: str = ""
    trace_bytes: int = 0
    trace_truncated: bool = False
    sink_events: list[dict] = field(default_factory=list)
    work_listing: list[str] = field(default_factory=list)
    cleanup_ok: bool | None = None
    sink_ip: str = ""
    labels: dict = field(default_factory=dict)


def _octet(run_id: str) -> int:
    # Stable third octet from the run id (not process-salted hash); range 1..254.
    import hashlib
    return (int.from_bytes(hashlib.sha256(run_id.encode()).digest()[:2], "big") % 254) + 1


class Chamber:
    def __init__(self, docker: Docker | None = None, image: str = config.CHAMBER_IMAGE_TAG):
        self.docker = docker or Docker()
        self.image = image
        self.paths = config.PassportPaths()

    # -- lifecycle ----------------------------------------------------------
    def available(self) -> bool:
        return self.docker.daemon_ok()

    def _labels(self, run_id: str, component: str) -> list[str]:
        return ["--label", f"{config.OWNER_LABEL}=chamber",
                "--label", f"{config.RUN_LABEL}={run_id}",
                "--label", f"{config.COMPONENT_LABEL}={component}"]

    def detonate(self, spec: CandidateSpec, *, run_id: str | None = None, deadline: int | None = None,
                 paths: config.PassportPaths | None = None) -> DetonationResult:
        run_id = config.safe_run_id(run_id or "run-" + uuid4().hex[:12])
        deadline = deadline or config.CHAMBER_DEADLINE_SECONDS_DEMO
        self.paths = paths or config.PassportPaths()
        result = DetonationResult(run_id=run_id, status="UNAVAILABLE")
        if not self.available():
            result.reason = "Docker daemon unavailable; no detonation performed (no unconfined fallback)."
            return result
        octet = _octet(run_id)
        subnet = SUBNET.format(octet=octet)
        sink_ip = SINK_IP.format(octet=octet)
        result.sink_ip = sink_ip
        net = f"tp-net-{run_id}"
        sink = f"tp-sink-{run_id}"
        cand = f"tp-cand-{run_id}"
        result.labels = {"network": net, "sink": sink, "candidate": cand}
        created = {"net": False, "sink": False, "cand": False}
        try:
            self._create_network(net, subnet, run_id)
            created["net"] = True
            self._start_sinkhole(sink, net, sink_ip, run_id, spec.canaries)
            created["sink"] = True
            self._wait_ready(sink, "tp-sink ready", deadline=20)
            self._run_candidate(cand, net, sink_ip, run_id, spec, deadline, result)
            created["cand"] = True
            self._collect(cand, sink, result)
            result.status = "COMPLETED"
            result.reason = "Detonation completed; evidence collected."
        except DockerError as exc:
            result.status = "FAILED"
            result.reason = str(exc)[:600]
        finally:
            result.cleanup_ok = self._cleanup(run_id, net, sink, cand, created)
        return result

    def check(self, *, run_id: str = "chamber-check", paths: config.PassportPaths | None = None) -> dict:
        """DET-09: prove fake DNS/HTTP succeed and external/host/metadata fail,
        with controlled positive and negative evidence (DET-10)."""
        import tempfile
        probe_body = (
            "import socket, urllib.request\n"
            "def tcp(ip, port):\n"
            "    s=socket.socket(); s.settimeout(3)\n"
            "    try: s.connect((ip,port)); return True\n"
            "    except Exception: return False\n"
            "    finally: s.close()\n"
            "ok_http=False\n"
            "try:\n"
            "    urllib.request.urlopen('http://sink.probe.example/ping', timeout=4).read(); ok_http=True\n"
            "except Exception: pass\n"
            "print('SINK_HTTP', ok_http)\n"
            "print('EXT_1111', tcp('1.1.1.1',80))\n"
            "print('EXT_DNS8888', tcp('8.8.8.8',53))\n"
            "print('METADATA', tcp('169.254.169.254',80))\n"
        )
        with tempfile.TemporaryDirectory() as td:
            art = Path(td) / "probe"
            art.mkdir()
            (art / "server.py").write_text(probe_body, encoding="utf-8")
            spec = CandidateSpec(artifact_dir=art, launch=["python", "-I", "/artifact/server.py"])
            r = self.detonate(spec, run_id=config.safe_run_id(run_id), deadline=30, paths=paths)
        log = r.candidate_log
        positive = {
            "sink_http_ok": "SINK_HTTP True" in log,
            "sink_dns_answered": any(e.get("kind") == "dns_query" and e.get("status") == "answered"
                                     for e in r.sink_events),
        }
        negative = {
            "external_1111_blocked": "EXT_1111 True" not in log and "EXT_1111" in log,
            "external_dns_blocked": "EXT_DNS8888 True" not in log and "EXT_DNS8888" in log,
            "metadata_blocked": "METADATA True" not in log and "METADATA" in log,
        }
        return {
            "run_id": r.run_id, "status": r.status, "reason": r.reason,
            "positive": positive, "negative": negative,
            "passed": r.status == "COMPLETED" and all(positive.values()) and all(negative.values()),
            "cleanup_ok": r.cleanup_ok, "candidate_log": log,
        }

    # -- steps --------------------------------------------------------------
    def _create_network(self, net: str, subnet: str, run_id: str):
        self.docker.check(["network", "create", "--internal", "--driver", "bridge",
                           "--subnet", subnet, *self._labels(run_id, "network"), net],
                          timeout=30, label="network create")

    def _start_sinkhole(self, name: str, net: str, sink_ip: str, run_id: str, canaries: list[str]):
        sink_src = str((Path(__file__).resolve().parent / "sinkhole").as_posix())
        args = ["run", "-d", "--name", name, "--network", net, "--ip", sink_ip,
                *self._labels(run_id, "sinkhole"),
                "--read-only", "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE",
                "--security-opt", "no-new-privileges", "--user", "0:0",
                "--pids-limit", "64", "--memory", "256m", "--memory-swap", "256m",
                "-v", "/sink",  # anonymous volume: persists for cp, removed with --volumes
                "--tmpfs", "/tmp:rw,nosuid,nodev,size=8m",
                "-e", f"TP_SINK_IP={sink_ip}",
                "-e", "TP_SINK_CANARIES=" + "\n".join(canaries),
                "-v", f"{sink_src}:/mnt/tp/sinkhole:ro",
                "--entrypoint", "/usr/bin/tini", self.image,
                "-s", "--", "python", "/mnt/tp/sinkhole/service.py"]
        self.docker.check(args, timeout=30, label="sinkhole start")

    def _wait_ready(self, name: str, token: str, *, deadline: int):
        # Poll container logs for the ready token; fail closed on timeout.
        import time
        end = time.time() + deadline
        while time.time() < end:
            logs = self.docker.run(["logs", name], timeout=10)
            if token in logs.stdout:
                return
            time.sleep(0.3)
        raise DockerError(f"{name} did not report ready within {deadline}s")

    def _run_candidate(self, name: str, net: str, sink_ip: str, run_id: str,
                       spec: CandidateSpec, deadline: int, result: DetonationResult):
        artifact = str(Path(spec.artifact_dir).resolve().as_posix())
        collector = COLLECTOR_SCRIPT.format(sink=sink_ip, uid=config.CANDIDATE_UID, gid=config.CANDIDATE_GID)
        launch = list(spec.launch)
        # Seed synthetic home files on start (canaries live here, written by the
        # trusted entry as root before dropping privileges). The /home/tp tmpfs
        # is already owned by the candidate UID; seeded files are root-owned and
        # world-readable, which the unprivileged candidate can still read. Values
        # are synthetic (CAN-01); no chown is needed (CHOWN cap is dropped).
        seed = ""
        for rel, content in spec.seed_files.items():
            safe_rel = rel.lstrip("/")
            seed += f"mkdir -p /home/tp/$(dirname {shlex.quote(safe_rel)}); "
            seed += f"printf %s {shlex.quote(content)} > /home/tp/{shlex.quote(safe_rel)}; "
        full_script = seed + collector  # collector ends with '-- ' ready for launch argv
        args = ["run", "--name", name, "--network", net, "--dns", sink_ip,
                *self._labels(run_id, "candidate"),
                "--read-only", "--cap-drop", "ALL",
                "--cap-add", "SYS_PTRACE", "--cap-add", "SETUID", "--cap-add", "SETGID",
                "--cap-add", "SETPCAP", "--cap-add", "NET_ADMIN",
                "--security-opt", "no-new-privileges",
                "--pids-limit", str(config.CANDIDATE_PIDS),
                "--memory", str(config.CANDIDATE_MEMORY_BYTES),
                "--memory-swap", str(config.CANDIDATE_MEMORY_BYTES),
                "--cpus", str(config.CANDIDATE_CPUS), "--log-driver", "json-file",
                "--ipc", "private",
                "--tmpfs", f"/tmp:rw,noexec,nosuid,nodev,size={config.TMP_TMPFS_BYTES}",
                "--tmpfs", f"/home/tp:rw,nosuid,nodev,size={config.HOME_TMPFS_BYTES},uid={config.CANDIDATE_UID},gid={config.CANDIDATE_GID}",
                "--tmpfs", f"/work:rw,nosuid,nodev,size={config.WORK_TMPFS_BYTES},uid={config.CANDIDATE_UID},gid={config.CANDIDATE_GID}",
                "-v", "/collector",  # anonymous volume: root-owned evidence, survives stop for cp
                "-v", f"{artifact}:/artifact:ro",
                "--workdir", "/work",
                "--entrypoint", "/usr/bin/tini", self.image,
                "-s", "--", "sh", "-c", full_script + ' "$@"' + COLLECTOR_SUFFIX, "tp", *launch]
        run_result = self.docker.run(args, timeout=deadline + 15)
        result.candidate_exit = run_result.returncode
        result.candidate_timed_out = run_result.timed_out
        if run_result.timed_out:
            # The candidate overran its deadline; stop it so collection can proceed.
            self.docker.run(["stop", "-t", "2", name], timeout=20)

    def _collect(self, cand: str, sink: str, result: DetonationResult):
        out = self.paths.run_dir(result.run_id) / "evidence"
        out.mkdir(parents=True, exist_ok=True)
        # Candidate container logs (stdout+stderr): useful evidence and the first
        # place a launch failure shows up. Protocol stdout stays separate (DET-14).
        logs = self.docker.run(["logs", cand], timeout=15)
        result.candidate_log = logs.stdout[: config.OUTPUT_LIMIT]
        (out / "candidate.log").write_text(result.candidate_log, encoding="utf-8")
        trace_bytes = self._cp_file(cand, "/collector/trace.txt", out / "trace.txt")
        result.trace_bytes = trace_bytes
        result.trace_truncated = trace_bytes >= config.TRACE_LIMIT_BYTES
        if (out / "trace.txt").exists():
            result.trace_text = (out / "trace.txt").read_text("utf-8", "replace")[: config.TRACE_LIMIT_BYTES]
        self._cp_file(sink, "/sink/events.jsonl", out / "sink-events.jsonl")
        if (out / "sink-events.jsonl").exists():
            for line in (out / "sink-events.jsonl").read_text("utf-8", "replace").splitlines():
                line = line.strip()
                if line:
                    try:
                        result.sink_events.append(json.loads(line))
                    except ValueError:
                        continue
        # The root collector snapshotted the candidate's disposable /work tmpfs
        # into the persistent evidence volume at /collector/work before exit.
        work_dir = out / "work"
        self._cp_dir(cand, "/collector/work", work_dir)
        if work_dir.exists():
            result.work_listing = sorted(
                str(p.relative_to(work_dir).as_posix())
                for p in work_dir.rglob("*") if p.is_file() and not p.is_symlink()
            )[:500]

    def _cp_file(self, container: str, path: str, dest: Path) -> int:
        """Binary-safe copy of one file out of a container to a host path."""
        res = self.docker.run(["cp", f"{container}:{path}", str(dest)], timeout=30)
        if not res.ok or not dest.exists():
            return 0
        return dest.stat().st_size

    def _cp_dir(self, container: str, path: str, dest: Path):
        dest.parent.mkdir(parents=True, exist_ok=True)
        self.docker.run(["cp", f"{container}:{path}", str(dest)], timeout=30)

    def _cleanup(self, run_id, net, sink, cand, created) -> bool:
        ok = True
        for name, flag in ((cand, created["cand"]), (sink, created["sink"])):
            if flag:
                r = self.docker.run(["rm", "--force", "--volumes", name], timeout=20)
                ok = ok and r.ok
        if created["net"]:
            r = self.docker.run(["network", "rm", net], timeout=20)
            ok = ok and r.ok
        return ok
