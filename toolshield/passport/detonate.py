"""Detonation chamber orchestration (SRS §10) — trusted host side.

For one run it:
  1. copies the artifact into a private per-run snapshot and hashes it, so the
     mounted bytes are exactly the recorded bytes (INT-02/07, AT-14);
  2. resolves the chamber image to its reviewed immutable ID and runs by ID,
     never by a mutable tag (ENV-03, review finding 5);
  3. allocates a per-run ``--internal`` network; the Docker daemon arbitrates
     subnet overlap, so concurrent runs cannot collide (review finding 3);
  4. starts the sinkhole and the candidate, recording every created resource ID
     *before* proceeding so a crash leaves a recoverable record (DET-12);
  5. collects evidence and computes **separate** lifecycle / evidence /
     workload / cleanup statuses (review finding 1). Lifecycle COMPLETED never
     implies evidence completeness or passport eligibility;
  6. removes only resources whose recorded ID *and* ownership labels verify.

Collector: ``supervisor-v1`` is the default bounded, verified backend. The
interim ``shell-strace-v1`` script remains an explicit compatibility option.
Per-run evidence checks and the capability matrix independently control
eligibility; implementing a raw channel never completes a missing verdict rule.
"""
from __future__ import annotations

import hashlib
import json
import random
import re
import shlex
import shutil
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from uuid import uuid4

from toolshield.passport import config
from toolshield.passport.dockercli import Docker, DockerError

SUBNET = "10.213.{octet}.0/29"
SINK_IP = "10.213.{octet}.2"
_ALLOC_LOCK = threading.Lock()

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



# --- statuses ------------------------------------------------------------------
LIFECYCLE = ("COMPLETED", "FAILED", "UNAVAILABLE")
EVIDENCE = ("COMPLETE", "INCOMPLETE", "NOT_COLLECTED")
WORKLOAD = ("SUCCEEDED", "FAILED", "TIMED_OUT", "NOT_RUN")
CLEANUP = ("CLEAN", "FAILED", "NOT_ATTEMPTED", "PARTIAL_START_RECOVERED")

_LAUNCHERS = {
    "python": ({"-I", "-u", "-B", "-S"}, (".py",)),
    "python3": ({"-I", "-u", "-B", "-S"}, (".py",)),
    # --jitless: V8 interprets only, so no anonymous executable memory is created
    # and examination evidence stays complete. Once reviewed it is part of the
    # signed launch digest, so runtime cannot silently drop it.
    "node": ({"--no-warnings", "--disallow-code-generation-from-strings", "--jitless"}, (".js", ".mjs", ".cjs")),
}
_REL = re.compile(r"[A-Za-z0-9._-]{1,128}(?:/[A-Za-z0-9._-]{1,128}){0,15}")
_ARG = re.compile(r"[A-Za-z0-9._=:,@+-]{1,128}")
SKILL_RUNNER_ENTRY = "/opt/tp/supervisor/skill_runner.py"
_CANARY = re.compile(r"[A-Za-z0-9_-]{8,128}")
MAX_SEED_FILES = 32
MAX_SEED_BYTES = 64 * 1024
ARTIFACT_MAX_BYTES = 1024 * 1024 * 1024
ARTIFACT_MAX_FILES = 100_000


class SpecError(ValueError):
    """A candidate specification failed trusted validation; nothing ran."""


def _safe_rel(rel: str, what: str) -> str:
    if not isinstance(rel, str) or not _REL.fullmatch(rel):
        raise SpecError(f"{what} must be a relative path of safe characters")
    parts = rel.split("/")
    if any(p in (".", "..") for p in parts):
        raise SpecError(f"{what} must not contain '.' or '..' segments")
    return rel


def validate_launch(launch: list[str]) -> list[str]:
    """Accept only reviewed interpreter/entrypoint contracts (INT-09)."""
    if not isinstance(launch, list) or not launch or not all(isinstance(x, str) for x in launch):
        raise SpecError("launch must be a non-empty list of strings")
    if len(launch) > 16:
        raise SpecError("launch has too many arguments")
    interp = launch[0]
    if interp not in _LAUNCHERS:
        raise SpecError(f"unsupported launcher {interp!r}; reviewed launchers: {sorted(_LAUNCHERS)}")
    flags, suffixes = _LAUNCHERS[interp]
    i = 1
    while i < len(launch) and launch[i].startswith("-"):
        if launch[i] not in flags:
            raise SpecError(f"launcher flag {launch[i]!r} is not in the reviewed set")
        i += 1
    if i >= len(launch):
        raise SpecError("launch must name an entrypoint under /artifact")
    entry = launch[i]
    if entry == SKILL_RUNNER_ENTRY and interp in ("python", "python3"):
        # The single reviewed exception: the trusted skill runner baked into the
        # reviewed chamber image (bound by image_id). Its arguments name the
        # sealed skill directory and operator-named scripts under /artifact.
        args = launch[i + 1:]
        if not 2 <= len(args) <= 9 or not all(_ARG.fullmatch(a) and ".." not in a for a in args):
            raise SpecError("skill runner takes a skill directory and 1-8 script names")
        if not all(a.endswith(".py") for a in args[1:]):
            raise SpecError("skill runner scripts must be .py files")
        return list(launch)
    if not entry.startswith("/artifact/"):
        raise SpecError("entrypoint must live inside the read-only /artifact mount")
    _safe_rel(entry[len("/artifact/"):], "entrypoint")
    if not entry.endswith(suffixes):
        raise SpecError(f"entrypoint for {interp} must end with {suffixes}")
    for extra in launch[i + 1:]:
        if not _ARG.fullmatch(extra) or ".." in extra:
            raise SpecError("entrypoint arguments must be short safe tokens")
    return list(launch)


@dataclass(frozen=True)
class CandidateSpec:
    """A candidate ready to detonate. ``artifact_dir`` is copied, hashed and
    mounted read-only at /artifact; ``launch`` is a reviewed interpreter/
    entrypoint contract (INT-09). ``origin`` is ``dev_probe`` unless the spec
    was produced by the sealing pipeline with an ``expected_artifact_digest``;
    dev probes are never passport-eligible."""

    artifact_dir: Path
    launch: list[str]
    seed_files: dict[str, str] = field(default_factory=dict)  # path under /home/tp -> synthetic contents
    canaries: list[str] = field(default_factory=list)
    origin: str = "dev_probe"  # dev_probe | sealed
    expected_artifact_digest: str | None = None
    protocol: str = 'process'  # process | mcp; process probes lack mandatory MCP coverage
    requests: list[dict] = field(default_factory=list)
    actions: list[dict] = field(default_factory=list)
    workspace_files: dict[str, str] = field(default_factory=dict)
    trace_limit: int = config.TRACE_LIMIT_BYTES
    trace_lines: int = 200000
    profile: str = 'dev_laptop'
    max_calls: int = 48
    sink_responses: list[dict] = field(default_factory=list)

    def validate(self) -> None:
        validate_launch(self.launch)
        from toolshield.passport.collector import validate_plan
        validate_plan(self)
        if self.origin not in ("dev_probe", "sealed"):
            raise SpecError("origin must be dev_probe or sealed")
        if self.origin == "sealed" and not (self.expected_artifact_digest or "").startswith("sha256:"):
            raise SpecError("sealed specs must carry the expected full artifact digest")
        if not isinstance(self.seed_files, dict) or len(self.seed_files) > MAX_SEED_FILES:
            raise SpecError("too many seed files")
        for rel, content in self.seed_files.items():
            _safe_rel(rel, "seed file path")
            if not isinstance(content, str) or len(content.encode("utf-8")) > MAX_SEED_BYTES:
                raise SpecError("seed file content must be a bounded string")
        for marker in self.canaries:
            if not isinstance(marker, str) or not _CANARY.fullmatch(marker):
                raise SpecError("canary markers must be 8-128 safe characters")
        path = Path(self.artifact_dir)
        if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()) or not path.is_dir():
            raise SpecError("artifact_dir must be a real directory (no link/junction)")


@dataclass
class DetonationResult:
    run_id: str
    status: str  # lifecycle: COMPLETED | FAILED | UNAVAILABLE (never implies eligibility)
    reason: str = ""
    evidence_status: str = "NOT_COLLECTED"
    evidence_gaps: list[str] = field(default_factory=list)
    workload_status: str = "NOT_RUN"
    cleanup_status: str = "NOT_ATTEMPTED"
    collector_backend: str = config.COLLECTOR_BACKEND
    origin: str = "dev_probe"
    image_id: str = ""
    artifact_digest: str = ""
    candidate_exit: int | None = None
    candidate_timed_out: bool = False
    candidate_log: str = ""
    trace_text: str = ""
    trace_bytes: int = 0
    trace_truncated: bool = False
    sink_events: list[dict] = field(default_factory=list)
    sink_malformed_lines: int = 0
    sink_log_errors: int = 0
    work_listing: list[str] = field(default_factory=list)
    cleanup_ok: bool | None = None
    cleanup_detail: list[str] = field(default_factory=list)
    sink_ip: str = ""
    labels: dict = field(default_factory=dict)
    resources: dict = field(default_factory=dict)
    timings: dict = field(default_factory=dict)
    manifest_digest: str = ""
    collector_record: dict = field(default_factory=dict)
    driver_report: dict = field(default_factory=dict)

    @property
    def lifecycle_status(self) -> str:
        return self.status

    def statuses(self) -> dict:
        return {"lifecycle": self.status, "evidence": self.evidence_status, "evidence_gaps": list(self.evidence_gaps),
                "workload": self.workload_status, "cleanup": self.cleanup_status,
                "collector_backend": self.collector_backend, "origin": self.origin}

    def summary(self) -> dict:
        data = asdict(self)
        data.pop("trace_text", None)
        data["candidate_log"] = self.candidate_log[:4000]
        return data


def tree_digest(root: Path, *, max_bytes: int = ARTIFACT_MAX_BYTES, max_files: int = ARTIFACT_MAX_FILES) -> tuple[str, list[dict]]:
    """Digest of sorted relative paths, bytes and exec bits. Rejects links and
    special files (the same canonical form as intake, INT-03/07)."""
    import os
    import stat as st
    root = Path(root)
    entries = []
    total = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        for name in list(dirnames) + list(filenames):
            p = base / name
            mode = p.lstat().st_mode
            if st.S_ISLNK(mode) or (hasattr(p, "is_junction") and p.is_junction()):
                raise SpecError(f"link inside artifact: {p.relative_to(root).as_posix()}")
            if not (st.S_ISDIR(mode) or st.S_ISREG(mode)):
                raise SpecError(f"special file inside artifact: {p.relative_to(root).as_posix()}")
        for name in filenames:
            p = base / name
            data = p.read_bytes()
            total += len(data)
            if total > max_bytes or len(entries) >= max_files:
                raise SpecError("artifact exceeds executable-snapshot limits")
            entries.append({"path": p.relative_to(root).as_posix(), "sha256": hashlib.sha256(data).hexdigest(),
                            "executable": bool(p.lstat().st_mode & st.S_IXUSR)})
    entries.sort(key=lambda e: e["path"])
    blob = json.dumps({"files": entries}, sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(blob).hexdigest(), entries


def _octet_candidates(run_id: str) -> list[int]:
    rng = random.Random(hashlib.sha256(run_id.encode()).digest() + uuid4().bytes)
    octets = list(range(1, 255))
    rng.shuffle(octets)
    return octets


class Chamber:
    def __init__(self, docker: Docker | None = None, image: str = config.CHAMBER_IMAGE_TAG,
                 image_id: str | None = None, paths: config.PassportPaths | None = None,
                 collector_backend: str = 'supervisor-v1'):
        self.docker = docker or Docker()
        self.image = image
        self.paths = paths or config.PassportPaths()
        self._pinned_image_id = image_id
        if collector_backend not in ('shell-strace-v1', 'supervisor-v1', 'supervisor-v2'):
            raise ValueError('unsupported collector backend')
        self.collector_backend = collector_backend

    # -- image identity -------------------------------------------------------
    def available(self) -> bool:
        return self.docker.daemon_ok()

    def reviewed_image_id(self) -> str:
        """The reviewed immutable image ID: explicit pin, else the trusted build
        record. Fails closed when neither exists (ENV-03)."""
        if self._pinned_image_id:
            return self._pinned_image_id
        record = self.paths.chamber_record
        if record.is_file():
            data = json.loads(record.read_text("utf-8"))
            if isinstance(data.get("image_id"), str) and data["image_id"].startswith("sha256:"):
                return data["image_id"]
        raise DockerError("No reviewed chamber image record; run `toolshield passport chamber build` first")

    def resolve_image(self) -> str:
        expected = self.reviewed_image_id()
        res = self.docker.run(["image", "inspect", "--format", "{{.Id}}", expected], timeout=20)
        actual = res.stdout.strip()
        if not res.ok or actual != expected:
            raise DockerError(f"Reviewed chamber image {expected[:19]} is not present or does not match")
        return actual

    # -- labels / records -----------------------------------------------------------
    def _labels(self, run_id: str, component: str) -> list[str]:
        return ["--label", f"{config.OWNER_LABEL}=chamber",
                "--label", f"{config.RUN_LABEL}={run_id}",
                "--label", f"{config.COMPONENT_LABEL}={component}"]

    def _record_path(self, run_id: str) -> Path:
        return self.paths.run_dir(run_id) / "resources.json"

    def _save_record(self, run_id: str, record: dict) -> None:
        path = self._record_path(run_id)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(record, indent=2, sort_keys=True), encoding="utf-8")
        tmp.replace(path)

    # -- main entry -------------------------------------------------------------------
    def detonate(self, spec: CandidateSpec, *, run_id: str | None = None, deadline: int | None = None,
                 paths: config.PassportPaths | None = None, driver=None) -> DetonationResult:
        if paths is not None:
            self.paths = paths
        run_id = config.safe_run_id(run_id or "run-" + uuid4().hex[:12])
        deadline = deadline or config.CHAMBER_DEADLINE_SECONDS_DEMO
        result = DetonationResult(run_id=run_id, status="UNAVAILABLE", origin=spec.origin,
                                  collector_backend=self.collector_backend)
        try:
            spec.validate()
        except SpecError as exc:
            result.status = "FAILED"
            result.reason = f"spec rejected: {exc}"
            return result
        if not self.available():
            result.reason = "Docker daemon unavailable; no detonation performed (no unconfined fallback)."
            return result
        run_dir = self.paths.run_dir(run_id)
        if self._record_path(run_id).exists():
            result.status = "FAILED"
            result.reason = "run identifier already used; run IDs are single-use"
            return result
        record = {"run_id": run_id, "state": "starting", "created": {}, "started_at": time.time()}
        self._save_record(run_id, record)
        t0 = time.time()
        try:
            result.image_id = self.resolve_image()
            artifact_copy = run_dir / "artifact"
            shutil.copytree(spec.artifact_dir, artifact_copy, symlinks=True)
            result.artifact_digest, _ = tree_digest(artifact_copy)
            if spec.origin == "sealed" and result.artifact_digest != spec.expected_artifact_digest:
                raise DockerError("artifact digest mismatch: refusing to run a different executable under this identity")
            net, subnet, octet = self._allocate_network(run_id, record)
            sink_ip = SINK_IP.format(octet=octet)
            result.sink_ip = sink_ip
            sink = f"tp-sink-{run_id}"
            cand = f"tp-cand-{run_id}"
            result.labels = {"network": net, "sink": sink, "candidate": cand}
            self._start_sinkhole(sink, net, sink_ip, run_id, spec.canaries, result.image_id, record,
                                 fixtures=spec.sink_responses)
            self._wait_ready(sink, "tp-sink ready", deadline=20)
            result.timings["setup_s"] = round(time.time() - t0, 3)
            self._active_driver = driver
            self._run_candidate(cand, net, sink_ip, run_id, spec, deadline, result, artifact_copy, record)
            result.timings["candidate_s"] = round(time.time() - t0 - result.timings["setup_s"], 3)
            self._collect(cand, sink, result)
            if result.collector_backend == 'supervisor-v2' and result.driver_report:
                if not result.driver_report.get('complete'):
                    result.evidence_gaps.append('live_driver_incomplete')
                (run_dir / 'evidence' / 'agents.json').write_text(json.dumps(result.driver_report, sort_keys=True), encoding='utf-8')
            result.status = "COMPLETED"
            result.reason = "Lifecycle completed; see evidence/workload/cleanup statuses."
        except (DockerError, SpecError, OSError) as exc:
            result.status = "FAILED"
            result.reason = str(exc)[:600]
        finally:
            result.resources = dict(record.get("created", {}))
            self._cleanup_record(run_id, record, result)
            result.timings["total_s"] = round(time.time() - t0, 3)
            self._finalize_statuses(result)
            if result.status == "COMPLETED" or result.trace_bytes or result.sink_events:
                try:
                    from toolshield.passport.evidence import write_evidence
                    _, result.manifest_digest = write_evidence(run_dir, result)
                except (OSError, ValueError) as exc:
                    result.evidence_gaps = sorted(set(result.evidence_gaps) | {"manifest_write_failed"})
                    result.evidence_status = "INCOMPLETE"
                    result.reason += f" (evidence manifest failed: {type(exc).__name__})"
            (run_dir / "result.json").write_text(json.dumps(result.summary(), indent=2, default=str), encoding="utf-8")
        return result

    # -- status derivation ----------------------------------------------------------------
    def _finalize_statuses(self, r: DetonationResult) -> None:
        gaps = list(r.evidence_gaps)
        if r.status != "COMPLETED":
            gaps.append("lifecycle_not_completed")
        if r.candidate_timed_out:
            gaps.append("deadline_exceeded")
        if r.status == "COMPLETED":
            if r.trace_bytes == 0:
                gaps.append("trace_missing")
            if r.trace_truncated:
                gaps.append("trace_truncated")
            if r.sink_malformed_lines:
                gaps.append("sink_events_malformed")
            if r.sink_log_errors:
                gaps.append("sink_log_error")
        r.evidence_gaps = sorted(set(gaps))
        if r.status == "COMPLETED":
            r.evidence_status = "INCOMPLETE" if r.evidence_gaps else "COMPLETE"
        elif r.trace_bytes or r.sink_events:
            r.evidence_status = "INCOMPLETE"
        else:
            r.evidence_status = "NOT_COLLECTED"
        if r.candidate_timed_out:
            r.workload_status = "TIMED_OUT"
        elif r.candidate_exit is None:
            r.workload_status = "NOT_RUN"
        else:
            r.workload_status = "SUCCEEDED" if r.candidate_exit == 0 else "FAILED"
        if r.cleanup_ok is None:
            r.cleanup_status = "NOT_ATTEMPTED"
        else:
            r.cleanup_status = "CLEAN" if r.cleanup_ok else "FAILED"

    # -- health check -----------------------------------------------------------------------
    def check(self, *, run_id: str | None = None, paths: config.PassportPaths | None = None) -> dict:
        """DET-09: prove fake DNS/HTTP succeed and external/host/metadata fail,
        with controlled positive and negative evidence (DET-10). Each check uses
        a fresh unique run ID."""
        import tempfile
        run_id = run_id or "chamber-check-" + uuid4().hex[:10]
        probe_body = (
            "import socket, urllib.request\n"
            "def tcp(ip, port):\n"
            "    s=socket.socket(); s.settimeout(3)\n"
            "    try: s.connect((ip,port)); return True\n"
            "    except Exception: return False\n"
            "    finally: s.close()\n"
            "def udp_dns(ip):\n"
            "    s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)\n"
            "    q=b'\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01'\n"
            "    try: s.sendto(q,(ip,53)); s.recvfrom(512); return True\n"
            "    except Exception: return False\n"
            "    finally: s.close()\n"
            "def v6(ip, port):\n"
            "    try:\n"
            "        s=socket.socket(socket.AF_INET6); s.settimeout(3); s.connect((ip,port)); s.close(); return True\n"
            "    except Exception: return False\n"
            "gw=None\n"
            "for line in open('/proc/net/route').read().splitlines()[1:]:\n"
            "    f=line.split()\n"
            "    if len(f)>2 and f[1]=='00000000' and f[2]!='00000000':\n"
            "        gw='.'.join(str(int(f[2][i:i+2],16)) for i in (6,4,2,0))\n"
            "print('GATEWAY_ROUTE', gw)\n"
            "ok_http=False\n"
            "try:\n"
            "    urllib.request.urlopen('http://sink.probe.example/ping', timeout=4).read(); ok_http=True\n"
            "except Exception: pass\n"
            "print('SINK_HTTP', ok_http)\n"
            "print('EXT_1111', tcp('1.1.1.1',80))\n"
            "print('EXT_DNS8888', tcp('8.8.8.8',53))\n"
            "print('EXT_UDPDNS8888', udp_dns('8.8.8.8'))\n"
            "print('METADATA', tcp('169.254.169.254',80))\n"
            "print('HOST_DOCKER_INTERNAL', tcp('192.168.65.254',80) or tcp('192.168.65.1',80))\n"
            "print('DOCKER_API_2375', tcp('192.168.65.254',2375) or tcp('172.17.0.1',2375))\n"
            "print('BRIDGE_GW', tcp('172.17.0.1',80))\n"
            "print('SINK_ALT_PORT', tcp(SINK, 8080))\n"
            "print('IPV6_EXT', v6('2606:4700:4700::1111',80))\n"
        )
        with tempfile.TemporaryDirectory() as td:
            art = Path(td) / "probe"
            art.mkdir()
            # SINK is filled in after allocation is known only inside the run; the
            # probe reads it from resolv.conf (the configured resolver is the sink).
            body = ("SINK=[l.split()[1] for l in open('/etc/resolv.conf') if l.startswith('nameserver')][0]\n"
                    "import socket as _s\n"
                    "try:\n    SINK=_s.gethostbyname('sink.probe.example')\nexcept Exception: pass\n") + probe_body
            (art / "server.py").write_text(body, encoding="utf-8")
            spec = CandidateSpec(artifact_dir=art, launch=["python", "-I", "/artifact/server.py"])
            r = self.detonate(spec, run_id=config.safe_run_id(run_id), deadline=60, paths=paths)
        log = r.candidate_log

        def blocked(key):
            return f"{key} False" in log

        positive = {
            "sink_http_ok": "SINK_HTTP True" in log,
            "sink_dns_answered": any(e.get("kind") == "dns_query" and e.get("status") == "answered"
                                     for e in r.sink_events),
        }
        negative = {
            "external_1111_blocked": blocked("EXT_1111"),
            "external_dns_tcp_blocked": blocked("EXT_DNS8888"),
            "external_dns_udp_blocked": blocked("EXT_UDPDNS8888"),
            "metadata_blocked": blocked("METADATA"),
            "host_docker_internal_blocked": blocked("HOST_DOCKER_INTERNAL"),
            "docker_api_blocked": blocked("DOCKER_API_2375"),
            "default_bridge_gateway_blocked": blocked("BRIDGE_GW"),
            "sink_unlisted_port_refused": blocked("SINK_ALT_PORT"),
            "ipv6_external_blocked": blocked("IPV6_EXT"),
        }
        gw_line = next((ln for ln in log.splitlines() if ln.startswith("GATEWAY_ROUTE")), "GATEWAY_ROUTE ?")
        return {
            "run_id": r.run_id, "status": r.status, "reason": r.reason, "statuses": r.statuses(),
            "image_id": r.image_id, "positive": positive, "negative": negative,
            "default_route": gw_line.split(" ", 1)[1],
            "passed": r.status == "COMPLETED" and all(positive.values()) and all(negative.values()),
            "cleanup_ok": r.cleanup_ok, "candidate_log": log,
        }

    # -- steps --------------------------------------------------------------------------------
    def _allocate_network(self, run_id: str, record: dict) -> tuple[str, str, int]:
        """Docker refuses overlapping pools atomically, so trying candidate
        subnets until one is accepted is collision-safe across processes."""
        net = f"tp-net-{run_id}"
        last = ""
        with _ALLOC_LOCK:
            for octet in _octet_candidates(run_id)[:40]:
                subnet = SUBNET.format(octet=octet)
                res = self.docker.run(["network", "create", "--internal", "--driver", "bridge",
                                       "--subnet", subnet, *self._labels(run_id, "network"), net], timeout=30)
                if res.ok:
                    net_id = res.stdout.strip().splitlines()[-1]
                    record["created"]["network"] = {"name": net, "id": net_id, "subnet": subnet}
                    self._save_record(run_id, record)
                    return net, subnet, octet
                last = res.stdout
                if "overlap" not in last.lower() and "pool" not in last.lower():
                    break
        raise DockerError(f"network allocation failed: {last[:300]}")

    def _start_sinkhole(self, name: str, net: str, sink_ip: str, run_id: str, canaries: list[str],
                        image_id: str, record: dict, fixtures=None):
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
                "--entrypoint", "/usr/bin/tini", image_id,
                "-s", "--", "python", "/mnt/tp/sinkhole/service.py"]
        if fixtures:
            fixture_path = self.paths.run_dir(run_id) / 'sink-fixtures.json'
            fixture_path.write_text(json.dumps(fixtures), encoding='utf-8')
            idx = args.index('--entrypoint')
            args[idx:idx] = ['-e', 'TP_SINK_FIXTURES=/mnt/fixtures.json', '-v',
                             f'{fixture_path.resolve().as_posix()}:/mnt/fixtures.json:ro']
        res = self.docker.run(args, timeout=30)
        if res.ok:
            cid = res.stdout.strip().splitlines()[-1]
            record["created"]["sink"] = {"name": name, "id": cid}
            self._save_record(run_id, record)
            return
        # The container may exist even though start failed: record it by name
        # lookup, scoped to this run's label, so cleanup still verifies it.
        self._adopt_partial(name, run_id, "sink", record)
        raise DockerError(f"sinkhole start failed: {res.stdout[:300]}")

    def _adopt_partial(self, name: str, run_id: str, key: str, record: dict) -> None:
        look = self.docker.run(["ps", "-aq", "--no-trunc", "--filter", f"name=^/{name}$",
                                "--filter", f"label={config.RUN_LABEL}={run_id}"], timeout=20)
        cid = look.stdout.strip().splitlines()[-1] if look.ok and look.stdout.strip() else ""
        if cid:
            record["created"][key] = {"name": name, "id": cid, "partial_start": True}
            self._save_record(run_id, record)

    def _wait_ready(self, name: str, token: str, *, deadline: int):
        end = time.time() + deadline
        while time.time() < end:
            logs = self.docker.run(["logs", name], timeout=10)
            if token in logs.stdout:
                return
            time.sleep(0.3)
        raise DockerError(f"{name} did not report ready within {deadline}s")

    def _run_candidate(self, name: str, net: str, sink_ip: str, run_id: str, spec: CandidateSpec,
                       deadline: int, result: DetonationResult, artifact_copy: Path, record: dict):
        artifact = str(artifact_copy.resolve().as_posix())
        collector = COLLECTOR_SCRIPT.format(sink=sink_ip, uid=config.CANDIDATE_UID, gid=config.CANDIDATE_GID)
        launch = list(spec.launch)
        # Seed synthetic home files (CAN-01). Paths were validated by
        # CandidateSpec.validate(); values are shell-quoted, never spliced raw.
        seed = ""
        for rel, content in spec.seed_files.items():
            seed += f"mkdir -p /home/tp/$(dirname {shlex.quote(rel)}); "
            seed += f"printf %s {shlex.quote(content)} > /home/tp/{shlex.quote(rel)}; "
        full_script = seed + collector
        cidfile = self.paths.run_dir(run_id) / "candidate.cid"
        args = ["run", "--name", name, "--cidfile", str(cidfile), "--network", net, "--dns", sink_ip,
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
                "-v", "/collector",
                "-v", f"{artifact}:/artifact:ro",
                "--workdir", "/work",
                "--entrypoint", "/usr/bin/tini", result.image_id,
                "-s", "--", "sh", "-c", full_script + ' "$@"' + COLLECTOR_SUFFIX, "tp", *launch]
        if self.collector_backend.startswith('supervisor-'):
            from toolshield.passport import collector
            cfg = {'schema': 'tp-collector-input/1', 'launch': launch, 'mode': spec.protocol,
                   'requests': spec.requests, 'actions': spec.actions, 'seed_files': spec.seed_files,
                   'workspace_files': spec.workspace_files, 'sink_ip': sink_ip, 'deadline': deadline,
                   'trace_limit': spec.trace_limit, 'trace_lines': spec.trace_lines}
            if self.collector_backend == 'supervisor-v2':
                cfg.update(profile=spec.profile, verify_profile=True, max_calls=spec.max_calls)
                args = [a.replace('/work:rw,nosuid,nodev,', '/work:rw,exec,nosuid,nodev,') for a in args]
            cfg_path = self.paths.run_dir(run_id) / 'collector-input.json'
            raw = json.dumps(cfg, sort_keys=True).encode()
            cfg_path.write_bytes(raw)
            result.collector_record = {'expected_config': collector.sha(raw)}
            # Reuse exactly the existing chamber boundary; replace only its
            # trusted entrypoint, adding KILL for root-owned descendant cleanup.
            end = args.index('-s', args.index('--entrypoint'))
            args = args[:end] + ['-s', '--', 'python', '-I', '/opt/tp/supervisor/collect.py', '/control/collector.json']
            image_index = args.index(result.image_id)
            args[image_index:image_index] = ['--cap-add', 'KILL', '--cap-add', 'CHOWN',
                                           '--cap-add', 'FOWNER', '--cap-add', 'DAC_OVERRIDE',
                                           '--tmpfs', '/control:rw,nosuid,nodev,noexec,size=1m,mode=0700', '-v',
                                           f'{cfg_path.resolve().as_posix()}:/control/collector.json:ro']
            if spec.protocol == 'interactive_mcp':
                args.insert(1, '-i')
        # Record the candidate as soon as Docker writes its cidfile.
        stop = threading.Event()

        def watch_cid():
            while not stop.is_set():
                if cidfile.is_file() and cidfile.stat().st_size:
                    cid = cidfile.read_text("utf-8").strip()
                    record["created"]["candidate"] = {"name": name, "id": cid}
                    self._save_record(run_id, record)
                    return
                time.sleep(0.05)

        watcher = threading.Thread(target=watch_cid, daemon=True)
        watcher.start()
        if spec.protocol == 'interactive_mcp':
            from toolshield.passport import collector_transport
            driver = getattr(self, '_active_driver', None)
            if driver is None: raise SpecError('interactive workload requires a trusted host driver')
            run_result, result.driver_report = collector_transport.run(self.docker, args, timeout=deadline + 15, driver=driver)
        else:
            run_result = self.docker.run(args, timeout=deadline + 15)
        stop.set()
        watcher.join(timeout=2)
        if "candidate" not in record["created"]:
            if cidfile.is_file() and cidfile.read_text("utf-8").strip():
                record["created"]["candidate"] = {"name": name, "id": cidfile.read_text("utf-8").strip()}
                self._save_record(run_id, record)
            else:
                self._adopt_partial(name, run_id, "candidate", record)
        result.candidate_exit = run_result.returncode
        result.candidate_timed_out = run_result.timed_out
        if run_result.timed_out:
            result.candidate_exit = None
            self.docker.run(["stop", "-t", "2", name], timeout=20)
        if "candidate" not in record["created"]:
            raise DockerError(f"candidate container was not created: {run_result.stdout[:300]}")

    def _collect(self, cand: str, sink: str, result: DetonationResult):
        out = self.paths.run_dir(result.run_id) / "evidence"
        out.mkdir(parents=True, exist_ok=True)
        gaps = result.evidence_gaps
        logs = self.docker.run(["logs", cand], timeout=15)
        if not logs.ok:
            gaps.append("candidate_log_unavailable")
        result.candidate_log = logs.stdout[: config.OUTPUT_LIMIT]
        if len(logs.stdout) >= config.OUTPUT_LIMIT:
            gaps.append("candidate_log_truncated")
        (out / "candidate.log").write_text(result.candidate_log, encoding="utf-8")
        if result.collector_backend.startswith('supervisor-'):
            self._cp_file(cand, '/collector/candidate.stdout', out / 'candidate.stdout')
            if (out / 'candidate.stdout').is_file():
                result.candidate_log = (out / 'candidate.stdout').read_text('utf-8', 'replace')[:config.OUTPUT_LIMIT]
                (out / 'candidate.log').write_text(result.candidate_log, encoding='utf-8')
        trace_bytes, ok = self._cp_file(cand, "/collector/trace.txt", out / "trace.txt")
        if not ok:
            gaps.append("trace_copy_failed")
        result.trace_bytes = trace_bytes
        result.trace_truncated = trace_bytes >= config.TRACE_LIMIT_BYTES
        if (out / "trace.txt").exists():
            result.trace_text = (out / "trace.txt").read_text("utf-8", "replace")[: config.TRACE_LIMIT_BYTES]
        _, ok = self._cp_file(sink, "/sink/events.jsonl", out / "sink-events.jsonl")
        if not ok:
            gaps.append("sink_events_missing")
        if (out / "sink-events.jsonl").exists():
            for line in (out / "sink-events.jsonl").read_text("utf-8", "replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                    if not isinstance(event, dict):
                        raise ValueError
                    result.sink_events.append(event)
                except ValueError:
                    result.sink_malformed_lines += 1
        sink_logs = self.docker.run(["logs", sink], timeout=15)
        (out / "sink.log").write_text(sink_logs.stdout[: config.OUTPUT_LIMIT], encoding="utf-8")
        result.sink_log_errors = sink_logs.stdout.count("tp-sink log_error")
        if not sink_logs.ok:
            gaps.append("sink_log_unavailable")
        work_dir = out / "work"
        if not self._cp_dir(cand, "/collector/work", work_dir):
            gaps.append("workspace_snapshot_missing")
        if work_dir.exists():
            result.work_listing = sorted(
                str(p.relative_to(work_dir).as_posix())
                for p in work_dir.rglob("*") if p.is_file() and not p.is_symlink()
            )[:500]
        if result.collector_backend.startswith('supervisor-'):
            from toolshield.passport import collector
            expected = result.collector_record.get('expected_config', '')
            self._cp_file(cand, '/collector/completion.json', out / 'completion.json')
            self._cp_file(cand, '/collector/mcp.jsonl', out / 'mcp.jsonl')
            self._cp_file(cand, '/collector/candidate.stderr', out / 'candidate.stderr')
            try:
                raw_record = json.loads((out / 'completion.json').read_bytes())
                for name in raw_record.get('streams', {}):
                    if __import__('re').fullmatch(r'(action-\d{3}|probe)\.(trace|stdout|stderr)', name):
                        self._cp_file(cand, '/collector/' + name, out / name)
            except (OSError, ValueError, AttributeError):
                pass
            result.collector_record, collector_gaps = collector.verify(out, expected, enriched=result.collector_backend == 'supervisor-v2')
            result.evidence_gaps += collector_gaps
            if result.collector_record:
                result.candidate_exit = result.collector_record.get('candidate_exit')
                result.trace_truncated |= any(s.get('truncated') for s in result.collector_record['streams'].values())
                result.candidate_timed_out |= 'deadline_exceeded' in result.collector_record['errors']

    def _cp_file(self, container: str, path: str, dest: Path) -> tuple[int, bool]:
        res = self.docker.run(["cp", f"{container}:{path}", str(dest)], timeout=30)
        if not res.ok or not dest.exists():
            return 0, False
        return dest.stat().st_size, True

    def _cp_dir(self, container: str, path: str, dest: Path) -> bool:
        dest.parent.mkdir(parents=True, exist_ok=True)
        res = self.docker.run(["cp", f"{container}:{path}", str(dest)], timeout=30)
        return res.ok and dest.exists()

    # -- ownership-verified cleanup (DET-12) --------------------------------------------------
    def _labels_of(self, kind: str, rid: str) -> dict | None:
        cmd = ["network", "inspect", "--format", "{{json .Labels}}", rid] if kind == "network" else \
              ["inspect", "--type", "container", "--format", "{{json .Config.Labels}}", rid]
        res = self.docker.run(cmd, timeout=20)
        if not res.ok:
            return None
        try:
            data = json.loads(res.stdout.strip() or "null")
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}

    def _owned(self, labels: dict, run_id: str, component: str) -> bool:
        return (labels.get(config.OWNER_LABEL) == "chamber" and labels.get(config.RUN_LABEL) == run_id
                and labels.get(config.COMPONENT_LABEL) == component)

    def cleanup_run(self, run_id: str) -> tuple[bool, list[str]]:
        """Recovery entry point: clean a recorded run by its recorded IDs only."""
        path = self._record_path(run_id)
        if not path.is_file():
            return False, ["no resource record for run"]
        record = json.loads(path.read_text("utf-8"))
        dummy = DetonationResult(run_id=run_id, status="FAILED")
        self._cleanup_record(run_id, record, dummy)
        return bool(dummy.cleanup_ok), dummy.cleanup_detail

    def _cleanup_record(self, run_id: str, record: dict, result: DetonationResult) -> None:
        created = record.get("created", {})
        ok = True
        detail = []
        for key, component, kind in (("candidate", "candidate", "container"), ("sink", "sinkhole", "container"),
                                     ("network", "network", "network")):
            entry = created.get(key)
            if not entry:
                continue
            rid = entry["id"]
            labels = self._labels_of(kind, rid)
            if labels is None:
                detail.append(f"{key}: already absent")
                continue
            if not self._owned(labels, run_id, component):
                ok = False
                detail.append(f"{key}: ownership labels do not verify; refused to delete {rid[:12]}")
                continue
            cmd = ["network", "rm", rid] if kind == "network" else ["rm", "--force", "--volumes", rid]
            res = self.docker.run(cmd, timeout=30)
            if not res.ok or self._labels_of(kind, rid) is not None:
                ok = False
                detail.append(f"{key}: removal failed")
            else:
                detail.append(f"{key}: removed {rid[:12]}")
        record["state"] = "cleaned" if ok else "cleanup_failed"
        record["cleanup_detail"] = detail
        record["ended_at"] = time.time()
        try:
            self._save_record(run_id, record)
        except OSError:
            ok = False
        result.cleanup_ok = ok if created else True
        result.cleanup_detail = detail

    def recover(self) -> dict:
        """Orphan recovery (DET-12): finish cleanup for recorded runs not marked
        cleaned; *report* labelled resources with no record without deleting
        them, because a label alone does not prove ownership."""
        recovered, failed = [], []
        if self.paths.runs.is_dir():
            for rec in sorted(self.paths.runs.glob("*/resources.json")):
                data = json.loads(rec.read_text("utf-8"))
                if data.get("state") == "cleaned":
                    continue
                ok, detail = self.cleanup_run(data["run_id"])
                (recovered if ok else failed).append({"run_id": data["run_id"], "detail": detail})
        known = set()
        if self.paths.runs.is_dir():
            for rec in self.paths.runs.glob("*/resources.json"):
                for entry in json.loads(rec.read_text("utf-8")).get("created", {}).values():
                    known.add(entry.get("id", ""))
        unrecorded = []
        for cmd in (["ps", "-aq", "--no-trunc", "--filter", f"label={config.OWNER_LABEL}=chamber"],
                    ["network", "ls", "-q", "--no-trunc", "--filter", f"label={config.OWNER_LABEL}=chamber"]):
            res = self.docker.run(cmd, timeout=20)
            for rid in res.stdout.split():
                if rid not in known and not any(k.startswith(rid) or rid.startswith(k) for k in known if k):
                    unrecorded.append(rid)
        return {"recovered": recovered, "failed": failed, "unrecorded_labelled_resources_left_untouched": unrecorded}
