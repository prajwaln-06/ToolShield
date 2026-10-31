"""Optional operator-only contained install. Never called by the policy gate.

The trusted Docker daemon, CLI and reviewed Linux image are prerequisites, not
security properties established by this module. No host directory is mounted.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
from typing import Callable
from uuid import uuid4

_PART = r"[a-z0-9]+(?:[._-][a-z0-9]+)*"
_IMAGE = re.compile(rf"^(?:(?:{_PART})(?::[1-9][0-9]{{0,4}})?/)?(?:{_PART}/)*{_PART}@sha256:[a-f0-9]{{64}}$")
_PACKAGE = re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*@(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
_NAME = re.compile(r"^toolshield-install-[a-f0-9]{32}$")
OUTPUT_LIMIT = 64 * 1024
MEMORY = 256 * 1024 * 1024
TMP_SIZE = 16 * 1024 * 1024
WORK_SIZE = 64 * 1024 * 1024
CACHE_SIZE = 96 * 1024 * 1024
# npm silently swaps in an empty temporary cache when --cache is not writable,
# so the reviewed image cache is a read-only seed copied into a bounded tmpfs.
# The package is passed as $1 and is never interpolated into the script.
SEED_CACHE = "/opt/toolshield-npm-cache"
RUN_CACHE = "/npm-cache"
INSTALL_SCRIPT = (f"cp -R {SEED_CACHE}/. {RUN_CACHE}/ && exec npm install --offline --ignore-scripts --no-audit "
                  f"--no-fund --cache {RUN_CACHE} --logs-max 0 -- \"$1\"")
TMPFS = {"/tmp": TMP_SIZE, "/work": WORK_SIZE, RUN_CACHE: CACHE_SIZE}


class SandboxError(ValueError):
    pass


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str = ""
    timed_out: bool = False


def _run(argv: list[str], *, timeout: int) -> CommandResult:
    """Drain output with bounded memory, terminate a stalled CLI process."""
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    docker_client_env = {key: value for key, value in os.environ.items() if not key.upper().startswith("DOCKER_")}
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, creationflags=flags, env=docker_client_env)
    chunks: list[bytes] = []
    count = 0
    def drain():
        nonlocal count
        assert process.stdout is not None
        while True:
            value = process.stdout.read(8192)
            if not value:
                break
            if count < OUTPUT_LIMIT:
                chunks.append(value[:OUTPUT_LIMIT - count])
                count += len(chunks[-1])
    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    timed_out = False
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        process.kill()
        process.wait(timeout=5)
    reader.join(timeout=5)
    if process.stdout is not None:
        process.stdout.close()
    return CommandResult(process.returncode, b"".join(chunks).decode("utf-8", errors="replace"), timed_out)


def _validate(image: str, package: str, timeout: int):
    if not isinstance(image, str) or len(image) > 512 or not _IMAGE.fullmatch(image):
        raise SandboxError("Image must be a registry name@sha256:64-lowercase-hex digest without a tag or local path")
    if not isinstance(package, str) or len(package) > 280 or not _PACKAGE.fullmatch(package) or ".." in package:
        raise SandboxError("Package must be an exact npm registry name@version; local paths, tags, URLs and version ranges are forbidden")
    name = package.rsplit("@", 1)[0]
    if len(name) > 214 or any(part.startswith((".", "_")) for part in name.lstrip("@").split("/")):
        raise SandboxError("Invalid npm package identity")
    if type(timeout) is not int or not 5 <= timeout <= 120:
        raise SandboxError("Timeout must be an integer between 5 and 120 seconds")


def _docker(executable: str | None) -> str | None:
    found = executable or shutil.which("docker")
    if not found:
        return None
    path = Path(found)
    if not path.is_absolute() or not path.is_file():
        raise SandboxError("Docker executable must resolve to an existing absolute trusted file")
    if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()):
        raise SandboxError("Supply the reviewed Docker binary itself rather than a symlink or junction")
    return str(path)


def _prefix(executable: str) -> list[str]:
    # Never let a DOCKER_HOST / DOCKER_CONTEXT environment variable redirect
    # this operation to a remote daemon. Rootless/custom sockets need a future
    # explicit local-only adapter, not an arbitrary host flag.
    endpoint = "npipe:////./pipe/docker_engine" if os.name == "nt" else "unix:///var/run/docker.sock"
    return [executable, "--host", endpoint]


def _create_args(prefix: list[str], image: str, package: str, name: str) -> list[str]:
    return [*prefix, "create", "--name", name, "--pull", "never", "--network", "none", "--read-only",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "65534:65534",
            "--pids-limit", "64", "--memory", str(MEMORY), "--memory-swap", str(MEMORY), "--cpus", "1", "--log-driver", "none",
            "--ipc", "private", "--tmpfs", f"/tmp:rw,noexec,nosuid,nodev,size={TMP_SIZE},mode=1777",
            "--tmpfs", f"/work:rw,noexec,nosuid,nodev,size={WORK_SIZE},mode=1777,uid=65534,gid=65534",
            "--tmpfs", f"{RUN_CACHE}:rw,noexec,nosuid,nodev,size={CACHE_SIZE},mode=0700,uid=65534,gid=65534",
            "--workdir", "/work", "--entrypoint", "/bin/sh", image,
            *_command(package)]


def _command(package: str) -> list[str]:
    return ["-c", INSTALL_SCRIPT, "toolshield-install", package]


def plan_install(image: str, package: str, *, timeout: int = 60, docker_executable: str | None = None) -> dict:
    _validate(image, package, timeout)
    executable = _docker(docker_executable)
    name = "toolshield-install-" + uuid4().hex
    return {"backend": "docker", "operation": "offline_npm_install", "image": image, "package": package,
            "container_name": name, "timeout_seconds": timeout, "docker_available": executable is not None,
            "docker_executable": executable, "operator_only": True, "executed": False,
            "configuration_verified": False, "kernel_isolation_verified": False,
            "network": "none", "host_mounts": [], "host_environment_forwarded": [],
            "read_only_root": True, "scripts_enabled": False, "resource_limits": {"memory_bytes": MEMORY, "cpus": 1, "pids": 64},
            "tmpfs_limits": dict(TMPFS), "seed_cache": SEED_CACHE, "run_cache": RUN_CACHE,
            "create_argv": _create_args(_prefix(executable or "DOCKER_EXECUTABLE_REQUIRED"), image, package, name),
            "limitations": ["Requires an operator-reviewed pre-cached image and trusted local Docker daemon",
                            "Does not verify kernel/hypervisor security or image contents", "Installed files are disposable; nothing is copied to the host"]}


def _json_result(result: CommandResult, label: str) -> dict:
    if result.timed_out or result.returncode != 0:
        raise SandboxError(f"{label} failed or timed out; no unrestricted fallback is permitted")
    try:
        value = json.loads(result.stdout)
    except (ValueError, TypeError) as exc:
        raise SandboxError(f"{label} returned invalid inspection data") from exc
    if not isinstance(value, dict):
        raise SandboxError(f"{label} returned invalid inspection data")
    return value


def _verify_container(data: dict, image: str, package: str, image_environment: list[str]):
    host = data.get("HostConfig", {})
    config = data.get("Config", {})
    if not isinstance(host, dict) or not isinstance(config, dict):
        raise SandboxError("Container inspection lacks configuration")
    expected_args = _command(package)
    expected = (host.get("NetworkMode") == "none" and host.get("ReadonlyRootfs") is True
                and host.get("Privileged") is False and host.get("PidsLimit") == 64
                and host.get("Memory") == MEMORY and host.get("MemorySwap") == MEMORY
                and host.get("NanoCpus") == 1_000_000_000
                and {str(v).upper() for v in (host.get("CapDrop") or [])} == {"ALL"}
                and not host.get("CapAdd") and not host.get("DeviceRequests") and not host.get("PublishAllPorts")
                and (host.get("LogConfig") or {}).get("Type") == "none"
                and bool({"no-new-privileges", "no-new-privileges:true"} & set(host.get("SecurityOpt") or []))
                and not host.get("Binds") and not host.get("Mounts") and not host.get("Devices")
                and not host.get("VolumesFrom") and not host.get("PortBindings")
                and host.get("PidMode", "") == "" and host.get("IpcMode") in {"private", ""}
                and config.get("User") == "65534:65534" and config.get("WorkingDir") == "/work"
                and config.get("Entrypoint") == ["/bin/sh"] and config.get("Cmd") == expected_args
                and config.get("Image") == image and not config.get("Volumes")
                and sorted(config.get("Env") or []) == sorted(image_environment))
    tmpfs = host.get("Tmpfs") or {}
    expected = expected and set(tmpfs) == set(TMPFS)
    for path, limit in TMPFS.items():
        options = set(str(tmpfs.get(path, "")).split(","))
        expected = expected and {"rw", "noexec", "nosuid", "nodev", f"size={limit}"} <= options
    if not expected:
        raise SandboxError("Docker container does not match the required containment configuration")
    # Inspect lists configured mounts as well. Only the requested tmpfs
    # mounts may appear; image-declared volumes were rejected before create.
    for mount in data.get("Mounts", []):
        if mount.get("Type") != "tmpfs" or mount.get("Destination") not in TMPFS:
            raise SandboxError("Unexpected container mount")


def run_install(image: str, package: str, *, timeout: int = 60, docker_executable: str | None = None,
                runner: Callable | None = None) -> dict:
    plan = plan_install(image, package, timeout=timeout, docker_executable=docker_executable)
    report = {**plan, "status": "UNAVAILABLE", "cleanup_succeeded": None, "installation_succeeded": False}
    if not plan["docker_available"]:
        report["reason"] = "Docker is unavailable; no package was installed"
        return report
    execute = runner or _run
    prefix = _prefix(plan["docker_executable"])
    name = plan["container_name"]
    assert _NAME.fullmatch(name)
    created = False
    try:
        image_data = _json_result(execute([*prefix, "image", "inspect", "--format", "{{json .}}", image], timeout=10), "Local image inspection")
        digests = image_data.get("RepoDigests") or []
        expected_digest = image.split("@", 1)[1]
        if image_data.get("Os") != "linux" or not any(str(v).endswith("@" + expected_digest) for v in digests):
            raise SandboxError("Pinned Linux image is not present in the local daemon")
        if (image_data.get("Config") or {}).get("Volumes"):
            raise SandboxError("Image declares volumes; implicit mounts are forbidden")
        image_environment = (image_data.get("Config") or {}).get("Env") or []
        if not isinstance(image_environment, list) or any(not isinstance(value, str) for value in image_environment):
            raise SandboxError("Reviewed image environment has an invalid shape")
        # Even an interrupted create may have produced the generated name;
        # cleanup only that name, and never an operator-supplied container.
        created = True
        create = execute(plan["create_argv"], timeout=15)
        if create.timed_out or create.returncode != 0:
            raise SandboxError("Container creation failed or timed out")
        container = _json_result(execute([*prefix, "container", "inspect", "--format", "{{json .}}", name], timeout=10), "Container inspection")
        _verify_container(container, image, package, image_environment)
        report["configuration_verified"] = True
        report["executed"] = True
        start = execute([*prefix, "start", "--attach", name], timeout=timeout)
        report.update(exit_code=start.returncode, timed_out=start.timed_out,
                      output_excerpt=start.stdout[:OUTPUT_LIMIT], installation_succeeded=start.returncode == 0 and not start.timed_out)
        report["status"] = "COMPLETED" if report["installation_succeeded"] else "FAILED"
        report["reason"] = "Fixed offline install completed in the inspected container" if report["installation_succeeded"] else "Contained install failed or timed out; no unrestricted fallback was attempted"
    except (OSError, SandboxError) as exc:
        report.update(status="FAILED", reason=str(exc)[:500])
    finally:
        if created:
            try:
                cleanup = execute([*prefix, "rm", "--force", "--volumes", name], timeout=10)
                report["cleanup_succeeded"] = cleanup.returncode == 0 and not cleanup.timed_out
            except OSError:
                report["cleanup_succeeded"] = False
            if not report["cleanup_succeeded"]:
                report.update(status="FAILED", reason="Generated container cleanup failed; operator inspection is required")
    return report
