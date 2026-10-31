"""Containment runner tests never invoke Docker or execute package code."""
from copy import deepcopy
import json
from pathlib import Path
import re

import pytest

from toolshield.sandbox import (CACHE_SIZE, CommandResult, INSTALL_SCRIPT, MEMORY, RUN_CACHE, SandboxError, TMP_SIZE, WORK_SIZE,
                                plan_install, run_install)

IMAGE = "node@sha256:" + "a" * 64
PACKAGE = "lodash@4.17.21"


def binary(tmp_path):
    path = tmp_path / "reviewed-docker.exe"
    path.touch()
    return str(path)


def container_config(image=IMAGE, package=PACKAGE):
    return {"HostConfig": {"NetworkMode": "none", "ReadonlyRootfs": True, "Privileged": False, "PidsLimit": 64,
                           "Memory": MEMORY, "MemorySwap": MEMORY, "NanoCpus": 1_000_000_000, "CapDrop": ["ALL"],
                           "SecurityOpt": ["no-new-privileges"], "Binds": None, "Mounts": None, "Devices": [],
                           "LogConfig": {"Type": "none"},
                           "VolumesFrom": [], "PortBindings": {}, "PidMode": "", "IpcMode": "private",
                           "Tmpfs": {"/tmp": f"rw,noexec,nosuid,nodev,size={TMP_SIZE},mode=1777",
                                     "/work": f"rw,noexec,nosuid,nodev,size={WORK_SIZE},mode=1777,uid=65534,gid=65534",
                                     RUN_CACHE: f"rw,noexec,nosuid,nodev,size={CACHE_SIZE},mode=0700,uid=65534,gid=65534"}},
            "Config": {"User": "65534:65534", "WorkingDir": "/work", "Entrypoint": ["/bin/sh"], "Image": image, "Volumes": None,
                       "Cmd": ["-c", INSTALL_SCRIPT, "toolshield-install", package]},
            "Mounts": []}


class Recorder:
    def __init__(self, *, container=None, image=None, timeout=False, cleanup_fail=False):
        self.calls = []
        self.container = container if container is not None else container_config()
        self.image = image if image is not None else {"Os": "linux", "RepoDigests": [IMAGE], "Config": {"Volumes": None}}
        self.timeout = timeout
        self.cleanup_fail = cleanup_fail

    def __call__(self, argv, *, timeout):
        self.calls.append((list(argv), timeout))
        args = argv[3:]  # executable, --host, fixed local endpoint
        if args[:2] == ["image", "inspect"]:
            return CommandResult(0, json.dumps(self.image))
        if args[:2] == ["container", "inspect"]:
            return CommandResult(0, json.dumps(self.container))
        if args[0] == "create":
            return CommandResult(0, "synthetic-container-id")
        if args[0] == "start":
            return CommandResult(-9 if self.timeout else 0, "synthetic npm output", self.timeout)
        if args[0] == "rm":
            return CommandResult(1 if self.cleanup_fail else 0)
        raise AssertionError(argv)


def test_plan_never_executes_and_has_no_host_mount_or_secret_env(tmp_path):
    plan = plan_install(IMAGE, PACKAGE, docker_executable=binary(tmp_path))
    args = plan["create_argv"]
    assert not plan["executed"] and not plan["configuration_verified"] and not plan["kernel_isolation_verified"]
    assert plan["host_mounts"] == [] and plan["host_environment_forwarded"] == []
    assert not set(args) & {"--mount", "--volume", "-v", "--env", "-e", "--env-file", "--privileged"}
    for flag, value in (("--pull", "never"), ("--network", "none"), ("--cap-drop", "ALL"), ("--security-opt", "no-new-privileges"),
                        ("--user", "65534:65534"), ("--pids-limit", "64"), ("--cpus", "1"), ("--entrypoint", "/bin/sh")):
        assert args[args.index(flag) + 1] == value
    assert "--read-only" in args
    assert args[-4:] == ["-c", INSTALL_SCRIPT, "toolshield-install", PACKAGE]
    for fixed in ("--offline", "--ignore-scripts", f"--cache {RUN_CACHE}", "-- \"$1\""):
        assert fixed in INSTALL_SCRIPT


def test_package_is_a_positional_argument_never_part_of_the_script(tmp_path):
    plan = plan_install(IMAGE, "@scope/name@1.2.3", docker_executable=binary(tmp_path))
    script = plan["create_argv"][-3]
    assert script == INSTALL_SCRIPT and "@scope" not in script and plan["create_argv"][-1] == "@scope/name@1.2.3"


def test_writable_cache_is_a_bounded_noexec_tmpfs(tmp_path):
    args = plan_install(IMAGE, PACKAGE, docker_executable=binary(tmp_path))["create_argv"]
    mounts = [args[index + 1] for index, value in enumerate(args) if value == "--tmpfs"]
    cache = next(mount for mount in mounts if mount.startswith(RUN_CACHE + ":"))
    assert {"noexec", "nosuid", "nodev", f"size={CACHE_SIZE}", "uid=65534"} <= set(cache.split(":", 1)[1].split(","))


def test_missing_cache_tmpfs_is_never_started(tmp_path):
    config = container_config()
    del config["HostConfig"]["Tmpfs"][RUN_CACHE]
    recorder = Recorder(container=config)
    report = run_install(IMAGE, PACKAGE, docker_executable=binary(tmp_path), runner=recorder)
    assert report["status"] == "FAILED" and not report["executed"]
    assert not any(args[3] == "start" for args, _ in recorder.calls)


def test_substituted_command_is_never_started(tmp_path):
    config = container_config()
    config["Config"]["Cmd"] = ["-c", "npm install lodash@4.17.21", "toolshield-install", PACKAGE]
    recorder = Recorder(container=config)
    report = run_install(IMAGE, PACKAGE, docker_executable=binary(tmp_path), runner=recorder)
    assert report["status"] == "FAILED" and not report["executed"]


@pytest.mark.parametrize("image", ["node:22", "node:22@sha256:" + "a" * 64, "./image.tar", "C:/image.tar", "https://registry/image", "node@sha256:xyz", "node@sha256:" + "A" * 64])
def test_mutable_or_local_image_rejected(image):
    with pytest.raises(SandboxError):
        plan_install(image, PACKAGE)


@pytest.mark.parametrize("package", ["lodash", "lodash@latest", "lodash@^4.0.0", "lodash@*", "file:./package", "../package", "/tmp/package", "https://example.test/p.tgz", "git+ssh://example.test/repo", "lodash@1.0.0;whoami", "--help", "@scope/../name@1.0.0"])
def test_non_registry_exact_package_rejected(package):
    with pytest.raises(SandboxError):
        plan_install(IMAGE, package)


def test_scoped_exact_package_and_registry_port_are_allowed(tmp_path):
    plan = plan_install("registry.example:5000/team/node@sha256:" + "b" * 64, "@scope/name@1.2.3-beta.1", docker_executable=binary(tmp_path))
    assert plan["package"] == "@scope/name@1.2.3-beta.1"


def test_success_verifies_before_start_and_removes_generated_name(tmp_path):
    recorder = Recorder()
    report = run_install(IMAGE, PACKAGE, docker_executable=binary(tmp_path), runner=recorder)
    assert report["status"] == "COMPLETED" and report["executed"] and report["configuration_verified"]
    assert report["installation_succeeded"] and report["cleanup_succeeded"]
    assert not report["kernel_isolation_verified"]
    operations = [args[3] for args, _ in recorder.calls]
    assert operations == ["image", "create", "container", "start", "rm"]
    name = report["container_name"]
    assert re.fullmatch(r"toolshield-install-[a-f0-9]{32}", name)
    assert recorder.calls[-1][0][-4:] == ["rm", "--force", "--volumes", name]


@pytest.mark.parametrize("field,value", [("NetworkMode", "host"), ("ReadonlyRootfs", False), ("Privileged", True), ("Memory", 0),
                                         ("CapDrop", []), ("SecurityOpt", []), ("Binds", ["C:/:/host"]),
                                         ("Devices", [{"PathOnHost": "/dev/sda"}]), ("PidMode", "host"),
                                         ("LogConfig", {"Type": "json-file"}), ("CapAdd", ["SYS_ADMIN"])])
def test_weaker_container_configuration_is_never_started(tmp_path, field, value):
    config = container_config()
    config["HostConfig"][field] = value
    recorder = Recorder(container=config)
    report = run_install(IMAGE, PACKAGE, docker_executable=binary(tmp_path), runner=recorder)
    assert report["status"] == "FAILED" and not report["executed"] and report["cleanup_succeeded"]
    assert not any(args[3] == "start" for args, _ in recorder.calls)


def test_image_declared_volumes_are_rejected_before_create(tmp_path):
    recorder = Recorder(image={"Os": "linux", "RepoDigests": [IMAGE], "Config": {"Volumes": {"/host": {}}}})
    report = run_install(IMAGE, PACKAGE, docker_executable=binary(tmp_path), runner=recorder)
    assert report["status"] == "FAILED" and not report["executed"]
    assert len(recorder.calls) == 1


def test_container_implicit_mount_rejected(tmp_path):
    config = container_config()
    config["Mounts"] = [{"Type": "volume", "Destination": "/hidden"}]
    recorder = Recorder(container=config)
    report = run_install(IMAGE, PACKAGE, docker_executable=binary(tmp_path), runner=recorder)
    assert report["status"] == "FAILED" and not report["executed"]


def test_container_cannot_inherit_additional_host_environment(tmp_path):
    config = container_config()
    config["Config"]["Env"] = ["HOST_SECRET=do-not-forward"]
    recorder = Recorder(container=config)
    report = run_install(IMAGE, PACKAGE, docker_executable=binary(tmp_path), runner=recorder)
    assert report["status"] == "FAILED" and not report["executed"]
    assert not any(args[3] == "start" for args, _ in recorder.calls)


def test_only_reviewed_image_environment_is_accepted(tmp_path):
    config = container_config()
    config["Config"]["Env"] = ["PATH=/usr/local/bin:/usr/bin"]
    image = {"Os": "linux", "RepoDigests": [IMAGE], "Config": {"Env": list(config["Config"]["Env"]), "Volumes": None}}
    report = run_install(IMAGE, PACKAGE, docker_executable=binary(tmp_path), runner=Recorder(container=config, image=image))
    assert report["status"] == "COMPLETED" and report["configuration_verified"]


def test_timeout_removes_only_generated_container(tmp_path):
    recorder = Recorder(timeout=True)
    report = run_install(IMAGE, PACKAGE, timeout=5, docker_executable=binary(tmp_path), runner=recorder)
    assert report["status"] == "FAILED" and report["timed_out"] and report["cleanup_succeeded"]
    assert recorder.calls[-1][0][-1] == report["container_name"]


def test_cleanup_failure_is_reported(tmp_path):
    report = run_install(IMAGE, PACKAGE, docker_executable=binary(tmp_path), runner=Recorder(cleanup_fail=True))
    assert report["status"] == "FAILED" and report["cleanup_succeeded"] is False


def test_absent_docker_never_falls_back_to_host_npm(monkeypatch):
    monkeypatch.setattr("toolshield.sandbox.shutil.which", lambda _: None)
    report = run_install(IMAGE, PACKAGE, runner=lambda *args, **kwargs: pytest.fail("Must not execute"))
    assert report["status"] == "UNAVAILABLE" and not report["executed"]


def test_no_mount_command_or_environment_options_are_accepted(tmp_path):
    with pytest.raises(TypeError):
        run_install(IMAGE, PACKAGE, mounts=[str(tmp_path)])
    with pytest.raises(TypeError):
        run_install(IMAGE, PACKAGE, command="whoami")
    with pytest.raises(TypeError):
        run_install(IMAGE, PACKAGE, environment={"TOKEN": "secret"})


def test_docker_executable_must_be_absolute_trusted_file():
    with pytest.raises(SandboxError):
        plan_install(IMAGE, PACKAGE, docker_executable="docker.exe")
