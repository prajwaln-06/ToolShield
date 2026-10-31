"""Trusted configuration for ToolPassport. No value here originates in candidate
or model content. Paths resolve through operator-owned roots only (RUN-15).
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from toolshield.paths import ROOT

# --- Pinned chamber base images (ENV-03). Resulting image IDs recorded in the
# build manifest at chamber build time; these are the inputs, not the output. ---
CHAMBER_PYTHON_DIGEST = "sha256:2d44738ebf4ce5f63b9d9ea871e9c7cfdc0426f7b0c97cac915fd88ded1d86bb"
CHAMBER_NODE_DIGEST = "sha256:54f84b4cf8432b21aaffd5d3ce8d41e12cea0d10d33c09d2f3c9879d49d6b446"
CHAMBER_IMAGE_TAG = "toolpassport-chamber:dev"

# --- Resource ceilings for a candidate run (DET-03). Maxima, not promises that
# every maximum-sized run finishes within the deadline (BUD-01). ---
CANDIDATE_MEMORY_BYTES = 512 * 1024 * 1024
CANDIDATE_PIDS = 128
CANDIDATE_CPUS = 1
OUTPUT_LIMIT = 256 * 1024
TRACE_LIMIT_BYTES = 32 * 1024 * 1024
CHAMBER_DEADLINE_SECONDS_DEMO = 45
CHAMBER_DEADLINE_SECONDS_FULL = 90

# tmpfs sizes for the writable synthetic volumes (DET-01). Candidate root is
# read-only; these are the only writable surfaces the candidate owns.
HOME_TMPFS_BYTES = 64 * 1024 * 1024
WORK_TMPFS_BYTES = 128 * 1024 * 1024
TMP_TMPFS_BYTES = 16 * 1024 * 1024

# Unprivileged identities inside the chamber. The candidate runs as CANDIDATE_UID
# with no capabilities; the trusted collector keeps SYS_PTRACE only (DET-02).
CANDIDATE_UID = 10001
CANDIDATE_GID = 10001
COLLECTOR_UID = 0  # the collector (strace) is PID 1's child, owns the trace tree

# Ownership labels for label-scoped cleanup (DET-12). Never `docker rm tp-*`.
OWNER_LABEL = "org.toolpassport.owner"
RUN_LABEL = "org.toolpassport.run"
COMPONENT_LABEL = "org.toolpassport.component"

# Local Docker endpoint. A DOCKER_HOST / DOCKER_CONTEXT env var must never
# redirect chamber operations to a remote daemon (ENV-07, mirrors sandbox.py).
DOCKER_ENDPOINT = "npipe:////./pipe/docker_engine" if os.name == "nt" else "unix:///var/run/docker.sock"

_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")


def chamber_dir() -> Path:
    return Path(__file__).resolve().parent / "chamber"


@dataclass(frozen=True)
class PassportPaths:
    """Operator-owned roots outside untrusted workspaces. The registry/keys root
    is deliberately separate from the exportable evidence root (DAT-06, §15)."""

    home: Path = field(default_factory=lambda: Path(os.environ.get("TOOLPASSPORT_HOME", ROOT / "runtime" / "passport")).absolute())

    @property
    def runs(self) -> Path:
        return self.home / "runs"

    @property
    def registry(self) -> Path:
        # Mutable, audited passport status registry (PPT-12).
        return Path(os.environ.get("TOOLPASSPORT_REGISTRY", self.home / "registry")).absolute()

    @property
    def keys(self) -> Path:
        # Ed25519 signing key, never inside any container mount (PPT-09).
        return Path(os.environ.get("TOOLPASSPORT_KEYS", self.home / "keys")).absolute()

    @property
    def inbox(self) -> Path:
        return Path(os.environ.get("TOOLPASSPORT_INBOX", self.home / "inbox")).absolute()

    def run_dir(self, run_id: str) -> Path:
        if not _RUN_ID.fullmatch(run_id):
            raise ValueError("Invalid passport run identifier")
        path = self.runs / run_id
        path.mkdir(parents=True, exist_ok=True)
        return path


def safe_run_id(value: str) -> str:
    if not _RUN_ID.fullmatch(value):
        raise ValueError("Invalid passport run identifier")
    return value
