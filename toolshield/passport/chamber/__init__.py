"""Detonation chamber image build and health check.

The image is trusted and built from pinned base digests (ENV-03/04); no
candidate code is copied or executed during the build. ``build_chamber`` records
the resulting image ID and tool versions into a manifest for acceptance
evidence. ``Chamber.check`` (in :mod:`toolshield.passport.detonate`) proves fake
DNS/HTTP succeed and external/host paths fail (DET-09).
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from toolshield.passport import config
from toolshield.passport.dockercli import Docker, DockerError


def record_reviewed_image(image_id: str, manifest: dict, paths: config.PassportPaths | None = None) -> Path:
    """Write the trusted chamber identity record used to launch by immutable ID."""
    if not isinstance(image_id, str) or not image_id.startswith("sha256:") or len(image_id) != 71:
        raise DockerError("Refusing to record a non-immutable chamber image identity")
    paths = paths or config.PassportPaths()
    record = paths.chamber_record
    record.parent.mkdir(parents=True, exist_ok=True)
    tmp = record.with_suffix(".tmp")
    tmp.write_text(json.dumps({"image_id": image_id, "manifest": manifest}, indent=2, sort_keys=True), encoding="utf-8")
    tmp.replace(record)
    return record


def build_chamber(docker: Docker | None = None, *, tag: str = config.CHAMBER_IMAGE_TAG,
                  manifest_path: Path | None = None, paths: config.PassportPaths | None = None) -> dict:
    docker = docker or Docker()
    if not docker.daemon_ok():
        raise DockerError("Docker daemon unavailable; cannot build chamber")
    context = str(config.chamber_dir().as_posix())
    docker.check(["build", "-t", tag, context], timeout=600, label="chamber build")
    info = docker.check(["image", "inspect", "--format", "{{json .}}", tag], timeout=30,
                        label="chamber inspect")
    data = json.loads(info.stdout)
    versions = _tool_versions(docker, tag)
    manifest = {
        "tag": tag,
        "image_id": data.get("Id"),
        "created": data.get("Created"),
        "os": data.get("Os"),
        "architecture": data.get("Architecture"),
        "base_python_digest": config.CHAMBER_PYTHON_DIGEST,
        "base_node_digest": config.CHAMBER_NODE_DIGEST,
        "tool_versions": versions,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }
    manifest["trusted_record"] = str(record_reviewed_image(manifest["image_id"], dict(manifest), paths))
    if manifest_path is not None:
        manifest_path = Path(manifest_path)
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    return manifest


def _tool_versions(docker: Docker, tag: str) -> dict:
    """Pin the chamber's actual interpreter/tool versions (ENV-02/03)."""
    probe = ("python --version 2>&1; node --version 2>&1; "
             "strace --version 2>&1 | head -1; setpriv --version 2>&1; "
             "iptables --version 2>&1; tini --version 2>&1; "
             "python -c \"import importlib.metadata; print('mcp ' + importlib.metadata.version('mcp'))\" 2>&1")
    res = docker.run(["run", "--rm", "--entrypoint", "sh", tag, "-c", probe], timeout=60)
    versions = {}
    for line in res.stdout.splitlines():
        line = line.strip()
        low = line.lower()
        if low.startswith("python"):
            versions["python"] = line
        elif line.startswith("v") and "." in line and "node" not in versions:
            versions["node"] = line
        elif "strace" in low:
            versions["strace"] = line
        elif "setpriv" in low:
            versions["setpriv"] = line
        elif "iptables" in low:
            versions["iptables"] = line
        elif "tini" in low:
            versions["tini"] = line
        elif low.startswith('mcp '):
            versions['mcp'] = line
    return versions
