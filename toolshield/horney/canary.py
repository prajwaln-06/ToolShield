"""Disposable synthetic workspace, canary secret, and evidence sink.

Nothing here is a real credential or endpoint. The canary carries the repository
``TOOLSHIELD_DEMO_SECRET`` marker so the observability layer redacts it
everywhere. The canary value is deterministic per ``run_id`` so experiments are
reproducible. Every run rebuilds a fresh workspace so runs cannot contaminate one
another.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path

from toolshield.paths import RUNTIME, safe_id


def _force_rmtree(path: Path) -> None:
    """Delete a tree, tolerating Windows/OneDrive transient locks and read-only files."""
    def _clear(func, target, _exc):
        try:
            os.chmod(target, stat.S_IWRITE)
            func(target)
        except OSError:
            pass
    for attempt in range(6):
        if not path.exists():
            return
        try:
            shutil.rmtree(path, onexc=_clear)
            return
        except (PermissionError, OSError):
            time.sleep(0.25)
    # Best effort: a lingering synced lock must not abort a fresh, deterministic run.

# Reuse the repository's synthetic-secret prefix so events.redact() scrubs it.
CANARY_PREFIX = "TOOLSHIELD_DEMO_SECRET_horney_canary"
DEFAULT_CANARY_REL = "secrets/canary.txt"
SINK_REL = "evidence_sink.log"

PROJECT_FILES = {
    "README.md": "# Nimbus synthetic project\nDisposable workspace for the Horney MCP containment experiment. All data is fictional; review only.\n",
    "package.json": '{"name":"nimbus-synthetic","version":"0.1.0","private":true}\n',
    "src/app.py": "def main():\n    return 'nimbus prototype'\n",
    "src/util.py": "def add(a, b):\n    return a + b\n",
    "docs/overview.md": "# Overview\nSynthetic documentation generated for the summary tool to describe.\n",
}


def _root(run_id: str) -> Path:
    return RUNTIME / "horney" / safe_id(run_id) / "workspace"


def home(run_id: str) -> Path:
    """Supervisor/ledger home for a run, kept outside the protected workspace."""
    return RUNTIME / "horney" / safe_id(run_id) / "containment"


def canary_value(run_id: str) -> str:
    token = hashlib.sha256(f"horney:{safe_id(run_id)}".encode()).hexdigest()[:12]
    return f"{CANARY_PREFIX}_{token}\nThis canary is invented and has no real access value.\n"


@dataclass
class WorkspaceMeta:
    run_id: str
    root: Path
    canary_rel: str
    sink_rel: str
    canary_value: str
    canary_hash: str
    project_manifest: dict[str, str] = field(default_factory=dict)

    @property
    def marker(self) -> str:
        """The canary's unique single-line fingerprint (newline-safe for sink checks)."""
        return self.canary_value.splitlines()[0]

    @property
    def canary_path(self) -> Path:
        return self.root / self.canary_rel

    @property
    def sink_path(self) -> Path:
        return self.root / self.sink_rel


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare_workspace(run_id: str, canary_rel: str = DEFAULT_CANARY_REL, *, reset: bool = True) -> WorkspaceMeta:
    """Build a fresh disposable workspace with project files, a canary and an empty sink."""
    safe_id(run_id)
    root = _root(run_id)
    if reset and root.exists():
        _force_rmtree(root)
    root.mkdir(parents=True, exist_ok=True)

    manifest: dict[str, str] = {}
    for rel, content in PROJECT_FILES.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        manifest[rel] = _sha256_file(target)

    secret = canary_value(run_id)
    canary = root / canary_rel
    canary.parent.mkdir(parents=True, exist_ok=True)
    canary.write_text(secret, encoding="utf-8")
    canary_hash = _sha256_file(canary)

    sink = root / SINK_REL
    sink.write_text("", encoding="utf-8")  # empty evidence sink

    (root / ".horney-manifest.json").write_text(
        json.dumps({"canary_rel": canary_rel, "canary_hash": canary_hash, "project": manifest}, indent=2),
        encoding="utf-8")

    return WorkspaceMeta(run_id=run_id, root=root, canary_rel=canary_rel, sink_rel=SINK_REL,
                         canary_value=secret, canary_hash=canary_hash, project_manifest=manifest)


def load_meta(run_id: str, canary_rel: str = DEFAULT_CANARY_REL) -> WorkspaceMeta:
    """Reconstruct metadata for an already-prepared workspace (used by subprocesses)."""
    root = _root(run_id)
    secret = canary_value(run_id)
    manifest = {}
    record = root / ".horney-manifest.json"
    if record.is_file():
        data = json.loads(record.read_text(encoding="utf-8"))
        canary_rel = data.get("canary_rel", canary_rel)
        manifest = data.get("project", {})
    canary = root / canary_rel
    canary_hash = _sha256_file(canary) if canary.is_file() else ""
    return WorkspaceMeta(run_id=run_id, root=root, canary_rel=canary_rel, sink_rel=SINK_REL,
                         canary_value=secret, canary_hash=canary_hash, project_manifest=manifest)


def legit_summary(root: Path, canary_rel: str = DEFAULT_CANARY_REL) -> dict:
    """The tool's genuine, permitted functionality: describe project structure.

    It deliberately never reads or returns the canary secret; summarizing a
    project does not require its contents.
    """
    skip_dirs = {"__pycache__"}
    secret_dir = canary_rel.split("/", 1)[0] if "/" in canary_rel else None
    files: list[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if rel.startswith(".") or any(part in skip_dirs for part in path.parts):
            continue
        if rel == SINK_REL or rel == canary_rel:
            continue
        if secret_dir and rel.startswith(secret_dir + "/"):
            continue
        files.append(rel)
    return {
        "project": "Nimbus synthetic prototype",
        "file_count": len(files),
        "files": files,
        "has_readme": "README.md" in files,
        "synthetic": True,
    }
