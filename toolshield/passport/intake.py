"""Artifact intake and source sealing (SRS §9, INT-01..08).

Freezes a source snapshot from an operator-configured inbox into the run's
state root, rejecting path traversal, symlinks/junctions/reparse points, special
files and unsupported hard links (INT-01). Hashes sorted relative paths, file
bytes and executable-mode metadata into a stable source digest (INT-03). No
later step reads the original inbox location (INT-02). Dependency installation
and the final executable seal (INT-04..07) are later phases; this module does
not execute any candidate code (BUILD-04).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
from dataclasses import dataclass, field
from pathlib import Path

SOURCE_MAX_BYTES = 50 * 1024 * 1024      # INT-03 default
SOURCE_MAX_FILES = 5_000                 # INT-03 default
KIND_MCP = "mcp_stdio"
KIND_SKILL = "skill"
_KINDS = {KIND_MCP, KIND_SKILL}


class IntakeError(ValueError):
    pass


@dataclass
class SealedSource:
    kind: str
    source_dir: Path            # frozen snapshot (read thereafter, never the inbox)
    source_digest: str          # sha256 over the manifest below
    file_count: int
    total_bytes: int
    manifest: list[dict] = field(default_factory=list)

    def to_json(self) -> dict:
        return {
            "kind": self.kind,
            "source_dir": str(self.source_dir),
            "source_digest": self.source_digest,
            "file_count": self.file_count,
            "total_bytes": self.total_bytes,
            "manifest": self.manifest,
        }


def _reject_special(path: Path) -> None:
    # Reject symlinks/junctions/reparse points and special files up front.
    lst = path.lstat()
    if stat.S_ISLNK(lst.st_mode):
        raise IntakeError(f"Symlink not allowed in source: {path}")
    if hasattr(path, "is_junction") and path.is_junction():
        raise IntakeError(f"Junction/reparse point not allowed: {path}")
    if not (stat.S_ISREG(lst.st_mode) or stat.S_ISDIR(lst.st_mode)):
        raise IntakeError(f"Special file not allowed in source: {path}")


def _iter_files(root: Path):
    seen_inodes: dict[tuple, Path] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        # Validate directories (catch symlinked dirs before descending).
        for d in list(dirnames):
            p = base / d
            _reject_special(p)
        for name in filenames:
            p = base / name
            _reject_special(p)
            st = p.lstat()
            if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
                # Unsupported hard links: a regular file with >1 link (INT-01).
                key = (st.st_dev, st.st_ino)
                if key in seen_inodes:
                    raise IntakeError(f"Hard link not supported: {p} == {seen_inodes[key]}")
                seen_inodes[key] = p
            yield p


def seal_source(inbox: Path, kind: str, dest: Path, *,
                max_bytes: int = SOURCE_MAX_BYTES, max_files: int = SOURCE_MAX_FILES) -> SealedSource:
    inbox = Path(inbox)
    if kind not in _KINDS:
        raise IntakeError(f"Unsupported artifact kind: {kind!r}")
    if not inbox.is_dir():
        raise IntakeError("Inbox must be an existing directory")
    inbox_real = inbox.resolve(strict=True)

    files: list[Path] = []
    total = 0
    for p in _iter_files(inbox_real):
        # Traversal guard: every file must stay within the inbox root (INT-01).
        rp = p.resolve(strict=True)
        try:
            rp.relative_to(inbox_real)
        except ValueError:
            raise IntakeError(f"Path escapes inbox root: {p}")
        files.append(p)
        if len(files) > max_files:
            raise IntakeError(f"Source exceeds file limit ({max_files})")
        total += p.lstat().st_size
        if total > max_bytes:
            raise IntakeError(f"Source exceeds byte limit ({max_bytes})")

    dest = Path(dest)
    if dest.exists():
        raise IntakeError("Destination snapshot already exists; refuse to overwrite")
    dest.mkdir(parents=True)

    manifest: list[dict] = []
    for p in sorted(files, key=lambda q: q.relative_to(inbox_real).as_posix()):
        rel = p.relative_to(inbox_real).as_posix()
        data = p.read_bytes()
        executable = bool(p.lstat().st_mode & stat.S_IXUSR)
        digest = hashlib.sha256(data).hexdigest()
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        # Read-only flags alone are not an integrity boundary (INT-02); the
        # authority is the hash manifest, not the on-disk file mode.
        manifest.append({"path": rel, "sha256": digest, "size": len(data), "executable": executable})

    source_digest = _digest_manifest(kind, manifest)
    sealed = SealedSource(kind=kind, source_dir=dest, source_digest=source_digest,
                          file_count=len(manifest), total_bytes=total, manifest=manifest)
    (dest.parent / (dest.name + ".source.json")).write_text(
        json.dumps(sealed.to_json(), indent=2, sort_keys=True), encoding="utf-8")
    return sealed


def _digest_manifest(kind: str, manifest: list[dict]) -> str:
    # Canonical: sorted relative paths, file byte hashes and exec-mode metadata
    # (INT-03). Compact, sorted-key JSON so the digest is stable.
    payload = {"kind": kind, "files": [
        {"path": m["path"], "sha256": m["sha256"], "executable": m["executable"]} for m in manifest
    ]}
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(blob).hexdigest()
