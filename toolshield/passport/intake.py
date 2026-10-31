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


_REPARSE = 0x400  # FILE_ATTRIBUTE_REPARSE_POINT (junctions, symlinks, placeholders)


def _is_link_like(st_result) -> bool:
    if stat.S_ISLNK(st_result.st_mode):
        return True
    return bool(getattr(st_result, "st_file_attributes", 0) & _REPARSE)


def _reject_special(path: Path) -> os.stat_result:
    """Reject links/junctions/reparse points, special files and any regular
    file with more than one link: a single inbox name hard-linked to an
    outside file is rejected, not only repeated inodes (review finding 2)."""
    lst = path.lstat()
    if _is_link_like(lst) or (hasattr(path, "is_junction") and path.is_junction()):
        raise IntakeError(f"Link, junction or reparse point not allowed: {path.name}")
    if stat.S_ISDIR(lst.st_mode):
        return lst
    if not stat.S_ISREG(lst.st_mode):
        raise IntakeError(f"Special file not allowed in source: {path.name}")
    if lst.st_nlink != 1:
        raise IntakeError(f"Hard-linked file not supported (nlink={lst.st_nlink}): {path.name}")
    return lst


def _no_link_ancestors(path: Path, what: str) -> Path:
    """Every existing component of the absolute path must be a real directory;
    a link anywhere in the ancestry could redirect the snapshot (INT-01)."""
    absolute = Path(os.path.abspath(path))
    probe = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        probe = probe / part
        if not probe.exists():
            break
        if _is_link_like(probe.lstat()) or (hasattr(probe, "is_junction") and probe.is_junction()):
            raise IntakeError(f"{what} path contains a link/junction component: {probe}")
    return absolute


def _within(child: Path, parent: Path) -> bool:
    try:
        Path(os.path.normcase(child)).relative_to(Path(os.path.normcase(parent)))
        return True
    except ValueError:
        return False


@dataclass(frozen=True)
class IntakeRoots:
    """Operator-configured roots (INT-01). When supplied, the inbox must be
    inside ``inbox_root`` and the snapshot inside ``state_root``."""

    inbox_root: Path
    state_root: Path


def _iter_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        for d in list(dirnames):
            _reject_special(base / d)
        for name in filenames:
            p = base / name
            yield p, _reject_special(p)


def _same_file(a: os.stat_result, b: os.stat_result) -> bool:
    return (a.st_size == b.st_size and a.st_mtime_ns == b.st_mtime_ns
            and (a.st_ino, a.st_dev) == (b.st_ino, b.st_dev))


def _read_verified(path: Path, before: os.stat_result) -> bytes:
    """Open without following links, confirm it is the file we validated, read
    it, and confirm it did not change while reading (copy-time race check)."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or not _same_file(before, opened):
            raise IntakeError(f"File changed between validation and copy: {path.name}")
        chunks = []
        remaining = before.st_size
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
            if remaining < 0:
                raise IntakeError(f"File grew while copying: {path.name}")
        after = os.fstat(fd)
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if len(data) != before.st_size or not _same_file(before, after):
        raise IntakeError(f"File changed while copying: {path.name}")
    relst = path.lstat()
    if _is_link_like(relst) or not _same_file(before, relst):
        raise IntakeError(f"File was replaced during copy: {path.name}")
    return data


def seal_source(inbox: Path, kind: str, dest: Path, *, roots: IntakeRoots | None = None,
                max_bytes: int = SOURCE_MAX_BYTES, max_files: int = SOURCE_MAX_FILES) -> SealedSource:
    if kind not in _KINDS:
        raise IntakeError(f"Unsupported artifact kind: {kind!r}")
    inbox_abs = _no_link_ancestors(Path(inbox), "Inbox")
    dest_abs = _no_link_ancestors(Path(dest), "Destination")
    if not inbox_abs.is_dir():
        raise IntakeError("Inbox must be an existing directory")
    inbox_real = inbox_abs.resolve(strict=True)
    if os.path.normcase(inbox_real) != os.path.normcase(inbox_abs):
        raise IntakeError("Inbox resolves to a different location (link or alias in its path)")
    if roots is not None:
        if not _within(inbox_real, Path(roots.inbox_root).resolve()):
            raise IntakeError("Inbox is outside the configured inbox root")
        if not _within(dest_abs, Path(roots.state_root).resolve()):
            raise IntakeError("Destination is outside the configured state root")
    if _within(dest_abs, inbox_real) or _within(inbox_real, dest_abs):
        raise IntakeError("Destination and inbox must not contain one another")

    files: list[tuple[Path, os.stat_result]] = []
    total = 0
    for p, st_before in _iter_files(inbox_real):
        rp = p.resolve(strict=True)
        if not _within(rp, inbox_real):
            raise IntakeError(f"Path escapes inbox root: {p.name}")
        files.append((p, st_before))
        if len(files) > max_files:
            raise IntakeError(f"Source exceeds file limit ({max_files})")
        total += st_before.st_size
        if total > max_bytes:
            raise IntakeError(f"Source exceeds byte limit ({max_bytes})")

    if dest_abs.exists():
        raise IntakeError("Destination snapshot already exists; refuse to overwrite")
    if not dest_abs.parent.is_dir():
        dest_abs.parent.mkdir(parents=True)
    dest_abs.mkdir()

    manifest: list[dict] = []
    try:
        for p, st_before in sorted(files, key=lambda item: item[0].relative_to(inbox_real).as_posix()):
            rel = p.relative_to(inbox_real).as_posix()
            data = _read_verified(p, st_before)
            executable = bool(st_before.st_mode & stat.S_IXUSR)
            digest = hashlib.sha256(data).hexdigest()
            target = dest_abs / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o644)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            manifest.append({"path": rel, "sha256": digest, "size": len(data), "executable": executable})
        _verify_snapshot(dest_abs, manifest)
    except BaseException:
        shutil.rmtree(dest_abs, ignore_errors=True)
        raise

    source_digest = _digest_manifest(kind, manifest)
    sealed = SealedSource(kind=kind, source_dir=dest_abs, source_digest=source_digest,
                          file_count=len(manifest), total_bytes=total, manifest=manifest)
    (dest_abs.parent / (dest_abs.name + ".source.json")).write_text(
        json.dumps(sealed.to_json(), indent=2, sort_keys=True), encoding="utf-8")
    return sealed


def _verify_snapshot(dest: Path, manifest: list[dict]) -> None:
    """Post-copy verification: the snapshot contains exactly the manifest."""
    expected = {m["path"]: m["sha256"] for m in manifest}
    found = {}
    for p, _ in _iter_files(dest):
        found[p.relative_to(dest).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    if found != expected:
        raise IntakeError("Snapshot verification failed: copied bytes differ from the validated source")


def verify_sealed(sealed_dir: Path, source_digest: str, kind: str) -> bool:
    """Recompute a frozen snapshot's digest (used before every later use)."""
    manifest = []
    for p, lst in _iter_files(Path(sealed_dir)):
        data = p.read_bytes()
        manifest.append({"path": p.relative_to(sealed_dir).as_posix(), "sha256": hashlib.sha256(data).hexdigest(),
                         "executable": bool(lst.st_mode & stat.S_IXUSR)})
    manifest.sort(key=lambda m: m["path"])
    return _digest_manifest(kind, manifest) == source_digest


def _digest_manifest(kind: str, manifest: list[dict]) -> str:
    # Canonical: sorted relative paths, file byte hashes and exec-mode metadata
    # (INT-03). Compact, sorted-key JSON so the digest is stable.
    payload = {"kind": kind, "files": [
        {"path": m["path"], "sha256": m["sha256"], "executable": m["executable"]} for m in manifest
    ]}
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(blob).hexdigest()
