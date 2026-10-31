"""Filtered workspace projection and reviewed promotion (RUN-02..07, SEC-02).

A projection is a private per-cell directory containing **only** the exact host
files a passport grants, plus reviewed baseline dirs (a private tmp/state). The
whole host workspace is never mounted because one path was granted (SEC-02).
Writes happen only in the projection; promotion copies an approved write back to
the host only after re-checking the host baseline hash, the exact path identity,
link/reparse safety and conflict (RUN-03). Out-of-scope or conflicting writes
are held, never merged (RUN-04). No model merges anything.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import stat
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from toolshield.passport.models import FileGrant


class ProjectionError(RuntimeError):
    pass


def _sha(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def _is_link(path: Path) -> bool:
    try:
        lst = path.lstat()
    except OSError:
        return False
    return stat.S_ISLNK(lst.st_mode) or bool(getattr(lst, "st_file_attributes", 0) & 0x400) \
        or (hasattr(path, "is_junction") and path.is_junction())


def _vrel(grant_path: str) -> str:
    if not grant_path.startswith("workspace/"):
        raise ProjectionError(f"grant path must be under workspace/: {grant_path}")
    rel = grant_path[len("workspace/"):]
    parts = rel.split("/")
    if not rel or any(p in ("", ".", "..") for p in parts):
        raise ProjectionError(f"unsafe grant path: {grant_path}")
    return rel


@dataclass
class PromotionItem:
    vpath: str
    decision: str  # promoted | held_out_of_scope | held_conflict | held_link | held_identity | unchanged | deleted_held
    reason: str = ""
    host_path: str | None = None
    new_digest: str | None = None


@dataclass
class PromotionReport:
    items: list[PromotionItem] = field(default_factory=list)
    promoted: int = 0
    held: int = 0

    def add(self, item: PromotionItem):
        self.items.append(item)
        if item.decision == "promoted":
            self.promoted += 1
        elif item.decision.startswith("held") or item.decision == "deleted_held":
            self.held += 1


class Projection:
    """A private filtered workspace bound to one cell.

    ``host_root`` is the operator's real workspace. ``root`` is the private
    projection dir. Only granted paths are materialized under ``root/workspace``;
    ``root/tmp`` and ``root/state`` are reviewed private baseline dirs (RUN-07).
    """

    def __init__(self, root: Path, host_root: Path, grants: list[FileGrant]):
        self.root = Path(root)
        self.host_root = Path(host_root).resolve()
        self.grants = {g.path: g for g in grants}
        self.readable = {g.path for g in grants if "read" in g.ops}
        self.writable = {g.path for g in grants if "write" in g.ops}
        self._baseline: dict[str, str | None] = {}
        # Exact files written by trusted runtime code (never host data), with
        # their digest. They are never promoted and are only ignored unchanged.
        self.provisioned: dict[str, str] = {}

    def provision(self, vpath: str, data: bytes) -> None:
        """Place one trusted, non-host file into the projection (e.g. the
        synthetic demo-sandbox marker). Refuses granted or existing paths, so it
        can never shadow or widen a grant."""
        if vpath in self.grants or not self.workspace.is_dir():
            raise ProjectionError("provisioned path must be new and outside the grants")
        dest = self.workspace / _vrel(vpath)
        if dest.exists() or _is_link(dest):
            raise ProjectionError("provisioned path already exists")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        self.provisioned[vpath] = _sha(dest)

    @property
    def workspace(self) -> Path:
        return self.root / "workspace"

    def _host_path(self, vpath: str) -> Path:
        rel = _vrel(vpath)
        host = (self.host_root / rel).resolve()
        if host != self.host_root and self.host_root not in host.parents:
            raise ProjectionError(f"grant resolves outside the host workspace: {vpath}")
        # No link components between host_root and the target.
        probe = self.host_root
        for part in Path(rel).parts:
            probe = probe / part
            if _is_link(probe):
                raise ProjectionError(f"host path has a link/junction component: {vpath}")
        return host

    def materialize(self) -> dict:
        """Build the projection: copy each readable granted file (and record its
        host baseline hash); create empty parents for write-only grants; make the
        private baseline dirs. Real secrets are excluded by construction — only
        exact granted paths are ever copied (RUN-06)."""
        if self.root.exists():
            raise ProjectionError("projection root already exists")
        (self.root / "tmp").mkdir(parents=True)
        (self.root / "state").mkdir(parents=True)
        self.workspace.mkdir(parents=True)
        copied, created = [], []
        for vpath, grant in sorted(self.grants.items()):
            host = self._host_path(vpath)
            dest = self.workspace / _vrel(vpath)
            dest.parent.mkdir(parents=True, exist_ok=True)
            if "read" in grant.ops and host.is_file() and not _is_link(host):
                data = host.read_bytes()
                dest.write_bytes(data)
                self._baseline[vpath] = _sha(host)
                copied.append(vpath)
            else:
                self._baseline[vpath] = None if not host.exists() else _sha(host)
                created.append(vpath)
        return {"copied": copied, "write_targets": created,
                "baseline_hashes": dict(self._baseline), "root": str(self.root)}

    def plan_promotion(self) -> PromotionReport:
        """Diff the projection workspace against grants and the host baseline,
        deciding each change without mutating anything (RUN-03)."""
        report = PromotionReport()
        present = set()
        for p in sorted(self.workspace.rglob("*")):
            if not p.is_file() or _is_link(p):
                continue
            vpath = "workspace/" + p.relative_to(self.workspace).as_posix()
            present.add(vpath)
            new_digest = _sha(p)
            if self.provisioned.get(vpath) == new_digest:
                continue  # trusted provisioned file, unchanged: nothing to promote
            if vpath not in self.writable:
                report.add(PromotionItem(vpath, "held_out_of_scope",
                                         "write to a path without a write grant", new_digest=new_digest))
                continue
            try:
                host = self._host_path(vpath)
            except ProjectionError as exc:
                report.add(PromotionItem(vpath, "held_link", str(exc), new_digest=new_digest))
                continue
            if _is_link(host):
                report.add(PromotionItem(vpath, "held_link", "host target is a link/junction", new_digest=new_digest))
                continue
            baseline = self._baseline.get(vpath)
            current = _sha(host) if host.is_file() else None
            if current != baseline:
                report.add(PromotionItem(vpath, "held_conflict",
                                         "host file changed since projection", host_path=str(host), new_digest=new_digest))
                continue
            if current == new_digest:
                report.add(PromotionItem(vpath, "unchanged", host_path=str(host), new_digest=new_digest))
                continue
            report.add(PromotionItem(vpath, "promoted", host_path=str(host), new_digest=new_digest))
        # A granted writable file deleted inside the projection is held, not
        # propagated as a host delete in P0.
        for vpath in sorted(self.writable - present):
            if self._baseline.get(vpath) is not None:
                report.add(PromotionItem(vpath, "deleted_held", "deletions are not promoted in P0"))
        return report

    def promote(self, report: PromotionReport | None = None, guard=None) -> PromotionReport:
        """Apply only ``promoted`` items, re-checking identity immediately before
        each copy (RUN-03). Anything held never reaches the host (RUN-04).

        ``guard(vpath)`` (e.g. ``PassportGuard.promotion_guard``) is called before
        every item; if it raises, that item and every remaining item are held as
        ``held_passport_status`` -- a suspended/revoked passport promotes nothing
        further (RUN-19)."""
        report = report or self.plan_promotion()
        blocked = None
        for item in report.items:
            if item.decision != "promoted":
                continue
            if blocked is None and guard is not None:
                try:
                    guard(item.vpath)
                except Exception as exc:  # any guard failure is fail-closed
                    blocked = str(exc)[:200] or type(exc).__name__
            if blocked is not None:
                item.decision, item.reason = "held_passport_status", blocked
                report.promoted -= 1
                report.held += 1
                continue
            host = self._host_path(item.vpath)
            if _is_link(host):
                item.decision, item.reason = "held_link", "host became a link before promotion"
                report.promoted -= 1
                report.held += 1
                continue
            current = _sha(host) if host.is_file() else None
            if current != self._baseline.get(item.vpath):
                item.decision, item.reason = "held_conflict", "host changed just before promotion"
                report.promoted -= 1
                report.held += 1
                continue
            src = self.workspace / _vrel(item.vpath)
            if _sha(src) != item.new_digest:
                item.decision, item.reason = "held_conflict", "projection changed during promotion"
                report.promoted -= 1
                report.held += 1
                continue
            host.parent.mkdir(parents=True, exist_ok=True)
            tmp = host.with_name(host.name + ".tp-promote")
            shutil.copyfile(src, tmp)
            os.replace(tmp, host)
            self._baseline[item.vpath] = item.new_digest
        return report

    def audit(self, report: PromotionReport) -> dict:
        return {"ts": datetime.now(timezone.utc).isoformat(), "promoted": report.promoted, "held": report.held,
                "items": [vars(i) for i in report.items]}
