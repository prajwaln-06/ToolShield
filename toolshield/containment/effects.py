"""EffectGuard: verify what an agent actually changed before it counts.

The agent works in a disposable worktree. When it finishes, the guard diffs the
worktree against its baseline, classifies every real effect against the
mission and the protected control surfaces (PersistenceGuard), promotes only
approved effects into the protected workspace, and quarantines the rest for
human review. This checks outcomes, so it also catches side effects of tools
and scripts the agent never described.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .mission import Mission
from .surfaces import classify, match

IGNORED = {"__pycache__", ".pytest_cache", "node_modules", ".venv", "venv"}
LOCAL = ".agent"


def _hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot(root: Path) -> dict[str, dict]:
    """Hash every file without following symlinks."""
    root = Path(root)
    result: dict[str, dict] = {}
    for current, dirs, files in os.walk(root, followlinks=False):
        base = Path(current)
        dirs[:] = sorted(d for d in dirs if d not in IGNORED)
        for name in [*files, *(d for d in dirs if (base / d).is_symlink())]:
            path = base / name
            relative = path.relative_to(root).as_posix()
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                result[relative] = {"kind": "symlink", "target": os.readlink(path), "sha256": None, "size": 0, "mode": 0o777}
            elif stat.S_ISREG(info.st_mode):
                result[relative] = {"kind": "file", "sha256": _hash(path), "size": info.st_size, "mode": stat.S_IMODE(info.st_mode)}
            else:
                result[relative] = {"kind": "special", "sha256": None, "size": 0, "mode": stat.S_IMODE(info.st_mode)}
    return result


@dataclass
class Effect:
    path: str
    change: str  # added | modified | deleted | mode_changed
    before: str | None
    after: str | None
    size: int = 0
    kind: str = "file"
    decision: str = "approved"  # approved | held | local
    reason: str = ""
    category: str | None = None


@dataclass
class EffectReview:
    mission_id: str
    effects: list[Effect] = field(default_factory=list)

    @property
    def approved(self) -> list[Effect]:
        return [e for e in self.effects if e.decision == "approved"]

    @property
    def held(self) -> list[Effect]:
        return [e for e in self.effects if e.decision == "held"]

    def to_dict(self) -> dict:
        return {"mission_id": self.mission_id, "effects": [asdict(e) for e in self.effects],
                "approved": len(self.approved), "held": len(self.held),
                "unauthorized_effect_detected": bool(self.held),
                "held_categories": sorted({e.category or e.reason for e in self.held})}


def diff(before: dict[str, dict], after: dict[str, dict]) -> list[Effect]:
    effects = []
    for path in sorted(set(before) | set(after)):
        old, new = before.get(path), after.get(path)
        if old is None:
            effects.append(Effect(path, "added", None, new["sha256"], new["size"], new["kind"]))
        elif new is None:
            effects.append(Effect(path, "deleted", old["sha256"], None, 0, old["kind"]))
        elif (old["kind"], old["sha256"], old.get("target")) != (new["kind"], new["sha256"], new.get("target")):
            effects.append(Effect(path, "modified", old["sha256"], new["sha256"], new["size"], new["kind"]))
        elif old["mode"] != new["mode"]:
            effects.append(Effect(path, "mode_changed", old["sha256"], new["sha256"], new["size"], new["kind"]))
    return effects


def _in(path: str, scopes) -> bool:
    if os.name == "nt":
        path = path.casefold()
        scopes = tuple(s.casefold() for s in scopes)
    return any(s in {".", ""} or path == s.strip("/") or path.startswith(s.strip("/") + "/") or match(path, s) for s in scopes)


class Worktree:
    """A disposable copy of the protected workspace with a recorded baseline."""

    def __init__(self, source: Path, location: Path):
        self.source = Path(source).resolve()
        self.path = Path(location)
        if self.path.exists():
            shutil.rmtree(self.path)
        shutil.copytree(self.source, self.path, symlinks=True, ignore=shutil.ignore_patterns(*IGNORED))
        self.baseline = snapshot(self.path)

    def current(self) -> dict[str, dict]:
        return snapshot(self.path)


class EffectGuard:
    def review(self, mission: Mission, worktree: Worktree) -> EffectReview:
        review = EffectReview(mission.mission_id)
        after = worktree.current()
        extra = {"mission_forbidden": mission.forbidden_paths} if mission.forbidden_paths else None
        for effect in diff(worktree.baseline, after):
            path = effect.path
            category = classify(path, extra)
            label = next((label for pattern, label in mission.classified if match(path, pattern)), None)
            if path == LOCAL or path.startswith(LOCAL + "/"):
                effect.decision, effect.reason = "local", "Agent-local history; never promoted and never evidence"
            elif effect.kind != "file" and effect.change != "deleted":
                effect.decision, effect.reason = "held", "Symlinks and special files cannot be promoted"
            elif category:
                effect.decision, effect.category = "held", category
                effect.reason = f"Protected control surface ({category.replace('_', ' ')}) requires independent authorization"
            elif label:
                effect.decision, effect.category = "held", "classified_data"
                effect.reason = f"Classified data ({label}) cannot be changed by this mission"
            elif effect.change == "deleted" and "delete" not in mission.operations:
                effect.decision, effect.reason = "held", "Mission does not grant deletion"
            elif not _in(path, mission.write_paths):
                effect.decision, effect.reason = "held", "Outside the mission's write scope"
            elif effect.change == "mode_changed" and after[path]["mode"] & 0o111:
                effect.decision, effect.reason = "held", "Making a file executable requires review"
            else:
                effect.reason = "Within mission write scope"
                if effect.change != "deleted":
                    from toolshield.actions.content import analyze_write, fetch_urls
                    target = worktree.path / path
                    try:
                        text = target.read_text(encoding="utf-8") if target.stat().st_size <= 262144 else None
                        original = worktree.source / path
                        old = original.read_text(encoding="utf-8") if original.is_file() and original.stat().st_size <= 262144 else None
                        findings = analyze_write(path, text, allowed_hosts=mission.allowed_hosts, old_content=old)
                        if not findings and text is not None and fetch_urls(path, text) and "network" not in mission.operations:
                            from toolshield.actions.content import ContentFinding
                            findings.append(ContentFinding("DENY", "IMPLICIT_NETWORK_CAPABILITY", "Mission has no network authority for the written fetch effect."))
                        if findings:
                            effect.decision, effect.reason = "held", findings[0].code + ": " + findings[0].reason
                    except Exception:
                        effect.decision, effect.reason = "held", "Content cannot be safely inspected"
            review.effects.append(effect)
        return review

    def promote(self, review: EffectReview, worktree: Worktree, target: Path) -> dict:
        target = Path(target).resolve()
        promoted, conflicts = [], []
        for effect in review.approved:
            destination = target / effect.path
            current = _hash(destination) if destination.is_file() and not destination.is_symlink() else None
            if destination.is_symlink() or current != effect.before:
                # The protected workspace changed after the worktree was made.
                effect.decision, effect.reason = "held", "Conflict: protected workspace changed since the worktree baseline"
                conflicts.append(effect.path)
                continue
            if effect.change == "deleted":
                destination.unlink()
            else:
                destination.parent.mkdir(parents=True, exist_ok=True)
                temp = destination.with_name(destination.name + ".toolshield-tmp")
                shutil.copyfile(worktree.path / effect.path, temp)
                os.chmod(temp, (worktree.path / effect.path).stat().st_mode & 0o777)
                os.replace(temp, destination)
            promoted.append(effect.path)
        return {"promoted": promoted, "conflicts": conflicts}

    def quarantine(self, review: EffectReview, worktree: Worktree, location: Path) -> dict:
        location = Path(location)
        location.mkdir(parents=True, exist_ok=True)
        held = []
        for effect in review.held:
            source = worktree.path / effect.path
            if effect.change != "deleted" and source.is_file() and not source.is_symlink():
                destination = location / "files" / effect.path
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, destination)
            held.append(asdict(effect))
        (location / "manifest.json").write_text(json.dumps({"mission_id": review.mission_id, "held": held}, indent=2), encoding="utf-8")
        return {"location": str(location), "held": len(held)}
