"""Install sealed skill bytes only after passport validation; reconcile status.

Skill text is visible to the host model, not an OS confinement mechanism. The
gateway polls receipts while running; the CLI revoke path reconciles immediately.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path
from uuid import uuid4

from toolshield.passport.detonate import tree_digest
from toolshield.passport.gateway_ext import RuntimeBinding
from toolshield.passport.host_config import safe_local_path, _atomic


def skill_manifest(artifact_dir: Path) -> Path:
    """SKILL.md at the sealed root, or in exactly one immediate subdirectory.

    Sealed skill bundles keep ``<skill>/SKILL.md`` beside a shared ``_common/``
    package the skill imports; the whole sealed tree is installed and digest-bound.
    """
    root = Path(artifact_dir)
    if (root / "SKILL.md").is_file():
        return root / "SKILL.md"
    found = [p for p in sorted(root.glob("*/SKILL.md")) if p.is_file() and not p.is_symlink()]
    if len(found) != 1:
        raise ValueError("skill requires exactly one SKILL.md")
    return found[0]


def installed_state(registry, passport_id: str, workspace: Path, artifact_digest: str) -> str:
    """``intact`` only when a receipt for this workspace exists and the installed
    tree still has the signed artifact digest; ``absent`` or ``changed`` otherwise."""
    target = safe_local_path(Path(workspace), f".claude/skills/{passport_id}")
    wanted = Path(workspace).resolve()
    receipts = []
    for receipt in sorted((registry.root / "skill-installs").glob(f"{passport_id}-*.json")):
        try:
            row = json.loads(receipt.read_bytes())
        except (OSError, ValueError):
            continue
        if row.get("passport_id") == passport_id and Path(row.get("workspace", "")).resolve() == wanted:
            receipts.append(row)
    if not receipts or not target.exists():
        return "changed" if receipts or target.exists() else "absent"
    if not target.is_dir() or target.is_symlink():
        return "changed"
    ok = tree_digest(target)[0] == artifact_digest and all(r.get("artifact_digest") == artifact_digest for r in receipts)
    return "intact" if ok else "changed"


def install_skill(registry, key, passport_id: str, workspace: Path, *, allow_fixture=False):
    registry.paths.validate_protected([workspace])
    passport = registry.check_usable(passport_id, public_key_hex=key.public_key_hex, allow_fixture=allow_fixture)
    body = passport.body
    from datetime import datetime, timezone
    expiry = datetime.fromisoformat(body.expires_at)
    if expiry.tzinfo is None or datetime.now(timezone.utc) >= expiry:
        raise ValueError("signed skill passport expired")
    if body.subject.kind != "skill":
        raise ValueError("passport does not approve a skill")
    binding = RuntimeBinding.load(registry.root / "bindings" / f"{passport_id}.json")
    binding.verify(body)
    skill_manifest(binding.artifact_dir)
    dest = safe_local_path(workspace, f".claude/skills/{passport_id}")
    if dest.exists():
        raise ValueError("skill target already exists")
    dest.parent.mkdir(parents=True, exist_ok=True)
    staging = safe_local_path(workspace, f".claude/skills/.tp-{uuid4().hex}")
    receipts = registry.root / "skill-installs"
    receipts.mkdir(exist_ok=True)
    receipt = receipts / f"{passport_id}-{uuid4().hex}.json"
    try:
        shutil.copytree(binding.artifact_dir, staging)
        if tree_digest(staging)[0] != body.subject.artifact_digest:
            raise ValueError("PASSPORT_MISMATCH: skill changed while copying")
        registry.check_usable(passport_id, public_key_hex=key.public_key_hex, allow_fixture=allow_fixture)
        # Record before exposing bytes, so interrupted installs remain reconcilable.
        _atomic(receipt, json.dumps({"passport_id": passport_id, "workspace": str(Path(workspace).absolute()),
            "artifact_digest": body.subject.artifact_digest}).encode())
        staging.rename(dest)
    finally:
        if staging.exists():
            shutil.rmtree(staging)
    return {"passport_id": passport_id, "installed": True, "path": str(dest)}


def reconcile_skills(registry, key, *, allow_fixture=False):
    removed, held = [], []
    for receipt in sorted((registry.root / "skill-installs").glob("*.json")):
        try:
            row = json.loads(receipt.read_bytes())
            pid = row["passport_id"]
            registry.paths.validate_protected([Path(row["workspace"])])
            target = safe_local_path(Path(row["workspace"]), f".claude/skills/{pid}")
            try:
                registry.check_usable(pid, public_key_hex=key.public_key_hex, allow_fixture=allow_fixture)
                usable = target.is_dir() and tree_digest(target)[0] == row["artifact_digest"]
            except Exception:
                usable = False
            if not usable:
                # Move the whole installed directory out of Claude's skill search
                # path first. Preserve modified bytes for operator inspection.
                if target.exists():
                    quarantine = safe_local_path(Path(row["workspace"]), ".toolpassport-disabled-skills")
                    quarantine.mkdir(exist_ok=True)
                    target.rename(quarantine / (pid + "-" + uuid4().hex))
                receipt.unlink()
                removed.append(pid)
        except (OSError, ValueError, KeyError) as exc:
            held.append({"receipt": receipt.name, "error": str(exc)[:160]})
    return {"removed": removed, "held": held}
