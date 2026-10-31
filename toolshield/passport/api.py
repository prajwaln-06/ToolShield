"""Read-only passport product API. No approval, status mutation or execution."""
from __future__ import annotations

import json
from pathlib import Path

from fastapi import APIRouter, HTTPException

from toolshield.passport import config
from toolshield.passport.projection import _is_link
from toolshield.passport.registry import Registry

router = APIRouter(prefix="/api/passport", tags=["passport"])


def _read(root: Path, relative: str):
    path = root / relative
    if any(_is_link(parent) for parent in (root, *root.parents)):
        raise ValueError("linked evidence root is not served")
    probe = root
    for part in Path(relative).parts:
        probe /= part
        if _is_link(probe):
            raise ValueError("linked evidence is not served")
    if not path.is_file():
        return None
    if path.stat().st_size > 2 * 1024 * 1024:
        raise ValueError("report exceeds serving limit")
    return json.loads(path.read_bytes())


@router.get("")
def index():
    reg = Registry()
    return {"schema_version": "tp-customs/1", "read_only": True, "passports": [
        {"passport_id": r.passport_id, "status": r.effective(), "admission_class": r.admission_class,
         "expires_at": r.expires_at, "reason": r.reason} for r in reg.list()]}


@router.get("/lanes/{run_id}")
def lanes(run_id: str):
    try:
        root = config.PassportPaths().home / "sidebyside" / config.safe_run_id(run_id)
        result = {lane: {"status": _read(root, f"{lane}/status.json"),
                          "verifier": _read(root, f"{lane}/verifier-report.json")} for lane in ("left", "right")}
        return {"schema_version": "tp-lanes/1", "run_id": run_id, "read_only": True,
                "lanes": result, "complete": all(r["verifier"] is not None for r in result.values())}
    except (ValueError, OSError) as exc:
        raise HTTPException(422, str(exc)) from None


@router.get("/replay/{run_id}")
def replay(run_id: str):
    from demo.sidebyside.replay import load_replay
    try:
        root = config.PassportPaths().home / "sidebyside" / config.safe_run_id(run_id)
        return load_replay(root)
    except (ValueError, OSError) as exc:
        raise HTTPException(422, str(exc)) from None


@router.get("/{passport_id}")
def detail(passport_id: str):
    reg = Registry()
    try:
        config.safe_run_id(passport_id)
        record = reg.read(passport_id)
        body = reg.load_document(passport_id).body
        # This endpoint displays stored evidence, never certifies runtime validity.
        return {"passport_id": passport_id, "status": record.effective(), "read_only": True,
            "admission_class": record.admission_class, "subject": body.subject.model_dump(),
            "approved_tools": [t.model_dump() for t in body.approved_tools],
            "file_grants": [g.model_dump() for g in body.file_grants],
            "egress_grants": [g.model_dump() for g in body.egress_grants],
            "expires_at": body.expires_at, "runtime_verified": False}
    except (RuntimeError, ValueError, OSError):
        raise HTTPException(404, "passport unavailable") from None
