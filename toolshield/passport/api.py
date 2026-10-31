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


def _assessment_rows(paths, category, cls, kind):
    from toolshield.passport.assess import _stored
    root = paths.registry / category
    if not root.is_dir() or _is_link(root):
        return []
    rows = []
    for entry in sorted(root.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)[:50]:
        if entry.name.startswith(".") or _is_link(entry):
            continue
        try:
            bundle = _stored(root, entry.name, cls)  # record digest checked; evidence not re-verified here
        except (ValueError, OSError):
            continue
        a = bundle.assessment
        tool_id = bundle.spec.tool_id if kind == "skill" else bundle.tool.spec.tool_id
        rows.append({"assessment_id": bundle.assessment_id, "tool_id": tool_id, "kind": kind,
                     "verdict": a.verdict, "coverage": a.coverage, "eligible_for_draft": a.eligible_for_draft,
                     "rule_hits": [{"rule": h.rule, "severity": h.severity, "summary": h.summary} for h in a.rule_hits],
                     "coverage_gaps": a.coverage_gaps[:20], "gap_count": len(a.coverage_gaps),
                     "execution_modes": a.execution_modes, "runs": len(bundle.runs),
                     "mode": getattr(bundle, "mode", "offline_execution"),
                     "agent_failures": list(getattr(bundle, "agent_failures", []))[:12],
                     "analyst_advice": (getattr(bundle, "advisory", {}) or {}).get("analyst"),
                     "recorded_at": entry.stat().st_mtime})
    return rows


@router.get("/assessments")
def assessments():
    """Customs decisions, including refused tools that never become passports."""
    from toolshield.passport.assess import AssessmentResult
    from toolshield.passport.skill_exam import SkillAssessmentResult
    paths = config.PassportPaths()
    rows = (_assessment_rows(paths, "assessments", AssessmentResult, "mcp_stdio") +
            _assessment_rows(paths, "skill-assessments", SkillAssessmentResult, "skill"))
    rows.sort(key=lambda r: r["recorded_at"], reverse=True)
    return {"schema_version": "tp-customs-assessments/1", "read_only": True,
            "note": "Stored, digest-checked records. Model advice is advisory; verdicts come from deterministic rules.",
            "assessments": rows[:50]}


@router.get("/scoreboard")
def scoreboard():
    try:
        board = _read(config.PassportPaths().home / "scoreboard", "scoreboard.json")
    except (ValueError, OSError) as exc:
        raise HTTPException(422, str(exc)) from None
    return {"schema_version": "tp-scoreboard-view/1", "read_only": True, "scoreboard": board}


@router.get("/{passport_id}/incidents")
def incidents(passport_id: str):
    try:
        pid = config.safe_run_id(passport_id)
        root = config.PassportPaths().registry / "incidents"
        path = root / f"{pid}.jsonl"
        if _is_link(root) or _is_link(path):
            raise ValueError("linked evidence is not served")
        if not path.is_file():
            return {"passport_id": pid, "read_only": True, "incidents": []}
        if path.stat().st_size > 2 * 1024 * 1024:
            raise ValueError("incident log exceeds serving limit")
        rows = [json.loads(line) for line in path.read_text("utf-8").splitlines() if line.strip()]
        return {"passport_id": pid, "read_only": True, "incidents": rows[-500:]}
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
