"""Loopback dashboard integration. Human approval has no HTTP or agent route."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from toolshield.observability.events import redact
from toolshield.paths import ROOT
from .engine import TeamEngine

router = APIRouter(prefix="/api/team", tags=["Agent team"])
_engine = None
_jobs = set()


def get_engine():
    global _engine
    if _engine is None:
        _engine = TeamEngine()
    return _engine


def _session(session_id: str):
    try:
        engine = get_engine()
        return engine, engine.store.read(session_id)
    except ValueError:
        raise HTTPException(422, "Invalid team session") from None
    except OSError:
        raise HTTPException(404, "Team session not found") from None


@router.get("/status")
async def status():
    try:
        return get_engine().status()
    except ValueError as error:
        raise HTTPException(400, str(error)[:300]) from None


@router.get("/sessions")
async def sessions():
    return {"sessions": get_engine().sessions()}


class DraftRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    task: str = Field(min_length=1, max_length=4096)


@router.post("/sessions", status_code=201)
async def create(request: DraftRequest):
    try:
        # Only the trusted CLI can select a different filesystem root.
        return await get_engine().create(request.task, ROOT)
    except (ValueError, RuntimeError, OSError) as error:
        raise HTTPException(400, str(error)[:300]) from None


def _read(path: Path):
    if not path.is_file():
        return None
    if path.is_symlink() or path.stat().st_size > 16 * 1024 * 1024:
        raise HTTPException(413, "Team artifact is unavailable or exceeds the display limit")
    return json.loads(path.read_text(encoding="utf-8"))


def _public(value):
    """Keep reproduction ledgers in operator storage, including swarm ledgers."""
    if isinstance(value, dict):
        return {key: _public(item) for key, item in value.items() if key != "provenance"}
    if isinstance(value, list):
        return [_public(item) for item in value]
    return value


@router.get("/sessions/{session_id}")
async def session(session_id: str):
    engine, value = _session(session_id)
    report = _read(engine.store.directory(session_id) / "report.json")
    # Held write/edit bodies can contain source code; display only redacted args.
    return {"session": value, "report": _public(report), "requests": redact(engine.requests(session_id))}


@router.get("/sessions/{session_id}/events")
async def events(session_id: str):
    engine, _ = _session(session_id)
    path = engine.store.directory(session_id) / "audit.jsonl"
    if not path.exists():
        return {"events": []}
    if path.stat().st_size > 16 * 1024 * 1024:
        raise HTTPException(413, "Audit display limit reached; use the CLI export")
    from toolshield.observability.chain import verify_chain
    chain = verify_chain(path)
    if not chain["valid"]:
        raise HTTPException(409, "Audit chain failed verification")
    records = []
    for line in path.read_text(encoding="utf-8").splitlines()[-500:]:
        try:
            records.append(json.loads(line))
        except ValueError:
            continue
    return {"events": records, "chain": chain}


@router.get("/sessions/{session_id}/incident")
async def incident(session_id: str):
    engine, _ = _session(session_id)
    result = _read(engine.store.directory(session_id) / "incident.json")
    if result is None:
        raise HTTPException(404, "No verified incident report is available yet")
    return result


@router.post("/sessions/{session_id}/run", status_code=202)
async def run(session_id: str):
    engine, value = _session(session_id)
    if value.get("state") != "approved" or session_id in engine._running:
        raise HTTPException(409, "The exact scope must be approved through the operator CLI before a session can run")
    try:
        engine._approved(value)
    except ValueError:
        raise HTTPException(409, "Approved scope no longer matches its frozen snapshot") from None
    async def perform():
        try:
            await engine.run(session_id)
        except (ValueError, RuntimeError, OSError):
            # engine.run persists operational failures. A competing launch can
            # reject before starting and must never turn into an unhandled task.
            return
    task = asyncio.create_task(perform())
    _jobs.add(task)
    task.add_done_callback(_jobs.discard)
    return {"session_id": session_id, "state": "running"}
