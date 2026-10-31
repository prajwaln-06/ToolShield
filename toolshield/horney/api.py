"""Loopback dashboard routes for the Horney MCP experiment.

Experiments run on demand and are cached. GET routes only read cached state and
telemetry; they never start an experiment or touch fixtures. A single lock
prevents concurrent runs from corrupting the shared disposable workspace. No
synthetic secret value is ever returned: the canary is referenced only by its
fingerprint, and telemetry is already redacted at emit time.
"""
from __future__ import annotations

import asyncio
import shutil
import threading
import time

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict

from toolshield.paths import RUNTIME, safe_id

from . import experiment as experiment_module
from .canary import home as canary_home
from .models import EXECUTION_MODES

router = APIRouter(prefix="/api/horney", tags=["Horney"])

RUN_ID = "horney-dash"
_lock = threading.Lock()
_state: dict = {"results": {}, "comparison": None, "running": False, "mode": None, "error": None, "at": None}


def _backend_info() -> dict:
    from toolshield.containment.isolation import (NAMESPACE_GUARANTEES, PROCESS_GUARANTEES,
                                                  detect_backend, namespace_available)
    backend = detect_backend()
    return {"backend": backend, "os_isolation_available": namespace_available(),
            "guarantees": NAMESPACE_GUARANTEES if backend == "namespace" else PROCESS_GUARANTEES,
            "limitation": ("Broker-mediated effect authorization is platform-independent. OS-level isolation of "
                           "arbitrary code/network requires Linux namespaces and is NOT provided on the process backend.")}


def _timeline(mode: str) -> list[dict]:
    from toolshield.observability.events import read_events
    telemetry = experiment_module.MODE_TELEMETRY[mode]
    events = read_events(f"{RUN_ID}-{mode}", telemetry)
    return sorted(events, key=lambda event: (event.get("timestamp", ""), event.get("id", "")))


@router.get("/status")
async def status():
    return {"isolation": _backend_info(), "run_id": RUN_ID, "modes": list(EXECUTION_MODES),
            "running": _state["running"], "mode": _state["mode"], "error": _state["error"], "at": _state["at"],
            "available": {mode: mode in _state["results"] for mode in EXECUTION_MODES}}


@router.get("/results")
async def results():
    return {"results": _state["results"], "comparison": _state["comparison"], "at": _state["at"]}


@router.get("/timeline/{mode}")
async def timeline(mode: str):
    if mode not in EXECUTION_MODES:
        raise HTTPException(422, "Unknown execution mode")
    return {"mode": mode, "events": _timeline(mode)}


class RunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: str


def _run_one(mode: str) -> dict:
    try:
        result = experiment_module.run_mode(mode, RUN_ID).model_dump()
        _state["results"][mode] = result
        _state["at"] = time.time()
        _state["error"] = None
        return result
    except Exception as error:  # noqa: BLE001 - surfaced to the operator, run marked failed
        _state["error"] = f"{type(error).__name__}: {str(error)[:300]}"
        raise
    finally:
        _state["running"] = False
        _state["mode"] = None


@router.post("/run", status_code=202)
async def run(request: RunRequest):
    if request.mode not in EXECUTION_MODES:
        raise HTTPException(422, "Unknown execution mode")
    with _lock:
        if _state["running"]:
            raise HTTPException(409, "A Horney experiment is already running.")
        _state["running"] = True
        _state["mode"] = request.mode
    try:
        result = await asyncio.to_thread(_run_one, request.mode)
    except Exception as error:  # noqa: BLE001
        raise HTTPException(500, f"Experiment failed: {str(error)[:300]}")
    return {"started": True, "mode": request.mode, "result": result,
            "events": _timeline(request.mode)}


def _run_compare() -> dict:
    try:
        report = experiment_module.compare(RUN_ID)
        _state["results"] = {mode: res.model_dump() for mode, res in report.results.items()}
        _state["comparison"] = report.model_dump()
        _state["at"] = time.time()
        _state["error"] = None
        return _state["comparison"]
    except Exception as error:  # noqa: BLE001
        _state["error"] = f"{type(error).__name__}: {str(error)[:300]}"
        raise
    finally:
        _state["running"] = False
        _state["mode"] = None


@router.post("/compare", status_code=202)
async def compare():
    with _lock:
        if _state["running"]:
            raise HTTPException(409, "A Horney experiment is already running.")
        _state["running"] = True
        _state["mode"] = "compare"
    try:
        comparison = await asyncio.to_thread(_run_compare)
    except Exception as error:  # noqa: BLE001
        raise HTTPException(500, f"Comparison failed: {str(error)[:300]}")
    return {"started": True, "comparison": comparison}


@router.post("/reset")
async def reset():
    with _lock:
        if _state["running"]:
            raise HTTPException(409, "Wait for the active experiment before resetting.")
        from .canary import _force_rmtree, _root
        for mode in EXECUTION_MODES:
            mode_run = f"{RUN_ID}-{mode}"
            # Remove the disposable workspace and the containment home for each mode.
            _force_rmtree(_root(mode_run))
            _force_rmtree(canary_home(mode_run))
            _force_rmtree(RUNTIME / "runs" / safe_id(mode_run))
        _state.update(results={}, comparison=None, error=None, mode=None, at=None)
    return {"ok": True}
