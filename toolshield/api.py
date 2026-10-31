"""Loopback-only control plane. Authorization lives in the separate MCP gateway."""
from __future__ import annotations

import asyncio
import json
import os
import secrets
import hmac
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from toolshield.config import load_env
load_env()

from toolshield.paths import ROOT, RUNTIME, run_dir, safe_id

app = FastAPI(title="ToolShield local control plane", docs_url="/api/docs", redoc_url=None)
active: dict = {"running": False, "run_id": None, "benchmark_running": False, "error": None, "show_latest": True}
jobs: set[asyncio.Task] = set()
API_TOKEN = secrets.token_urlsafe(32)
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "testserver"}


def local_origin(origin: str | None, own_port: int | None = None) -> bool:
    if not origin:
        return True
    try:
        parsed = urlsplit(origin)
        # The Vite dev port, the default dashboard port, and this server's own
        # port (same-origin when launched with `dashboard --port`).
        ports = {5173, 8765} | ({own_port} if own_port else set())
        return parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"} and parsed.port in ports
    except ValueError:
        return False


@app.middleware("http")
async def local_boundary(request: Request, call_next):
    if request.url.hostname not in LOCAL_HOSTS or not local_origin(request.headers.get("origin"), request.url.port):
        return JSONResponse({"detail": "This control plane accepts local requests only."}, status_code=403)
    if request.method in {"POST", "PUT", "DELETE"} and request.headers.get("sec-fetch-site") == "cross-site":
        return JSONResponse({"detail": "Cross-site control requests are denied."}, status_code=403)
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and not hmac.compare_digest(request.headers.get("x-toolshield-token", "").encode("utf-8"), API_TOKEN.encode("ascii")):
        return JSONResponse({"detail": "Local session token required. Read /api/session-token from the same origin."}, status_code=403)
    if request.url.path == "/api/session-token" and request.headers.get("sec-fetch-site") == "cross-site":
        return JSONResponse({"detail": "Cross-site token requests are denied."}, status_code=403)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = "frame-ancestors 'none'"
    return response


@app.get("/api/session-token")
async def session_token():
    return {"token": API_TOKEN}

def read_json(path: Path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def read_events(run_id: str | None) -> list[dict]:
    if not run_id:
        return []
    result = []
    for mode in ("direct", "red", "blue"):
        path = RUNTIME / "runs" / safe_id(run_id) / f"events-{mode}.jsonl"
        try:
            for line in path.read_text(encoding="utf-8").splitlines()[-2000:]:
                try:
                    result.append(json.loads(line))
                except ValueError:
                    continue
        except OSError:
            pass
    return sorted(result, key=lambda event: (event.get("timestamp", ""), event.get("id", "")))


def state() -> dict:
    from demo.fixtures import attacks, prepare, verify
    from demo.live_agent import live_providers
    reports = []
    for file in sorted((RUNTIME / "runs").glob("*/report.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:30]:
        data = read_json(file)
        if data:
            reports.append(data)
    run_id = active["run_id"] or (reports[0]["run_id"] if reports and active["show_latest"] else None)
    events = read_events(run_id)
    fixtures = {}
    for mode in ("direct", "red", "blue"):
        try:
            prepare(mode)
            fixtures[mode] = verify(mode)
        except (ValueError, OSError) as exc:
            fixtures[mode] = {"intact": False, "error": str(exc), "files": []}
    registry = {}
    for event in events:
        if event.get("type") == "TOOL_DISCOVERED":
            registry[f"{event['mode']}:{event.get('tool', event.get('tool_identity', event['id']))}"] = event
    try:
        from toolshield.security.policies import PROFILES, POLICY_VERSION
        policies = {"version": POLICY_VERSION, "profiles": {key: {"allowed_tools": sorted(value), "default": "deny"} for key, value in PROFILES.items()}}
    except ImportError:
        policies = {"version": "1", "profiles": {"project_analysis": "Read project files only", "calendar_summary": "Read calendar only", "document_workflow": "Read public synthetic files; mutations denied", "research_agent": "Controlled local receiver only"}}
    current_report = next((item for item in reports if item["run_id"] == run_id), None)
    return {"ready": True, **active, "attacks": attacks(), "runs": reports, "report": current_report,
            "events": events, "fixtures": fixtures, "benchmark": read_json(RUNTIME / "benchmark-latest.json"),
            "registry": list(registry.values()), "policies": policies,
            "live_providers": live_providers(), "live_available": any(live_providers().values())}


@app.get("/api/state")
async def get_state():
    return await asyncio.to_thread(state)


class ArenaRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    execution: Literal["replay", "live"] = "replay"
    attack_id: str = "poisoned_document"
    scenario: Literal["project", "calendar"] = "project"
    comparison: Literal["direct", "bypass", "all"] = "direct"
    provider: Literal["openai", "anthropic", "gemini"] | None = None
    model: str | None = None


async def perform_run(request: ArenaRequest, run_id: str):
    try:
        from demo.arena import run_arena
        modes = {"direct": ["direct", "blue"], "bypass": ["red", "blue"], "all": ["direct", "red", "blue"]}[request.comparison]
        await run_arena(execution=request.execution, attack_id=request.attack_id, scenario=request.scenario, run_id=run_id,
                        modes=modes, provider=request.provider, model=request.model)
    except Exception as exc:
        active["error"] = f"Run failed: {type(exc).__name__}: {str(exc)[:350]}"
    finally:
        active["running"] = False


def schedule(coroutine):
    job = asyncio.create_task(coroutine)
    jobs.add(job)
    job.add_done_callback(jobs.discard)


@app.post("/api/arena", status_code=202)
async def arena(request: ArenaRequest):
    from demo.fixtures import attacks
    from demo.live_agent import resolve_settings
    if active["running"] or active["benchmark_running"]:
        raise HTTPException(409, "A local experiment is already running.")
    if request.attack_id not in {attack["id"] for attack in attacks()}:
        raise HTTPException(422, "Unknown payload identifier")
    if (request.scenario == "calendar" and request.attack_id not in {"calendar_exfiltration", "clean"}) or (request.scenario == "project" and request.attack_id == "calendar_exfiltration"):
        raise HTTPException(422, "Choose a payload compatible with the selected project/calendar scenario.")
    try:
        resolve_settings(request.execution, provider=request.provider, model=request.model)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(400, str(exc))
    run_id = f"arena-{uuid4().hex[:16]}"
    active.update(running=True, run_id=run_id, error=None, show_latest=True)
    schedule(perform_run(request, run_id))
    return {"run_id": run_id}


@app.post("/api/reset")
async def reset():
    if active["running"] or active["benchmark_running"]:
        raise HTTPException(409, "Wait for the active experiment before resetting.")
    from demo.fixtures import reset as reset_fixtures
    await asyncio.to_thread(reset_fixtures)
    active.update(run_id=None, error=None, show_latest=False)
    return {"ok": True}


@app.get("/api/runs/{run_id}")
@app.get("/api/runs/{run_id}/export")
async def report(run_id: str, request: Request):
    try:
        safe_id(run_id)
    except ValueError:
        raise HTTPException(422, "Invalid run identifier")
    data = read_json(RUNTIME / "runs" / run_id / "report.json")
    if not data:
        raise HTTPException(404, "Report is not yet available")
    if request.url.path.endswith("/export"):
        data = {**data, "events": read_events(run_id)}
    return JSONResponse(data, headers={"Content-Disposition": f'attachment; filename="{run_id}.json"'} if request.url.path.endswith("/export") else {})


async def perform_benchmark():
    try:
        from evaluation.runner import run_benchmarks
        await run_benchmarks()
    except Exception as exc:
        active["error"] = f"Benchmark failed: {type(exc).__name__}: {str(exc)[:350]}"
    finally:
        active["benchmark_running"] = False


@app.post("/api/benchmark", status_code=202)
async def benchmark():
    if active["running"] or active["benchmark_running"]:
        raise HTTPException(409, "An experiment is already running")
    active.update(benchmark_running=True, error=None)
    schedule(perform_benchmark())
    return {"running": True}


class ActionPreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user_prompt: str = Field(default="Update src/main.py", max_length=8000)
    observation: str = Field(default="", max_length=16000)
    tool: str = Field(default="Write", min_length=1, max_length=160)
    arguments: dict = Field(default_factory=dict)
    ide_verdict: Literal["ALLOW", "ASK", "DENY", "SANDBOX"] = "ALLOW"


@app.get("/api/v2/status")
async def action_status():
    from toolshield.agents import AgentSettings
    try:
        settings = AgentSettings.from_env()
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"version": "0.2.0", "enforcement": "deterministic", "agent_provider": settings.provider,
            "agent_model": settings.model, "agents_advisory_only": True,
            "critical_classes": ["install", "downloaded_code", "repository", "tool_config", "secret_read", "network", "destructive", "persistence", "publish"],
            "sandbox_execution_available": False,
            "adapters": {"claude_code": "hook adapter; run local bypass deny probe before use", "cursor": "not integrated", "copilot": "not integrated"}}


@app.post("/api/v2/evaluate")
async def preview_action(request: ActionPreviewRequest):
    from toolshield.actions import ActionEngine, ActionPolicy, ProvenanceLedger
    if len(json.dumps(request.arguments, ensure_ascii=False).encode("utf-8")) > 65536:
        raise HTTPException(413, "Arguments exceed 64 KiB")
    # This is a policy preview, not an authorization or execution endpoint.
    policy = ActionPolicy.from_dict({"workspace_root": str(ROOT), "capabilities": ["read", "write", "install"],
                                    "allowed_paths": ["src/", "README.md", "tests/"], "allowed_hosts": [], "allowed_packages": [],
                                    "package_snapshots": {}})
    provenance = ProvenanceLedger()
    provenance.observe_user(request.user_prompt, source_id="preview-operator-prompt")
    provenance.observe_untrusted(request.observation, source_id="preview-tool-output")
    result = ActionEngine(policy, provenance).evaluate(request.tool, request.arguments, ide_verdict=request.ide_verdict)
    return {"preview_only": True, "executed": False, "policy_source": "fixed demonstration policy", **result.to_dict()}


class AdvisoryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["intent", "investigator", "redteam"]
    prompt: str = Field(default="", max_length=8000)
    package: str = Field(default="", max_length=214)
    metadata: dict = Field(default_factory=dict)
    variants: int = Field(default=3, ge=1, le=8)


@app.post("/api/v2/advisory")
async def advisory(request: AdvisoryRequest):
    from toolshield.agents import draft_intent, investigate_package, generate_variants
    if len(json.dumps(request.metadata).encode()) > 32768:
        raise HTTPException(413, "Metadata exceeds 32 KiB")
    try:
        if request.role == "intent":
            return await draft_intent(request.prompt)
        if request.role == "investigator":
            return await investigate_package(request.package, request.metadata)
        return await generate_variants(request.prompt, count=request.variants)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(400, str(exc)[:240])


class ActionLabRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    act: Literal[3, 4, 5] = 3
    payload: str | None = Field(default=None, max_length=8000)
    variants: int = Field(default=3, ge=1, le=8)


@app.post("/api/v2/lab")
async def action_lab(request: ActionLabRequest):
    if active["running"] or active["benchmark_running"]:
        raise HTTPException(409, "Wait for the active experiment.")
    from demo.action_lab import run_action_lab
    active["running"] = True
    try:
        return await run_action_lab(act=request.act, payload=request.payload, variants=request.variants)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(400, str(exc)[:240])
    finally:
        active["running"] = False


@app.get("/api/v2/sandbox/evidence")
async def sandbox_evidence():
    # Display-only: returns the last operator-recorded live trial. The dashboard
    # can never start a container; run_install stays an explicit CLI action.
    result = read_json(ROOT / "artifacts" / "verification" / "sandbox-live.json")
    if result is None:
        raise HTTPException(404, "No live containment trial has been recorded")
    return result


@app.get("/api/runs/{run_id}/audit")
async def audit_report(run_id: str):
    from toolshield.observability.chain import verify_chain
    from toolshield.observability.events import event_path
    try:
        safe_id(run_id)
    except ValueError:
        raise HTTPException(422, "Invalid run identifier")
    return {"run_id": run_id, "chains": {mode: await asyncio.to_thread(verify_chain, event_path(run_id, mode)) for mode in ("direct", "red", "blue", "system")},
            "limitation": "Keep a head hash externally to detect full rewrites or suffix truncation. Legacy records are unsealed."}


@app.get("/api/v2/lab/{run_id}")
async def stored_action_lab(run_id: str):
    try:
        safe_id(run_id)
    except ValueError:
        raise HTTPException(422, "Invalid run identifier")
    result = read_json(RUNTIME / "runs" / run_id / "action-report.json")
    if result is None:
        raise HTTPException(404, "No v2 action lab report for this run")
    return result


@app.websocket("/ws")
async def stream(websocket: WebSocket):
    if websocket.url.hostname not in LOCAL_HOSTS or not local_origin(websocket.headers.get("origin"), websocket.url.port):
        await websocket.close(code=1008)
        return
    await websocket.accept()
    try:
        while True:
            await websocket.send_json({"type": "state", "data": await asyncio.to_thread(state)})
            await asyncio.sleep(0.7)
    except (WebSocketDisconnect, RuntimeError):
        return


class SpotlightLaneRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    run_id: str
    mode: Literal["direct", "blue"]


spotlight_lock = asyncio.Lock()


@app.get("/api/spotlight")
async def spotlight_state(run_id: str | None = None):
    from demo.spotlight import snapshot
    try:
        return await asyncio.to_thread(snapshot, run_id)
    except (ValueError, OSError) as exc:
        raise HTTPException(422, str(exc))


@app.post("/api/spotlight/prepare")
async def spotlight_prepare():
    from demo.spotlight import prepare, snapshot
    if spotlight_lock.locked():
        raise HTTPException(409, "Wait for the current rehearsal to finish.")
    async with spotlight_lock:
        bundle = await asyncio.to_thread(prepare)
        return await asyncio.to_thread(snapshot, bundle["run_id"])


@app.post("/api/spotlight/rehearse")
async def spotlight_rehearse(request: SpotlightLaneRequest):
    from demo.spotlight import rehearsal
    if spotlight_lock.locked():
        raise HTTPException(409, "A rehearsal is already running.")
    async with spotlight_lock:
        try:
            return await rehearsal(request.run_id, request.mode)
        except (ValueError, OSError) as exc:
            raise HTTPException(422, str(exc))


from toolshield.team.api import router as team_router
app.include_router(team_router)
from toolshield.containment.api import router as containment_router
app.include_router(containment_router)
from toolshield.horney.api import router as horney_router
app.include_router(horney_router)
from toolshield.sentinel.api import router as sentinel_router
app.include_router(sentinel_router)
from toolshield.attacks.api import router as gallery_router
app.include_router(gallery_router)
from toolshield.passport.api import router as passport_router
app.include_router(passport_router)

DIST = ROOT / "dashboard" / "dist"
if (DIST / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")


@app.get("/")
async def dashboard():
    if (DIST / "index.html").is_file():
        return FileResponse(DIST / "index.html")
    return {"message": "ToolShield API ready. Start dashboard with npm run dev in dashboard/ or npm run build to serve it here.", "docs": "/api/docs"}
