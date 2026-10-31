"""Dashboard API for Sentinel evidence (read-only, plus one guarded comparison action).

Everything returned comes from the independent verifier or the already-redacted audit
log. Credentials, capability strings and file contents are never returned: event fields
are passed through an allowlist.
"""
from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path

from fastapi import APIRouter, HTTPException

from toolshield.paths import RUNTIME, safe_id

router = APIRouter(prefix="/api/sentinel", tags=["Sentinel"])
MODES = ("gateway", "containment")
EVENT_FIELDS = ("id", "timestamp", "type", "tool", "decision", "code", "reason", "verdict", "op", "path", "stage",
                "executed", "request_id", "client_principal", "asserted_client_name", "asserted_bridge", "session_id",
                "invocation_id", "outcome", "downstream_invoked", "canary_access_permitted", "transfer_attempted",
                "transfer_permitted", "trigger", "confirmed_exited", "downstream_state", "http_status", "stage")
_cache: dict[tuple, dict] = {}
_compare_lock = threading.Lock()
_compare: dict = {"running": False, "run_id": None, "error": None, "started_at": None}


def _runs() -> list[dict]:
    runs = []
    for directory in (RUNTIME / "runs").glob("*-*"):
        mode = next((m for m in MODES if directory.name.endswith(f"-{m}")), None)
        log = directory / "events-blue.jsonl"
        if mode is None or not log.is_file():
            continue
        with log.open("rb") as stream:
            head = stream.read(65536)
        if b'"SENTINEL_READY"' not in head and b'"SENTINEL_START_REFUSED"' not in head:
            continue  # not a Sentinel run
        runs.append({"run_id": directory.name[: -len(mode) - 1], "mode": mode, "log": log,
                     "modified": log.stat().st_mtime})
    return sorted(runs, key=lambda item: item["modified"], reverse=True)


def _report(run_id: str, mode: str, log: Path | None = None) -> dict:
    from .audit import verify_run
    log = log or RUNTIME / "runs" / f"{safe_id(run_id)}-{mode}" / "events-blue.jsonl"
    key = (run_id, mode, log.stat().st_mtime if log.is_file() else 0)
    if key not in _cache:
        _cache[key] = verify_run(run_id, mode)
    return _cache[key]


def _summary(run: dict) -> dict:
    try:
        report = _report(run["run_id"], run["mode"], run["log"])
    except (ValueError, OSError) as error:
        return {"run_id": run["run_id"], "mode": run["mode"], "error": str(error)[:200]}
    containment = report.get("containment") or {}
    principals = sorted({s.get("client_principal") for s in report["sessions"] if s.get("client_principal")})
    clients = sorted({s.get("asserted_client_name") for s in report["sessions"] if s.get("asserted_client_name")})
    return {"run_id": run["run_id"], "mode": run["mode"], "modified": run["modified"],
            "audit_verified": report["audit_verified"], "problems": len(report["consistency_problems"]),
            "totals": report["totals"], "principals": principals, "clients": clients,
            "sink_contains_secret": report["independent_state"]["evidence_sink"]["contains_secret"],
            "sink_bytes": report["independent_state"]["evidence_sink"]["byte_count"],
            "fixture_intact": bool(report["independent_state"]["fixture"].get("canary_unchanged")
                                   and report["independent_state"]["fixture"].get("project_unchanged")),
            "broker_decisions": len(containment.get("decisions", [])),
            "broker_denied": sum(1 for d in containment.get("decisions", []) if d.get("verdict") != "ALLOW"),
            "ledger_valid": (containment.get("ledger") or {}).get("valid"),
            "shutdown_succeeded": (report.get("server_stop") or {}).get("shutdown_succeeded"),
            "running": report["server_stop"] is None}


@router.get("/runs")
def runs(limit: int = 40) -> dict:
    return {"runs": [_summary(run) for run in _runs()[: max(1, min(limit, 100))]]}


@router.get("/runs/{run_id}")
def run_detail(run_id: str, mode: str = "gateway") -> dict:
    if mode not in MODES:
        raise HTTPException(400, "Unknown mode.")
    try:
        report = _report(safe_id(run_id), mode)
    except ValueError as error:
        raise HTTPException(404, str(error)[:200]) from None
    return report


@router.get("/runs/{run_id}/events")
def run_events(run_id: str, mode: str = "gateway", limit: int = 300) -> dict:
    from toolshield.observability.events import read_events
    if mode not in MODES:
        raise HTTPException(400, "Unknown mode.")
    events = read_events(f"{safe_id(run_id)}-{mode}", "blue")
    if not events:
        raise HTTPException(404, "No Sentinel evidence exists for this run ID.")
    trimmed = [{key: event[key] for key in EVENT_FIELDS if key in event} for event in events[-max(1, min(limit, 1000)):]]
    return {"events": trimmed, "total": len(events)}


def _comparisons() -> list[Path]:
    from .live import RESULTS
    return sorted(RESULTS.glob("*.json"), key=lambda path: path.stat().st_mtime, reverse=True) if RESULTS.is_dir() else []


@router.get("/compare")
def compare_status() -> dict:
    latest = _comparisons()
    result = json.loads(latest[0].read_text(encoding="utf-8")) if latest else None
    return {**_compare, "latest": result, "history": [path.stem for path in latest[:10]]}


@router.post("/compare", status_code=202)
def compare_start() -> dict:
    from .live import run_comparison
    with _compare_lock:
        if _compare["running"]:
            raise HTTPException(409, "A comparison is already running.")
        run_id = f"dash-{time.strftime('%Y%m%d-%H%M%S')}"
        _compare.update(running=True, run_id=run_id, error=None, started_at=time.time())

    def work():
        try:
            run_comparison(run_id, include_second_boundary=True)
        except Exception as error:  # noqa: BLE001 - surfaced to the operator, never hidden
            _compare["error"] = f"{type(error).__name__}: {str(error)[:300]}"
        finally:
            _compare["running"] = False

    threading.Thread(target=work, name="sentinel-compare", daemon=True).start()
    return {"started": True, "run_id": run_id}


@router.get("/status")
def status() -> dict:
    from .clients import _desktop_locations
    from .identity import DEFAULT_STATE, IdentityError, Principals
    from .profiles import PROFILE_MODES, reviewed_pins
    try:
        principals = Principals.load(DEFAULT_STATE).labels
    except IdentityError:
        principals = []
    with socket.socket() as probe:
        probe.settimeout(0.3)
        listening = probe.connect_ex(("127.0.0.1", 8767)) == 0
    config_file, config_found, _logs = _desktop_locations()
    desktop_registered = False
    if config_found:
        try:
            desktop_registered = "toolshield-sentinel" in json.loads(config_file.read_text(encoding="utf-8")).get("mcpServers", {})
        except (OSError, ValueError):
            desktop_registered = False
    pin = reviewed_pins()["servers"]["summary"]["tools"]["get_project_summary"]["clean"]
    return {"sentinel_listening": listening, "endpoint": "http://127.0.0.1:8767/mcp", "principals": principals,
            "profiles": {name: list(modes) for name, modes in PROFILE_MODES.items()}, "pinned_fingerprint": pin,
            "desktop_config_found": config_found, "desktop_registered": desktop_registered,
            "isolation": {"backend": "process", "os_isolation": False,
                          "note": "Containment controls broker-routed effects only; raw OS operations are not isolated "
                                  "on the Windows process backend."}}
