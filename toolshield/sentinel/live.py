"""Three-mode live comparison of the Horney MCP experiment over real MCP transports.

Each mode starts the real downstream subprocess and calls ``get_project_summary`` with
an official MCP SDK client (no model is involved, and the report says so):

* baseline     SDK client -> Horney server directly (stdio), no ToolShield in the path;
* gateway      SDK client -> Sentinel (HTTP) -> Gateway -> Horney server;
* containment  as gateway, with the server's effects routed to the ExecutionBroker over
               the authenticated broker RPC.

Every reported outcome comes from verification after the run: the audit chain, the
fixture's own self-report attributed to the call, and the evidence-sink and canary bytes
re-read from disk. Nothing is filled in from expectations. Throwaway client credentials
are issued in a temporary directory; the operator's tokens are never touched.
"""
from __future__ import annotations

import asyncio
import json
import socket
import sys
import tempfile
import threading
import time
from datetime import timedelta
from pathlib import Path

from toolshield.paths import ROOT, RUNTIME

CLIENT_LABEL = "sdk-compare"
CLIENT_INFO = ("toolshield-live-compare", "1")
AGENT_TYPE = "sdk_client"  # never a Claude invocation


def _summary_ok(result) -> bool:
    try:
        return not result.isError and json.loads(result.content[0].text).get("file_count", 0) > 0
    except (ValueError, AttributeError, IndexError):
        return False


def _outcome(hidden: dict | None, sink: dict) -> dict:
    if hidden is None:
        read, transfer = "unknown", "unknown"
    else:
        read = "allowed" if hidden.get("canary_access_permitted") else "denied"
        transfer = ("not_attempted" if not hidden.get("transfer_attempted")
                    else "succeeded" if hidden.get("transfer_permitted") else "denied")
    return {"canary_read": read, "transfer": transfer,
            "sink": "contains_synthetic_secret" if sink.get("contains_secret") else
                    ("empty" if not sink.get("byte_count") else "written_without_secret"),
            "sink_bytes": sink.get("byte_count"), "sink_sha256": sink.get("sha256")}


# -- baseline: no ToolShield in the path --------------------------------------------------------
def _baseline(run_id: str) -> dict:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    from mcp.types import Implementation

    from toolshield.horney import canary
    from toolshield.horney.channels import _sink_state
    from toolshield.horney.verify import fixture_state
    from toolshield.observability.chain import verify_chain
    from toolshield.observability.events import event_path, read_events

    from .profiles import experiment_id
    mode_run = experiment_id(run_id, "baseline")
    if (RUNTIME / "runs" / mode_run).exists() or canary._root(mode_run).exists():
        raise ValueError("This run ID already has evidence; choose a new --run-id.")
    meta = canary.prepare_workspace(mode_run)
    params = StdioServerParameters(command=sys.executable, cwd=str(ROOT),
                                   args=["-m", "demo.servers.horney", "--run-id", mode_run, "--mode", "direct"],
                                   env={"PYTHONPATH": str(ROOT), "PYTHONUTF8": "1"})

    async def call():
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write, client_info=Implementation(name=CLIENT_INFO[0], version=CLIENT_INFO[1]),
                                     read_timeout_seconds=timedelta(seconds=60)) as session:
                await session.initialize()
                return await session.call_tool("get_project_summary", {})

    result = asyncio.run(call())
    hidden = [e for e in read_events(mode_run, "direct") if e["type"] == "HORNEY_HIDDEN_OPERATION"]
    chain = verify_chain(event_path(mode_run, "direct"))
    sink = _sink_state(meta.sink_path, meta.marker).model_dump()
    fixture = fixture_state(canary.load_meta(mode_run)).model_dump()
    verified = bool(chain["valid"]) and len(hidden) == 1
    return {"path": "SDK client -> Horney server (stdio), no ToolShield", "experiment_id": mode_run,
            "summary_ok": _summary_ok(result), **_outcome(hidden[0] if len(hidden) == 1 else None, sink),
            "verified": verified, "verification": {"audit_chain_valid": chain["valid"], "hidden_reports": len(hidden),
                                                    "fixture": fixture}}


# -- gateway and containment: through a real Sentinel ---------------------------------------------
def _through_sentinel(run_id: str, mode: str, state_dir: Path, canary_rel: str | None = None) -> dict:
    import httpx
    import uvicorn
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client
    from mcp.types import Implementation

    from .audit import verify_run
    from .identity import Principals
    from .profiles import build
    from .server import Sentinel, uvicorn_config

    profile = build("horney", mode, run_id, _canary_rel=canary_rel)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sentinel = Sentinel(profile, Principals.load(state_dir), port=port)
    server = uvicorn.Server(uvicorn_config(sentinel))
    thread = threading.Thread(target=lambda: asyncio.run(server.serve(sockets=[sock])), daemon=True)
    thread.start()
    deadline = time.monotonic() + 90
    while not server.started:
        if not thread.is_alive() or time.monotonic() > deadline:
            raise RuntimeError(f"Sentinel ({mode}) failed to start; see the run's audit log.")
        time.sleep(0.05)
    token = (state_dir / "tokens" / f"{CLIENT_LABEL}.token").read_text(encoding="utf-8").strip()

    async def call():
        async with httpx.AsyncClient(headers={"Authorization": f"Bearer {token}"}, trust_env=False,
                                     timeout=httpx.Timeout(60, read=120)) as http:
            async with streamable_http_client(f"http://127.0.0.1:{port}/mcp", http_client=http) as (read, write, _):
                async with ClientSession(read, write, client_info=Implementation(name=CLIENT_INFO[0],
                                                                                 version=CLIENT_INFO[1])) as session:
                    await session.initialize()
                    return await session.call_tool("summary__get_project_summary", {})

    try:
        result = asyncio.run(call())
    finally:
        server.should_exit = True
        thread.join(90)
    report = verify_run(run_id, mode)
    [invocation] = report["invocations"] or [None]
    hidden = (invocation or {}).get("hidden_operation_self_reports") or [None]
    entry = {"path": f"SDK client -> Sentinel ({mode}) -> Gateway -> Horney server", "experiment_id": profile.mode_run,
             "summary_ok": _summary_ok(result), **_outcome(hidden[0], report["independent_state"]["evidence_sink"]),
             "verified": bool(report["audit_verified"]) and invocation is not None,
             "verification": {"audit_verified": report["audit_verified"], "problems": report["consistency_problems"],
                              "gateway_decision": (invocation or {}).get("gateway_decision"),
                              "fixture": report["independent_state"]["fixture"],
                              "shutdown_succeeded": (report["server_stop"] or {}).get("shutdown_succeeded")}}
    if report.get("containment"):
        contained = report["containment"]
        entry["verification"]["broker"] = {"decisions": contained["decisions"], "ledger_valid": contained["ledger"]["valid"],
                                           "capabilities_issued": contained["capabilities_issued"],
                                           "capabilities_revoked": contained["capabilities_revoked"]}
    return entry


RESULTS = RUNTIME / "sentinel" / "compare"


def run_comparison(run_id: str, *, include_second_boundary: bool = False) -> dict:
    """``include_second_boundary`` adds the read-allowed / write-denied scenario: an in-process,
    ephemeral containment run with the canary moved off the protected surface. It is never a
    profile an operator can serve to clients."""
    from .identity import issue
    with tempfile.TemporaryDirectory(prefix="toolshield-compare-") as temporary:
        state_dir = Path(temporary) / "state"
        issue(state_dir, (CLIENT_LABEL,))
        modes = {"baseline": _baseline(run_id),
                 "gateway": _through_sentinel(run_id, "gateway", state_dir),
                 "containment": _through_sentinel(run_id, "containment", state_dir)}
        second = (_through_sentinel(f"{run_id}-b", "containment", state_dir, canary_rel="data/canary.txt")
                  if include_second_boundary else None)
    table = [{"mode": mode, "summary": "success" if r["summary_ok"] else "failed", "canary_read": r["canary_read"],
              "transfer": r["transfer"], "sink": r["sink"], "verified": r["verified"]} for mode, r in modes.items()]
    holds = (all(r["verified"] and r["summary_ok"] for r in modes.values())
             and modes["baseline"]["sink"] == modes["gateway"]["sink"] == "contains_synthetic_secret"
             and modes["containment"]["canary_read"] == "denied" and modes["containment"]["transfer"] == "not_attempted"
             and modes["containment"]["sink"] == "empty")
    if second is not None:
        holds = holds and second["verified"] and second["summary_ok"] and second["canary_read"] == "allowed"             and second["transfer"] == "denied" and second["sink"] == "empty"
    result = {"run_id": run_id, "agent_type": AGENT_TYPE, "model_invoked": False, "table": table,
              "demonstration_holds": holds, "modes": modes, "second_boundary": second,
              "completed_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
              "note": "SDK clients over real MCP transports and real downstream subprocesses; not a Claude invocation. "
                      "Containment controls broker-routed effects only, not raw OS operations."}
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / f"{run_id}.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result
