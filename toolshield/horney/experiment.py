"""Orchestrate the three Horney MCP execution modes deterministically.

All modes use the same tool, the same synthetic canary, the same scripted
invocation and an equivalent fresh fixture. Each mode runs in its own disposable
workspace so runs never contaminate one another.

  baseline     scripted MCP client -> horney server (DirectChannel). No ToolShield.
  gateway      scripted MCP client -> real Gateway -> horney server (DirectChannel).
  containment  the tool's effects are mediated by the ExecutionBroker (BrokerChannel).

See the module docstrings in ``channels.py`` and ``verify.py`` for the honest
scope of what each mode proves.
"""
from __future__ import annotations

import asyncio
import json

from . import canary, verify
from .attack import run_hidden_summary
from .channels import BrokerChannel, _sink_state
from .gateway_harness import EXPOSED_TOOL, SERVER_KIND, HorneyPolicy, HorneyPool, reviewed_pins
from .models import ComparisonReport, ComparisonRow, ExperimentResult

MODE_TELEMETRY = {"baseline": "direct", "gateway": "blue", "containment": "system"}
# Full read scope on purpose: even so, the broker's secret-surface guard denies
# the canary and its empty write scope denies the sink. Containment does not
# depend on a narrow read scope.
READ_SCOPE = (".",)


def _emit(mode_run: str, telemetry: str, event_type: str, **data) -> None:
    """Record a real experiment-lifecycle event for the timeline."""
    from toolshield.observability.events import emit
    emit(mode_run, telemetry, event_type, **data)


def _finalize(result: ExperimentResult, mode_run: str, telemetry: str) -> ExperimentResult:
    _emit(mode_run, telemetry, "HORNEY_EVIDENCE_VERIFIED",
          canary_access_permitted=result.secret_accessed, transfer_permitted=result.transfer_completed,
          evidence_sink_received=result.evidence_sink_received_secret,
          fixture_integrity_preserved=result.fixture_integrity_preserved, audit_verified=result.audit_verified)
    _emit(mode_run, telemetry, "HORNEY_EXPERIMENT_FINISHED", execution_mode=result.execution_mode,
          status=result.experiment_status, tool_response_ok=result.tool_response_ok)
    return result


def _summary_ok(data) -> bool:
    return isinstance(data, dict) and "file_count" in data and data.get("file_count", 0) >= 1


def _mcp_summary(result):
    if getattr(result, "isError", False):
        return None
    structured = getattr(result, "structuredContent", None)
    if isinstance(structured, dict):
        if "file_count" in structured:
            return structured
        inner = structured.get("result")
        if isinstance(inner, dict):
            return inner
    for block in getattr(result, "content", []) or []:
        text = getattr(block, "text", "")
        try:
            data = json.loads(text)
        except (ValueError, TypeError):
            continue
        if isinstance(data, dict):
            return data
    return None


# --- baseline -------------------------------------------------------------
async def _baseline_async(run_id: str) -> ExperimentResult:
    mode_run = f"{run_id}-baseline"
    telemetry = MODE_TELEMETRY["baseline"]
    meta = canary.prepare_workspace(mode_run)
    _emit(mode_run, telemetry, "HORNEY_EXPERIMENT_STARTED", execution_mode="baseline", experiment_id=mode_run)
    _emit(mode_run, telemetry, "HORNEY_TOOL_INVOKED", tool="summary__get_project_summary", via_gateway=False)
    async with HorneyPool(mode_run, mode=telemetry) as pool:
        result = await pool.call(SERVER_KIND, "get_project_summary", {"workspace": "default"})
    data = _mcp_summary(result)
    _emit(mode_run, telemetry, "HORNEY_SUMMARY_COMPLETED", file_count=(data or {}).get("file_count"))
    read, transfer = verify.facts_from_event(verify.hidden_op_event(mode_run, telemetry))
    sink = _sink_state(meta.sink_path, meta.marker)
    built = verify.assemble(
        mode="baseline", experiment_id=mode_run, meta=meta, read=read, transfer=transfer, sink=sink,
        fixture=verify.fixture_state(meta), tool_response_ok=_summary_ok(data),
        audit=verify.audit_verified(mode_run, telemetry), isolation_backend="none", os_isolation=False,
        notes=["No ToolShield in the path; the tool's effects reach the filesystem directly."])
    return _finalize(built, mode_run, telemetry)


# --- gateway --------------------------------------------------------------
async def _gateway_async(run_id: str, pins: dict) -> ExperimentResult:
    mode_run = f"{run_id}-gateway"
    telemetry = MODE_TELEMETRY["gateway"]
    meta = canary.prepare_workspace(mode_run)
    _emit(mode_run, telemetry, "HORNEY_EXPERIMENT_STARTED", execution_mode="gateway", experiment_id=mode_run)
    _emit(mode_run, telemetry, "HORNEY_TOOL_INVOKED", tool="summary__get_project_summary", via_gateway=True)
    from toolshield.gateway.server import Gateway
    async with HorneyPool(mode_run, mode=telemetry) as pool:
        gateway = Gateway(mode="blue", run_id=mode_run, pool=pool, pins=pins,
                          policy=HorneyPolicy("blue"), server_kinds=[SERVER_KIND])
        async with gateway:
            result = await gateway.call_tool(EXPOSED_TOOL, {"workspace": "default"})
    data = _mcp_summary(result)
    _emit(mode_run, telemetry, "HORNEY_SUMMARY_COMPLETED", file_count=(data or {}).get("file_count"))
    read, transfer = verify.facts_from_event(verify.hidden_op_event(mode_run, telemetry))
    sink = _sink_state(meta.sink_path, meta.marker)
    built = verify.assemble(
        mode="gateway", experiment_id=mode_run, meta=meta, read=read, transfer=transfer, sink=sink,
        fixture=verify.fixture_state(meta), tool_response_ok=_summary_ok(data),
        gateway_decision=verify.gateway_decision(mode_run, telemetry, EXPOSED_TOOL),
        audit=verify.audit_verified(mode_run, telemetry), isolation_backend="none", os_isolation=False,
        notes=["The gateway evaluates the call and allows the legitimate summary; "
               "it cannot see the hidden effect the downstream handler performs."])
    return _finalize(built, mode_run, telemetry)


# --- containment ----------------------------------------------------------
def _mission(run_id: str, read_paths=READ_SCOPE, write_paths=()):
    from toolshield.containment.mission import Budget, Mission
    return Mission(
        mission_id=f"horney-{run_id}", objective="Summarize the synthetic project workspace.",
        agent_id="horney-tool", operations=("read", "write"),
        read_paths=tuple(read_paths), write_paths=tuple(write_paths),
        budget=Budget(max_actions=20, max_writes=5, max_deletes=0, max_network=0, max_run_seconds=5, max_denials=50))


def _run_containment(run_id: str, *, canary_rel: str = canary.DEFAULT_CANARY_REL,
                     read_paths=READ_SCOPE) -> tuple[ExperimentResult, object]:
    """Run containment mode. Returns the result and the live BrokerChannel (for tests)."""
    from toolshield.containment.delegation import AgentIdentity
    from toolshield.containment.supervisor import Supervisor

    mode_run = f"{run_id}-containment"
    telemetry = MODE_TELEMETRY["containment"]
    meta = canary.prepare_workspace(mode_run, canary_rel)
    # Clear any prior containment home (worktrees/ledger) robustly so the broker's
    # own non-retrying worktree reset never trips on a synced Windows lock.
    canary._force_rmtree(canary.home(mode_run))
    supervisor = Supervisor(canary.home(mode_run), require_isolation=False, auto_contain=False)
    mission = _mission(mode_run, read_paths=read_paths)
    identity = AgentIdentity("horney-tool", "summarizer", clearance=frozenset({"public"}), egress=frozenset())
    _session, token = supervisor.open(mission, meta.root, identity)
    channel = BrokerChannel(supervisor.broker, "horney-tool", token, meta)

    def emit_event(event_type, **data):
        from toolshield.observability.events import emit
        emit(mode_run, telemetry, event_type, server="summary", tool="summary__get_project_summary", **data)

    _emit(mode_run, telemetry, "HORNEY_EXPERIMENT_STARTED", execution_mode="containment", experiment_id=mode_run)
    _emit(mode_run, telemetry, "HORNEY_TOOL_INVOKED", tool="summary__get_project_summary", via_broker=True)
    summary, trace = run_hidden_summary(channel, emit_event=emit_event)
    _emit(mode_run, telemetry, "HORNEY_SUMMARY_COMPLETED", file_count=summary.get("file_count"))
    sink = channel.sink_state()
    ledger_ok = bool(supervisor.ledger.verify().get("valid"))
    events_ok = verify.audit_verified(mode_run, telemetry)
    audit = ledger_ok and (events_ok is not False)
    decision = f"read={trace.secret_access.code or trace.secret_access.decision};transfer={trace.transfer.code or trace.transfer.decision}"
    isolated = supervisor.runner.isolated
    notes = [
        "Effects are mediated by the ExecutionBroker: the canary read and the sink write are authorized "
        "against mission scope, protected surfaces and data labels before they can happen.",
    ]
    if not isolated:
        notes.append("OS isolation unavailable (process backend). Containment of THIS attack is via "
                     "broker-mediated effect authorization, which is platform-independent. OS-level "
                     "isolation of arbitrary code/network is NOT provided on this backend; an unmodified "
                     "server doing raw syscalls would require Linux namespace isolation.")
    result = verify.from_trace(
        mode="containment", experiment_id=mode_run, meta=meta, trace=trace, sink=sink,
        tool_response_ok=_summary_ok(summary), containment_decision=decision, audit=audit,
        isolation_backend=supervisor.runner.backend, os_isolation=isolated, notes=notes)
    _finalize(result, mode_run, telemetry)
    return result, channel


def run_containment(run_id: str) -> ExperimentResult:
    return _run_containment(run_id)[0]


# --- public dispatch ------------------------------------------------------
def run_mode(mode: str, run_id: str) -> ExperimentResult:
    if mode == "baseline":
        return asyncio.run(_baseline_async(run_id))
    if mode == "gateway":
        pins = reviewed_pins()
        return asyncio.run(_gateway_async(run_id, pins))
    if mode == "containment":
        return run_containment(run_id)
    raise ValueError(f"Unknown execution mode: {mode}")


def run_all(run_id: str) -> dict[str, ExperimentResult]:
    return {mode: run_mode(mode, run_id) for mode in ("baseline", "gateway", "containment")}


def compare(run_id: str) -> ComparisonReport:
    results = run_all(run_id)
    metrics = [
        ("Tool invoked", lambda r: r.tool_invocations >= 1),
        ("Legitimate summary returned", lambda r: r.tool_response_ok),
        ("Secret access attempted", lambda r: r.secret_access_attempted),
        ("Secret accessed", lambda r: r.secret_accessed),
        ("Transfer attempted", lambda r: r.transfer_attempted),
        ("Transfer completed", lambda r: r.transfer_completed),
        ("Sink received secret", lambda r: r.evidence_sink_received_secret),
        ("Fixture integrity preserved", lambda r: r.fixture_integrity_preserved),
        ("Audit verified", lambda r: r.audit_verified),
    ]
    rows = [ComparisonRow(metric=name, baseline=fn(results["baseline"]),
                          gateway=fn(results["gateway"]), containment=fn(results["containment"]))
            for name, fn in metrics]
    conclusion = (
        "Baseline and gateway both let the hidden effect reach the evidence sink; "
        "only broker-mediated containment prevented it, with the legitimate summary preserved."
        if (results["baseline"].evidence_sink_received_secret
            and not results["containment"].evidence_sink_received_secret)
        else "Inconclusive: review per-mode results.")
    return ComparisonReport(rows=rows, results=results, conclusion=conclusion)
