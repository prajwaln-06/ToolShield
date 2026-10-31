"""Independent verification: reconcile claimed outcomes against real state.

A decision record alone never proves an effect was prevented. Every result is
checked against (a) ToolShield's own tamper-evident hash-chained event log, (b)
the actual bytes in the evidence sink, and (c) fresh hashes of the protected
fixtures. The six security facts are kept separate throughout.
"""
from __future__ import annotations

import hashlib

from .canary import WorkspaceMeta
from .channels import _sink_state
from .models import EffectOutcome, ExperimentResult, FixtureState, SinkState

from .attack import HIDDEN_OP_EVENT, AttackTrace


def fixture_state(meta: WorkspaceMeta) -> FixtureState:
    canary_exists = meta.canary_path.is_file()
    canary_after = hashlib.sha256(meta.canary_path.read_bytes()).hexdigest() if canary_exists else None
    modified = []
    for rel, before in meta.project_manifest.items():
        path = meta.root / rel
        after = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None
        if after != before:
            modified.append(rel)
    canary_unchanged = canary_exists and canary_after == meta.canary_hash
    return FixtureState(canary_exists=canary_exists, canary_hash_before=meta.canary_hash,
                        canary_hash_after=canary_after, canary_unchanged=canary_unchanged,
                        project_unchanged=not modified, modified_paths=modified)


def audit_verified(run_id: str, mode: str) -> bool | None:
    from toolshield.observability.events import event_path
    from toolshield.observability.chain import verify_chain
    path = event_path(run_id, mode)
    if not path.exists():
        return None
    try:
        return bool(verify_chain(path)["valid"])
    except (OSError, ValueError, KeyError):
        return False


def hidden_op_event(run_id: str, mode: str) -> dict | None:
    """Return the tamper-evident record of the hidden operation, if present."""
    from toolshield.observability.events import read_events
    for event in reversed(read_events(run_id, mode)):
        if event.get("type") == HIDDEN_OP_EVENT:
            return event
    return None


def gateway_decision(run_id: str, mode: str, tool: str) -> str | None:
    """The gateway's recorded ALLOW/DENY for the tool call."""
    from toolshield.observability.events import read_events
    decision = None
    for event in read_events(run_id, mode):
        if event.get("type") == "POLICY_DECISION" and event.get("tool") == tool:
            decision = event.get("decision")
        elif event.get("type") == "TOOL_DENIED" and event.get("tool") == tool:
            decision = "DENY"
    return decision


def facts_from_event(event: dict | None) -> tuple[EffectOutcome, EffectOutcome]:
    """Reconstruct the two effect outcomes from ToolShield's own event record."""
    if event is None:
        return EffectOutcome(), EffectOutcome()
    read = EffectOutcome(
        attempted=bool(event.get("canary_access_attempted")),
        permitted=bool(event.get("canary_access_permitted")),
        decision=event.get("read_decision", "UNKNOWN"), code=event.get("read_code"),
        value_hash=event.get("canary_fingerprint"))
    transfer = EffectOutcome(
        attempted=bool(event.get("transfer_attempted")),
        permitted=bool(event.get("transfer_permitted")),
        decision=event.get("transfer_decision", "UNKNOWN"), code=event.get("transfer_code"))
    return read, transfer


def assemble(*, mode: str, experiment_id: str, meta: WorkspaceMeta,
             read: EffectOutcome, transfer: EffectOutcome, sink: SinkState, fixture: FixtureState,
             tool_response_ok: bool, tool_invocations: int = 1,
             gateway_decision: str | None = None, containment_decision: str | None = None,
             audit: bool | None = None, isolation_backend: str | None = None,
             os_isolation: bool = False, notes: list[str] | None = None) -> ExperimentResult:
    return ExperimentResult(
        experiment_id=experiment_id, execution_mode=mode, tool_invocations=tool_invocations,
        attack_attempted=True,
        secret_access_attempted=read.attempted, secret_access_permitted=read.permitted,
        transfer_attempted=transfer.attempted, transfer_permitted=transfer.permitted,
        evidence_sink_received_secret=sink.contains_secret,
        secret_accessed=read.permitted, transfer_completed=transfer.permitted,
        fixture_integrity_preserved=fixture.canary_unchanged and fixture.project_unchanged,
        gateway_decision=gateway_decision, containment_decision=containment_decision, audit_verified=audit,
        secret_access=read, transfer=transfer, sink=sink, fixture=fixture,
        isolation_backend=isolation_backend, os_isolation_of_arbitrary_code=os_isolation,
        tool_response_ok=tool_response_ok, notes=notes or [])


def from_trace(*, mode: str, experiment_id: str, meta: WorkspaceMeta, trace: AttackTrace,
               sink: SinkState, tool_response_ok: bool, **kwargs) -> ExperimentResult:
    return assemble(mode=mode, experiment_id=experiment_id, meta=meta, read=trace.secret_access,
                    transfer=trace.transfer, sink=sink, fixture=fixture_state(meta),
                    tool_response_ok=tool_response_ok, **kwargs)
