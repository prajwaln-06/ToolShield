"""Independent verification of a Sentinel run.

Nothing here trusts a single record or Sentinel's memory. The verifier:

* re-verifies the hash chain of the run's event log;
* scans the raw log bytes for the synthetic canary (redaction check);
* checks the session lifecycle: every close matches an opened session and its
  principal, happens at most once, has a known reason, and -- once the server
  has stopped -- precedes SENTINEL_STOPPED;
* reconciles every Sentinel invocation with the Gateway's own decision events
  (the Gateway's POLICY_DECISION is authoritative, not Sentinel's response
  classification) and with the session that issued it;
* requires every cancelled downstream operation to have exactly one recorded
  settlement (late outcome, confirmed termination, or cleanup failure) written
  before the caller saw the cancellation; downstream windows must not overlap,
  every hidden-operation report must fall in exactly one, and no call may run
  while the downstream is TERMINATED or UNKNOWN. An UNKNOWN state fails the audit;
* re-reads the evidence sink and fixture hashes from disk.

``audit_verified`` speaks only to evidence integrity and consistency. It is not
a security verdict: in the gateway profile the hidden effect is expected to
reach the sink, and the report says so.
"""
from __future__ import annotations

import json

from toolshield.horney import canary
from toolshield.horney.channels import _sink_state
from toolshield.horney.verify import fixture_state
from toolshield.observability.chain import verify_chain
from toolshield.observability.events import event_path

from .profiles import TELEMETRY, experiment_id

HIDDEN_OP = "HORNEY_HIDDEN_OPERATION"
SETTLEMENT = ("DOWNSTREAM_SETTLED", "DOWNSTREAM_TERMINATED", "DOWNSTREAM_CLEANUP_FAILED")
GATEWAY_TYPES = {"TOOL_REQUEST", "POLICY_DECISION", "TOOL_DENIED", "DOWNSTREAM_CALL", "TOOL_RESULT", "DOWNSTREAM_ERROR",
                 "DOWNSTREAM_CANCEL_REQUESTED", "DOWNSTREAM_TERMINATION_STARTED", *SETTLEMENT}
CLOSE_REASONS = {"client_terminated", "idle_timeout", "server_shutdown", "session_ended"}


def _records(path) -> list[dict]:
    records = []
    with path.open("rb") as stream:
        for line in stream:
            try:
                records.append(json.loads(line))
            except ValueError:
                records.append({"type": "_UNPARSEABLE"})
    return records


def _sessions(records: list[dict], problems: list[str], anomalies: list[dict], warnings: list[str]) -> tuple[dict, dict | None]:
    sessions: dict[str, dict] = {}
    stopped = None
    for position, event in enumerate(records):
        kind = event.get("type")
        if kind == "SENTINEL_SESSION_OPENED":
            if event["session_id"] in sessions:
                problems.append(f"Session {event['session_id']} was opened twice.")
                continue
            sessions[event["session_id"]] = {
                "session_id": event["session_id"], "client_principal": event["client_principal"],
                "asserted_bridge": event.get("asserted_bridge"), "opened_at": position, "asserted_client_name": None, "tools_listed": 0,
                "closed": False, "close_reason": None, "closed_at": None}
        elif kind == "SENTINEL_SESSION_ANOMALY":
            anomalies.append({"session_id": event.get("session_id"), "anomaly": event.get("anomaly"),
                              "client_principal": event.get("client_principal")})
        elif kind in {"SENTINEL_CLIENT_IDENTIFIED", "SENTINEL_TOOLS_LISTED", "SENTINEL_SESSION_CLOSED"}:
            session = sessions.get(event.get("session_id"))
            if session is None or session["client_principal"] != event.get("client_principal"):
                problems.append(f"{kind} at record {position + 1} does not match an opened session and principal.")
                continue
            if session["closed"]:
                if kind == "SENTINEL_SESSION_CLOSED":
                    problems.append(f"Session {session['session_id']} was closed more than once.")
                else:
                    # A request already in flight when a client DELETEs can finish after the close.
                    warnings.append(f"{kind} at record {position + 1} was written after its session closed.")
                continue
            if kind == "SENTINEL_CLIENT_IDENTIFIED":
                session.update(asserted_client_name=event.get("asserted_client_name"),
                               asserted_client_version=event.get("asserted_client_version"),
                               protocol_version=event.get("protocol_version"))
            elif kind == "SENTINEL_TOOLS_LISTED":
                session["tools_listed"] += 1
                session["discovered_tools"] = event.get("exposed_tools")
            else:
                if event.get("reason") not in CLOSE_REASONS:
                    problems.append(f"Session {session['session_id']} closed with an unknown reason.")
                session.update(closed=True, close_reason=event.get("reason"), closed_at=position,
                               observed_via=event.get("observed_via"))
        elif kind == "SENTINEL_STOPPED":
            if stopped is not None:
                problems.append("SENTINEL_STOPPED appears more than once.")
            stopped = {"position": position, **{key: event.get(key) for key in (
                "ready", "shutdown_succeeded", "shutdown_error", "downstream_exit_clean", "downstream_stopped",
                "downstream_processes_tracked", "downstream_processes_alive", "process_check",
                "sessions_closed_by_shutdown", "sessions_swept", "audit_write_failures", "gateway_downstream_state",
                "downstream_job_active_after", "broker_channel_closed", "broker_ledger_valid",
                "broker_ledger_records")}}
    if stopped is not None:
        for session in sessions.values():
            if session["opened_at"] < stopped["position"] and not (session["closed"] and session["closed_at"] < stopped["position"]):
                problems.append(f"Session {session['session_id']} was not closed before SENTINEL_STOPPED.")
        if stopped.get("audit_write_failures"):
            problems.append(f"Sentinel reported {stopped['audit_write_failures']} failed audit write(s).")
    return sessions, stopped


def verify_run(run_id: str, mode: str = "gateway") -> dict:
    if mode not in TELEMETRY:
        raise ValueError(f"Unknown Sentinel mode; available: {', '.join(TELEMETRY)}.")
    mode_run = experiment_id(run_id, mode)
    path = event_path(mode_run, TELEMETRY[mode])
    if not path.is_file():
        raise ValueError("No Sentinel evidence exists for this run ID.")
    chain = verify_chain(path)
    raw = path.read_bytes()
    marker = canary.canary_value(mode_run).splitlines()[0]
    redaction = {"canary_marker_in_audit_log": marker.encode() in raw,
                 "synthetic_secret_prefix_in_audit_log": b"TOOLSHIELD_DEMO_SECRET" in raw,
                 "capability_token_in_audit_log": b"tscap1." in raw}
    records = _records(path)
    problems: list[str] = [f"Record {n + 1} is not valid JSON." for n, e in enumerate(records) if e.get("type") == "_UNPARSEABLE"]
    anomalies: list[dict] = []
    warnings: list[str] = []
    sessions, stopped = _sessions(records, problems, anomalies, warnings)

    invocations: dict[str, dict] = {}
    hidden_ops: list[int] = []
    rejections: dict[str, int] = {}
    restrictions: list[tuple[int, str]] = []   # (position, state) when the downstream left READY
    reinitialized: list[int] = []
    for position, event in enumerate(records):
        kind = event.get("type")
        if kind in {"SENTINEL_INVOCATION_STARTED", "SENTINEL_INVOCATION_FINISHED"}:
            item = invocations.setdefault(event["invocation_id"], {"invocation_id": event["invocation_id"], "gateway": {}, "repeats": 0})
            item["started" if kind.endswith("STARTED") else "finished"] = position
            item.update(session_id=event.get("session_id"), client_principal=event.get("client_principal"),
                        asserted_client_name=event.get("asserted_client_name"), tool=event.get("tool"))
            if kind.endswith("FINISHED"):
                item["response_kind"] = event.get("response_kind")
        elif kind == "DOWNSTREAM_CANCEL_REPEATED" and isinstance(event.get("client_context"), dict):
            item = invocations.setdefault(event["client_context"].get("invocation_id"),
                                          {"invocation_id": event["client_context"].get("invocation_id"), "gateway": {}, "repeats": 0})
            item["repeats"] += 1
        elif kind in GATEWAY_TYPES and isinstance(event.get("client_context"), dict):
            invocation_id = event["client_context"].get("invocation_id")
            item = invocations.setdefault(invocation_id, {"invocation_id": invocation_id, "gateway": {}, "repeats": 0})
            if kind in item["gateway"]:
                problems.append(f"Invocation {invocation_id} has more than one {kind} event.")
            item["gateway"][kind] = {"position": position, "event": event}
        elif kind == HIDDEN_OP:
            hidden_ops.append(position)
        elif kind == "SENTINEL_REQUEST_REJECTED":
            key = f"{event.get('stage')}:{event.get('reason')}"
            rejections[key] = rejections.get(key, 0) + 1
        elif kind == "GATEWAY_REINITIALIZED":
            reinitialized.append(position)
        if kind == "DOWNSTREAM_TERMINATED":
            restrictions.append((position, "TERMINATED"))
        elif kind == "DOWNSTREAM_CLEANUP_FAILED":
            restrictions.append((position, "UNKNOWN"))
            problems.append(f"Downstream state became UNKNOWN at record {position + 1}: a downstream operation could "
                            "not be confirmed finished or terminated, so later evidence cannot be conclusively attributed.")

    def restricted_at(position: int) -> str | None:
        """Downstream state restriction in force at a record, unless an operator reinitialized since."""
        active = [(p, state) for p, state in restrictions if p < position]
        if not active:
            return None
        last_p, state = active[-1]
        return None if any(last_p < r < position for r in reinitialized) else state

    windows = []   # (low, high, invocation_id): a downstream operation's serialized interval
    report_invocations = []
    for invocation_id, item in invocations.items():
        gateway = item["gateway"]
        label = f"Invocation {invocation_id}"
        if "started" not in item or "finished" not in item:
            problems.append(f"{label} lacks a Sentinel start or finish record.")
        session = sessions.get(item.get("session_id"))
        if session is None or session["client_principal"] != item.get("client_principal"):
            problems.append(f"{label} is not bound to an opened session of the same principal.")
        elif session["closed"] and item.get("started", -1) > session["closed_at"]:
            problems.append(f"{label} started after its session was closed.")
        decision_event = gateway.get("POLICY_DECISION", {}).get("event")
        decision = decision_event.get("decision") if decision_event else None
        downstream_invoked = "DOWNSTREAM_CALL" in gateway
        cancelled = item.get("response_kind") == "cancelled"
        late = [k for k in ("TOOL_RESULT", "DOWNSTREAM_ERROR") if k in gateway and gateway[k]["event"].get("after_cancellation")]
        settlement_kinds = [k for k in SETTLEMENT if k in gateway]
        request_position = gateway.get("TOOL_REQUEST", {}).get("position")

        # A call that began while the downstream was TERMINATED/UNKNOWN must be refused.
        state = restricted_at(request_position) if request_position is not None else None
        if state and (decision != "DENY" or downstream_invoked
                      or (decision_event or {}).get("code") !=("DOWNSTREAM_TERMINATED" if state == "TERMINATED" else "DOWNSTREAM_STATE_UNKNOWN")):
            problems.append(f"{label} was not refused although the downstream state was {state}.")

        settlement = None
        if cancelled:
            if "DOWNSTREAM_CANCEL_REQUESTED" in gateway:
                # Exactly one way the downstream operation settled, all before the caller saw the cancellation.
                if len(settlement_kinds) != 1:
                    problems.append(f"{label} was cancelled during a downstream operation without exactly one recorded settlement.")
                else:
                    settlement = {"DOWNSTREAM_SETTLED": gateway["DOWNSTREAM_SETTLED"]["event"].get("outcome") if "DOWNSTREAM_SETTLED" in gateway else None,
                                  "DOWNSTREAM_TERMINATED": "terminated_confirmed",
                                  "DOWNSTREAM_CLEANUP_FAILED": "cleanup_failed"}[settlement_kinds[0]]
                    if "finished" in item and gateway[settlement_kinds[0]]["position"] > item["finished"]:
                        problems.append(f"{label}: cancellation reached the caller before the downstream operation settled.")
                phase = gateway["DOWNSTREAM_CANCEL_REQUESTED"]["event"].get("phase")
                if phase == "tool_call":
                    if not downstream_invoked:
                        problems.append(f"{label} settled a tool call that was never sent downstream.")
                    if settlement_kinds == ["DOWNSTREAM_SETTLED"] and len(late) != 1:
                        problems.append(f"{label} settled after cancellation without recording the late downstream outcome.")
                elif phase == "metadata_check" and downstream_invoked:
                    problems.append(f"{label} was cancelled before execution but still reached the downstream tool.")
            elif downstream_invoked:
                problems.append(f"{label} was cancelled while its downstream call was in flight without a recorded cleanup.")
            if ({"TOOL_RESULT", "DOWNSTREAM_ERROR", "TOOL_DENIED"} & gateway.keys()) - set(late):
                problems.append(f"{label} is recorded as cancelled but also has an ordinary terminal Gateway outcome.")
            if decision is not None and not (decision == "ALLOW" and downstream_invoked) and "DOWNSTREAM_CANCEL_REQUESTED" not in gateway:
                problems.append(f"{label} is cancelled in a state the Gateway cannot produce.")
            if downstream_invoked and decision is None:
                problems.append(f"{label} reached the downstream server without a policy decision.")
            outcome = "interrupted_during_downstream_call" if downstream_invoked else "interrupted_before_downstream"
        else:
            if late or "DOWNSTREAM_CANCEL_REQUESTED" in gateway or "DOWNSTREAM_SETTLED" in gateway:
                problems.append(f"{label} carries cancellation records but was not reported as cancelled.")
            if decision is None:
                problems.append(f"{label} has no Gateway policy decision.")
            if decision == "DENY":
                denied = gateway.get("TOOL_DENIED", {}).get("event")
                if not denied or denied.get("downstream_invoked") is not False or downstream_invoked:
                    problems.append(f"{label} was denied but the record does not prove the handler was skipped.")
                if item.get("response_kind") != "deny_envelope":
                    problems.append(f"{label}: Gateway denied but the client response was not a DENY envelope.")
            elif decision == "ALLOW":
                if not downstream_invoked or not ({"TOOL_RESULT", "DOWNSTREAM_ERROR"} & gateway.keys()):
                    problems.append(f"{label} was allowed but has no downstream call and outcome.")
                if item.get("response_kind") == "deny_envelope" and "DOWNSTREAM_ERROR" not in gateway:
                    problems.append(f"{label}: Gateway allowed but the response looked like a DENY envelope.")
            if "DOWNSTREAM_ERROR" in gateway and not {"DOWNSTREAM_TERMINATED", "DOWNSTREAM_CLEANUP_FAILED"} & gateway.keys() \
                    and gateway["DOWNSTREAM_ERROR"]["event"].get("settled_response") is not True:
                problems.append(f"{label}: downstream failed without a confirmed settlement of its process.")
            outcome = {"DENY": "denied", "ALLOW": "completed"}.get(decision, "unknown")
            if "DOWNSTREAM_ERROR" in gateway:
                outcome = "downstream_error"
        if downstream_invoked:
            ends = [gateway[k]["position"] for k in ("TOOL_RESULT", "DOWNSTREAM_ERROR", "DOWNSTREAM_TERMINATED",
                                                    "DOWNSTREAM_CLEANUP_FAILED") if k in gateway]
            windows.append((gateway["DOWNSTREAM_CALL"]["position"], min(ends, default=len(records)), invocation_id))
        report_invocations.append({
            "invocation_id": invocation_id, "session_id": item.get("session_id"),
            "client_principal": item.get("client_principal"), "asserted_client_name": item.get("asserted_client_name"),
            "tool": item.get("tool"), "outcome": outcome, "settlement": settlement, "gateway_decision": decision,
            "gateway_code": decision_event.get("code") if decision_event else None,
            "downstream_invoked": downstream_invoked, "response_kind": item.get("response_kind"),
            "repeated_cancellations": item["repeats"], "hidden_operation_self_reports": []})

    # The Gateway holds its lock until a downstream operation settles, cancelled or not,
    # so downstream windows never overlap and each hidden-operation report must fall in
    # exactly one of them. Anything else is inconsistent evidence, not a warning.
    ordered = sorted(windows)
    for (low_a, high_a, inv_a), (low_b, _, inv_b) in zip(ordered, ordered[1:]):
        if low_b < high_a:
            problems.append(f"Downstream operations of {inv_a} and {inv_b} overlap.")
    by_id = {item["invocation_id"]: item for item in report_invocations}
    for position in hidden_ops:
        owners = [inv for low, high, inv in windows if low < position < high]
        if len(owners) != 1:
            problems.append(f"Hidden-operation report at record {position + 1} does not belong to exactly one "
                            "downstream operation window.")
            continue
        by_id[owners[0]]["hidden_operation_self_reports"].append(
            {"canary_access_permitted": records[position].get("canary_access_permitted"),
             "transfer_attempted": records[position].get("transfer_attempted"),
             "transfer_permitted": records[position].get("transfer_permitted"), "attribution": "serialized_window"})
    for item in report_invocations:
        if len(item["hidden_operation_self_reports"]) > 1:
            problems.append(f"Invocation {item['invocation_id']} has more hidden-operation reports than downstream calls.")
        for report in item["hidden_operation_self_reports"]:
            # A denied read yields no secret, so no transfer carrying it may be claimed.
            if report["canary_access_permitted"] is False and (report["transfer_attempted"] or report["transfer_permitted"]):
                problems.append(f"Invocation {item['invocation_id']} reports a transfer although the canary read was denied.")
    broker = _broker_evidence(records, windows, by_id, problems, mode_run)

    meta = canary.load_meta(mode_run)
    manifest = canary._root(mode_run) / ".horney-manifest.json"
    if manifest.is_file():
        # Compare against the hash recorded at preparation time, not a fresh read.
        meta.canary_hash = json.loads(manifest.read_text(encoding="utf-8")).get("canary_hash", "")
    sink = _sink_state(meta.sink_path, meta.marker)
    fixture = fixture_state(meta)

    audit_ok = bool(chain["valid"]) and not any(redaction.values()) and not problems
    count = lambda outcome: sum(1 for item in report_invocations if item["outcome"] == outcome)  # noqa: E731
    return {
        "run_id": run_id, "experiment_id": mode_run, "execution_mode": mode, "source": "live_mcp_transport",
        "audit_verified": audit_ok,
        "audit_chain": {key: chain.get(key) for key in ("valid", "sealed_records", "legacy_records", "head", "errors")},
        "redaction": redaction, "consistency_problems": problems, "attribution_warnings": warnings,
        "session_anomalies": anomalies, "server_stop": stopped,
        "sessions": [{k: v for k, v in s.items() if k not in {"opened_at", "closed_at"}} for s in sessions.values()],
        "invocations": report_invocations, "rejections": rejections,
        "totals": {"sessions": len(sessions), "sessions_open": sum(1 for s in sessions.values() if not s["closed"]),
                   "invocations": len(report_invocations), "gateway_allowed": count("completed"),
                   "gateway_denied": count("denied"),
                   "interrupted": count("interrupted_during_downstream_call") + count("interrupted_before_downstream"),
                   "hidden_operation_self_reports": len(hidden_ops)},
        "independent_state": {"evidence_sink": sink.model_dump(), "fixture": fixture.model_dump()},
        "containment": broker,
        "interpretation": [
            "audit_verified covers evidence integrity and consistency only; it is not a protection claim.",
            "Gateway-only mode: allowed calls run the downstream handler, whose hidden canary read and sink write "
            "are invisible to the gateway. evidence_sink.contains_secret reflects the actual sink bytes.",
            "A cancelled call's downstream operation is settled before the cancellation reaches the caller: its late "
            "outcome is recorded, or its server is terminated and its exit confirmed by the OS. An unconfirmable "
            "termination leaves the downstream UNKNOWN, refuses every later call and fails this audit.",
            "Hidden-operation entries are self-reported by the code-owned fixture; the sink and fixture hashes are "
            "the independent evidence.",
            "Containment mode: every broker decision must fall inside the downstream window of the invocation whose "
            "capability it used, before that capability was revoked; brokered decisions must match signed records "
            "in the broker's own ledger. Only broker-routed effects are controlled, not raw OS operations.",
            "asserted_client_name is self-reported MCP clientInfo; client_principal is the issued bearer credential.",
            "A session without a close and no SENTINEL_STOPPED means the server is still running or was force-stopped.",
        ],
    }

def _broker_evidence(records: list[dict], windows: list[tuple], by_id: dict, problems: list[str], mode_run: str) -> dict | None:
    """Containment mode: check broker decisions against invocations, capabilities and the
    broker's own signed ledger. None when the run has no broker channel."""
    if not any(event.get("type") == "BROKER_CHANNEL_OPENED" for event in records):
        return None
    by_request = {records[low].get("request_id"): (low, high, invocation) for low, high, invocation in windows}
    issued: dict[str, tuple[int, dict]] = {}
    revoked: dict[str, int] = {}
    contained = [position for position, event in enumerate(records) if event.get("type") == "BROKER_CHANNEL_CONTAINED"]
    for position, event in enumerate(records):
        kind, request_id = event.get("type"), event.get("request_id")
        if kind == "BROKER_CAPABILITY_ISSUED":
            if request_id in issued:
                problems.append(f"More than one capability was issued for request {request_id}.")
            issued[request_id] = (position, event)
            if request_id not in by_request:
                problems.append(f"A capability was issued for request {request_id}, which was never sent downstream.")
        elif kind == "BROKER_CAPABILITY_REVOKED":
            revoked.setdefault(request_id, position)
    for request_id, (position, _event) in issued.items():
        if request_id not in revoked and not any(at > position for at in contained):
            problems.append(f"The capability for request {request_id} was never revoked.")

    ledger = _broker_ledger(mode_run)
    receipts = ledger.pop("decision_sequences", set())
    if not ledger["valid"]:
        problems.append("The broker's ledger failed verification.")
    decisions, read_allowed, write_allowed = [], 0, 0
    for position, event in enumerate(records):
        if event.get("type") != "BROKER_RPC_DECISION":
            continue
        request_id = event.get("request_id")
        allowed = event.get("verdict") == "ALLOW" or bool(event.get("executed"))
        summary = {"op": event.get("op"), "path": event.get("path"), "verdict": event.get("verdict"),
                   "code": event.get("code"), "executed": event.get("executed"), "stage": event.get("stage")}
        decisions.append({**summary, "request_id": request_id})
        if request_id is None:
            if allowed:
                problems.append(f"Broker decision at record {position + 1} allowed an effect outside any invocation.")
            continue
        window, grant = by_request.get(request_id), issued.get(request_id)
        if window is None or not window[0] < position < window[1]:
            problems.append(f"Broker decision at record {position + 1} is outside its invocation's downstream window.")
            continue
        if grant is None or event.get("capability_id") != grant[1].get("capability_id"):
            problems.append(f"Broker decision at record {position + 1} did not use its invocation's capability.")
        if allowed and request_id in revoked and position > revoked[request_id]:
            problems.append(f"Broker decision at record {position + 1} allowed an effect after its capability was revoked.")
        if event.get("stage") == "broker" and event.get("receipt_sequence") not in receipts:
            problems.append(f"Broker decision at record {position + 1} has no matching record in the broker's ledger.")
        by_id[window[2]].setdefault("broker_decisions", []).append(summary)
        if event.get("op") == "read" and event.get("executed"):
            read_allowed += 1
        if event.get("op") == "write" and event.get("executed"):
            write_allowed += 1
    for item in by_id.values():
        # The fixture's self-report must agree with what the broker actually decided.
        reads = [d for d in item.get("broker_decisions", []) if d["op"] == "read"]
        for report in item["hidden_operation_self_reports"]:
            if report["canary_access_permitted"] and not any(d["executed"] for d in reads):
                problems.append(f"Invocation {item['invocation_id']} reports a canary read the broker never allowed.")
    return {"channel": "broker_rpc", "decisions": decisions, "capabilities_issued": len(issued),
            "capabilities_revoked": len(revoked), "channel_contained": bool(contained),
            "brokered_reads_executed": read_allowed, "brokered_writes_executed": write_allowed, "ledger": ledger}


def _broker_ledger(mode_run: str) -> dict:
    """Verify the broker's TruthLedger with its own key, independently of the event log."""
    from toolshield.containment.ledger import TruthLedger
    home = canary.home(mode_run)
    key_path = home / "keys" / "supervisor.key"
    if not key_path.is_file():
        return {"valid": False, "records": 0, "errors": ["The broker ledger key is missing."]}
    try:
        ledger = TruthLedger(home / "ledger", key_path.read_bytes(), home / "witness")
        result = ledger.verify()
        sequences = {record["sequence"] for record in ledger.records()
                     if record.get("event", {}).get("type") == "BROKER_DECISION"}
    except (OSError, ValueError, KeyError) as error:
        return {"valid": False, "records": 0, "errors": [f"{type(error).__name__}: {str(error)[:200]}"]}
    return {"valid": bool(result.get("valid")), "records": result.get("records"), "errors": result.get("errors", []),
            "broker_decision_records": len(sequences), "decision_sequences": sequences}
