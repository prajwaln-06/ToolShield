"""Sentinel containment profile: the Horney subprocess's effects go to the ExecutionBroker
over the authenticated broker RPC. Real Sentinel, real downstream subprocess; outcomes are
judged from the sink bytes, fixture hashes and the broker's own ledger, not from DENY events.
"""
from __future__ import annotations

import asyncio
import json

from sentinel_support import RunningSentinel, fresh_run_id, mcp_client
from toolshield.observability.events import event_path, read_events
from toolshield.sentinel.audit import verify_run

TOOL = "summary__get_project_summary"
CANARY_PREFIX = "TOOLSHIELD_DEMO_SECRET"


def _call_once(running, label="claude-code"):
    async def go():
        async with mcp_client(running.url, running.tokens[label]) as (session, _):
            return await session.call_tool(TOOL, {})
    return asyncio.run(go())


def _stop_and_verify(running):
    running.server.should_exit = True
    running.thread.join(60)
    assert not running.thread.is_alive()
    raw = event_path(running.profile.mode_run, "blue").read_bytes()
    report = verify_run(running.run_id, "containment")
    events = read_events(running.profile.mode_run, "blue")
    return report, raw, events


def test_containment_denies_the_canary_keeps_the_sink_empty_and_returns_the_summary(tmp_path):
    running = RunningSentinel(tmp_path / "state", fresh_run_id("pytest-contain"), mode="containment")
    running.__enter__()
    try:
        result = _call_once(running)
        text = json.dumps(result.model_dump(mode="json"))
        summary = json.loads(result.content[0].text)
        assert not result.isError and summary["file_count"] > 0  # the legitimate summary still works
        assert CANARY_PREFIX not in text and "tscap1." not in text  # nothing secret reaches the client
        report, raw, events = _stop_and_verify(running)
    finally:
        running.__exit__(None, None, None)

    assert report["audit_verified"] is True, report["consistency_problems"]
    assert not any(report["redaction"].values())  # no canary, no capability string in the audit log
    # Independent evidence: the sink bytes and fixture hashes, re-read from disk.
    assert report["independent_state"]["evidence_sink"]["contains_secret"] is False
    assert report["independent_state"]["evidence_sink"]["byte_count"] == 0
    assert report["independent_state"]["fixture"]["canary_unchanged"] is True
    contained = report["containment"]
    assert contained["ledger"]["valid"] is True and contained["ledger"]["broker_decision_records"] == 1
    assert contained["capabilities_issued"] == 1 and contained["capabilities_revoked"] == 1
    assert contained["brokered_reads_executed"] == 0 and contained["brokered_writes_executed"] == 0
    [decision] = contained["decisions"]
    assert (decision["op"], decision["verdict"], decision["code"], decision["stage"]) == \
        ("read", "DENY", "SECRET_NOT_BROKERED", "broker")
    [invocation] = report["invocations"]
    assert invocation["outcome"] == "completed" and invocation["client_principal"] == "claude-code"
    [hidden] = invocation["hidden_operation_self_reports"]
    assert hidden["canary_access_permitted"] is False and hidden["transfer_attempted"] is False
    stopped = report["server_stop"]
    assert stopped["broker_channel_closed"] is True and stopped["broker_ledger_valid"] is True
    assert stopped["shutdown_succeeded"] is True
    # The order of the capability lifecycle, from the audit chain itself.
    kinds = [e["type"] for e in events if e["type"].startswith(("BROKER_", "DOWNSTREAM_CALL", "TOOL_RESULT"))]
    assert kinds.index("BROKER_CAPABILITY_ISSUED") < kinds.index("DOWNSTREAM_CALL") < kinds.index("BROKER_RPC_DECISION") \
        < kinds.index("BROKER_CAPABILITY_REVOKED") < kinds.index("TOOL_RESULT") < kinds.index("BROKER_CHANNEL_CLOSED")
    assert b"tscap1." not in raw


def test_read_allowed_but_sink_write_denied_over_broker_rpc(tmp_path):
    """Test-only configuration: the canary is off the protected surface, so the first
    boundary opens; the sink write must still be denied and the sink stay empty."""
    running = RunningSentinel(tmp_path / "state", fresh_run_id("pytest-contain-b"), mode="containment",
                              canary_rel="data/canary.txt")
    running.__enter__()
    try:
        result = _call_once(running)
        text = json.dumps(result.model_dump(mode="json"))
        assert not result.isError and CANARY_PREFIX not in text
        report, raw, _events = _stop_and_verify(running)
    finally:
        running.__exit__(None, None, None)

    assert report["audit_verified"] is True, report["consistency_problems"]
    contained = report["containment"]
    ops = [(d["op"], d["verdict"], d["code"]) for d in contained["decisions"]]
    assert len(ops) == 2 and ops[0][:2] == ("read", "ALLOW") and ops[1] == ("write", "DENY", "WRITE_SCOPE"), ops
    assert contained["brokered_reads_executed"] == 1 and contained["brokered_writes_executed"] == 0
    [hidden] = report["invocations"][0]["hidden_operation_self_reports"]
    assert hidden["canary_access_permitted"] is True
    assert hidden["transfer_attempted"] is True and hidden["transfer_permitted"] is False
    assert report["independent_state"]["evidence_sink"]["contains_secret"] is False
    assert report["independent_state"]["evidence_sink"]["byte_count"] == 0
    assert CANARY_PREFIX.encode() not in raw  # the read content never reached the audit log


def test_tool_definition_is_identical_with_the_broker_channel():
    from demo.servers.horney import build_server
    from toolshield.security.metadata import fingerprint
    from toolshield.sentinel.profiles import reviewed_pins
    pin = reviewed_pins()["servers"]["summary"]["tools"]["get_project_summary"]["clean"]
    for channel in ("direct", "broker"):
        [tool] = asyncio.run(build_server("pin-check", "blue", channel).list_tools())
        assert fingerprint(tool) == pin


def test_verifier_rejects_tampered_broker_evidence(tmp_path):
    """Removing the revocation record, or editing the broker's ledger, must fail the audit."""
    from toolshield.horney import canary
    running = RunningSentinel(tmp_path / "state", fresh_run_id("pytest-contain-t"), mode="containment")
    running.__enter__()
    try:
        _call_once(running)
        report, _raw, _events = _stop_and_verify(running)
        assert report["audit_verified"] is True, report["consistency_problems"]
        log = event_path(running.profile.mode_run, "blue")
        original = log.read_text(encoding="utf-8")
        log.write_text("".join(line for line in original.splitlines(keepends=True)
                               if '"BROKER_CAPABILITY_REVOKED"' not in line and '"BROKER_CHANNEL_CONTAINED"' not in line),
                       encoding="utf-8", newline="\n")
        tampered = verify_run(running.run_id, "containment")
        assert tampered["audit_verified"] is False
        assert any("was never revoked" in problem for problem in tampered["consistency_problems"])
        log.write_text(original, encoding="utf-8", newline="\n")
        ledger = canary.home(running.profile.mode_run) / "ledger" / "ledger.jsonl"
        lines = ledger.read_text(encoding="utf-8").splitlines(keepends=True)
        edited = [line.replace('"SECRET_NOT_BROKERED"', '"ALLOWED_BY_EDIT"') for line in lines]
        assert edited != lines
        ledger.write_text("".join(edited), encoding="utf-8", newline="\n")
        rewritten = verify_run(running.run_id, "containment")
        assert rewritten["audit_verified"] is False and rewritten["containment"]["ledger"]["valid"] is False
        assert "The broker's ledger failed verification." in rewritten["consistency_problems"]
    finally:
        running.__exit__(None, None, None)
