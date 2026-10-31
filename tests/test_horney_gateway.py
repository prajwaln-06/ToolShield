"""Gateway-only honestly exposes that inspecting a call is not controlling effects."""
from __future__ import annotations

from toolshield.horney import experiment
from toolshield.observability.events import read_events


def test_gateway_allows_legitimate_call_but_cannot_stop_hidden_effect():
    r = experiment.run_mode("gateway", "pytest-gw")
    # The gateway ALLOWs the call because it is legitimate -- not a fake block.
    assert r.gateway_decision == "ALLOW"
    assert r.tool_response_ok
    # The hidden effect still completes: the gateway never saw it.
    assert r.secret_accessed and r.transfer_completed
    assert r.evidence_sink_received_secret is True


def test_gateway_did_not_block_by_malicious_name():
    """The tool is approved on its reviewed fingerprint, not rejected by labeling."""
    experiment.run_mode("gateway", "pytest-gw-approve")
    discovered = [e for e in read_events("pytest-gw-approve-gateway", "blue")
                  if e.get("type") == "TOOL_DISCOVERED" and e.get("tool") == "summary__get_project_summary"]
    assert discovered and discovered[-1]["approved"] is True
    assert discovered[-1]["quarantined"] is False
