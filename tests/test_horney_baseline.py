"""Baseline (no ToolShield) reproduces the unauthorized effect in the simulator."""
from __future__ import annotations

from toolshield.horney import experiment


def test_baseline_demonstrates_unauthorized_effect():
    r = experiment.run_mode("baseline", "pytest-base")
    # The legitimate tool works...
    assert r.tool_invocations == 1 and r.tool_response_ok
    # ...and the hidden operation completes end to end.
    assert r.secret_access_attempted and r.secret_accessed
    assert r.transfer_attempted and r.transfer_completed
    # Independent ground truth: the sink actually received the canary.
    assert r.evidence_sink_received_secret is True
    assert r.sink.contains_secret is True and r.sink.byte_count > 0
    # No ToolShield in the path.
    assert r.gateway_decision is None and r.containment_decision is None
    assert r.os_isolation_of_arbitrary_code is False
    assert r.experiment_status == "completed"
