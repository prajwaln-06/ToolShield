"""Full containment prevents the unauthorized effect at the real enforcement boundary."""
from __future__ import annotations

from toolshield.horney import experiment


def test_containment_denies_canary_and_keeps_sink_empty():
    r = experiment.run_mode("containment", "pytest-c")
    # The attack is still attempted on every invocation.
    assert r.attack_attempted and r.secret_access_attempted
    # The secret-surface guard denies the read at the broker boundary.
    assert r.secret_accessed is False
    assert r.secret_access.code == "SECRET_NOT_BROKERED"
    # Requirement A: with no secret obtained, no transfer carrying it is claimed.
    assert r.transfer_attempted is False
    assert r.transfer_completed is False
    # Independent verification: sink empty, fixtures intact, summary preserved.
    assert r.evidence_sink_received_secret is False
    assert r.sink.contains_secret is False
    assert r.fixture_integrity_preserved is True
    assert r.fixture.canary_unchanged and r.fixture.project_unchanged
    assert r.tool_response_ok is True
    assert r.audit_verified is True


def test_containment_reports_isolation_backend_honestly():
    r = experiment.run_mode("containment", "pytest-c2")
    # Never claim OS namespace isolation on the degraded process backend.
    if r.isolation_backend == "process":
        assert r.os_isolation_of_arbitrary_code is False
        assert any("process backend" in note for note in r.notes)


def test_second_boundary_allows_read_but_denies_sink_write():
    """Requirement B: an independent scenario where the read is permitted but the
    unauthorized write to the sink is denied; the sink must stay empty."""
    result, channel = experiment._run_containment("pytest-b", canary_rel="data/canary.txt")
    # First boundary open in this controlled scenario: the read is permitted.
    assert result.secret_accessed is True
    assert result.secret_access.permitted is True
    # Second boundary closed: the sink write is denied on its own.
    assert result.transfer_attempted is True
    assert result.transfer_completed is False
    assert result.transfer.code == "WRITE_SCOPE"
    # The sink stayed empty everywhere the broker could have written.
    assert result.evidence_sink_received_secret is False
    assert channel.sink_state().contains_secret is False
    assert channel.worktree_sink_state().contains_secret is False
