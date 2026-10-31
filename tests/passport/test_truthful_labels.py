"""Guard against overstated completion labels (D-R2-01; label: unit).

A code review found source claiming more than the code does. These tests pin the
honest statuses so any later change (for example M3 wiring live agents, or M4
landing HTTPS egress) has to update the label deliberately rather than leaving a
stale overclaim. No behaviour is asserted here — only the labels and docs.
"""
from __future__ import annotations

import toolshield.passport.agents as agents_pkg
from toolshield.passport import effects, verdict
from toolshield.passport.agents import settings as S


# --- agent role labels --------------------------------------------------------

def test_no_agent_role_is_labelled_implemented_or_live():
    data = S.PassportAgentSettings.from_env().to_json()
    for role in S.ROLES:
        assert data[role]["implemented"] is False, role
    for role in S.CONFIGURED_ROLES:
        assert data[role]["status"] == "configured_only"
        assert data[role]["blocked_reason"] is None
    for role in S.BLOCKED_ROLES:
        assert data[role]["status"] == "blocked"
        assert data[role]["blocked_reason"]


def test_agents_docstring_does_not_claim_live_gemini():
    doc = agents_pkg.__doc__ or ""
    assert "configured_only" in doc
    assert "live Gemini" not in doc
    assert "implemented, live" not in doc


# --- egress docstring ---------------------------------------------------------

def test_effects_docstring_describes_https_destination_enforcement_only():
    # After M4 landed tested CONNECT/SNI passthrough (D-R2-03), the honest label
    # is that HTTPS is enforced by destination only and the encrypted payload is
    # never inspected — NOT that HTTPS is unimplemented.
    doc = effects.__doc__ or ""
    assert "validates the SNI" in doc
    assert "without* inspecting" in doc or "inspecting\n  the encrypted body" in doc
    assert "destination enforcement" in doc
    # The interim-build "HTTP only / not implemented" disclaimer must not return.
    assert "HTTP GET/POST only" not in doc
    assert "is NOT implemented" not in doc


# --- verdict rule statuses ----------------------------------------------------

def test_download_exec_and_unpack_are_capability_gated():
    assert verdict.RULE_STATUS["V-DOWNLOAD-EXEC"] == "capability_gated"
    assert verdict.RULE_STATUS["V-UNPACK"] == "capability_gated"


def test_steer_and_output_inject_are_unavailable():
    assert verdict.RULE_STATUS["V-STEER"] == "unavailable"
    assert verdict.RULE_STATUS["V-OUTPUT-INJECT"] == "unavailable"


def test_rule_status_covers_every_known_rule():
    # Every rule the capability matrix knows about carries an honest status, so a
    # newly added rule cannot silently ship without one.
    from toolshield.passport import capabilities
    assert set(verdict.RULE_STATUS) == set(capabilities.RULE_REQUIREMENTS)
