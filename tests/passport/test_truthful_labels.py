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

def test_implemented_roles_do_not_claim_operator_provider_access():
    data = S.PassportAgentSettings.from_env().to_json()
    for role in S.ROLES:
        assert data[role]["implemented"] is True, role
        assert data[role]["status"] == "implemented"
        assert data[role]["provider_access"] == "not_checked"
        assert data[role]["blocked_reason"] is None
    assert not S.BLOCKED_ROLES


def test_agents_docstring_does_not_claim_live_gemini():
    doc = agents_pkg.__doc__ or ""
    assert "not_checked" in doc
    assert "opt-in" in doc
    assert "prior deterministic suspension" in doc


# --- egress docstring ---------------------------------------------------------

def test_effects_docstring_describes_https_destination_enforcement_only():
    # M4 landed tested CONNECT/SNI passthrough (D-R2-03): the honest label is that
    # HTTPS is enforced by destination only and the encrypted payload is never
    # inspected — NOT that HTTPS is unimplemented.
    doc = effects.__doc__ or ""
    assert "validates the SNI" in doc
    assert "without* inspecting" in doc or "inspecting\n  the encrypted body" in doc
    assert "destination enforcement" in doc
    assert "HTTP GET/POST only" not in doc
    assert "is NOT implemented" not in doc


# --- verdict rule statuses ----------------------------------------------------

def test_download_exec_and_unpack_are_implemented():
    assert verdict.RULE_STATUS["V-DOWNLOAD-EXEC"] == "implemented"
    assert verdict.RULE_STATUS["V-UNPACK"] == "implemented"


def test_steer_implemented_and_output_inject_heuristic_is_explicit():
    assert verdict.RULE_STATUS["V-STEER"] == "implemented"
    assert verdict.RULE_STATUS["V-CLIENT-SWITCH"] == "implemented"
    assert verdict.RULE_STATUS["V-OUTPUT-INJECT"] == "implemented_heuristic"


def test_rule_status_covers_every_known_rule():
    # Every rule the capability matrix knows about carries an honest status, so a
    # newly added rule cannot silently ship without one.
    from toolshield.passport import capabilities
    assert set(verdict.RULE_STATUS) == set(capabilities.RULE_REQUIREMENTS)
