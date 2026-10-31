"""Operator-selected Sentinel profiles and committed review pins."""
from __future__ import annotations

import asyncio

import pytest

from demo.servers.horney import definition_fingerprints
from sentinel_support import cleanup, fresh_run_id
from toolshield.sentinel.profiles import ProfileError, build, reviewed_pins


def test_committed_pin_matches_reviewed_code_definition():
    """Review gate: changing the tool definition requires re-reviewing the pin file."""
    committed = reviewed_pins()["servers"]["summary"]
    assert committed == asyncio.run(definition_fingerprints())


def test_only_reviewed_profile_and_mode_are_available():
    with pytest.raises(ProfileError):
        build("unknown", "gateway", fresh_run_id())
    for mode in ("baseline", "red"):
        with pytest.raises(ProfileError):
            build("horney", mode, fresh_run_id())
    # Containment must be wired to the broker channel and never silently fall back to direct effects.
    from toolshield.sentinel.broker_rpc import ENV_KEY, ENV_URL
    profile = build("horney", "containment", fresh_run_id())
    try:
        gateway = profile.gateway()
        assert gateway.invocation_hooks is profile.broker and profile.broker is not None
        assert gateway.pool.channel == "broker" and {ENV_URL, ENV_KEY} <= set(gateway.pool.extra_env)
    finally:
        if profile.broker is not None:
            profile.broker.contain("test teardown", close=True)
        cleanup(profile.mode_run)


def test_run_ids_are_never_reused():
    run_id = fresh_run_id()
    profile = build("horney", "gateway", run_id)
    try:
        assert profile.meta.sink_path.read_text() == ""
        with pytest.raises(ProfileError):
            build("horney", "gateway", run_id)
    finally:
        cleanup(profile.mode_run)


def test_invalid_run_id_rejected():
    with pytest.raises(ValueError):
        build("horney", "gateway", "../escape")
