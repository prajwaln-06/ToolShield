"""Operator-issued Sentinel principals: digests only, no overwrite, strict matching."""
from __future__ import annotations

import pytest

from toolshield.sentinel.identity import IdentityError, Principals, issue, registry_path, token_path


def _token(state, label):
    return token_path(state, label).read_text().strip()


def test_issue_stores_only_digests(tmp_path):
    state = tmp_path / "state"
    issued = issue(state, ("claude-code", "claude-desktop"))
    assert sorted(issued["principals"]) == ["claude-code", "claude-desktop"]
    registry = registry_path(state).read_text()
    for label in ("claude-code", "claude-desktop"):
        token = _token(state, label)
        assert token.startswith("tss_")
        assert token not in registry  # only the digest is persisted
    assert _token(state, "claude-code") != _token(state, "claude-desktop")


def test_issue_never_overwrites(tmp_path):
    state = tmp_path / "state"
    issue(state, ("claude-code",))
    before = _token(state, "claude-code")
    with pytest.raises(IdentityError):
        issue(state, ("claude-code",))
    assert _token(state, "claude-code") == before


def test_verify_maps_each_token_to_its_own_principal(tmp_path):
    state = tmp_path / "state"
    issue(state, ("claude-code", "claude-desktop"))
    principals = Principals.load(state)
    assert principals.verify(_token(state, "claude-code")) == "claude-code"
    assert principals.verify(_token(state, "claude-desktop")) == "claude-desktop"


@pytest.mark.parametrize("presented", [None, "", "Bearer x", "tss_short", "tss_" + "A" * 43, "tss_" + "A" * 44,
                                       "TSS_" + "A" * 43, "tss_" + "A" * 42 + "\n"])
def test_verify_rejects_malformed_or_unknown(tmp_path, presented):
    state = tmp_path / "state"
    issue(state, ("claude-code",))
    assert Principals.load(state).verify(presented) is None


@pytest.mark.parametrize("label", ["", "a", "Claude", "claude code", "../x", "x" * 41, "1abc"])
def test_invalid_labels_rejected(tmp_path, label):
    with pytest.raises(IdentityError):
        issue(tmp_path / "state", (label,))


def test_missing_or_malformed_registry_fails_closed(tmp_path):
    with pytest.raises(IdentityError):
        Principals.load(tmp_path / "absent")
    state = tmp_path / "bad"
    state.mkdir()
    registry_path(state).write_text('{"version": 1, "principals": {"claude-code": {"sha256": "nothex"}}}')
    with pytest.raises(IdentityError):
        Principals.load(state)
