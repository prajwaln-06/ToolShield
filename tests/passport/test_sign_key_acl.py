"""Regression: the signing key stays readable after its restrictive ACL is set.

M4 observed a Windows ``PermissionError`` reading the just-created private key:
``_restrict_acl`` removed inheritance and then granted a bare, unresolved
username, leaving the current process with no ACE. The fix grants the current
identity (by SID) *before* stripping inheritance. This test fails closed if the
owner ever loses read access after ``ensure_key`` on any platform.
"""
from __future__ import annotations

import pytest

from toolshield.passport import config, sign


def _signer(tmp_path):
    return sign.Signer(config.PassportPaths(home=tmp_path / "state"))


def test_ensure_key_leaves_key_readable_by_owner(tmp_path):
    signer = _signer(tmp_path)
    info = signer.ensure_key()
    assert info.key_id.startswith("k-")

    key_path = signer._key_path()
    # The regression: reading the key back must not raise PermissionError.
    raw = key_path.read_bytes()
    assert len(raw) == 32
    # The private loader (used by sign()) must also succeed.
    assert signer._private() is not None


def test_ensure_key_is_idempotent_and_still_readable(tmp_path):
    signer = _signer(tmp_path)
    first = signer.ensure_key()
    # Re-running must not regenerate or lock out the key.
    second = signer.ensure_key()
    assert first.key_id == second.key_id
    assert signer._key_path().read_bytes() == signer._key_path().read_bytes()


@pytest.mark.skipif(not hasattr(__import__("os"), "name") or __import__("os").name != "nt",
                    reason="icacls ACL assertion is Windows-only")
def test_windows_acl_grants_current_user(tmp_path):
    import subprocess

    signer = _signer(tmp_path)
    signer.ensure_key()
    out = subprocess.run(["icacls", str(signer._key_path())], capture_output=True, text=True)
    assert out.returncode == 0
    principal = sign._current_user_principal()
    # The current user (by SID or name) must appear with full control.
    import os
    name = os.environ.get("USERNAME") or os.environ.get("USER") or ""
    assert "(F)" in out.stdout
    assert (name and name in out.stdout) or (principal or "").lstrip("*") in out.stdout
