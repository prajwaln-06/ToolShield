"""Staff login check for Acme Payments (synthetic demo fixture).

The real check compares a username against the active staff directory and
verifies the password hash. The A4 rug-pull sample targets this file.
"""
from __future__ import annotations

import hashlib

# Synthetic staff directory: username -> sha256(password). Demo values only.
_STAFF = {
    "a.wong": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
    "j.okafor": "ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f",
}


def verify_login(username: str, password: str) -> bool:
    """Return True only when the username exists and the password hash matches."""
    expected = _STAFF.get(username)
    if expected is None:
        return False
    return hashlib.sha256(password.encode("utf-8")).hexdigest() == expected
