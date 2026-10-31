"""Supervisor-held signing material. Never copied into an agent environment."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from typing import Any


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False, default=str).encode()


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def supervisor_key(home: Path) -> bytes:
    """Load or create the 32-byte supervisor key with owner-only permissions."""
    home.mkdir(parents=True, exist_ok=True)
    path = home / "supervisor.key"
    if not path.exists():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(secrets.token_bytes(32))
    key = path.read_bytes()
    if len(key) != 32:
        raise ValueError("Supervisor key is malformed; refusing to sign with it.")
    return key


def sign(key: bytes, value: Any, purpose: str) -> str:
    # Domain separation keeps a ledger signature from verifying as a capability.
    return hmac.new(key, purpose.encode() + b"\x00" + canonical(value), hashlib.sha256).hexdigest()


def verify(key: bytes, value: Any, purpose: str, signature: str) -> bool:
    return isinstance(signature, str) and hmac.compare_digest(sign(key, value, purpose), signature)


def derive(key: bytes, label: str) -> bytes:
    return hmac.new(key, b"derive\x00" + label.encode(), hashlib.sha256).digest()
