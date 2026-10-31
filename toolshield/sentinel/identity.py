"""Operator-issued client principals for the Sentinel MCP Gateway.

Each MCP client (Claude Code, Claude Desktop, a test harness) receives its own
bearer token. Only a SHA-256 digest of each token is kept in the principal
registry; the token itself is written once to an operator-readable file and is
never logged, emitted or returned by any API.

Honest scope: a token proves *which issued credential* made a request. It does
not authenticate against other software running as the same OS user, which can
read the token file. On Windows the 0o600 mode below does not set ACLs.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from toolshield.paths import RUNTIME

DEFAULT_STATE = RUNTIME / "sentinel"
DEFAULT_CLIENTS = ("claude-code", "claude-desktop")
_LABEL = re.compile(r"^[a-z][a-z0-9-]{1,39}$")
_TOKEN = re.compile(r"^tss_[A-Za-z0-9_-]{43}$")


class IdentityError(ValueError):
    pass


def validate_label(label: str) -> str:
    if not isinstance(label, str) or not _LABEL.fullmatch(label):
        raise IdentityError("Client label must be 2-40 lowercase letters, digits or hyphens, starting with a letter.")
    return label


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def registry_path(state_dir: Path) -> Path:
    return Path(state_dir) / "principals.json"


def token_path(state_dir: Path, label: str) -> Path:
    return Path(state_dir) / "tokens" / f"{validate_label(label)}.token"


def _write_exclusive(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii", newline="\n") as stream:
        stream.write(text)


def issue(state_dir: Path = DEFAULT_STATE, labels=DEFAULT_CLIENTS) -> dict:
    """Create a fresh principal registry. Never overwrites an existing one."""
    state_dir = Path(state_dir)
    labels = [validate_label(label) for label in labels]
    if not labels or len(set(labels)) != len(labels):
        raise IdentityError("Provide one or more distinct client labels.")
    if registry_path(state_dir).exists():
        raise IdentityError("A principal registry already exists; use a new state directory to issue new credentials.")
    for label in labels:
        if token_path(state_dir, label).exists():
            raise IdentityError("A token file already exists for this label; refusing to overwrite it.")
    created = datetime.now(timezone.utc).isoformat()
    principals = {}
    for label in labels:
        token = "tss_" + secrets.token_urlsafe(32)
        _write_exclusive(token_path(state_dir, label), token + "\n")
        principals[label] = {"sha256": _digest(token), "created_at": created}
    _write_exclusive(registry_path(state_dir), json.dumps({"version": 1, "principals": principals}, indent=2) + "\n")
    return {"state_dir": str(state_dir), "principals": {label: str(token_path(state_dir, label)) for label in labels}}


@dataclass(frozen=True)
class Principals:
    digests: dict[str, str]

    @classmethod
    def load(cls, state_dir: Path = DEFAULT_STATE) -> "Principals":
        path = registry_path(state_dir)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise IdentityError("No principal registry; run `toolshield sentinel init` first.") from None
        except (OSError, ValueError) as error:
            raise IdentityError(f"Principal registry is unreadable: {type(error).__name__}") from None
        principals = data.get("principals") if isinstance(data, dict) and data.get("version") == 1 else None
        if not isinstance(principals, dict) or not principals:
            raise IdentityError("Principal registry is malformed.")
        digests = {}
        for label, record in principals.items():
            validate_label(label)
            value = record.get("sha256") if isinstance(record, dict) else None
            if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
                raise IdentityError("Principal registry is malformed.")
            digests[label] = value
        return cls(digests)

    def verify(self, token: str | None) -> str | None:
        """Return the principal label for a well-formed issued token, else None."""
        if not isinstance(token, str) or not _TOKEN.fullmatch(token):
            return None
        presented = _digest(token)
        match = None
        # Compare against every principal so timing does not reveal which matched.
        for label, expected in self.digests.items():
            if hmac.compare_digest(presented, expected):
                match = label
        return match

    @property
    def labels(self) -> list[str]:
        return sorted(self.digests)
