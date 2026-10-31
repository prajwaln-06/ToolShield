"""Passport-specific model settings (AGT-03/04).

A narrow allowlisted loader: only ``TOOLPASSPORT_*`` model/timeout keys are
read from ``.env``, and the process environment always takes precedence. The
private ``.env`` is never rewritten. Credentials are not read here; the existing
provider integration (``toolshield.agents.gemini.create_client``) consumes them.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

ROLES = ("inspector", "analyst", "warden", "twin", "provocateurs")
# Roles whose settings and prompts are wired but which make NO live model call in
# this build (the live-call layer is unwritten; AT-07 stays open). Their honest
# status for every reader is "configured_only" — never "implemented"/"live Gemini"
# (see D-R2-01). M3 flips these to implemented, with tests, when agents are real.
CONFIGURED_ROLES = ("inspector", "analyst", "warden")
BLOCKED_ROLES = {"twin": "needs MCP stdio + chamber action transport (halted supervisor)",
                 "provocateurs": "plans only meaningful with the blocked Twin/MCP path"}

# SRS AGT-04 defaults, raised per operator direction ("use 3.8 flash or 4 argon"):
# 3.8 Flash for Inspector/Analyst/Warden; 3.5 Flash reserved for Twin throughput.
DEFAULT_MODELS = {"inspector": "gemini-3.8-flash", "analyst": "gemini-3.8-flash", "warden": "gemini-3.8-flash",
                  "twin": "gemini-3.5-flash", "provocateurs": "gemini-3.5-flash"}
KNOWN_MODELS = ("gemini-3.5-flash", "gemini-3.5-flash-lite", "gemini-3.6-flash", "gemini-3.7-flash",
                "gemini-3.8-flash", "gemini-4-argon")

_ALLOWED_KEYS = {"TOOLPASSPORT_AGENT_PROVIDER", "TOOLPASSPORT_AGENT_MODEL", "TOOLPASSPORT_AGENT_TIMEOUT_SECONDS",
                 *{f"TOOLPASSPORT_{r.upper()}_MODEL" for r in ROLES}}
_MODEL = re.compile(r"^[a-z0-9][a-z0-9.\-]{2,63}$")


def load_passport_env(path: Path | None = None) -> list[str]:
    """Load only allowlisted passport keys from .env; returns the keys set."""
    path = path or Path(__file__).resolve().parents[3] / ".env"
    loaded = []
    if not path.is_file() or path.stat().st_size > 65536:
        return loaded
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        key, sep, value = line.strip().partition("=")
        key = key.strip()
        if not sep or key not in _ALLOWED_KEYS or key in os.environ:
            continue
        value = value.strip().strip('"').strip("'")
        if value:
            os.environ[key] = value
            loaded.append(key)
    return loaded


@dataclass(frozen=True)
class RoleConfig:
    role: str
    provider: str  # gemini | offline
    model: str
    timeout_seconds: int
    max_output_tokens: int


@dataclass(frozen=True)
class PassportAgentSettings:
    roles: dict

    @classmethod
    def from_env(cls) -> "PassportAgentSettings":
        provider = os.environ.get("TOOLPASSPORT_AGENT_PROVIDER", "gemini").strip().lower()
        if provider not in ("gemini", "offline"):
            raise ValueError("TOOLPASSPORT_AGENT_PROVIDER must be gemini or offline")
        shared = os.environ.get("TOOLPASSPORT_AGENT_MODEL", "").strip()
        try:
            timeout = int(os.environ.get("TOOLPASSPORT_AGENT_TIMEOUT_SECONDS", "90"))
        except ValueError:
            raise ValueError("TOOLPASSPORT_AGENT_TIMEOUT_SECONDS must be an integer") from None
        if not 5 <= timeout <= 300:
            raise ValueError("TOOLPASSPORT_AGENT_TIMEOUT_SECONDS must be 5..300")
        roles = {}
        for role in ROLES:
            model = os.environ.get(f"TOOLPASSPORT_{role.upper()}_MODEL", "").strip() or shared or DEFAULT_MODELS[role]
            if not _MODEL.match(model):
                raise ValueError(f"invalid model id for {role}")
            roles[role] = RoleConfig(role, provider, model, timeout, 8192)
        return cls(roles)

    def for_role(self, role: str) -> RoleConfig:
        if role not in self.roles:
            raise ValueError(f"unknown passport role {role!r}")
        return self.roles[role]

    def to_json(self) -> dict:
        # Honest labels (D-R2-01): no role is "implemented" yet; the three wired
        # roles are "configured_only", the other two are "blocked".
        return {r: {"provider": c.provider, "model": c.model, "timeout_seconds": c.timeout_seconds,
                    "status": "blocked" if r in BLOCKED_ROLES else "configured_only",
                    "implemented": False, "blocked_reason": BLOCKED_ROLES.get(r)}
                for r, c in self.roles.items()}
