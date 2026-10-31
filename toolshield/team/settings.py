"""Immutable per-role model configuration; credentials are never serialized."""
from __future__ import annotations

from dataclasses import dataclass, field
import os
import re
from types import MappingProxyType
from typing import Mapping

ROLES = ("scope", "coding", "redteam", "triage", "patch", "forensics")
PROVIDERS = ("offline", "gemini", "anthropic", "openai")
_PLACEHOLDER = re.compile(r"(?i)(?:placeholder|your[_ -]?model|^replace[_ -]|^<.*>$|^model[_ -]?id$|^tbd$|^todo$)")


def _integer(name: str, default: int, lower: int, upper: int) -> int:
    raw = os.environ.get(name, str(default))
    try:
        value = int(raw)
    except (ValueError, TypeError):
        raise ValueError(f"{name} must be an integer between {lower} and {upper}") from None
    if not lower <= value <= upper:
        raise ValueError(f"{name} must be between {lower} and {upper}")
    return value


@dataclass(frozen=True)
class RoleSettings:
    provider: str = "offline"
    model: str = "none-rule-based"
    timeout_seconds: int = 60
    max_turns: int = 12
    max_tokens: int = 4096

    def __post_init__(self):
        if self.provider not in PROVIDERS:
            raise ValueError("provider must be offline, gemini, anthropic, or openai")
        if not isinstance(self.model, str) or not self.model.strip() or len(self.model) > 200 or any(ord(c) < 32 for c in self.model):
            raise ValueError("model must contain 1-200 printable characters")
        if self.provider != "offline" and (self.model == "none-rule-based" or _PLACEHOLDER.search(self.model)):
            raise ValueError("Set a real model identifier before enabling a live provider; placeholder models cannot run")
        for name, lower, upper in (("timeout_seconds", 1, 300), ("max_turns", 1, 64), ("max_tokens", 128, 32768)):
            value = getattr(self, name)
            if type(value) is not int or not lower <= value <= upper:
                raise ValueError(f"{name} must be an integer between {lower} and {upper}")

    def to_dict(self) -> dict:
        return {"provider": self.provider, "model": self.model, "timeout_seconds": self.timeout_seconds,
                "max_turns": self.max_turns, "max_tokens": self.max_tokens}


@dataclass(frozen=True)
class TeamSettings:
    roles: Mapping[str, RoleSettings] = field(default_factory=lambda: MappingProxyType({role: RoleSettings() for role in ROLES}))
    max_requests: int = 128
    max_concurrency: int = 6

    def __post_init__(self):
        if not isinstance(self.roles, Mapping) or set(self.roles) != set(ROLES):
            raise ValueError("roles must contain exactly the six ToolShield roles")
        if any(not isinstance(value, RoleSettings) for value in self.roles.values()):
            raise ValueError("each role must have RoleSettings")
        object.__setattr__(self, "roles", MappingProxyType(dict(self.roles)))
        for name, upper in (("max_requests", 1024), ("max_concurrency", 16)):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= upper:
                raise ValueError(f"{name} must be an integer between 1 and {upper}")

    @classmethod
    def from_env(cls) -> "TeamSettings":
        provider = os.environ.get("TOOLSHIELD_AGENT_PROVIDER", "offline").strip().lower()
        common_model = os.environ.get("TOOLSHIELD_AGENT_MODEL", "").strip()
        roles = {}
        for role in ROLES:
            prefix = f"TOOLSHIELD_{role.upper()}_"
            chosen_provider = os.environ.get(prefix + "PROVIDER", "").strip().lower() or provider
            chosen_model = os.environ.get(prefix + "MODEL", "").strip() or common_model
            if chosen_provider == "offline":
                chosen_model = "none-rule-based"
            if not chosen_model:
                raise ValueError(f"{prefix}MODEL or TOOLSHIELD_AGENT_MODEL must be set for a live provider")
            roles[role] = RoleSettings(chosen_provider, chosen_model,
                _integer(prefix + "TIMEOUT_SECONDS", _integer("TOOLSHIELD_AGENT_TIMEOUT_SECONDS", 60, 1, 300), 1, 300),
                _integer(prefix + "MAX_TURNS", _integer("TOOLSHIELD_AGENT_MAX_TURNS", 12, 1, 64), 1, 64),
                _integer(prefix + "MAX_TOKENS", _integer("TOOLSHIELD_AGENT_MAX_TOKENS", 12000 if role == "patch" else 4096, 128, 32768), 128, 32768))
        return cls(roles, _integer("TOOLSHIELD_TEAM_MAX_REQUESTS", 128, 1, 1024),
                   _integer("TOOLSHIELD_TEAM_MAX_CONCURRENCY", 6, 1, 16))

    def for_role(self, role: str) -> RoleSettings:
        if role not in ROLES:
            raise ValueError("Unknown ToolShield agent role")
        return self.roles[role]

    def to_dict(self) -> dict:
        return {"roles": {role: self.roles[role].to_dict() for role in ROLES},
                "max_requests": self.max_requests, "max_concurrency": self.max_concurrency,
                "model_availability_verified": False}

    def status(self) -> dict:
        """Configuration only. Does not contact a provider or read credential files."""
        return self.to_dict()
