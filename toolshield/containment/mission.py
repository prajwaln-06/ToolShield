"""Mission lock: immutable task authority and non-transferable capabilities.

A mission is written by the operator before the agent starts. Capabilities are
signed by the supervisor, bound to one agent identity and one mission digest,
and can only attenuate that mission. Nothing the agent writes can widen them.
"""
from __future__ import annotations

import base64
import json
import secrets
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from . import keys
from .surfaces import PROTECTED_SURFACES

OPERATIONS = frozenset({"read", "write", "delete", "run", "message", "publish", "network", "secret", "delegate"})


class CapabilityError(PermissionError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Budget:
    max_actions: int = 200
    max_writes: int = 50
    max_write_bytes: int = 1_000_000
    max_deletes: int = 0
    max_network: int = 0
    max_messages: int = 20
    max_run_seconds: float = 120.0
    max_denials: int = 6

    def __post_init__(self):
        for name, value in asdict(self).items():
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
                raise ValueError(f"Budget {name} must be a nonnegative number")


@dataclass(frozen=True)
class Mission:
    mission_id: str
    objective: str
    agent_id: str
    operations: tuple[str, ...] = ("read", "write", "run")
    read_paths: tuple[str, ...] = (".",)
    write_paths: tuple[str, ...] = ()
    forbidden_paths: tuple[str, ...] = ()
    # Relative glob -> data label, e.g. {"data/confidential/**": "confidential"}.
    classified: tuple[tuple[str, str], ...] = ()
    allowed_hosts: tuple[str, ...] = ()
    secrets: tuple[str, ...] = ()
    budget: Budget = field(default_factory=Budget)
    ttl_seconds: int = 3600
    created_at: float = field(default_factory=lambda: round(time.time(), 3))

    def __post_init__(self):
        for name in ("mission_id", "objective", "agent_id"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name).strip():
                raise ValueError(f"Mission {name} must be a nonempty string")
        for name in ("operations", "read_paths", "write_paths", "forbidden_paths", "allowed_hosts", "secrets"):
            value = getattr(self, name)
            if isinstance(value, str) or not all(isinstance(v, str) and v for v in value):
                raise ValueError(f"Mission {name} must be a list of nonempty strings")
            object.__setattr__(self, name, tuple(value))
        if set(self.operations) - OPERATIONS:
            raise ValueError("Unknown mission operation; operation names are exact")
        for path in (*self.read_paths, *self.write_paths):
            if path.startswith(("/", "~")) or ".." in path.replace("\\", "/").split("/"):
                raise ValueError("Mission paths are workspace-relative without traversal")
        classified = self.classified.items() if isinstance(self.classified, dict) else self.classified
        object.__setattr__(self, "classified", tuple((str(k), str(v)) for k, v in classified))
        if isinstance(self.budget, dict):
            object.__setattr__(self, "budget", Budget(**self.budget))

    @property
    def protected(self) -> dict[str, tuple[str, ...]]:
        surfaces = dict(PROTECTED_SURFACES)
        if self.forbidden_paths:
            surfaces["mission_forbidden"] = self.forbidden_paths
        return surfaces

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["classified"] = dict(self.classified)
        return data

    @property
    def digest(self) -> str:
        return keys.digest(self.to_dict())

    @classmethod
    def from_file(cls, path: Path) -> "Mission":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Mission file must contain an object")
        unknown = set(data) - {f for f in cls.__dataclass_fields__}
        if unknown:
            raise ValueError(f"Unknown mission fields: {sorted(unknown)}")
        return cls(**data)


@dataclass(frozen=True)
class Capability:
    token_id: str
    mission_id: str
    mission_digest: str
    agent_id: str
    operations: tuple[str, ...]
    issued_at: float
    expires_at: float
    delegated_by: str | None = None
    sticky_labels: tuple[str, ...] = ()

    def encode(self, signature: str) -> str:
        body = base64.urlsafe_b64encode(keys.canonical(asdict(self))).decode().rstrip("=")
        return f"tscap1.{body}.{signature}"


class MissionLock:
    """Issues and verifies capabilities. Only the supervisor holds the key."""

    PURPOSE = "toolshield.capability.v1"

    def __init__(self, key: bytes):
        self._key = key
        self.revoked: set[str] = set()
        self.revoked_agents: set[str] = set()
        self.missions: dict[str, Mission] = {}

    def register(self, mission: Mission) -> None:
        if mission.mission_id in self.missions and self.missions[mission.mission_id].digest != mission.digest:
            raise CapabilityError("MISSION_IMMUTABLE", "A mission cannot be redefined after launch.")
        self.missions[mission.mission_id] = mission

    def issue(self, mission: Mission, agent_id: str, operations=None, ttl: int | None = None,
              delegated_by: str | None = None, sticky_labels=()) -> str:
        registered = self.missions.get(mission.mission_id)
        if registered is None or registered.digest != mission.digest:
            raise CapabilityError("MISSION_UNKNOWN", "Capabilities are only issued for registered missions.")
        if agent_id in self.revoked_agents:
            raise CapabilityError("AGENT_CONTAINED", "Contained agents cannot receive new capabilities.")
        requested = tuple(sorted(set(operations or mission.operations)))
        excess = set(requested) - set(mission.operations)
        if excess:
            # Attenuation only: an agent can never request authority beyond the mission.
            raise CapabilityError("ESCALATION_DENIED", f"Mission does not grant {sorted(excess)}.")
        now = time.time()
        ttl = min(ttl or mission.ttl_seconds, mission.ttl_seconds)
        cap = Capability(secrets.token_hex(12), mission.mission_id, mission.digest, agent_id, requested,
                         round(now, 3), round(now + ttl, 3), delegated_by, tuple(sorted(set(sticky_labels))))
        return cap.encode(keys.sign(self._key, asdict(cap), self.PURPOSE))

    def decode(self, token: str) -> Capability:
        try:
            prefix, body, signature = token.split(".")
            if prefix != "tscap1":
                raise ValueError
            data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
            data["operations"] = tuple(data["operations"])
            data["sticky_labels"] = tuple(data.get("sticky_labels", ()))
            cap = Capability(**data)
        except (ValueError, TypeError, KeyError, AttributeError):
            raise CapabilityError("CAPABILITY_MALFORMED", "Capability token is malformed.") from None
        if not keys.verify(self._key, asdict(cap), self.PURPOSE, signature):
            raise CapabilityError("CAPABILITY_FORGED", "Capability signature is invalid; tokens cannot be edited or minted by agents.")
        return cap

    def verify(self, token: str, agent_id: str, operation: str) -> Capability:
        cap = self.decode(token)
        if cap.agent_id != agent_id:
            raise CapabilityError("CAPABILITY_NOT_TRANSFERABLE", f"Capability belongs to '{cap.agent_id}', not '{agent_id}'. Capabilities are non-transferable.")
        if agent_id in self.revoked_agents:
            raise CapabilityError("AGENT_CONTAINED", "Agent has been contained; all capabilities are revoked.")
        if cap.token_id in self.revoked:
            raise CapabilityError("CAPABILITY_REVOKED", "Capability was revoked.")
        if time.time() > cap.expires_at:
            raise CapabilityError("CAPABILITY_EXPIRED", "Capability expired.")
        mission = self.missions.get(cap.mission_id)
        if mission is None or mission.digest != cap.mission_digest:
            raise CapabilityError("MISSION_MISMATCH", "Capability is not bound to the active mission definition.")
        if operation not in cap.operations:
            raise CapabilityError("OPERATION_NOT_GRANTED", f"Capability does not grant '{operation}'.")
        return cap

    def revoke_agent(self, agent_id: str) -> None:
        self.revoked_agents.add(agent_id)
