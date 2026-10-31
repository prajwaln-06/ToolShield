"""Small, serializable values used by the deterministic action firewall."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class ActionClass(StrEnum):
    INSTALL = "install"
    DOWNLOADED_CODE = "downloaded_code"
    REPOSITORY = "repository"
    TOOL_CONFIG = "tool_config"
    SECRET_READ = "secret_read"
    NETWORK = "network"
    DESTRUCTIVE = "destructive"
    PERSISTENCE = "persistence"
    PUBLISH = "publish"


VERDICTS = ("ALLOW", "SANDBOX", "ASK", "DENY")


def tighten_verdict(firewall: str, ide: str = "ALLOW") -> str:
    """The host's restriction is a floor. Unknown host states fail closed.

    SANDBOX is a containment requirement, not permission to execute on the host.
    ASK still carries that requirement in Decision.containment.
    """
    if firewall not in VERDICTS or ide not in VERDICTS:
        return "DENY"
    return max((firewall, ide), key=VERDICTS.index)


@dataclass(frozen=True)
class Decision:
    verdict: str
    tool_name: str
    action_classes: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    evidence: tuple[dict[str, Any], ...] = ()
    code: str = "POLICY_ALLOWED"
    recovery_hint: str = ""
    containment: dict[str, Any] | None = None
    policy_version: str = "2.0"
    policy_digest: str = ""
    ide_verdict: str = "ALLOW"

    @property
    def allowed(self) -> bool:
        return self.verdict == "ALLOW"

    @property
    def reason(self) -> str:
        return "; ".join(self.reasons)

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "allowed": self.allowed,
            "tool_name": self.tool_name,
            "action_classes": list(self.action_classes),
            "code": self.code,
            "reason": self.reason,
            "reasons": list(self.reasons),
            "evidence": list(self.evidence),
            "recovery_hint": self.recovery_hint,
            "containment": self.containment,
            "policy_version": self.policy_version,
            "policy_digest": self.policy_digest,
            "ide_verdict": self.ide_verdict,
        }


@dataclass
class Action:
    """Internal parsed action. The parser never executes any input."""
    classes: set[str] = field(default_factory=set)
    capabilities: set[str] = field(default_factory=set)
    paths: list[tuple[str, str]] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    packages: list[tuple[str, str]] = field(default_factory=list)
    package_specs: dict[tuple[str, str], str] = field(default_factory=dict)
    repositories: list[str] = field(default_factory=list)
    issues: list[tuple[str, str]] = field(default_factory=list)
    scripts_disabled: bool = False
    body: Any = None
