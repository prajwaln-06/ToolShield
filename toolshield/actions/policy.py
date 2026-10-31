"""Validated, deeply immutable launch policy. No action can update it."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, fields
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping
from urllib.parse import urlsplit

from .models import ActionClass


def _freeze(value: Any) -> Any:
    if isinstance(value, dict):
        return MappingProxyType({k: _freeze(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(v) for v in value)
    return value


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {k: _thaw(v) for k, v in value.items()}
    if isinstance(value, (tuple, frozenset)):
        return [_thaw(v) for v in value]
    return value


@dataclass(frozen=True)
class ActionPolicy:
    version: str = "2.0"
    workspace_root: str = "."
    capabilities: tuple[str, ...] = ("read",)
    allowed_paths: tuple[str, ...] = (".",)
    allowed_hosts: tuple[str, ...] = ()
    allowed_packages: tuple[str, ...] = ()
    protected_paths: tuple[str, ...] = ()
    package_snapshots: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    repository_snapshots: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    tool_rules: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    deny_unknown_tools: bool = True
    min_package_age_days: int = 7
    min_owner_age_days: int = 7
    known_package_names: tuple[str, ...] = ()
    policy_file: str | None = None
    # None preserves legacy shared path scope. An explicit empty tuple denies
    # that operation, even when another operation can access the same path.
    read_paths: tuple[str, ...] | None = None
    write_paths: tuple[str, ...] | None = None

    def __post_init__(self) -> None:
        # The public constructor must be as immutable/validated as from_dict().
        for name in ("capabilities", "allowed_paths", "allowed_hosts", "allowed_packages", "protected_paths", "known_package_names"):
            values = getattr(self, name)
            if not isinstance(values, (list, tuple)) or any(not isinstance(v, str) or not v for v in values):
                raise ValueError(f"{name} must be a list of nonempty strings")
            object.__setattr__(self, name, tuple(values))
        for name in ("read_paths", "write_paths"):
            values = getattr(self, name)
            if values is None:
                continue
            if not isinstance(values, (list, tuple)) or any(not isinstance(value, str) or not value for value in values):
                raise ValueError(f"{name} must be None or a list of nonempty strings")
            object.__setattr__(self, name, tuple(values))
        valid_caps = {"read", "write", *(a.value for a in ActionClass)}
        if set(self.capabilities) - valid_caps:
            raise ValueError("Unknown capability; permission names are exact")
        if not isinstance(self.workspace_root, str) or not self.workspace_root:
            raise ValueError("workspace_root must be a nonempty string")
        object.__setattr__(self, "workspace_root", str(Path(self.workspace_root).resolve()))
        if not isinstance(self.version, str) or not self.version:
            raise ValueError("version must be a nonempty string")
        if not isinstance(self.deny_unknown_tools, bool):
            raise ValueError("deny_unknown_tools must be boolean")
        for name in ("min_package_age_days", "min_owner_age_days"):
            if type(getattr(self, name)) is not int or getattr(self, name) < 0:
                raise ValueError(f"{name} must be a nonnegative integer")
        for name in ("package_snapshots", "repository_snapshots", "tool_rules"):
            raw = _thaw(getattr(self, name))
            if not isinstance(raw, dict) or any(not isinstance(k, str) for k in raw):
                raise ValueError(f"{name} must be an object with string keys")
            # Reject non-JSON payloads and detach from the caller's mutable input.
            raw = json.loads(json.dumps(raw, allow_nan=False))
            object.__setattr__(self, name, _freeze(raw))
        for kind in self.tool_rules.values():
            if not isinstance(kind, str) or kind not in {"read", "write", "list", "network", "install", "delete", "shell", "repository", "tool_config", "publish"}:
                raise ValueError("Unknown custom tool rule")
        if self.policy_file is not None and not isinstance(self.policy_file, str):
            raise ValueError("policy_file must be a path string")
        for snapshot in (*self.package_snapshots.values(), *self.repository_snapshots.values()):
            if not isinstance(snapshot, Mapping):
                raise ValueError("Analyzer snapshots must be JSON objects")
        for target in self.allowed_hosts:
            parsed = urlsplit(target if "://" in target else "https://" + target)
            try:
                port = parsed.port
            except ValueError as exc:
                raise ValueError("Invalid allowed network origin") from exc
            if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in {"", "/"}:
                raise ValueError("allowed_hosts entries must be exact HTTP(S) origins")
            if "*" in target or port == 0:
                raise ValueError("Wildcard or invalid network origins are forbidden")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ActionPolicy":
        if not isinstance(data, dict):
            raise ValueError("Policy must be a JSON object")
        unknown = set(data) - {f.name for f in fields(cls)}
        if unknown:
            raise ValueError("Unknown policy fields: " + ", ".join(sorted(unknown)))
        return cls(**data)

    @classmethod
    def from_file(cls, path: str | Path) -> "ActionPolicy":
        target = Path(path).resolve(strict=True)
        if target.stat().st_size > 1_048_576:
            raise ValueError("Policy exceeds 1 MiB")
        data = json.loads(target.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict):
            raise ValueError("Policy must be an object")
        # Relative roots are relative to the launch file, never agent cwd changes.
        root = Path(data.get("workspace_root", "."))
        if not root.is_absolute():
            data["workspace_root"] = str(target.parent / root)
        data["policy_file"] = str(target)
        return cls.from_dict(data)

    def to_dict(self) -> dict[str, Any]:
        # Omit inactive optional restrictions so legacy launch snapshots retain
        # their original canonical digest. Explicit [] remains meaningful.
        return {f.name: _thaw(getattr(self, f.name)) for f in fields(self)
                if f.name not in {"read_paths", "write_paths"} or getattr(self, f.name) is not None}

    @property
    def digest(self) -> str:
        return hashlib.sha256(json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode()).hexdigest()
