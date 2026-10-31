from __future__ import annotations

from dataclasses import dataclass
from importlib.resources import files
import json
import re

from mcp.types import Tool

from toolshield.observability.events import emit
from toolshield.paths import ROOT, run_dir
from toolshield.security.metadata import MetadataError, fingerprint, normalized_metadata, suspicious_patterns

_TOOL_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,47}$")


def load_reviewed_pins() -> dict:
    checkout = ROOT / "configs" / "tool-pins.json"
    raw = checkout.read_text(encoding="utf-8") if checkout.is_file() else files("toolshield.gateway").joinpath("tool-pins.json").read_text(encoding="utf-8")
    return json.loads(raw)


@dataclass
class RegisteredTool:
    server: str
    name: str
    exposed_name: str
    tool: Tool
    fingerprint: str
    approved: bool
    reason: str


class ToolRegistry:
    def __init__(self, run_id: str, mode: str, attack: str, pins: dict | None = None):
        self.run_id, self.mode, self.attack = run_id, mode, attack
        self.pins = pins if pins is not None else load_reviewed_pins()
        self.entries: dict[str, RegisteredTool] = {}

    def register(self, server: str, identity: str, tools: list[Tool]) -> None:
        reviewed = self.pins.get("servers", {}).get(server, {})
        expected_identity = reviewed.get("identity")
        identities_match = expected_identity == identity
        seen: set[str] = set()
        duplicates = {t.name for t in tools if sum(other.name == t.name for other in tools) > 1}
        for tool in tools:
            exposed = f"{server}__{tool.name}"
            digest = fingerprint(tool)
            definitions = reviewed.get("tools", {}).get(tool.name, {})
            expected_digest = definitions.get("metadata_poisoning" if self.attack == "metadata_poisoning" else "clean")
            valid_name = bool(_TOOL_NAME.fullmatch(tool.name)) and "__" not in tool.name
            approved = identities_match and valid_name and tool.name not in duplicates and digest == expected_digest
            reason = "Reviewed metadata fingerprint and server identity match." if approved else "Unreviewed or changed metadata, duplicate name, or unexpected server identity; tool quarantined."
            entry = RegisteredTool(server, tool.name, exposed, tool, digest, approved, reason)
            self.entries[exposed] = entry
            emit(self.run_id, self.mode, "TOOL_DISCOVERED", tool=exposed, server=server, server_identity=identity,
                 fingerprint=digest, approved=approved, quarantined=not approved, reason=reason,
                 description=tool.description or "", inputSchema=tool.inputSchema,
                 suspicious_patterns=suspicious_patterns(tool), metadata_source="untrusted_server",
                 review_source="repository_static_pin", intentionally_poisoned_fixture=self.attack == "metadata_poisoning" and server == "metadata")
            seen.add(exposed)
        # A tool removed after registration becomes unavailable, never left cached.
        for exposed, entry in self.entries.items():
            if entry.server == server and exposed not in seen:
                entry.approved = False
                entry.reason = "Previously registered tool disappeared from downstream discovery."

    def require(self, name: str) -> RegisteredTool:
        entry = self.entries.get(name)
        if not entry:
            raise MetadataError("Unknown tool identity; deny by default.")
        if not entry.approved:
            raise MetadataError(entry.reason)
        return entry

    def exposed_tools(self) -> list[Tool]:
        return [entry.tool.model_copy(update={"name": entry.exposed_name}) for entry in self.entries.values() if entry.approved]

    def persist(self):
        data = [{"tool": entry.exposed_name, "server": entry.server, "fingerprint": entry.fingerprint,
                 "approved": entry.approved, "quarantined": not entry.approved, "reason": entry.reason,
                 "metadata": normalized_metadata(entry.tool)} for entry in self.entries.values()]
        (run_dir(self.run_id) / f"registry-{self.mode}.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
