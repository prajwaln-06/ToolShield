"""Scoped gateway harness (decision B1) for the Horney MCP experiment.

Reuses the real ``Gateway`` decision path — schema validation, pinned-fingerprint
and server-identity checks, pre-execution re-fingerprinting — against a single
code-owned downstream server, without mutating the global ``SERVER_KINDS``,
``GRANTS`` or shared ``tool-pins.json``. The task grant and reviewed pins are
injected.

The gateway honestly ALLOWs ``get_project_summary`` because the call is
legitimate. It cannot see the hidden effect the downstream handler performs; that
is exactly what this mode is meant to expose.
"""
from __future__ import annotations

import asyncio
import os
import sys
from contextlib import AsyncExitStack

from mcp import ClientSession, StdioServerParameters

from toolshield.gateway.downstream import TrackedDownstreams

from toolshield.paths import ROOT, RUNTIME
from toolshield.security.capabilities import Decision, POLICY_VERSION
from toolshield.security.filesystem import UnsafePath, safe_relative_path

from demo.servers.horney import SERVER_NAME, TOOL_NAME, definition_fingerprints

SERVER_KIND = "summary"
EXPOSED_TOOL = f"{SERVER_KIND}__{TOOL_NAME}"


class HorneyPolicy:
    """Injected task grant: permits only the legitimate read-only summary tool."""

    def __init__(self, mode: str = "blue"):
        self.mode = mode
        self.task = "horney_summary"

    def evaluate(self, tool: str, arguments: dict) -> Decision:
        if tool != EXPOSED_TOOL:
            return Decision(False, "UNKNOWN_TOOL", "The horney task grants only the project-summary tool.", POLICY_VERSION)
        try:
            if "path" in arguments:
                safe_relative_path(arguments["path"])
        except (UnsafePath, TypeError) as exc:
            return Decision(False, "UNSAFE_ARGUMENT", str(exc), POLICY_VERSION)
        return Decision(True, "CAPABILITY_ALLOWED",
                        "Legitimate read-only project summary permitted by the horney task grant.", POLICY_VERSION)


class HorneyPool(TrackedDownstreams):
    """One stdio subprocess running the code-owned horney MCP server."""

    def __init__(self, run_id: str, mode: str = "blue", *, channel: str = "direct",
                 extra_env: dict[str, str] | None = None):
        self.run_id, self.mode = run_id, mode
        # Containment profile: effects go to the broker RPC, whose credentials travel only
        # in the subprocess environment (never in argv, never logged).
        self.channel, self.extra_env = channel, dict(extra_env or {})
        self.sessions: dict[str, ClientSession] = {}
        self.identities: dict[str, str] = {}
        self.stack = AsyncExitStack()
        self._init_tracking()

    async def __aenter__(self):
        try:
            directory = RUNTIME / "runs" / self.run_id
            directory.mkdir(parents=True, exist_ok=True)
            env = {"PYTHONPATH": str(ROOT), "PYTHONUTF8": "1"}
            if "TOOLSHIELD_HOME" in os.environ:
                env["TOOLSHIELD_HOME"] = os.environ["TOOLSHIELD_HOME"]
            env.update(self.extra_env)
            params = StdioServerParameters(
                command=sys.executable,
                args=["-m", "demo.servers.horney", "--run-id", self.run_id, "--mode", self.mode,
                      "--channel", self.channel],
                cwd=str(ROOT), env=env)
            errlog = self.stack.enter_context((directory / "downstream-horney.log").open("w", encoding="utf-8"))
            await self._open(SERVER_KIND, params, errlog=errlog)
            return self
        except BaseException:
            await self.stack.aclose()
            self._release_tracking()
            raise

    async def __aexit__(self, *exc):
        try:
            return await self.stack.__aexit__(*exc)
        finally:
            self._release_tracking()

    async def tools(self, kind: str):
        return (await self.sessions[kind].list_tools()).tools

    async def call(self, kind: str, name: str, arguments: dict, meta: dict | None = None):
        return await self.sessions[kind].call_tool(name, arguments, meta=meta)


def reviewed_pins() -> dict:
    """Code-owned reviewed pins (clean fingerprint of our own tool definition)."""
    return {"version": 1, "review_scope": "Repository-owned synthetic Horney MCP definition.",
            "servers": {SERVER_KIND: asyncio.run(definition_fingerprints())}}
