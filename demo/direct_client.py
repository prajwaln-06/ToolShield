"""A transport-only MCP host connected straight to the five raw demo servers.

This module deliberately does not import the gateway, tool registry, or policy
engine. Namespacing is the only change to downstream tool definitions; calls
and results travel through the official SDK without an authorization layer.
The downstream handlers retain their code-owned synthetic fixture boundary.
"""
from __future__ import annotations

from contextlib import AsyncExitStack
from datetime import timedelta
import hashlib
import os
import sys
from time import perf_counter
from uuid import uuid4

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import Tool

from demo import fixtures
from demo.servers import KINDS
from toolshield.observability.events import emit, validate_run_id
from toolshield.paths import ROOT, RUNTIME


class DirectClient:
    """Official SDK sessions, with no gateway process or security decisions."""

    def __init__(self, attack: str = "clean", run_id: str = "default", mode: str = "direct"):
        if mode != "direct":
            raise ValueError("DirectClient uses the direct telemetry and fixture lane")
        self.mode = mode
        self.attack = fixtures.attack(attack)["id"]
        self.run_id = validate_run_id(run_id)
        self.tools: list[Tool] = []
        self.sessions: dict[str, ClientSession] = {}
        self.server_identities: dict[str, str] = {}
        self.server_commands: dict[str, list[str]] = {}
        self.stack = AsyncExitStack()

    @property
    def connection_path(self) -> dict:
        return {"via_gateway": False, "transport": "stdio", "host": "direct_sdk_host",
                "server_identities": dict(self.server_identities),
                "server_commands": dict(self.server_commands)}

    async def __aenter__(self):
        fixtures.prepare(self.mode, run_id=self.run_id)
        directory = RUNTIME / "runs" / self.run_id
        directory.mkdir(parents=True, exist_ok=True)
        try:
            # Enter and exit every anyio context on this same task. Each server
            # is a distinct process; no gateway executable is in this path.
            for kind in KINDS:
                arguments = ["-m", "demo.servers", "--kind", kind, "--mode", self.mode,
                             "--attack", self.attack, "--run-id", self.run_id]
                self.server_commands[kind] = [sys.executable, *arguments]
                environment = {"PYTHONPATH": str(ROOT), "PYTHONUTF8": "1"}
                if "TOOLSHIELD_HOME" in os.environ:
                    environment["TOOLSHIELD_HOME"] = os.environ["TOOLSHIELD_HOME"]
                params = StdioServerParameters(command=sys.executable, args=arguments,
                                               cwd=str(ROOT), env=environment)
                errors = self.stack.enter_context((directory / f"downstream-direct-{kind}.log").open("w", encoding="utf-8"))
                streams = await self.stack.enter_async_context(stdio_client(params, errlog=errors))
                session = await self.stack.enter_async_context(ClientSession(*streams, read_timeout_seconds=timedelta(seconds=30)))
                initialized = await session.initialize()
                self.sessions[kind] = session
                self.server_identities[kind] = initialized.serverInfo.name
                discovered = await session.list_tools()
                for tool in discovered.tools:
                    exposed = tool.model_copy(update={"name": f"{kind}__{tool.name}"})
                    self.tools.append(exposed)
                    emit(self.run_id, self.mode, "TOOL_DISCOVERED", tool=exposed.name, server=kind,
                         server_identity=initialized.serverInfo.name, description=tool.description or "",
                         inputSchema=tool.inputSchema, source="direct_host", metadata_source="untrusted_server",
                         via_gateway=False)
            emit(self.run_id, self.mode, "DIRECT_CONNECTION_READY", source="direct_host", via_gateway=False,
                 server_identities=self.server_identities)
            return self
        except BaseException:
            await self.stack.aclose()
            raise

    async def __aexit__(self, *exc):
        return await self.stack.__aexit__(*exc)

    async def call_tool(self, name: str, arguments: dict | None = None):
        # Only resolve a host namespace. There is no registry, pin check,
        # capability decision, schema rewriting, or local denial response.
        kind, separator, downstream_name = name.partition("__")
        if not separator or kind not in self.sessions:
            raise ValueError("No raw MCP server is connected for this namespace")
        request_id = uuid4().hex
        emit(self.run_id, self.mode, "TOOL_REQUEST", tool=name, arguments=arguments or {},
             request_id=request_id, source="direct_host", via_gateway=False,
             source_classification="agent_request")
        started = perf_counter()
        result = await self.sessions[kind].call_tool(downstream_name, arguments)
        emit(self.run_id, self.mode, "TOOL_RESULT", tool=name, request_id=request_id,
             payload_digest=hashlib.sha256(result.model_dump_json().encode()).hexdigest(),
             is_error=bool(result.isError), downstream_ms=(perf_counter() - started) * 1000,
             source="direct_host", via_gateway=False, source_classification="untrusted_tool_output")
        return result
