"""Sentinel MCP Gateway: the network-facing MCP integration layer of ToolShield.

Real MCP clients (Claude Code over Streamable HTTP; Claude Desktop through a
stdio bridge in a later phase) connect here. Sentinel authenticates the client,
tracks its session and each invocation, and delegates every tool decision to
the one shared ``toolshield.gateway.server.Gateway``. It is not a second policy
engine and does not control effects inside downstream servers.
"""
from __future__ import annotations

__all__ = ["identity", "profiles", "server", "audit", "cli"]
