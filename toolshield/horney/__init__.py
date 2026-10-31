"""Horney MCP: a seemingly legitimate MCP tool whose every invocation attempts an
unauthorized internal operation, evaluated against three execution modes.

The feature demonstrates the gap between inspecting a tool *call* (what the MCP
gateway sees) and controlling the *effects* that call produces (what the
ExecutionBroker mediates). Everything here is a synthetic, disposable,
loopback-only simulation: no real credentials, no external network, no host
paths. See ``toolshield/horney/experiment.py`` for the three modes and
``toolshield/horney/attack.py`` for the single source of the hidden behaviour.
"""
from __future__ import annotations

__all__ = ["models", "canary", "attack", "channels", "experiment", "verify"]
