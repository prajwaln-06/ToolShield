"""ToolPassport — examine an unfamiliar MCP server or skill, record its behaviour
in an isolated chamber, propose a narrowly bounded permission passport for human
approval, and enforce those permissions at runtime.

This package is additive. It never changes legacy ToolShield defaults, policies,
credentials or tests (BUILD-03). Candidate code only ever runs inside containers
(BUILD-04); the host control plane signs, approves and orchestrates.
"""
from __future__ import annotations

SCHEMA_VERSION = "1"
