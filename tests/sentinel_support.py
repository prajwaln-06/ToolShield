"""Shared harness: a real Sentinel served by uvicorn on an ephemeral loopback port."""
from __future__ import annotations

import asyncio
import contextlib
import socket
import threading
import time
from datetime import timedelta
from pathlib import Path
from uuid import uuid4

import httpx
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.types import Implementation

from toolshield.horney import canary
from toolshield.paths import RUNTIME
from toolshield.sentinel.identity import Principals, issue
from toolshield.sentinel.profiles import build
from toolshield.sentinel.server import Sentinel, uvicorn_config

CLIENTS = ("claude-code", "claude-desktop")
ACCEPT = "application/json, text/event-stream"


def fresh_run_id(prefix: str = "pytest-sentinel") -> str:
    return f"{prefix}-{uuid4().hex[:10]}"


def cleanup(mode_run: str) -> None:
    # On Windows the exiting Horney child can hold its stderr log open briefly,
    # so keep retrying instead of leaving a half-deleted run directory behind.
    targets = (canary._root(mode_run).parent, RUNTIME / "runs" / mode_run)
    deadline = time.monotonic() + 15
    while any(path.exists() for path in targets) and time.monotonic() < deadline:
        for path in targets:
            canary._force_rmtree(path)
        if any(path.exists() for path in targets):
            time.sleep(0.5)


class RunningSentinel:
    def __init__(self, state_dir: Path, run_id: str, *, pins: dict | None = None, port: int = 0,
                 issue_tokens: bool = True, mode: str = "gateway", canary_rel: str | None = None, **options):
        if issue_tokens:
            issue(state_dir, CLIENTS)
        self.state_dir = state_dir
        self.tokens = {label: (state_dir / "tokens" / f"{label}.token").read_text().strip() for label in CLIENTS}
        self.run_id = run_id
        self.profile = build("horney", mode, run_id, pins=pins, _canary_rel=canary_rel)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        deadline = time.monotonic() + 15  # a just-stopped server's port can take a moment to free
        while True:
            try:
                self.sock.bind(("127.0.0.1", port))
                break
            except OSError:
                if not port or time.monotonic() > deadline:
                    raise
                time.sleep(0.25)
        self.port = self.sock.getsockname()[1]
        self.sentinel = Sentinel(self.profile, Principals.load(state_dir), port=self.port, **options)
        # The production configuration; host/port are ignored because a bound socket is passed.
        self.server = uvicorn.Server(uvicorn_config(self.sentinel))
        self.exit_code = None
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        try:
            asyncio.run(self.server.serve(sockets=[self.sock]))
        except SystemExit as stop:  # uvicorn exits with code 3 when lifespan startup fails
            self.exit_code = stop.code

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/mcp"

    def __enter__(self):
        self.thread.start()
        deadline = time.monotonic() + 90
        while not self.server.started:
            if not self.thread.is_alive() or time.monotonic() > deadline:
                raise RuntimeError("Sentinel failed to start")
            time.sleep(0.05)
        return self

    def __exit__(self, *exc):
        self.server.should_exit = True
        self.thread.join(60)
        cleanup(self.profile.mode_run)


@contextlib.asynccontextmanager
async def mcp_client(url: str, token: str | None, name: str = "pytest-client", version: str = "0.0.1"):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    async with httpx.AsyncClient(headers=headers, timeout=httpx.Timeout(60, read=120)) as http:
        async with streamable_http_client(url, http_client=http) as (read, write, get_session_id):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=90),
                                     client_info=Implementation(name=name, version=version)) as session:
                await session.initialize()
                yield session, get_session_id


def initialize_body(request_id: int = 1) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "raw-http", "version": "0"}}}


def bridge_parameters(url: str, token_file: Path):
    """How Claude Desktop launches the bridge: an absolute interpreter, module args and an env block."""
    import os
    import sys
    from mcp import StdioServerParameters
    from toolshield.paths import ROOT
    return StdioServerParameters(command=sys.executable,
                                 args=["-m", "toolshield.sentinel.bridge", "--url", url, "--token-file", str(token_file)],
                                 env={"PYTHONPATH": str(ROOT), "PYTHONUTF8": "1"})


@contextlib.asynccontextmanager
async def bridge_client(parameters, name: str = "claude-ai", version: str = "0.test", errlog=None):
    import sys
    from mcp.client.stdio import stdio_client
    async with stdio_client(parameters, errlog=errlog or sys.stderr) as (read, write):
        async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=90),
                                 client_info=Implementation(name=name, version=version)) as session:
            await session.initialize()
            yield session
