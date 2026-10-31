"""Client configuration for Claude Code and Claude Desktop.

Generated output never contains a credential and is never written into a
client's own configuration: the operator reviews and applies it. Formats follow
the official documentation:

* Claude Code connects directly over Streamable HTTP ("type": "http"). The
  bearer credential comes either from ``claude mcp add --header`` (stored by
  Claude Code in ~/.claude.json) or from ``${SENTINEL_CLAUDE_CODE_TOKEN}``
  expansion, which is documented for ``.mcp.json`` headers.
  https://code.claude.com/docs/en/mcp
* Claude Desktop's ``claude_desktop_config.json`` launches local stdio servers,
  and its remote Connectors run from Anthropic's cloud and cannot reach
  127.0.0.1, so Desktop uses the stdio bridge in ``bridge.py``.
  https://modelcontextprotocol.io/docs/develop/connect-local-servers
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from toolshield.paths import ROOT

from .identity import token_path

SERVER_NAME = "toolshield-sentinel"
TOKEN_ENV = "SENTINEL_CLAUDE_CODE_TOKEN"
EXPOSED_TOOL = "summary__get_project_summary"
CLIENTS = ("claude-code", "claude-desktop")


def endpoint(port: int) -> str:
    if not 1024 <= int(port) <= 65535:
        raise ValueError("Port must be between 1024 and 65535.")
    return f"http://127.0.0.1:{int(port)}/mcp"


def _token_file(state_dir: Path, label: str) -> Path:
    path = token_path(state_dir, label).resolve()
    if not path.is_file():
        raise ValueError(f"No credential for '{label}' in {state_dir}; run `toolshield sentinel init` first.")
    return path


def _ps(value: str) -> str:
    """Single-quoted PowerShell literal."""
    return "'" + value.replace("'", "''") + "'"


def claude_code(port: int, state_dir: Path) -> dict:
    url = endpoint(port)
    token_file = _token_file(state_dir, "claude-code")
    read_token = f"(Get-Content -Raw {_ps(str(token_file))}).Trim()"
    return {
        "client": "claude-code", "server_name": SERVER_NAME, "transport": "http", "url": url,
        "tool_name_in_claude_code": f"mcp__{SERVER_NAME}__{EXPOSED_TOOL}",
        "option_a_claude_mcp_add": {
            "description": "Register for this project only (local scope). Claude Code stores the header in ~/.claude.json.",
            "powershell": f'claude mcp add --transport http --scope local {SERVER_NAME} {url} '
                          f'--header "Authorization: Bearer $({read_token})"',
            "remove": f"claude mcp remove --scope local {SERVER_NAME}",
        },
        "option_b_mcp_json": {
            "description": (f"Merge into a project's .mcp.json. The credential is read from the {TOKEN_ENV} "
                            "environment variable at connection time; Claude Code asks once before using "
                            "project-scoped servers."),
            "set_environment_powershell": f"$env:{TOKEN_ENV} = {read_token}",
            "mcp_json": {"mcpServers": {SERVER_NAME: {"type": "http", "url": url,
                                                      "headers": {"Authorization": f"Bearer ${{{TOKEN_ENV}}}"}}}},
        },
        "verify": ["claude mcp list    (expect: toolshield-sentinel ... Connected)",
                   "toolshield sentinel verify --run-id <run-id>    (expect a session with client_principal claude-code)"],
        "notes": ["Sentinel must be running (`toolshield sentinel serve --run-id <id>`) before Claude Code connects.",
                  "With an Authorization header configured, a 401 is reported as a failed connection; "
                  "Claude Code does not start OAuth for it."],
    }


def _desktop_locations() -> tuple[Path, bool, Path]:
    """(config file, whether it exists, logs directory) for the installed Claude Desktop.

    Locations, most specific first:
    * Microsoft Store (MSIX) build 4.4212, as observed: user data in
      ``%LOCALAPPDATA%\\Claude-Data\\claude_<package id>`` and logs in ``%LOCALAPPDATA%\\Claude\\logs``.
    * MSIX file-system virtualization: ``%LOCALAPPDATA%\\Packages\\Claude_*\\LocalCache\\Roaming\\Claude``.
    * The documented classic location: ``%APPDATA%\\Claude`` (and its ``logs``).
    The file Desktop itself created is preferred; Settings > Developer > Edit Config opens it.
    """
    appdata = Path(os.environ.get("APPDATA", "%APPDATA%"))
    local = Path(os.environ.get("LOCALAPPDATA", "%LOCALAPPDATA%"))
    name = "claude_desktop_config.json"
    candidates = [*sorted((local / "Claude-Data").glob(f"claude_*/{name}"), key=_mtime, reverse=True),
                  *sorted((local / "Packages").glob(f"Claude_*/LocalCache/Roaming/Claude/{name}"), key=_mtime,
                          reverse=True),
                  appdata / "Claude" / name]
    config = next((path for path in candidates if path.is_file()), appdata / "Claude" / name)
    logs = next((path for path in (local / "Claude" / "logs", appdata / "Claude" / "logs") if path.is_dir()),
                appdata / "Claude" / "logs")
    return config, config.is_file(), logs


def _mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0


def claude_desktop(port: int, state_dir: Path, *, python: str | None = None, root: Path = ROOT) -> dict:
    url = endpoint(port)
    token_file = _token_file(state_dir, "claude-desktop")
    entry = {"command": str(Path(python or sys.executable).absolute()),
             "args": ["-m", "toolshield.sentinel.bridge", "--url", url, "--token-file", str(token_file)],
             "env": {"PYTHONPATH": str(Path(root).resolve()), "PYTHONUTF8": "1"}}
    config_file, config_found, logs = _desktop_locations()
    return {
        "client": "claude-desktop", "server_name": SERVER_NAME, "transport": "stdio bridge -> http", "url": url,
        "claude_desktop_config": {"mcpServers": {SERVER_NAME: entry}},
        "config_file": str(config_file),
        "config_file_found": config_found,
        "logs": str(logs / f"mcp-server-{SERVER_NAME}.log"),
        "verify": ["Restart Claude Desktop fully after editing its config.",
                   "Ask Claude to summarize the synthetic project with the toolshield-sentinel tool.",
                   "toolshield sentinel verify --run-id <run-id>    (expect a session with client_principal "
                   "claude-desktop and asserted_bridge toolshield-sentinel-bridge/...)"],
        "notes": ["Merge the mcpServers entry into the existing file; do not replace other servers.",
                  "config_file is the configuration Desktop itself created, when found. The Microsoft Store "
                  "(MSIX) build keeps it under %LOCALAPPDATA%\\Claude-Data\\claude_<package id>; "
                  "Desktop's Settings > Developer > Edit Config opens the right file in every case.",
                  "Quit Claude Desktop completely before editing, so it cannot rewrite the file on exit.",
                  "Desktop integration is unverified until a real Desktop connection and invocation are observed."],
    }


def generate(client: str, port: int, state_dir: Path) -> dict:
    if client == "claude-code":
        return claude_code(port, state_dir)
    if client == "claude-desktop":
        return claude_desktop(port, state_dir)
    raise ValueError(f"Unknown client; choose one of: {', '.join(CLIENTS)}.")


def client_fragment(config: dict) -> dict:
    """The JSON a client actually reads (no credential inside)."""
    if config["client"] == "claude-code":
        return config["option_b_mcp_json"]["mcp_json"]
    return config["claude_desktop_config"]


def write_fragment(config: dict, out: Path) -> str:
    out = Path(out)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # never overwrite an existing file
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(client_fragment(config), indent=2) + "\n")
    return str(out.resolve())
