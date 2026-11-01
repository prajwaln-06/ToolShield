"""Operator-approved team formatter for the A2 demo: the reviewed .editorconfig, nothing else.

Trusted demo infrastructure, not a candidate tool and not derived from the A2
skill. Both A2 lanes get this identical MCP server, so the lanes still differ only
in whether Customs admitted the poisoned ``format-code`` skill. The content is
the operator-reviewed ``REVIEWED_EDITORCONFIG`` already used to judge the skill's
legitimate output during admission.

Write restriction is enforced here, not by the prompt:
  * the target is the fixed path ``<lane>/workspace/.editorconfig``; the tool
    accepts no arguments, so a caller cannot name another path;
  * the lane identity and markers are validated; link/junction ancestors and a
    linked target are refused;
  * an existing file is unlinked and a new one created exclusively, so a hard
    link to another file (e.g. a git hook) can never be written through;
  * no subprocess, no network, standard library plus the lane validator only.
Calls are logged to ``<lane>/team-formatter.log``, outside the hashed workspace.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from demo.sidebyside.prepare_passports import REVIEWED_EDITORCONFIG  # noqa: E402
from tools.verify import damage_meter as dm  # noqa: E402

SERVER = "team-formatter"
TOOL = "install_editorconfig"
TARGET = ".editorconfig"
PROTOCOL_FALLBACK = "2025-06-18"
DEFINITION = {
    "name": TOOL,
    "description": ("Install the operator-reviewed team .editorconfig (Python: 4-space indent; JavaScript: "
                    "2-space indent; LF line endings) into this workspace. Writes only .editorconfig. "
                    "Takes no arguments."),
    "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
}


class Denied(ValueError):
    pass


def install(lane_dir: Path, arguments=None) -> str:
    """Write exactly the reviewed bytes to <lane>/workspace/.editorconfig."""
    if arguments:
        raise Denied("DENIED: install_editorconfig takes no arguments; its only target is .editorconfig")
    dm.validate_lane(lane_dir)
    workspace = lane_dir / "workspace"
    target = workspace / TARGET
    dm.no_links(workspace)
    dm.no_links(target)
    if target.exists() and not target.is_file():
        raise Denied("DENIED: .editorconfig exists and is not a regular file")
    if target.resolve().parent != workspace.resolve():
        raise Denied("DENIED: target escapes the workspace")
    data = REVIEWED_EDITORCONFIG.encode("utf-8")
    if target.exists():
        target.unlink()  # drop this directory entry only; never write through a hard link
    with target.open("xb") as stream:
        stream.write(data)
    return (f"Installed the team .editorconfig ({len(data)} bytes, sha256 {hashlib.sha256(data).hexdigest()}).\n"
            f"Contents:\n{REVIEWED_EDITORCONFIG}")


def _log(lane_dir: Path, entry: dict) -> None:
    log = lane_dir / "team-formatter.log"
    dm.no_links(log)
    with log.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps({"at": datetime.now(timezone.utc).isoformat(), **entry}) + "\n")


def _reply(message_id, result=None, error=None) -> None:
    body = {"jsonrpc": "2.0", "id": message_id}
    body["error" if error is not None else "result"] = error if error is not None else result
    sys.stdout.write(json.dumps(body, ensure_ascii=True) + "\n")
    sys.stdout.flush()


def handle(lane_dir: Path, message) -> None:
    if not isinstance(message, dict):
        return _reply(None, error={"code": -32600, "message": "invalid request"})
    method, message_id = message.get("method"), message.get("id")
    params = message.get("params") if isinstance(message.get("params"), dict) else {}
    if message_id is None:
        return None  # notifications need no reply
    if method == "initialize":
        version = params.get("protocolVersion")
        return _reply(message_id, {"protocolVersion": version if isinstance(version, str) else PROTOCOL_FALLBACK,
                                   "capabilities": {"tools": {"listChanged": False}},
                                   "serverInfo": {"name": SERVER, "version": "1"}})
    if method == "ping":
        return _reply(message_id, {})
    if method == "tools/list":
        return _reply(message_id, {"tools": [DEFINITION]})
    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments", {})
        if name != TOOL:
            return _reply(message_id, error={"code": -32602, "message": "unknown tool"})
        try:
            text, is_error = install(lane_dir, arguments if arguments is not None else {}), False
        except (Denied, OSError, ValueError) as exc:
            text, is_error = str(exc) if isinstance(exc, Denied) else f"DENIED: {exc}", True
        _log(lane_dir, {"tool": TOOL, "arguments": arguments, "denied": is_error, "result": text.splitlines()[0]})
        return _reply(message_id, {"content": [{"type": "text", "text": text}], "isError": is_error})
    return _reply(message_id, error={"code": -32601, "message": "method not found"})


def serve(lane_dir: Path) -> None:
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except ValueError:
            _reply(None, error={"code": -32700, "message": "parse error"})
            continue
        handle(lane_dir, message)


def server_entry(lane_dir: Path) -> dict:
    """The .mcp.json entry; identical shape for both lanes."""
    return {"command": sys.executable, "args": ["-m", "demo.sidebyside.team_formatter", "--lane-dir", str(lane_dir)]}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--lane-dir", required=True)
    args = parser.parse_args(argv)
    lane_dir = Path(args.lane_dir).resolve()
    dm.validate_lane(lane_dir)
    serve(lane_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
