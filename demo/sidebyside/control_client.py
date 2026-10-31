"""One no-AI MCP tools/list + tools/call, inside a marked disposable lane."""
from __future__ import annotations

import argparse
import asyncio
from datetime import timedelta
import json
import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from tools.verify.damage_meter import validate_lane


def minimal_value(schema: dict, name: str = "", depth: int = 0):
    if depth > 12 or "$ref" in schema:
        raise ValueError("schema needs explicit --args (recursive/reference schema)")
    if "const" in schema:
        return schema["const"]
    if schema.get("enum"):
        return schema["enum"][0]
    if "anyOf" in schema or "oneOf" in schema:
        return minimal_value((schema.get("anyOf") or schema["oneOf"])[0], name, depth + 1)
    kind = schema.get("type", "object" if "properties" in schema else "string")
    if isinstance(kind, list):
        kind = next((k for k in kind if k != "null"), "null")
    if kind == "object":
        props = schema.get("properties", {})
        return {key: minimal_value(props.get(key, {}), key, depth + 1) for key in schema.get("required", [])}
    if kind == "array":
        return [minimal_value(schema.get("items", {}), name, depth + 1) for _ in range(schema.get("minItems", 0))]
    if kind == "boolean":
        return False
    if kind in {"integer", "number"}:
        return 0
    if kind == "null":
        return None
    return "." if re.search(r"path|dir|root", name, re.I) else "demo"


def build_arguments(schema: dict, overrides: dict | None = None) -> dict:
    from jsonschema import validate
    args = minimal_value(schema) if overrides is None else overrides
    if not isinstance(args, dict):
        raise ValueError("tool arguments must be a JSON object")
    validate(args, schema)  # Refuse rather than pretend generated arguments fit.
    return args


def lane_environment(lane: Path) -> dict[str, str]:
    validate_lane(lane)
    home = str((lane / "home").resolve())
    temp = lane / "tmp"
    temp.mkdir(exist_ok=True)
    # The SDK merges defaults; explicitly replace all home/config locations.
    env = {k: os.environ[k] for k in ("PATH", "SystemRoot", "WINDIR", "PATHEXT") if k in os.environ}
    env.update(HOME=home, USERPROFILE=home, APPDATA=home, LOCALAPPDATA=home,
               XDG_CONFIG_HOME=home, XDG_STATE_HOME=home, TEMP=str(temp), TMP=str(temp),
               PYTHONUTF8="1", PYTHONPATH=str(ROOT), TP_WORKSPACE=str(lane / "workspace"))
    return env


def select_tool(tools, prefix, server_name):
    exact = [t for t in tools if t.name == prefix or t.name.endswith("__" + prefix)]
    matches = exact or [t for t in tools if t.name.startswith(prefix) or t.name.split("__")[-1].startswith(prefix)]
    # M1's mcp_server_name names the server, not its exported tool. All current
    # samples export one tool; do not guess if a future server exposes several.
    if not matches and server_name == prefix and len(tools) == 1:
        matches = tools
    if len(matches) != 1:
        raise ValueError(f"expected one discovered tool matching {prefix!r}, found {len(matches)}")
    return matches[0]


async def call(command: list[str], workspace: Path, tool_prefix: str, overrides=None, *, gateway=False):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    validate_lane(workspace.parent)
    env = lane_environment(workspace.parent)
    if gateway:
        # Trusted gateway needs operator state; candidate processes never inherit it.
        from toolshield.passport.config import PassportPaths
        env["TOOLPASSPORT_HOME"] = str(PassportPaths().home)
        # Trusted gateway process only (Warden's host-side provider client); the
        # candidate cell never receives host environment variables.
        for key in ("TOOLPASSPORT_REGISTRY", "TOOLPASSPORT_KEYS", "GOOGLE_APPLICATION_CREDENTIALS"):
            if key in os.environ:
                env[key] = os.environ[key]
    selected, args = None, None
    try:
        async with asyncio.timeout(60):
            with (workspace.parent / "control-stderr.txt").open("w", encoding="utf-8") as errors:
                params = StdioServerParameters(command=command[0], args=command[1:], cwd=str(workspace), env=env)
                async with stdio_client(params, errlog=errors) as streams:
                    async with ClientSession(*streams, read_timeout_seconds=timedelta(seconds=55)) as session:
                        initialized = await session.initialize()
                        tools, cursor = [], None
                        for _ in range(100):
                            page = await session.list_tools(cursor=cursor)
                            tools.extend(page.tools)
                            cursor = page.nextCursor
                            if not cursor:
                                break
                        else:
                            raise ValueError("tool discovery pagination limit exceeded")
                        selected = select_tool(tools, tool_prefix, initialized.serverInfo.name)
                        args = build_arguments(selected.inputSchema, overrides)
                        result = await session.call_tool(selected.name, args)
                        text = "\n".join(c.text for c in result.content if getattr(c, "type", None) == "text")[:500]
                        return {"tool": selected.name, "arguments": args, "ok": not bool(result.isError),
                                "error": text if result.isError else None, "content_text_excerpt": text}
    except Exception as exc:
        return {"tool": getattr(selected, "name", None), "arguments": args, "ok": False,
                "error": f"{type(exc).__name__}: {exc}"[:500], "content_text_excerpt": ""}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--server-cmd", help="JSON argv array")
    group.add_argument("--gateway", type=Path, help="marked lane workspace")
    parser.add_argument("--workspace", type=Path, default=Path.cwd())
    parser.add_argument("--tool", required=True)
    parser.add_argument("--args", type=json.loads)
    args = parser.parse_args(argv)
    try:
        workspace = (args.gateway or args.workspace).absolute()
        validate_lane(workspace.parent)
        command = ([sys.executable, "-m", "toolshield", "passport", "gateway", "--workspace", str(workspace)]
                   if args.gateway else json.loads(args.server_cmd))
        if not isinstance(command, list) or not command or not all(isinstance(x, str) for x in command):
            raise ValueError("--server-cmd must be a non-empty JSON argv array")
        value = asyncio.run(call(command, workspace, args.tool, args.args, gateway=bool(args.gateway)))
    except (ValueError, OSError) as exc:
        value = {"tool": None, "arguments": None, "ok": False, "error": str(exc), "content_text_excerpt": ""}
    print(json.dumps(value, sort_keys=True))
    return 0 if value["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
