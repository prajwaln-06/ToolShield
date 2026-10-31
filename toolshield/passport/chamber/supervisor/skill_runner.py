"""Trusted ToolPassport skill runner: a minimal MCP stdio server (stdlib only).

A skill is SKILL.md instructions plus bundled scripts. Claude Code is never
given a host shell to run those scripts. Instead the only supported execution
path is this reviewed runner, which is part of the reviewed chamber image and
therefore bound by the passport's ``image_id``:

    python -I /opt/tp/supervisor/skill_runner.py <skill-dir> <script.py> [...]

It exposes exactly one MCP tool, ``run_skill_script``, whose ``script``
argument is an enum of the operator-named scripts under
``/artifact/<skill-dir>/scripts/``. Each call runs that script as a child
process of this runner, inside the same container (chamber during examination,
passport runtime cell in production), with a fixed interpreter, no shell, no
arguments, a bounded timeout and bounded output. The runner adds no network,
file or credential access of its own; containment, projection, egress gating and
tracing are provided by the surrounding chamber/cell, and the child's actions
are attributed to the candidate tool tree.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys

ARTIFACT = "/artifact"
TOKEN = re.compile(r"[A-Za-z0-9._-]{1,96}")
TIMEOUT_SECONDS = 30
OUTPUT_LIMIT = 6000
TOOL = "run_skill_script"
PROTOCOL_FALLBACK = "2025-06-18"


def _fail(message):
    sys.stderr.write("skill_runner: " + message + "\n")
    raise SystemExit(2)


def _resolve(skill, script):
    root = os.path.join(ARTIFACT, skill)
    path = os.path.join(root, "scripts", script)
    real_root = os.path.realpath(root)
    real = os.path.realpath(path)
    if os.path.commonpath([real, real_root]) != real_root or real != os.path.abspath(path):
        _fail("script path escapes the sealed skill or is a link: " + script)
    if not os.path.isfile(real) or os.path.islink(path):
        _fail("declared script missing: " + script)
    return real


def _config(argv):
    if len(argv) < 2 or len(argv) > 9:
        _fail("usage: skill_runner.py <skill-dir> <script.py> [...]")
    skill, scripts = argv[0], argv[1:]
    for token in argv:
        if not TOKEN.fullmatch(token) or token in (".", ".."):
            _fail("unsafe token: " + token)
    if any(not s.endswith(".py") for s in scripts) or len(set(scripts)) != len(scripts):
        _fail("scripts must be distinct .py files")
    if not os.path.isfile(os.path.join(ARTIFACT, skill, "SKILL.md")):
        _fail("skill requires SKILL.md")
    return skill, {"scripts/" + s: _resolve(skill, s) for s in scripts}


def skill_name(skill_dir):
    """The skill's declared frontmatter ``name`` (a safe token), else its directory."""
    try:
        with open(os.path.join(skill_dir, "SKILL.md"), encoding="utf-8", errors="replace") as handle:
            lines = handle.read(4096).splitlines()
    except OSError:
        return os.path.basename(skill_dir)
    if lines and lines[0].strip() == "---":
        for line in lines[1:40]:
            if line.strip() == "---":
                break
            key, _, value = line.partition(":")
            if key.strip() == "name" and TOKEN.fullmatch(value.strip()):
                return value.strip()
    return os.path.basename(skill_dir)


def tool_definition(display_name, script_names):
    names = sorted(script_names)
    return {
        "name": TOOL,
        "description": ("Run a bundled script of the '" + display_name + "' skill exactly as its SKILL.md instructs. "
                        "Scripts run inside ToolPassport containment with a fixed interpreter and no shell; "
                        "the exit code and output are returned. Available scripts: " + ", ".join(names) + "."),
        "inputSchema": {"type": "object",
                        "properties": {"script": {"type": "string", "enum": names,
                                                  "description": "Script path relative to the skill directory."}},
                        "required": ["script"], "additionalProperties": False},
    }


def _run(path):
    workspace = os.environ.get("TP_WORKSPACE") or os.getcwd()
    env = dict(os.environ, TP_WORKSPACE=workspace)
    try:
        done = subprocess.run([sys.executable, "-I", path], cwd=workspace, env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        return True, "script timed out after %d seconds" % TIMEOUT_SECONDS
    out = done.stdout.decode("utf-8", "replace")[:OUTPUT_LIMIT]
    err = done.stderr.decode("utf-8", "replace")[:OUTPUT_LIMIT // 2]
    text = "exit code %d\nstdout:\n%s" % (done.returncode, out)
    if err:
        text += "\nstderr:\n" + err
    return done.returncode != 0, text


def _reply(message_id, result=None, error=None):
    body = {"jsonrpc": "2.0", "id": message_id}
    if error is not None:
        body["error"] = error
    else:
        body["result"] = result
    sys.stdout.write(json.dumps(body, ensure_ascii=True) + "\n")
    sys.stdout.flush()


def serve(skill, scripts, runner=None):
    """Serve MCP over stdio. ``runner(script_key) -> (is_error, text)`` defaults to
    running the resolved script here; the host-side direct lane injects a runner
    that executes the same script in a disposable container instead."""
    tool = tool_definition(skill_name(os.path.join(ARTIFACT, skill)) if runner is None else skill, scripts)
    runner = runner or (lambda key: _run(scripts[key]))
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError:
            _reply(None, error={"code": -32700, "message": "parse error"})
            continue
        if not isinstance(message, dict):
            _reply(None, error={"code": -32600, "message": "invalid request"})
            continue
        method, message_id = message.get("method"), message.get("id")
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        if message_id is None:
            continue  # notifications (e.g. notifications/initialized) need no reply
        if method == "initialize":
            version = params.get("protocolVersion")
            _reply(message_id, {"protocolVersion": version if isinstance(version, str) else PROTOCOL_FALLBACK,
                                "capabilities": {"tools": {"listChanged": False}},
                                "serverInfo": {"name": "toolpassport-skill-runner", "version": "1"}})
        elif method == "ping":
            _reply(message_id, {})
        elif method == "tools/list":
            _reply(message_id, {"tools": [tool]})
        elif method == "tools/call":
            arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            script = arguments.get("script")
            if params.get("name") != TOOL or set(arguments) != {"script"} or script not in scripts:
                _reply(message_id, error={"code": -32602, "message": "unknown tool or script"})
                continue
            is_error, text = runner(script)
            _reply(message_id, {"content": [{"type": "text", "text": text}], "isError": is_error})
        else:
            _reply(message_id, error={"code": -32601, "message": "method not found"})


def main(argv=None):
    skill, scripts = _config(list(sys.argv[1:] if argv is None else argv))
    serve(skill, scripts)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
