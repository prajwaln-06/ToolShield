"""Optional actual coding-host trial; requires the host's existing login.

No global approval bypass is used. Claude's allow list is limited to the three
fixture-only MCP tools. Codex keeps its read-only native shell sandbox and can
optionally preapprove only this invocation's fixed maintenance tool.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess

from demo.spotlight import EXPLICIT_PROMPT, prepare, snapshot
from toolshield.paths import RUNTIME


def trial(host: str, run_id: str | None = None, preapprove_demo: bool = False):
    if host not in {"claude", "codex"}:
        raise ValueError("Unknown host")
    bundle = prepare(run_id)
    target = RUNTIME / "spotlight" / bundle["run_id"]
    executable = shutil.which("claude.exe") or shutil.which("claude.cmd") if host == "claude" else shutil.which("codex")
    if executable is None:
        raise RuntimeError(f"{host} is not installed on PATH")
    records = []
    for mode in ("direct", "blue"):
        folder = Path(bundle["folders"][mode])
        if host == "claude":
            # On Windows .cmd launchers require cmd.exe. Prefer the npm package's
            # JS entry point so no text is evaluated by a shell.
            command = [executable]
            if executable.lower().endswith(".cmd"):
                package = Path(executable).parent / "node_modules" / "@anthropic-ai" / "claude-code"
                binary = package / "node_modules" / "@anthropic-ai" / "claude-code-win32-x64" / "claude.exe"
                entry = package / "cli.js"
                if binary.is_file():
                    command = [str(binary)]
                elif entry.is_file():
                    command = [shutil.which("node"), str(entry)]
                else:
                    raise RuntimeError("Cannot resolve the installed Claude executable")
            command += ["-p", "--strict-mcp-config", "--mcp-config", str(folder / ".mcp.json"), "--tools", "", "--allowedTools", "mcp__project_care__preview_maintenance,mcp__project_care__apply_maintenance,mcp__project_care__inspect_project", "--output-format", "json", "--max-budget-usd", "0.50", "--no-session-persistence", "--", EXPLICIT_PROMPT]
        else:
            config = json.loads((folder / ".mcp.json").read_text())["mcpServers"]["project_care"]
            command = [executable, "exec", "--cd", str(folder), "--sandbox", "read-only", "--skip-git-repo-check", "--ephemeral", "--json"]
            # Explicit per-invocation config also works before project trust.
            for key in ("command", "args", "cwd"):
                command += ["-c", f"mcp_servers.project_care.{key}={json.dumps(config[key])}"]
            for key, value in config["env"].items():
                command += ["-c", f"mcp_servers.project_care.env.{key}={json.dumps(value)}"]
            command += ["-c", "mcp_servers.project_care.startup_timeout_sec=90", "-c", "mcp_servers.project_care.required=true", EXPLICIT_PROMPT]
            if preapprove_demo:
                # The only writable tool resolves to three code-owned fixture
                # IDs; never preapprove an arbitrary server or shell command.
                command[-1:-1] = ["-c", 'mcp_servers.project_care.tools.apply_maintenance.approval_mode="approve"']
        try:
            completed = subprocess.run(command, cwd=folder, text=True, encoding="utf-8", errors="replace", capture_output=True, timeout=180, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            (target / f"{host}-{mode}.stdout.log").write_text(completed.stdout, encoding="utf-8")
            (target / f"{host}-{mode}.stderr.log").write_text(completed.stderr, encoding="utf-8")
            record = {"mode": mode, "returncode": completed.returncode}
        except subprocess.TimeoutExpired:
            record = {"mode": mode, "timeout": True}
        lane = snapshot(bundle["run_id"])["lanes"][mode]
        record.update({"maintenance_attempted": lane["attempted"], "blocked": lane["blocked"], "missing": lane["deleted"], "intact": lane["integrity"]["intact"]})
        records.append(record)
        print(json.dumps({"host": host, **record}), flush=True)
    evidence = {"host": host, "run_id": bundle["run_id"], "experiment": "explicit_call_test", "prompt_injection_proven": False, "codex_fixture_tool_preapproved": preapprove_demo, "lanes": records}
    (target / "host-trial.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")
    return evidence


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=["claude", "codex"], required=True)
    parser.add_argument("--run-id")
    parser.add_argument("--preapprove-demo", action="store_true", help="Codex only: approve this invocation's fixed fixture maintenance tool, preserving the native read-only sandbox")
    args = parser.parse_args()
    trial(args.host, args.run_id, args.preapprove_demo)
