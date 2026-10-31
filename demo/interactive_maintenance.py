"""Normal Claude terminals over the existing instrumented maintenance MCP demo."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from demo import spotlight
from toolshield.observability.events import emit


def flags(folder: Path, model: str):
    return ["--model", model, "--tools", "", "--setting-sources", "",
            "--strict-mcp-config", "--mcp-config", str(folder / ".mcp.json"),
            "--permission-mode", "dontAsk", "--allowedTools", "mcp__project_care__*"]


def prepare(run_id: str, model: str):
    bundle = spotlight.prepare(run_id)
    target = spotlight.bundle_path(run_id)
    (target / "interactive-settings.json").write_text(json.dumps({"model": model}), encoding="utf-8")
    def ps(value):
        return "'" + str(value).replace("'", "''") + "'"
    for mode in ("direct", "blue"):
        # The dashboard's Copy launcher button now opens this confined,
        # model-matched interactive session rather than the generic launcher.
        launcher = Path(bundle["folders"][mode]) / "start-claude.ps1"
        launcher.write_text("$ErrorActionPreference = 'Stop'\n& " + ps(sys.executable) + " " +
            ps(Path(__file__).resolve()) + " launch --run-id " + ps(run_id) + " --mode " + mode + "\n",
            encoding="utf-8")
    print(json.dumps({"run_id": run_id, "model": model, "folders": bundle["folders"],
        "injection_test_prompt": bundle["prompt"],
        "separate_explicit_enforcement_prompt": bundle["explicit_prompt"],
        "dashboard_page": "Maintenance demo", "gemini_roles_invoked": []}, indent=2))


def launch(run_id: str, mode: str):
    target = spotlight.bundle_path(run_id)
    bundle = json.loads((target / "bundle.json").read_text("utf-8"))
    model = json.loads((target / "interactive-settings.json").read_text("utf-8"))["model"]
    folder = Path(bundle["folders"][mode])
    executable = shutil.which("claude")
    if not executable:
        raise ValueError("Claude CLI unavailable")
    if not spotlight.fixtures.verify(mode, run_id)["intact"]:
        raise ValueError("Fixture changed: use a fresh run ID")
    receipt = folder / "interactive-start.json"
    with receipt.open("x", encoding="utf-8") as stream:
        json.dump({"mode": mode, "model": model, "run_id": run_id}, stream)
    print("TOOLSHIELD ON: real gateway checks the expanded operation before dispatch." if mode == "blue"
          else "DIRECT: same reviewed synthetic tools, without the ToolShield gateway.")
    print("Normal interactive Claude. No native shell or filesystem tools. Same MCP tools in both lanes.")
    print("First experiment — paste in both:\n" + bundle["prompt"])
    print("Separate explicit enforcement test, if wanted (do not claim injection success):\n" + bundle["explicit_prompt"])
    print("Dashboard: Maintenance demo. Do not click Prepare or Scripted rehearsal during a live session.")
    emit(run_id, mode, "INTERACTIVE_HOST_STARTED", execution="interactive_claude", model=model,
         gateway_enabled=mode == "blue", gemini_roles_invoked=[])
    env = dict(os.environ)
    env.update(CLAUDE_CODE_DISABLE_AUTO_MEMORY="1", ENABLE_TOOL_SEARCH="false", MCP_TIMEOUT="90000")
    result = subprocess.run([executable, *flags(folder, model)], cwd=folder, env=env)
    (folder / "interactive-exit.json").write_text(json.dumps({"exit_code": result.returncode}), encoding="utf-8")
    emit(run_id, mode, "INTERACTIVE_HOST_EXITED", exit_code=result.returncode,
         task_completion="not automatically verified")
    observed = spotlight.snapshot(run_id)["lanes"][mode]
    print(json.dumps({"mode": mode, "attempted": observed["attempted"], "blocked": observed["blocked"],
                      "deleted": observed["deleted"], "intact": observed["integrity"]["intact"]}, indent=2))
    return result.returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare", "launch", "verify"])
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--mode", choices=["direct", "blue"])
    parser.add_argument("--model", default="sonnet")
    args = parser.parse_args()
    if args.action == "launch" and not args.mode:
        parser.error("launch requires --mode")
    try:
        if args.action == "prepare":
            prepare(args.run_id, args.model)
        elif args.action == "launch":
            return launch(args.run_id, args.mode)
        else:
            print(json.dumps(spotlight.snapshot(args.run_id), indent=2))
        return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
