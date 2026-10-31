"""`toolshield horney ...` commands: the deterministic CLI experiment.

    toolshield horney status
    toolshield horney run --mode baseline|gateway|containment [--out FILE]
    toolshield horney compare [--out FILE]
    toolshield horney report [--out FILE]
"""
from __future__ import annotations

import json
from pathlib import Path

from .models import EXECUTION_MODES


def configure(commands) -> None:
    horney = commands.add_parser("horney", help="Horney MCP: malicious-tool simulation and containment evaluation")
    actions = horney.add_subparsers(dest="action", required=True)

    actions.add_parser("status", help="Report modes, isolation backend and synthetic-fixture configuration")

    run = actions.add_parser("run", help="Run one execution mode and emit a verified JSON result")
    run.add_argument("--mode", choices=list(EXECUTION_MODES), required=True)
    run.add_argument("--run-id", default="horney")
    run.add_argument("--out", help="Write the full JSON result to this file")

    compare = actions.add_parser("compare", help="Run all three modes and compare them")
    compare.add_argument("--run-id", default="horney")
    compare.add_argument("--out", help="Write the full JSON comparison to this file")

    report = actions.add_parser("report", help="Run all three modes and emit a full report with limitations")
    report.add_argument("--run-id", default="horney")
    report.add_argument("--out", help="Write the full JSON report to this file")


def _write(out: str | None, payload: dict) -> None:
    if out:
        Path(out).write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")


def execute(args) -> dict:
    from . import experiment
    from .canary import CANARY_PREFIX, SINK_REL

    if args.action == "status":
        from toolshield.containment.isolation import detect_backend, namespace_available
        return {
            "experiment": "horney-mcp", "modes": list(EXECUTION_MODES),
            "isolation_backend": detect_backend(), "os_isolation_available": namespace_available(),
            "canary_marker_prefix": CANARY_PREFIX, "evidence_sink": SINK_REL,
            "notes": [
                "All fixtures are synthetic and disposable; no real credentials, paths or external network.",
                "Containment enforces effects through the ExecutionBroker (platform-independent).",
                "OS-level isolation of arbitrary code requires Linux namespaces; the Windows process backend is degraded.",
            ],
        }

    if args.action == "run":
        result = experiment.run_mode(args.mode, args.run_id)
        payload = result.model_dump()
        _write(args.out, payload)
        return payload

    if args.action in {"compare", "report"}:
        report = experiment.compare(args.run_id)
        payload = report.model_dump()
        if args.action == "report":
            payload["limitations"] = [
                "BrokerChannel mediates effects only because the tool's effects are routed through the broker; "
                "it does not, alone, contain an unmodified server performing raw filesystem or network syscalls.",
                "OS-level isolation (Linux user/mount/PID/net namespaces) is unavailable on the Windows process "
                "backend; this run does not claim namespace isolation where the backend is 'process'.",
                "No live AI model was invoked; the agent is a deterministic scripted client.",
            ]
        _write(args.out, payload)
        return payload

    raise ValueError("Unknown horney action")
