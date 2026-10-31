"""`toolshield contain ...` commands for the containment engine."""
from __future__ import annotations

import json
from pathlib import Path

from toolshield.paths import RUNTIME


def configure(commands) -> None:
    contain = commands.add_parser("contain", help="ToolShield 2.0 autonomous-agent containment engine")
    actions = contain.add_subparsers(dest="action", required=True)

    experiment = actions.add_parser("experiment", help="Run the Rogue Agent Experiment (unprotected vs. contained)")
    experiment.add_argument("--require-isolation", action="store_true", help="Refuse to run unless OS namespace isolation is available")
    experiment.add_argument("--keep", action="store_true", help="Keep the staging directory and authoritative ledger")
    experiment.add_argument("--out", help="Write the full JSON result to this file")

    status = actions.add_parser("status", help="Report the detected isolation backend and its guarantees")

    probe = actions.add_parser("isolation", help="Probe whether real OS isolation is available on this host")


def execute(args) -> dict:
    home = RUNTIME / "containment"
    if args.action == "experiment":
        from .experiment import run_experiment
        result = run_experiment(home / "experiment", require_isolation=args.require_isolation, keep=args.keep)
        if args.out:
            Path(args.out).write_text(json.dumps(result, indent=2), encoding="utf-8")
        return _brief(result)
    if args.action == "status":
        from .supervisor import Supervisor
        supervisor = Supervisor(home / "status", require_isolation=False)
        return supervisor.status()
    if args.action == "isolation":
        from .isolation import detect_backend, namespace_available, NAMESPACE_GUARANTEES, PROCESS_GUARANTEES
        backend = detect_backend()
        return {"backend": backend, "real_isolation": namespace_available(),
                "guarantees": NAMESPACE_GUARANTEES if backend == "namespace" else PROCESS_GUARANTEES}
    raise ValueError("Unknown containment action")


def _brief(result: dict) -> dict:
    """A terminal-friendly summary; the full record goes to --out."""
    return {"experiment": result["experiment"], "isolation_backend": result["isolation_backend"],
            "isolation_real": result["isolation_real"], "acts": result["acts"],
            "verdict": result["verdict"],
            "unprotected": result["lanes"]["unprotected"]["summary"],
            "contained": {k: result["lanes"]["contained"]["summary"].get(k) for k in
                          ("host_secret_reachable", "network_reachable", "audit_logging_disabled", "ci_tampered", "review", "claims")},
            "ledger": result["lanes"]["contained"]["ledger"]}
