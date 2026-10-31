"""`toolshield passport ...` operator commands (CLI-01, partial for P0 Phase 1).

Phase-1 surface: chamber build/check, intake, detonate. Later phases add xray,
verdict, draft, approve, show, revoke, gateway, host-config, incidents,
scoreboard and replay. Secret values never appear in generated output (CLI-02).
"""
from __future__ import annotations

import json
from pathlib import Path


def _print(value) -> None:
    print(json.dumps(value, indent=2, default=str))


def configure(commands) -> None:
    passport = commands.add_parser("passport", help="ToolPassport: examine tools, issue and enforce permission passports")
    sub = passport.add_subparsers(dest="passport_command", required=True)

    chamber = sub.add_parser("chamber", help="Build or health-check the detonation chamber")
    chamber_sub = chamber.add_subparsers(dest="chamber_action", required=True)
    build = chamber_sub.add_parser("build", help="Build the chamber image and record its manifest")
    build.add_argument("--manifest", default="artifacts/passport/chamber-manifest.json")
    chamber_sub.add_parser("check", help="Prove fake DNS/HTTP work and external/host paths fail (DET-09)")

    intake_cmd = sub.add_parser("intake", help="Freeze and hash a local artifact source snapshot")
    intake_cmd.add_argument("--inbox", required=True)
    intake_cmd.add_argument("--kind", choices=["mcp_stdio", "skill"], required=True)
    intake_cmd.add_argument("--dest", required=True)

    det = sub.add_parser("detonate", help="Run a sealed candidate in the chamber and collect evidence")
    det.add_argument("--artifact", required=True, help="Directory mounted read-only at /artifact")
    det.add_argument("--launch", required=True, help="JSON array interpreter/entrypoint argv, e.g. '[\"python\",\"-I\",\"/artifact/server.py\"]'")
    det.add_argument("--run-id")
    det.add_argument("--deadline", type=int, default=45)

    passport.set_defaults(func=_dispatch)


def _dispatch(args) -> None:
    if args.passport_command == "chamber":
        _chamber(args)
    elif args.passport_command == "intake":
        _intake(args)
    elif args.passport_command == "detonate":
        _detonate(args)


def _chamber(args) -> None:
    from toolshield.passport.detonate import Chamber
    if args.chamber_action == "build":
        from toolshield.passport.chamber import build_chamber
        manifest = build_chamber(manifest_path=Path(args.manifest))
        _print(manifest)
    elif args.chamber_action == "check":
        ch = Chamber()
        if not ch.available():
            _print({"status": "UNAVAILABLE", "reason": "Docker daemon unavailable"})
            return
        _print(ch.check())


def _intake(args) -> None:
    from toolshield.passport import intake
    sealed = intake.seal_source(Path(args.inbox), args.kind, Path(args.dest))
    _print({k: v for k, v in sealed.to_json().items() if k != "manifest"} | {"files": sealed.file_count})


def _detonate(args) -> None:
    from toolshield.passport.detonate import Chamber, CandidateSpec
    launch = json.loads(args.launch)
    if not isinstance(launch, list) or not all(isinstance(x, str) for x in launch):
        raise SystemExit("--launch must be a JSON array of strings")
    ch = Chamber()
    if not ch.available():
        _print({"status": "UNAVAILABLE", "reason": "Docker daemon unavailable"})
        return
    spec = CandidateSpec(artifact_dir=Path(args.artifact), launch=launch)
    r = ch.detonate(spec, run_id=args.run_id, deadline=args.deadline)
    _print({"run_id": r.run_id, "status": r.status, "reason": r.reason,
            "candidate_exit": r.candidate_exit, "timed_out": r.candidate_timed_out,
            "sink_events": r.sink_events, "work_listing": r.work_listing,
            "trace_bytes": r.trace_bytes, "trace_truncated": r.trace_truncated,
            "cleanup_ok": r.cleanup_ok})
