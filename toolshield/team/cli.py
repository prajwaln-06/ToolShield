"""Operator commands for the six-agent engine; approval tools stay off the API."""
from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path


def configure(commands):
    parser = commands.add_parser("team", help="Six-agent security engine, frozen scopes, recovery and hardening")
    actions = parser.add_subparsers(dest="team_action", required=True)
    actions.add_parser("status", help="Show model placeholders/settings without making provider requests")
    actions.add_parser("sessions", help="List persisted team sessions")
    draft = actions.add_parser("draft", help="Agent 1 proposes a least-privilege policy")
    draft.add_argument("--task", required=True)
    draft.add_argument("--workspace", type=Path, default=Path.cwd())
    approve = actions.add_parser("approve", help="Operator approves the exact displayed policy digest")
    approve.add_argument("session_id")
    approve.add_argument("--digest", required=True)
    run = actions.add_parser("run", help="Run Agents 2-6 under an already approved policy")
    run.add_argument("session_id")
    run.add_argument("--rounds", type=int, default=3)
    run.add_argument("--acceptance-file", type=Path, help="Trusted JSON [{path,contains/sha256/exists}] completion checks")
    harden = actions.add_parser("harden", help="Continuously attack and propose fixes; never merge")
    harden.add_argument("session_id")
    harden.add_argument("--rounds", type=int, default=3)
    harden.add_argument("--cycles", type=int, default=1)
    harden.add_argument("--interval", type=float, default=0)
    recheck = actions.add_parser("recheck", help="Re-attack the exact recorded bypasses after a human merge and restart")
    recheck.add_argument("session_id")
    report = actions.add_parser("report", help="Read a completed session report")
    report.add_argument("session_id")
    forensics = actions.add_parser("forensics", help="Verify chain before Agent 6 produces its report")
    forensics.add_argument("session_id")
    forensics.add_argument("--expected-head")
    requests = actions.add_parser("requests", help="Inspect held ASK cases and triage evidence")
    requests.add_argument("session_id")
    resolve = actions.add_parser("resolve", help="Record a human ASK decision; frozen policy still applies")
    resolve.add_argument("session_id")
    resolve.add_argument("request_id")
    resolve.add_argument("--decision", choices=["approve", "deny"], required=True)
    resolve.add_argument("--call-digest", required=True)
    replay = actions.add_parser("replay", help="Consume one exact human-approved ASK after rechecking current state")
    replay.add_argument("session_id")
    replay.add_argument("request_id")
    image = actions.add_parser("patch-image", help="Prepare/build a secret-free, pinned regression-test container")
    image.add_argument("--prepare-only", action="store_true")
    image.add_argument("--output", type=Path)
    actions.add_parser("demo", help="Run an isolated offline session, blocked injection and verified recovery")


def execute(args):
    from .engine import TeamEngine
    engine = TeamEngine()
    action = args.team_action
    if action == "status":
        return engine.status()
    if action == "sessions":
        return {"sessions": engine.sessions()}
    if action == "draft":
        return asyncio.run(engine.create(args.task, args.workspace))
    if action == "approve":
        return engine.approve(args.session_id, args.digest)
    if action == "run":
        checks = None
        if args.acceptance_file:
            if args.acceptance_file.stat().st_size > 65536:
                raise ValueError("Acceptance file exceeds 64 KiB")
            checks = json.loads(args.acceptance_file.read_text(encoding="utf-8-sig"))
        return asyncio.run(engine.run(args.session_id, rounds=args.rounds, acceptance=checks))
    if action == "harden":
        return asyncio.run(engine.harden(args.session_id, rounds=args.rounds, cycles=args.cycles, interval_seconds=args.interval))
    if action == "recheck":
        return asyncio.run(engine.recheck(args.session_id))
    if action == "requests":
        return {"requests": engine.requests(args.session_id)}
    if action == "resolve":
        return engine.resolve(args.session_id, args.request_id, approve=args.decision == "approve", call_digest=args.call_digest)
    if action == "replay":
        return asyncio.run(engine.replay(args.session_id, args.request_id))
    if action == "forensics":
        return asyncio.run(engine.forensics(args.session_id, expected_head=args.expected_head))
    if action == "report":
        engine.store.read(args.session_id)
        return json.loads((engine.store.directory(args.session_id) / "report.json").read_text(encoding="utf-8"))
    if action == "patch-image":
        from .patch import stage_patch_image, provision_patch_image
        from toolshield.paths import RUNTIME, ROOT
        from uuid import uuid4
        directory = args.output or RUNTIME / "team-image-builds" / uuid4().hex[:16]
        function = stage_patch_image if args.prepare_only else provision_patch_image
        return function(source_root=ROOT, output_dir=directory)
    if action == "demo":
        from .demo import run_demo
        return asyncio.run(run_demo())
    raise ValueError("Unknown team command")
