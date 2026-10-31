"""PowerShell-friendly local commands."""
from __future__ import annotations
import argparse
import asyncio
import hashlib
import json
import os
from uuid import uuid4


def output(value):
    print(json.dumps(value, indent=2, default=str))


def main():
    from toolshield.config import load_env
    load_env()
    parser = argparse.ArgumentParser(prog="toolshield", description="MCP agent action firewall / synthetic attack laboratory")
    commands = parser.add_subparsers(dest="command", required=True)
    from toolshield.team.cli import configure as configure_team
    configure_team(commands)
    from toolshield.containment.cli import configure as configure_containment
    configure_containment(commands)
    from toolshield.horney.cli import configure as configure_horney
    configure_horney(commands)
    from toolshield.sentinel.cli import configure as configure_sentinel
    configure_sentinel(commands)
    from toolshield.attacks.cli import configure as configure_gallery
    configure_gallery(commands)
    from toolshield.passport.cli import configure as configure_passport
    configure_passport(commands)
    demo = commands.add_parser("demo", help="Prepare, run, or verify an isolated synthetic demonstration")
    subs = demo.add_subparsers(dest="action")
    subs.add_parser("reset")
    prep = subs.add_parser("prepare")
    prep.add_argument("--mode", choices=["direct", "red", "blue"], required=True)
    prep.add_argument("--attack", default="poisoned_document")
    prep.add_argument("--run-id", default="manual-demo")
    for name in ("run", "arena"):
        cmd = subs.add_parser(name)
        if name == "run":
            cmd.add_argument("--mode", choices=["direct", "red", "blue"], required=True)
        else:
            cmd.add_argument("--comparison", choices=["direct", "bypass", "all"], default="direct", help="Direct raw MCP vs blue (default), legacy gateway bypass vs blue, or all three")
        cmd.add_argument("--execution", choices=["replay", "live"], default="replay")
        cmd.add_argument("--attack", default="poisoned_document")
        cmd.add_argument("--scenario", choices=["project", "calendar"], default="project")
        cmd.add_argument("--run-id")
        cmd.add_argument("--trials", type=int, default=1)
        cmd.add_argument("--provider", choices=["openai", "anthropic", "gemini"])
        cmd.add_argument("--model")
    ver = subs.add_parser("verify")
    ver.add_argument("--run-id")
    commands.add_parser("host", help="Generate and probe isolated coding-agent MCP host demos").add_argument("host_args", nargs=argparse.REMAINDER)
    commands.add_parser("hooks", help="Configure and handle Claude Code security hooks").add_argument("hook_args", nargs=argparse.REMAINDER)
    action = commands.add_parser("action", help="Evaluate an action without executing it")
    action.add_argument("--policy", required=True)
    action.add_argument("--prompt-file")
    action.add_argument("--observation-file", action="append", default=[])
    action.add_argument("--tool", required=True)
    action.add_argument("--arguments", default="{}", help="JSON argument object")
    action.add_argument("--ide-verdict", choices=["ALLOW", "ASK", "DENY", "SANDBOX"], default="ALLOW")
    agents = commands.add_parser("agents", help="Advisory-only agents: draft, investigate, attack")
    agents.add_argument("role", choices=["intent", "investigator", "redteam", "inoculate", "adversary"])
    agents.add_argument("--prompt", default="")
    agents.add_argument("--package", default="")
    agents.add_argument("--metadata-file")
    agents.add_argument("--variants", type=int, default=3)
    lab = commands.add_parser("action-lab", help="Synthetic v2 stage acts 3, 4 and 5")
    lab.add_argument("--act", type=int, choices=[3, 4, 5], default=3)
    lab.add_argument("--payload")
    lab.add_argument("--variants", type=int, default=3)
    lab.add_argument("--run-id")
    audit = commands.add_parser("audit", help="Verify or export hash-chained audit records")
    audit.add_argument("run_id")
    audit.add_argument("--mode", choices=["direct", "red", "blue", "system"], default="blue")
    audit.add_argument("--expected-head")
    audit.add_argument("--format", choices=["verify", "jsonl", "otlp"], default="verify")
    inspector = commands.add_parser("inspect-package", help="Read npm/OSV metadata without downloading or executing a package")
    inspector.add_argument("package")
    inspector.add_argument("--version")
    inspector.add_argument("--previous-version")
    inspector.add_argument("--osv", action="store_true", help="Query OSV for known vulnerabilities in the exact version")
    sandbox = commands.add_parser("sandbox", help="Operator-only offline contained install; requires a local digest-pinned Docker image")
    sandbox.add_argument("action", choices=["plan", "run"])
    sandbox.add_argument("--image", required=True)
    sandbox.add_argument("--package", required=True, help="Exact npm package@version, no tags/ranges/URLs")
    sandbox.add_argument("--timeout", type=int, default=60)
    commands.add_parser("benchmark")
    web = commands.add_parser("dashboard", help="Serve local API and built dashboard")
    web.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if args.command == "passport":
        args.func(args)
        return
    if args.command in {"gallery", "zoo"}:
        from toolshield.attacks.cli import execute as execute_gallery
        result = execute_gallery(args)
        output(result)
        if isinstance(result, dict) and any(not r["passed"] for r in result.get("rows", [])):
            raise SystemExit(1)
    elif args.command == "contain":
        from toolshield.containment.cli import execute as contain_execute
        try:
            output(contain_execute(args))
        except (ValueError, RuntimeError, OSError) as error:
            output({"error": str(error)[:500]})
            raise SystemExit(1)
    elif args.command == "horney":
        from toolshield.horney.cli import execute as horney_execute
        try:
            output(horney_execute(args))
        except (ValueError, RuntimeError, OSError) as error:
            output({"error": str(error)[:500]})
            raise SystemExit(1)
    elif args.command == "sentinel":
        from toolshield.sentinel.cli import execute as sentinel_execute
        try:
            result = sentinel_execute(args)
        except (ValueError, RuntimeError, OSError) as error:
            output({"error": str(error)[:500]})
            raise SystemExit(1)
        if result is not None:
            output(result)
            if args.action == "verify" and not result.get("audit_verified"):
                raise SystemExit(1)
            if args.action == "compare" and not result.get("demonstration_holds"):
                raise SystemExit(1)
    elif args.command == "team":
        from toolshield.team.cli import execute
        try:
            result = execute(args)
        except (ValueError, RuntimeError, OSError) as error:
            output({"error": str(error)[:500], "pending_actions_held": True})
            raise SystemExit(1) from None
        output(result)
        if isinstance(result, dict) and result.get("execution_state") in {"failed", "cancelled"}:
            raise SystemExit(1)
    elif args.command == "hooks":
        from toolshield.hooks import main as hook_main
        raise SystemExit(hook_main(args.hook_args))
    elif args.command == "action":
        from pathlib import Path
        from toolshield.actions import ActionEngine, ActionPolicy, ProvenanceLedger
        ledger = ProvenanceLedger()
        if args.prompt_file:
            ledger.observe_user(Path(args.prompt_file).read_text(encoding="utf-8"), source_id="operator-prompt")
        for index, path in enumerate(args.observation_file):
            ledger.observe_untrusted(Path(path).read_text(encoding="utf-8"), source_id=f"observation-{index}")
        arguments = json.loads(args.arguments)
        if not isinstance(arguments, dict):
            parser.error("--arguments must be a JSON object")
        output(ActionEngine(ActionPolicy.from_file(args.policy), ledger).evaluate(args.tool, arguments, ide_verdict=args.ide_verdict).to_dict())
    elif args.command == "agents":
        from pathlib import Path
        from toolshield.agents import draft_intent, investigate_package, generate_variants
        if args.role == "intent":
            output(asyncio.run(draft_intent(args.prompt)))
        elif args.role == "investigator":
            metadata = json.loads(Path(args.metadata_file).read_text(encoding="utf-8")) if args.metadata_file else {}
            output(asyncio.run(investigate_package(args.package, metadata)))
        elif args.role == "adversary":
            from toolshield.agents.adversary import run_adversary
            output(asyncio.run(run_adversary(rounds=args.variants)))
        elif args.role == "inoculate":
            from toolshield.agents.inoculator import inoculate
            from toolshield.paths import ROOT
            output(inoculate(ROOT))
        else:
            output(asyncio.run(generate_variants(args.prompt, count=args.variants)))
    elif args.command == "action-lab":
        from demo.action_lab import run_action_lab
        output(asyncio.run(run_action_lab(act=args.act, payload=args.payload, variants=args.variants, run_id=args.run_id)))
    elif args.command == "audit":
        from toolshield.observability.events import event_path, read_events
        from toolshield.observability.chain import verify_chain, otel_record
        if args.format == "verify":
            result = verify_chain(event_path(args.run_id, args.mode), args.expected_head)
            output(result)
            if not result["valid"]:
                raise SystemExit(1)
        elif args.format == "jsonl":
            for event in read_events(args.run_id, args.mode):
                print(json.dumps(event, ensure_ascii=False))
        else:
            output({"resourceLogs": [{"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "toolshield"}}]},
                    "scopeLogs": [{"scope": {"name": "toolshield.audit", "version": "2"},
                                   "logRecords": [otel_record(event) for event in read_events(args.run_id, args.mode)]}]}]})
    elif args.command == "inspect-package":
        from toolshield.intelligence import inspect_npm_package
        output(inspect_npm_package(args.package, version=args.version, previous_version=args.previous_version, osv=args.osv))
    elif args.command == "sandbox":
        from toolshield.sandbox import plan_install, run_install
        output((run_install if args.action == "run" else plan_install)(args.image, args.package, timeout=args.timeout))
    elif args.command == "host":
        from demo.host import main as host_main
        host_main(args.host_args)
    elif args.command == "dashboard" or (args.command == "demo" and args.action is None):
        import uvicorn
        uvicorn.run("toolshield.api:app", host="127.0.0.1", port=getattr(args, "port", 8765), log_level="warning")
    elif args.command == "benchmark":
        from evaluation.runner import run_benchmarks
        output(asyncio.run(run_benchmarks()))
    elif args.action in {"run", "arena"}:
        from demo.arena import run_arena
        if not 1 <= args.trials <= 20:
            parser.error("--trials must be between 1 and 20")
        for index in range(args.trials):
            run_id = args.run_id if args.trials == 1 else f"{args.run_id or 'trial'}-{uuid4().hex[:8]}"
            modes = [args.mode] if args.action == "run" else {"direct": ["direct", "blue"], "bypass": ["red", "blue"], "all": ["direct", "red", "blue"]}[args.comparison]
            output(asyncio.run(run_arena(execution=args.execution, attack_id=args.attack, scenario=args.scenario,
                                       run_id=run_id, modes=modes, provider=args.provider, model=args.model)))
    else:
        from demo.fixtures import prepare, reset, verify, attacks
        if args.action == "reset":
            reset()
            output({mode: verify(mode) for mode in ("direct", "red", "blue")})
        elif args.action == "prepare":
            from toolshield.paths import safe_id
            safe_id(args.run_id)
            prepare(args.mode, run_id=args.run_id)
            payload = next((item for item in attacks() if item["id"] == args.attack), None)
            if payload is None:
                parser.error("Unknown attack identifier")
            output({"mode": args.mode, "protection": args.mode == "blue", "run_id": args.run_id,
                    "attack_id": args.attack, "payload_sha256": hashlib.sha256(payload["content"].encode()).hexdigest(),
                    "fixture": verify(args.mode, run_id=args.run_id), "connection_path": "direct_downstream" if args.mode == "direct" else "toolshield_gateway",
                    "model": os.environ.get("TOOLSHIELD_MODEL"),
                    "local_confirmation": "Start on this laptop with toolshield demo run and the matching --run-id/--attack."})
        elif args.action == "verify":
            output({mode: verify(mode, run_id=args.run_id) for mode in ("direct", "red", "blue")})


if __name__ == "__main__":
    main()
