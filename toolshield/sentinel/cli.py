"""`toolshield sentinel ...` commands.

    toolshield sentinel init   [--state-dir DIR] [--client LABEL ...]
    toolshield sentinel serve  --run-id ID [--profile horney] [--mode gateway|containment] [--port 8767] [--state-dir DIR]
    toolshield sentinel verify --run-id ID [--mode gateway|containment]
    toolshield sentinel compare --run-id ID      (baseline, gateway and containment with SDK clients; no model)
    toolshield sentinel status [--state-dir DIR]
    toolshield sentinel config --client claude-code|claude-desktop [--port 8767] [--state-dir DIR] [--out FILE]

The Claude Desktop bridge is launched by Desktop itself:
    python -m toolshield.sentinel.bridge --url http://127.0.0.1:8767/mcp --token-file <path>
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

DEFAULT_PORT = 8767


def configure(commands) -> None:
    sentinel = commands.add_parser("sentinel", help="Sentinel MCP Gateway: Streamable HTTP front end for ToolShield")
    actions = sentinel.add_subparsers(dest="action", required=True)

    init = actions.add_parser("init", help="Issue per-client bearer credentials (never overwrites)")
    init.add_argument("--state-dir")
    init.add_argument("--client", action="append", help="Client label; repeatable. Default: claude-code, claude-desktop")

    serve = actions.add_parser("serve", help="Serve the gateway on loopback Streamable HTTP (blocks)")
    serve.add_argument("--run-id", required=True)
    serve.add_argument("--profile", default="horney")
    serve.add_argument("--mode", default="gateway")
    serve.add_argument("--port", type=int, default=DEFAULT_PORT)
    serve.add_argument("--state-dir")

    verify = actions.add_parser("verify", help="Independently verify a run's audit chain, sessions and effects")
    verify.add_argument("--run-id", required=True)
    verify.add_argument("--mode", default="gateway")

    compare = actions.add_parser("compare", help="Run baseline, gateway and containment with SDK clients and "
                                                  "verify each run independently (no model is invoked)")
    compare.add_argument("--run-id", required=True)

    status = actions.add_parser("status", help="Show principal labels and available profiles (no credentials)")
    status.add_argument("--state-dir")

    config = actions.add_parser("config", help="Print Claude Code or Claude Desktop configuration (no credentials)")
    config.add_argument("--client", required=True, choices=["claude-code", "claude-desktop"])
    config.add_argument("--port", type=int, default=DEFAULT_PORT)
    config.add_argument("--state-dir")
    config.add_argument("--out", help="Also write the client JSON fragment to this new file (never overwrites)")


def _state(args) -> Path:
    from .identity import DEFAULT_STATE
    return Path(args.state_dir) if getattr(args, "state_dir", None) else DEFAULT_STATE


def execute(args) -> dict | None:
    from .identity import DEFAULT_CLIENTS, IdentityError, Principals, issue

    if args.action == "init":
        issued = issue(_state(args), args.client or DEFAULT_CLIENTS)
        issued["note"] = ("Each token file holds one client's bearer credential. Only SHA-256 digests are kept in "
                          "principals.json. Any process running as this OS user can read these files.")
        return issued

    if args.action == "status":
        from .profiles import PROFILE_MODES
        try:
            labels = Principals.load(_state(args)).labels
        except IdentityError as error:
            labels, problem = [], str(error)
        else:
            problem = None
        return {"state_dir": str(_state(args)), "principals": labels, "registry_problem": problem,
                "profiles": {name: list(modes) for name, modes in PROFILE_MODES.items()},
                "default_endpoint": f"http://127.0.0.1:{DEFAULT_PORT}/mcp", "transport": "streamable-http"}

    if args.action == "config":
        from .clients import generate, write_fragment
        config = generate(args.client, args.port, _state(args))
        if args.out:
            config["written_fragment"] = write_fragment(config, Path(args.out))
        return config

    if args.action == "verify":
        from .audit import verify_run
        return verify_run(args.run_id, args.mode)

    if args.action == "compare":
        from .live import run_comparison
        return run_comparison(args.run_id)

    if args.action == "serve":
        from .profiles import build
        from .server import Sentinel, run
        if not 1024 <= args.port <= 65535:
            raise ValueError("--port must be between 1024 and 65535.")
        principals = Principals.load(_state(args))
        profile = build(args.profile, args.mode, args.run_id)
        sentinel = Sentinel(profile, principals, port=args.port)
        print(json.dumps({"serving": sentinel.endpoint, "principals": principals.labels, **profile.describe()},
                         indent=2), file=sys.stderr, flush=True)
        run(sentinel)
        return None

    raise ValueError("Unknown sentinel action")
