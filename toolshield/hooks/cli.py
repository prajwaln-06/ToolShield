from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .adapter import HookError, HookSession, MAX_INPUT_BYTES, decode, deny, initialize, load_event, settings


def main(argv=None):
    parser = argparse.ArgumentParser(prog="toolshield hooks", description="Tighten-only Claude Code action adapter")
    sub = parser.add_subparsers(dest="action", required=True)
    init = sub.add_parser("init", help="Create a fresh immutable operator-policy snapshot")
    init.add_argument("--state-dir", required=True)
    init.add_argument("--policy", required=True)
    init.add_argument("--prompt-file", help="Operator-authored trusted prompt; subsequent host prompt events are untrusted")
    init.add_argument("--guard-path", action="append", default=[])
    config = sub.add_parser("config", help="Print settings to review/merge; never overwrites host configuration")
    config.add_argument("--state-dir", required=True)
    config.add_argument("--legacy", action="store_true", help="Older CLI shell form; startup and timeout failures are NOT fail closed")
    handle = sub.add_parser("handle", help="Read one bounded JSON hook event on stdin")
    handle.add_argument("--state-dir", required=True)
    handle.add_argument("--policy-sha256", required=True)
    handle.add_argument("--manifest-sha256", required=True)
    verify = sub.add_parser("verify-audit")
    verify.add_argument("--state-dir", required=True)
    verify.add_argument("--policy-sha256", required=True)
    verify.add_argument("--manifest-sha256", required=True)
    verify.add_argument("--session-id", required=True)
    probe = sub.add_parser("probe", help="Run a disposable real Claude Code Write-denial probe")
    probe.add_argument("--output-dir", required=True)
    probe.add_argument("--model", default="haiku")
    probe.add_argument("--mode", choices=["default", "acceptEdits", "plan", "dontAsk", "bypassPermissions"], default="bypassPermissions")
    probe.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args(argv)
    try:
        if args.action == "init":
            from toolshield.actions import ActionPolicy
            # Validate strict JSON before ActionPolicy's file-relative loader.
            decode(Path(args.policy).read_bytes())
            policy = ActionPolicy.from_file(args.policy).to_dict()
            prompt = Path(args.prompt_file).read_text(encoding="utf-8-sig") if args.prompt_file else ""
            result = initialize(args.state_dir, policy, prompt, args.guard_path)
        elif args.action == "config":
            result = settings(args.state_dir, legacy=args.legacy)
        elif args.action == "probe":
            from .probe import run_probe
            result = run_probe(args.output_dir, args.model, args.mode, args.timeout)
        else:
            session = HookSession(args.state_dir, args.policy_sha256, args.manifest_sha256)
            if args.action == "verify-audit":
                result = session.verify_audit(args.session_id)
            else:
                stream = getattr(sys.stdin, "buffer", sys.stdin)
                raw = stream.read(MAX_INPUT_BYTES + 1)
                if isinstance(raw, str):
                    raw = raw.encode("utf-8")
                result = session.handle(load_event(raw))
    except Exception as exc:
        # Exit 2 is the documented blocking exit. Never use exit 1 on a
        # security hook: old hosts treat it as a non-blocking failure.
        message = f"ToolShield hook failed closed ({type(exc).__name__}). Review operator policy/state before retrying."
        if args.action == "handle":
            print(message, file=sys.stderr)
            return 2
        print(json.dumps({"error": message, "detail": str(exc)[:400]}))
        return 2
    print(json.dumps(result, ensure_ascii=False, allow_nan=False))
    return 0
