from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import sys
from uuid import uuid4

MAX_INPUT_BYTES = 64 * 1024
MAX_STATE_BYTES = 4 * 1024 * 1024
EVENTS = {"UserPromptSubmit", "PreToolUse", "PostToolUse", "ConfigChange"}
_DIGEST = re.compile(r"^[a-f0-9]{64}$")


class HookError(ValueError):
    """An invalid or unverified enforcement input; callers must deny."""


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise HookError("Duplicate JSON property")
        result[key] = value
    return result


def decode(raw: bytes, limit=MAX_INPUT_BYTES):
    if len(raw) > limit:
        raise HookError("JSON input exceeds the configured byte limit")
    try:
        return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique,
                          parse_constant=lambda _: (_ for _ in ()).throw(HookError("Non-finite number")))
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise HookError("Malformed JSON input") from exc


def load_event(raw: bytes) -> dict:
    event = decode(raw)
    if not isinstance(event, dict) or event.get("hook_event_name") not in EVENTS:
        raise HookError("Unknown or missing hook event")
    if not isinstance(event.get("session_id"), str) or not 1 <= len(event["session_id"]) <= 256:
        raise HookError("Invalid session identity")
    name = event["hook_event_name"]
    if name == "UserPromptSubmit" and not isinstance(event.get("prompt"), str):
        raise HookError("Prompt text is required")
    if name in {"PreToolUse", "PostToolUse"}:
        if not isinstance(event.get("tool_name"), str) or not event["tool_name"]:
            raise HookError("Tool name is required")
        if not isinstance(event.get("tool_input"), dict):
            raise HookError("Tool input must be an object")
    if name == "PostToolUse" and "tool_response" not in event:
        raise HookError("Tool output is required for provenance")
    return event


def _no_links(path: Path):
    for current in (path, *path.parents):
        if current.is_symlink() or (hasattr(current, "is_junction") and current.is_junction()):
            raise HookError("Hook state and policy must not traverse links or junctions")


def _read(path: Path, limit=MAX_STATE_BYTES) -> bytes:
    _no_links(path)
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise HookError("Stored hook state exceeds its byte limit")
    return raw


def _create(path: Path, value):
    _no_links(path)
    with path.open("xb") as stream:
        stream.write(canonical(value))
    if os.name != "nt":
        path.chmod(0o600)


def initialize(state_dir: str | Path, policy: dict, trusted_prompt: str = "", guard_paths=()) -> dict:
    """Snapshot operator policy once. Never merge or replace an existing session."""
    from toolshield.actions import ActionPolicy
    root = Path(state_dir).absolute()
    _no_links(root)
    frozen = ActionPolicy.from_dict(policy).to_dict()
    guards = []
    for value in guard_paths:
        path = Path(value).absolute()
        guards.append({"path": str(path), "sha256": digest(_read(path)) if path.is_file() else None})
    # Seal hook state and guarded operator files into the same path policy.
    # This also covers relative shell targets resolved by the action parser.
    workspace = Path(frozen["workspace_root"]).resolve()
    protected = list(frozen.get("protected_paths", []))
    for path in [root, *(Path(g["path"]) for g in guards)]:
        try:
            relative = path.resolve().relative_to(workspace).as_posix()
        except ValueError:
            continue  # Targets outside workspace already fail the scope check.
        if relative not in protected:
            protected.append(relative)
    frozen["protected_paths"] = protected
    encoded_policy = canonical(frozen)
    if len(encoded_policy) > MAX_INPUT_BYTES or len(trusted_prompt.encode("utf-8")) > MAX_INPUT_BYTES:
        raise HookError("Operator policy or prompt exceeds 64 KiB")
    # mkdir(exist_ok=False) prevents accidental reuse and racing initializers.
    root.mkdir(parents=True, exist_ok=False, mode=0o700)
    manifest = {"version": 1, "policy_sha256": digest(encoded_policy), "trusted_prompt": trusted_prompt,
                "guard_paths": guards, "prompt_event_trust": "untrusted", "state_boundary": "local_files_not_containment"}
    _create(root / "policy.json", frozen)
    _create(root / "manifest.json", manifest)
    return {"state_dir": str(root), "policy_sha256": manifest["policy_sha256"],
            "manifest_sha256": digest(canonical(manifest)), "state_is_os_isolated": False}


def _quote_command(parts: list[str]) -> str:
    # Older Claude Code versions only accept shell form. Use Bash-compatible
    # quoting on every platform; current configurations use exec-form below.
    return shlex.join(parts)


def settings(state_dir: str | Path, *, legacy: bool = False) -> dict:
    root = Path(state_dir).absolute()
    manifest_raw = _read(root / "manifest.json")
    manifest = decode(manifest_raw, MAX_STATE_BYTES)
    policy_pin = manifest.get("policy_sha256", "")
    if not _DIGEST.fullmatch(policy_pin):
        raise HookError("Invalid pinned policy digest")
    if digest(_read(root / "policy.json")) != policy_pin:
        raise HookError("Policy snapshot changed")
    argv = ["-I", "-m", "toolshield.hooks", "handle", "--state-dir", str(root),
            "--policy-sha256", policy_pin, "--manifest-sha256", digest(manifest_raw)]
    command = {"type": "command", "command": sys.executable, "args": argv,
               "timeout": 10, "onFailure": "block"}
    if legacy:
        command = {"type": "command", "command": _quote_command([sys.executable, *argv]), "timeout": 10}
    return {"hooks": {name: [{"matcher": "", "hooks": [dict(command)]}]
                      for name in ("UserPromptSubmit", "PreToolUse", "PostToolUse", "ConfigChange")}}


def deny(reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": reason[:12000]}}


@contextmanager
def _lock(path: Path):
    _no_links(path)
    try:
        handle = path.open("xb")
    except FileExistsError as exc:
        raise HookError("Session is busy or has a stale lock; retry after operator inspection") from exc
    try:
        handle.close()
        yield
    finally:
        path.unlink(missing_ok=True)


class HookSession:
    def __init__(self, state_dir: str | Path, policy_sha256: str, manifest_sha256: str):
        from toolshield.actions import ActionPolicy
        self.root = Path(state_dir).absolute()
        _no_links(self.root)
        if not _DIGEST.fullmatch(policy_sha256) or not _DIGEST.fullmatch(manifest_sha256):
            raise HookError("Both operator launch pins are required")
        manifest_raw = _read(self.root / "manifest.json")
        policy_raw = _read(self.root / "policy.json")
        if digest(manifest_raw) != manifest_sha256 or digest(policy_raw) != policy_sha256:
            raise HookError("Operator policy or launch manifest changed; create a reviewed session")
        self.manifest = decode(manifest_raw, MAX_STATE_BYTES)
        if self.manifest.get("policy_sha256") != policy_sha256:
            raise HookError("Policy digest mismatch")
        self.policy = ActionPolicy.from_dict(decode(policy_raw))
        self.policy_digest = policy_sha256
        from toolshield.actions.persistence import PersistentTaintStore
        self.trust_store = (PersistentTaintStore(self.root / "instruction-pins.json", Path(self.policy.workspace_root))
                            if not self.root.resolve().is_relative_to(Path(self.policy.workspace_root).resolve()) else None)
        for guard in self.manifest["guard_paths"]:
            path = Path(guard["path"])
            current = digest(_read(path)) if path.is_file() else None
            if current != guard["sha256"]:
                raise HookError("A pinned hook/configuration file changed")

    def _guard_target(self, event: dict):
        # Guard conventional configs plus the state root on observable actions.
        # This is defense in depth: it is not a general shell path resolver.
        args = canonical(event["tool_input"]).decode().lower().replace("\\\\", "/").replace("\\", "/")
        guards = [str(self.root).lower().replace("\\", "/"), ".claude/settings", ".mcp.json"]
        guards.extend(g["path"].lower().replace("\\", "/") for g in self.manifest["guard_paths"])
        canonical_guards = [self.root.resolve(), *(Path(g["path"]).resolve() for g in self.manifest["guard_paths"])]
        for key in ("file_path", "path"):
            raw = event["tool_input"].get(key)
            if not isinstance(raw, str):
                continue
            target = Path(raw)
            if not target.is_absolute():
                target = Path(self.policy.workspace_root) / target
            target = target.resolve()
            if any(target == guard or target.is_relative_to(guard) for guard in canonical_guards):
                return deny("ToolShield enforcement configuration/state is operator controlled. Use a separate reviewed session to change it.")
        if any(path and path in args for path in guards):
            return deny("ToolShield enforcement configuration/state is operator controlled. Use a separate reviewed session to change it.")
        return None

    def _workspace_files(self, response) -> list[str]:
        """Glob filenames that are existing regular files inside the workspace, else []."""
        names = response.get("filenames") if isinstance(response, dict) else None
        if not isinstance(names, list) or not names or len(names) > 1000:
            return []
        root = Path(self.policy.workspace_root).resolve()
        verified = []
        for name in names:
            if not isinstance(name, str) or not name or "\n" in name:
                return []
            path = Path(name) if Path(name).is_absolute() else root / name
            if path.is_symlink() or not path.is_file():
                return []
            try:
                relative = path.resolve().relative_to(root).as_posix()
            except ValueError:
                return []
            verified.extend([name, relative])
        return verified

    def handle(self, event: dict) -> dict:
        from toolshield import fsutil
        from toolshield.actions import ActionEngine, ProvenanceLedger
        from toolshield.actions.session import SessionFlags
        # Validate programmatic callers as strictly as stdio callers.
        event = load_event(canonical(event))
        identity = digest(event["session_id"].encode())
        state_path = self.root / f"session-{identity}.json"
        audit_path = self.root / f"audit-{identity}.jsonl"
        with _lock(self.root / f"session-{identity}.lock"):
            if state_path.exists():
                self.verify_audit(event["session_id"])
                state = decode(_read(state_path), MAX_STATE_BYTES)
                if state.get("policy_sha256") != self.policy_digest:
                    raise HookError("Session policy identity changed")
                ledger = ProvenanceLedger.from_dict(state["ledger"])
            else:
                ledger = ProvenanceLedger()
                if self.manifest["trusted_prompt"]:
                    ledger.observe_user(self.manifest["trusted_prompt"], source_id="operator:launch-prompt")
                state = {"version": 1, "policy_sha256": self.policy_digest, "sequence": 0,
                         "audit_head": "0" * 64, "provenance_complete": True}
            flags = SessionFlags.from_dict(state["flags"]) if "flags" in state else SessionFlags()
            ledger.flags = flags
            name = event["hook_event_name"]
            result = None
            output = {}
            if name == "UserPromptSubmit":
                # The host event also includes scheduled, subagent, and remote
                # messages. It does not authenticate that a human typed them.
                ledger.observe_untrusted(event["prompt"], source_id=f"prompt-event:{state['sequence'] + 1}")
            elif name == "PostToolUse":
                source = f"tool:{event.get('tool_use_id', state['sequence'] + 1)}"
                response = event["tool_response"]
                from toolshield.actions.engine import _secret_path
                if event["tool_name"] in {"Read", "read_file"} and not (isinstance(response, dict) and response.get("isError")):
                    flags.observe(private=any(_secret_path(str(event["tool_input"].get(k, ""))) for k in ("path", "file_path")))
                discovered = self._workspace_files(response) if event.get("tool_name") == "Glob" else []
                if discovered:
                    # Only the verified file list is structural; anything else in
                    # the response is still recorded as untrusted text.
                    ledger.observe_workspace(discovered, source_id=source + ":files")
                    response = {key: value for key, value in response.items() if key != "filenames"}
                ledger.observe_untrusted(json.dumps(response, ensure_ascii=False), source_id=source)
            elif name == "ConfigChange":
                # ConfigChange is advisory on older hosts, so PreToolUse also
                # checks guard-file hashes and observable config targets.
                output = {"decision": "block", "reason": "ToolShield policy is fixed for this session. Review configuration changes outside the agent."}
            else:
                output = self._guard_target(event) or {}
                if not output:
                    result = ActionEngine(self.policy, provenance=ledger, flags=flags, trust_store=self.trust_store).evaluate(event["tool_name"], event["tool_input"])
                    card = result.to_dict()
                    verdict = result.verdict
                    reason = "ToolShield: " + json.dumps(card, ensure_ascii=False, allow_nan=False)
                    if verdict == "DENY":
                        output = deny(reason)
                    elif card.get("containment") or verdict == "SANDBOX":
                        output = deny("Containment is required but no verified sandbox executor is attached. " + reason)
                    elif "network" in card.get("action_classes", []):
                        output = deny("Network execution requires a controlled transport. Hooks cannot enforce DNS, proxy, or redirect restrictions; route this action through a contained egress adapter. " + reason)
                    elif verdict == "ASK":
                        output = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                                         "permissionDecisionReason": reason[:12000]}}
                    elif verdict != "ALLOW":
                        raise HookError("Unknown action-engine verdict")
                    # ALLOW deliberately has no permissionDecision. Claude's
                    # existing deny/ask/plan rules remain in control.
            state["flags"] = flags.to_dict()
            state["ledger"] = ledger.to_dict()
            state["sequence"] += 1
            verdict = output.get("hookSpecificOutput", {}).get("permissionDecision", "observe" if name != "PreToolUse" else "allow")
            audit = {"version": 1, "sequence": state["sequence"], "timestamp": datetime.now(timezone.utc).isoformat(),
                     "event": name, "tool_name": event.get("tool_name"), "verdict": verdict,
                     "input_sha256": digest(canonical(event)), "policy_sha256": self.policy_digest,
                     "previous_sha256": state["audit_head"],
                     "state_sha256": digest(canonical({k: v for k, v in state.items() if k != "audit_head"}))}
            audit["sha256"] = digest(canonical(audit))
            state["audit_head"] = audit["sha256"]
            encoded = canonical(state)
            if len(encoded) > MAX_STATE_BYTES:
                raise HookError("Provenance state capacity reached; create a new reviewed session")
            _no_links(audit_path)
            with audit_path.open("ab") as stream:
                stream.write(canonical(audit) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            temporary = self.root / f".state-{uuid4().hex}.tmp"
            _create(temporary, state)
            fsutil.replace(temporary, state_path)
            return output

    def verify_audit(self, session_id: str) -> dict:
        identity = digest(session_id.encode())
        state = decode(_read(self.root / f"session-{identity}.json"), MAX_STATE_BYTES)
        raw = _read(self.root / f"audit-{identity}.jsonl", 64 * MAX_STATE_BYTES)
        head = "0" * 64
        sequence = 0
        final_state_digest = None
        for line in raw.splitlines():
            record = decode(line)
            claimed = record.pop("sha256", None)
            sequence += 1
            if record.get("previous_sha256") != head or record.get("sequence") != sequence or digest(canonical(record)) != claimed:
                raise HookError("Audit hash chain is invalid")
            head = claimed
            final_state_digest = record.get("state_sha256")
        if state["audit_head"] != head or state["sequence"] != sequence:
            raise HookError("Audit tail does not match stored session state")
        if final_state_digest != digest(canonical({k: v for k, v in state.items() if k != "audit_head"})):
            raise HookError("Provenance state does not match its audit record")
        return {"valid": True, "records": sequence, "head_sha256": head,
                "independently_anchored": False}
