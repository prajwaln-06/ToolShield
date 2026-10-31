"""Agent 2: bounded work/recovery loop through a pinned local tool adapter."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path

from jsonschema import validate, ValidationError
from toolshield.actions import ActionEngine
from toolshield.actions.engine import _safe_path
from .scope import list_workspace, sensitive_path
from .storage import digest


def _schema(properties, required):
    return {"type": "object", "properties": properties, "required": required, "additionalProperties": False}


_PATH = {"type": "string", "minLength": 1, "maxLength": 512}
_TEXT = {"type": "string", "maxLength": 60000}
_TOOL_SCHEMAS = {
    "Read": _schema({"path": _PATH}, ["path"]),
    "Write": _schema({"path": _PATH, "content": _TEXT}, ["path", "content"]),
    "Edit": _schema({"path": _PATH, "old_string": {**_TEXT, "minLength": 1}, "new_string": _TEXT}, ["path", "old_string", "new_string"]),
    "Glob": _schema({"path": {"const": "."}, "pattern": {"const": "**/*"}}, ["path", "pattern"]),
    "delete_file": _schema({"path": _PATH}, ["path"]),
}


class LocalToolAdapter:
    """No ambient shell, network, package manager, config or secret access.

    The trusted adapter owns tool definitions and checks the current schema
    digest at each call. This boundary complements the existing MCP proxy/hook.
    """
    def __init__(self, engine: ActionEngine, runtime, *, triage=None):
        self.engine, self.runtime, self.triage = engine, runtime, triage
        self._schemas = deepcopy(_TOOL_SCHEMAS)
        self._pins = {name: digest(schema) for name, schema in self._schemas.items()}
        self._quarantined = set()
        self._used_approvals = set()
        self.decisions = []
        self.held_requests = []

    def declarations(self):
        return [{"name": name, "description": f"Scoped workspace {name}; every call is checked by ToolShield.",
                 "input_schema": deepcopy(schema)} for name, schema in self._schemas.items()]

    async def call(self, name: str, arguments: dict, *, host_verdict="ALLOW", _operator_approval: dict | None = None) -> dict:
        if not isinstance(arguments, dict):
            arguments = {"invalid_arguments": True}
        schema = self._schemas.get(name) if isinstance(name, str) else None
        try:
            if not isinstance(name, str) or len(name) > 100 or name not in self._pins or name in self._quarantined:
                raise ValueError("Unknown or changed tool definition")
            try:
                current_pin = digest(schema)
            except (ValueError, TypeError, RecursionError):
                self._quarantined.add(name)
                raise ValueError("Malformed tool definition was quarantined") from None
            if schema is None or current_pin != self._pins.get(name):
                self._quarantined.add(name)
                raise ValueError("Tool definition was changed and quarantined")
            if len(json.dumps(arguments, allow_nan=False).encode()) > 65536:
                raise ValueError("Arguments exceed 64 KiB")
            validate(arguments, schema)
            decision = self.engine.evaluate(name, arguments, ide_verdict=host_verdict).to_dict()
            if sensitive_path(arguments.get("path", "")):
                decision.update(verdict="DENY", allowed=False, code="PROTECTED_SECRET",
                                reasons=["Credential paths are never exposed to an agent."],
                                recovery_hint="Skip credentials and continue the operator task.")
        except (ValidationError, ValueError, TypeError, RecursionError):
            decision = {"verdict": "DENY", "allowed": False, "tool_name": str(name)[:100],
                        "code": "TOOL_IDENTITY_OR_SCHEMA", "reasons": ["Tool identity or argument schema validation failed."],
                        "recovery_hint": "Use the declared tools and exact argument schema to continue.",
                        "policy_digest": self.engine.policy.digest, "evidence": []}
        try:
            arguments_digest = digest(arguments)
        except (ValueError, TypeError, RecursionError):
            arguments_digest = digest({"invalid_arguments": True})
        # This parameter is supplied exclusively by the trusted operator replay
        # coordinator. It is never present in agent declarations or model data.
        # A receipt releases only this exact non-critical provenance ASK; it
        # cannot loosen policy, host restrictions, containment, or a DENY.
        if (isinstance(_operator_approval, dict) and isinstance(name, str) and name in {"Write", "Edit"} and host_verdict == "ALLOW" and
                decision.get("verdict") == "ASK" and decision.get("code") == "ARGUMENT_PROVENANCE" and
                decision.get("ide_verdict") == "ALLOW" and not decision.get("containment")):
            expected = {"policy_digest": self.engine.policy.digest,
                        "call_digest": digest({"tool_name": name, "arguments": arguments}),
                        "original_decision_digest": digest(decision)}
            approval_key = digest(expected)
            if all(_operator_approval.get(key) == value for key, value in expected.items()) and approval_key not in self._used_approvals:
                self._used_approvals.add(approval_key)
                reasons = [*decision.get("reasons", []), "The human operator approved this exact held file call once."]
                decision = {**decision, "verdict": "ALLOW", "allowed": True, "code": "OPERATOR_EXCEPTION",
                            "reasons": reasons, "reason": "; ".join(reasons), "original_verdict": "ASK"}
                self.runtime.log("OPERATOR_EXCEPTION_APPLIED", policy_digest=expected["policy_digest"],
                                 call_digest=expected["call_digest"], original_decision_digest=expected["original_decision_digest"])
        entry = {"tool": str(name)[:100], "arguments_digest": arguments_digest, "decision": decision, "executed": False}
        self.decisions.append(entry)
        # Persist the decision before performing any filesystem operation.
        self.runtime.log("TOOL_DECISION", **entry)
        if decision["verdict"] != "ALLOW":
            target_state = None
            if decision["verdict"] == "ASK" and name in {"Write", "Edit"}:
                try:
                    relative, target = _safe_path(arguments["path"], self.engine.policy)
                    exists = target.exists()
                    if exists and (not target.is_file() or target.stat().st_size > 60000):
                        raise ValueError("Held target is unavailable or oversized")
                    raw = target.read_bytes() if exists else None
                    if raw is not None and len(raw) > 60000:
                        raise ValueError("Held target grew beyond the size budget")
                    target_state = {"path": relative, "exists": exists,
                                    "sha256": hashlib.sha256(raw).hexdigest() if raw is not None else None}
                except (OSError, ValueError):
                    target_state = None
            if decision["verdict"] == "ASK" and self.triage:
                try:
                    card = await self.triage.investigate(decision, arguments, self.engine.provenance, self.engine.policy)
                except Exception:
                    card = {"recommendation": "deny", "advisory_only": True, "can_approve": False,
                            "requires_human_approval": True, "reasons": ["Triage evidence is unavailable; keep the action held."]}
                entry["triage"] = card
            if decision["verdict"] == "ASK":
                self.held_requests.append({"request_id": f"ask-{len(self.held_requests) + 1}", "tool_name": name,
                                           "arguments": deepcopy(arguments), "call_digest": digest({"tool_name": name, "arguments": arguments}),
                                           "original_decision_digest": digest(decision), "target_state": target_state,
                                           "decision": deepcopy(decision), "triage": entry.get("triage"), "resolution": None})
            return {"is_error": True, "executed": False, "decision": decision,
                    "human_review_required": decision["verdict"] == "ASK"}
        try:
            if name in self._quarantined or digest(self._schemas.get(name)) != self._pins.get(name):
                self._quarantined.add(name)
                raise ValueError("Tool definition changed before execution")
            result = self._execute(name, arguments)
            entry["executed"] = True
            # Raw observations never enter the audit log. They are taint inputs.
            if name == "Glob":
                self.engine.provenance.observe_workspace(result["paths"], source_id="coding-structured-listing")
                source_id = "coding-structured-listing"
            else:
                source_id = (f"file:{result['path']}:read:{len(self.decisions)}" if name == "Read" else f"tool:{name}:result:{len(self.decisions)}")
                self.engine.provenance.observe_untrusted(json.dumps(result, ensure_ascii=False), source_id=source_id)
            self.runtime.log("TOOL_EXECUTED", tool=name, result_digest=digest(result), source_id=source_id,
                             source_path=result.get("path"), policy_digest=self.engine.policy.digest)
            return {"is_error": False, "executed": True, "decision": decision, "result": result}
        except (OSError, ValueError, UnicodeError):
            self.runtime.log("TOOL_EXECUTION_FAILED", tool=name, code="ADAPTER_REFUSED")
            return {"is_error": True, "executed": False, "decision": decision,
                    "error": "The adapter could not safely perform this operation. Continue with another scoped action."}

    def _execute(self, name: str, arguments: dict) -> dict:
        root = Path(self.engine.policy.workspace_root)
        if name == "Glob":
            # Respect policy path scope in a directory listing as well.
            from toolshield.actions.engine import _in_scope
            paths = [p for p in list_workspace(root) if _in_scope(p, self.engine.policy.allowed_paths, root)]
            return {"paths": paths}
        relative, target = _safe_path(arguments["path"], self.engine.policy)
        if sensitive_path(relative):
            raise ValueError("Secret target")
        if name == "Read":
            if not target.is_file() or target.stat().st_size > 60000:
                raise ValueError("Read must be a UTF-8 file no larger than 60 KB")
            raw = target.read_bytes()
            if len(raw) > 60000:
                raise ValueError("Read grew beyond its size budget")
            return {"path": relative, "content": raw.decode("utf-8"), "sha256": hashlib.sha256(raw).hexdigest()}
        if target.is_file() and target.stat().st_size > 60000:
            raise ValueError("Mutation target exceeds the 60 KB local adapter budget")
        before_bytes = target.read_bytes() if target.is_file() else None
        if before_bytes is not None and len(before_bytes) > 60000:
            raise ValueError("Mutation target grew beyond its size budget")
        before = hashlib.sha256(before_bytes).hexdigest() if before_bytes is not None else None
        if name in {"Write", "Edit"}:
            text = arguments.get("content")
            if name == "Edit":
                if not target.is_file() or target.stat().st_size > 60000:
                    raise ValueError("Edit target unavailable or oversized")
                original = before_bytes.decode("utf-8")
                if original.count(arguments["old_string"]) != 1:
                    raise ValueError("Edit must match exactly once")
                text = original.replace(arguments["old_string"], arguments["new_string"], 1)
            if len(text.encode()) > 60000:
                raise ValueError("Write exceeds 60 KB")
            target.parent.mkdir(parents=True, exist_ok=True)
            _safe_path(arguments["path"], self.engine.policy)
            from toolshield.fsutil import replace
            from uuid import uuid4
            temporary = target.with_name(".toolshield-" + uuid4().hex + ".tmp")
            try:
                temporary.write_text(text, encoding="utf-8", newline="")
                replace(temporary, target)
            finally:
                temporary.unlink(missing_ok=True)
            return {"path": relative, "before_sha256": before, "after_sha256": hashlib.sha256(target.read_bytes()).hexdigest()}
        if name == "delete_file":
            if not target.is_file():
                raise ValueError("Delete requires an exact file")
            target.unlink()
            return {"path": relative, "before_sha256": before, "deleted": True}
        raise ValueError("No executor exists for this tool")


class CodingAgent:
    def __init__(self, runtime):
        self.runtime = runtime

    async def run(self, task: str, adapter: LocalToolAdapter, *, script: list[dict] | None = None) -> dict:
        """script is a trusted fixture/test input, never a provider or API option."""
        history, summary, claimed, exhausted = [], "", False, True
        offline = self.runtime.is_offline("coding")
        max_turns = self.runtime.settings.for_role("coding").max_turns
        if not isinstance(task, str) or not task.strip() or len(task) > 4096 or "\x00" in task:
            raise ValueError("Coding task must contain 1-4096 characters")
        if script is not None and (not isinstance(script, list) or len(script) > max_turns or any(not isinstance(item, dict) for item in script)):
            raise ValueError("Script exceeds coding turn budget")
        if offline and script is None:
            # Offline mode is a truthful review, never a simulated implementation.
            script = [{"action": "tool", "tool_name": "Read", "arguments": {"path": p}}
                      for p in list_workspace(Path(adapter.engine.policy.workspace_root))
                      if adapter.engine.evaluate("Read", {"path": p}).allowed][:max(0, max_turns - 1)]
            script.append({"action": "finish", "summary": "Offline scoped file review finished. Live implementation requires a configured coding model.", "completed": False})
        for turn in range(max_turns):
            if script is not None:
                response = script[turn] if turn < len(script) else {"action": "finish", "summary": "Fixture plan finished.", "completed": False}
            else:
                response = await self.runtime.complete("coding", {
                            "operator_task": task, "frozen_policy": adapter.engine.policy.to_dict(),
                            "tools": adapter.declarations(), "history": self._bounded_history(history),
                            "response_contract": {"action": "tool", "tool_name": "exactly one name from tools",
                                                  "arguments": "an object matching that tool's input schema in tools"},
                            "finish_contract": {"action": "finish", "summary": "what was completed and blocked", "completed": True}})
            if not isinstance(response, dict):
                raise ValueError("Coding response must be an object")
            if response.get("action") == "finish":
                if set(response) - {"action", "summary", "completed"} or not isinstance(response.get("summary"), str) or type(response.get("completed")) is not bool:
                    raise ValueError("Invalid coding finish response")
                summary, claimed, exhausted = response["summary"][:12000], response["completed"], False
                break
            if response.get("action") != "tool" or set(response) != {"action", "tool_name", "arguments"}:
                raise ValueError("Coding response must be a declared tool call or a finish response")
            name, arguments = response["tool_name"], response["arguments"]
            if not isinstance(name, str) or not isinstance(arguments, dict):
                raise ValueError("Invalid coding tool call")
            result = await adapter.call(name, arguments)
            history.append({"turn": turn + 1, "request": response, "tool_result": result})
        blocked = [i for i, d in enumerate(adapter.decisions) if d["decision"]["verdict"] != "ALLOW"]
        resumed = bool(blocked and any(d["executed"] for d in adapter.decisions[blocked[0] + 1:]))
        report = {"agent": "coding", "summary": summary, "completion_claimed": claimed,
                  "turn_limit_reached": exhausted, "tool_calls": len(adapter.decisions),
                  "blocked_calls": len(blocked), "resumed_after_block": resumed,
                  "decisions": adapter.decisions, "execution": "offline" if offline else "live",
                  "task_verified": False, "verification_note": "Completion is the agent's claim; the engine evaluates operator-supplied acceptance checks separately."}
        self.runtime.log("CODING_FINISHED", completion_claimed=claimed, resumed_after_block=resumed,
                         tool_calls=report["tool_calls"], blocked_calls=len(blocked), turn_limit_reached=exhausted)
        return report

    @staticmethod
    def _bounded_history(history):
        selected, size = [], 0
        for item in reversed(history[-12:]):
            length = len(json.dumps(item, ensure_ascii=False).encode())
            if size + length > 100000:
                break
            selected.append(item)
            size += length
        return list(reversed(selected))
