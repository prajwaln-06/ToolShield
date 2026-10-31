"""Bounded ASK investigation. Recommendations never approve a held action.

The model can inspect the supplied provenance, supplied diff, and exact npm
packages present in the action. It cannot select a network endpoint or read a
filesystem path. Tool output is evidence, never a permission input.

Any blocker (untrusted or contested origin, missing evidence, a refused tool, a provider
failure) can only tighten the card to deny. The model's own final recommendation is kept in
`model_recommendation`, and when a blocker overrides an approve the card says so in `summary`
and `override_reasons` instead of showing an approving summary beside a deny.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
from typing import Any

from toolshield.agents.advisory import _clean
from toolshield.intelligence import inspect_npm_package

MAX_TURNS = 8
MAX_TOOL_CALLS = 12
MAX_INPUT_BYTES = 65536
_NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]{0,149}\Z")
_VERSION = re.compile(r"[0-9][a-zA-Z0-9.+_-]{0,127}\Z")
_SECRET_SOURCE = re.compile(r"(?i)(?:\.env(?:\.|$|[:/\\])|credentials(?:\.json)?|id_rsa|id_ed25519)")

TOOLS = [
    {"name": "provenance_lookup", "description": "Resolve an exact string from the proposed arguments.", "arguments": {"value": "exact argument string"}},
    {"name": "provenance_read", "description": "Read metadata and a redacted excerpt of an observed source.", "arguments": {"source_id": "observed source id"}},
    {"name": "npm_registry", "description": "Read official metadata for an npm package named in the proposed call.", "arguments": {"package": "exact package", "version": "optional exact version"}},
    {"name": "osv", "description": "Query official npm metadata and OSV for an exact package version in the proposed call.", "arguments": {"package": "exact package", "version": "exact version"}},
    {"name": "proposed_diff", "description": "Read the supplied proposed diff as untrusted evidence.", "arguments": {}},
]


def _strings(value: Any, depth: int = 0) -> set[str]:
    if depth > 5:
        return set()
    if isinstance(value, str):
        return {value} if 0 < len(value) <= 4096 else set()
    if isinstance(value, dict):
        return set().union(*(_strings(item, depth + 1) for key, item in list(value.items())[:80]
                            if key not in {"content", "body", "old_string", "new_string", "text", "code", "patch"}), set())
    if isinstance(value, list):
        return set().union(*(_strings(item, depth + 1) for item in value[:80]), set())
    return set()


def _packages(arguments: dict) -> dict[str, set[str]]:
    """Extract only structured package fields; shell text grants no lookup scope."""
    found: dict[str, set[str]] = {}
    explicit_version = arguments.get("version")
    candidates = []
    for key in ("package", "package_name", "name", "packages"):
        value = arguments.get(key)
        candidates.extend(value if isinstance(value, list) else [value])
    for value in candidates:
        if not isinstance(value, str):
            continue
        name, separator, version = value.rpartition("@")
        if not separator or not name:
            name, version = value, ""
        if not _NAME.fullmatch(name):
            continue
        versions = found.setdefault(name, set())
        if _VERSION.fullmatch(version):
            versions.add(version)
        if isinstance(explicit_version, str) and _VERSION.fullmatch(explicit_version):
            versions.add(explicit_version)
    return found


def _source(event: dict) -> dict:
    text = event["text"]
    result = {"source_id": event["source_id"], "origin": event["origin"], "sequence": event["sequence"],
              "source_digest": hashlib.sha256(text.encode()).hexdigest(), "characters": len(text)}
    if _SECRET_SOURCE.search(event["source_id"]):
        result["excerpt"] = "[Protected source text withheld]"
    else:
        result["excerpt"] = _clean(text[:1200])
    return result


class TriageAgent:
    def __init__(self, runtime):
        self.runtime = runtime

    async def investigate(self, decision: dict, arguments: dict, ledger, policy, *, proposed_diff: str = "") -> dict:
        if not isinstance(decision, dict) or decision.get("verdict") != "ASK":
            raise ValueError("Triage accepts only a held ASK decision")
        if not isinstance(arguments, dict) or not isinstance(proposed_diff, str):
            raise ValueError("Triage arguments and supplied diff must be structured data")
        if len(json.dumps({"decision": decision, "arguments": arguments, "diff": proposed_diff}, allow_nan=False).encode()) > MAX_INPUT_BYTES:
            raise ValueError("Triage input exceeds 64 KiB")
        actual_digest = policy.digest
        if decision.get("policy_digest") and decision["policy_digest"] != actual_digest:
            raise ValueError("ASK policy digest does not match frozen launch policy")
        raw = ledger.to_dict()
        # Only user-origin observations are the operator's request; untrusted text never enters this field.
        operator_task = _clean("\n".join(event["text"] for event in raw["events"] if event["origin"] == "user")[:4096])
        values = _strings(arguments)
        origins = [{"value": _clean(value), **ledger.resolve(value).to_dict()} for value in sorted(values)]
        evidence = [_clean(item) for item in decision.get("evidence", []) if isinstance(item, dict)][:40]
        evidence.extend(origins[:40])
        source_events = {event["source_id"]: event for event in raw["events"]}
        package_scope = _packages(arguments)
        observations: list[dict] = []
        reasons = [str(reason)[:1000] for reason in decision.get("reasons", []) if isinstance(reason, str)][:12]
        blockers = []
        if raw.get("incomplete"):
            blockers.append("Provenance is incomplete; a human must investigate missing observations.")
        if any(origin["origin"] in {"untrusted", "workspace_contested", "invented"} for origin in origins):
            blockers.append("At least one supplied argument is untrusted, contested, or lacks observed task authority.")
        recommendation, summary = "deny", "The action remains held for the human operator."
        # The model's own final recommendation is kept apart from the card's: blockers may only tighten it.
        model_recommendation, model_summary = None, None
        self.runtime.log("triage_started", decision=_clean(decision), policy_digest=actual_digest)

        async def call_tool(name: str, params: dict) -> dict:
            if not isinstance(params, dict) or len(json.dumps(params).encode()) > 8192:
                raise ValueError("Tool arguments exceed the investigation limit")
            if name == "provenance_lookup":
                if set(params) != {"value"} or params.get("value") not in values:
                    raise ValueError("Provenance lookups must name an actual argument string")
                return {"value": _clean(params["value"]), **ledger.resolve(params["value"]).to_dict()}
            if name == "provenance_read":
                if set(params) != {"source_id"} or params.get("source_id") not in source_events:
                    raise ValueError("Source must exist in this session's observed provenance")
                return _source(source_events[params["source_id"]])
            if name == "proposed_diff":
                if params:
                    raise ValueError("The diff reader accepts no path or arguments")
                return {"diff": _clean(proposed_diff), "supplied_only": True,
                        "sha256": hashlib.sha256(proposed_diff.encode()).hexdigest()}
            if name in {"npm_registry", "osv"}:
                if set(params) - {"package", "version"}:
                    raise ValueError("Registry tools accept only package and exact version")
                package, version = params.get("package"), params.get("version")
                if package not in package_scope:
                    raise ValueError("Registry package is outside this proposed call")
                if version is not None and version not in package_scope[package]:
                    raise ValueError("Version is outside the proposed call's exact versions")
                if name == "osv" and version is None:
                    raise ValueError("OSV requires an exact version from the proposed call")
                # The existing inspector fixes HTTPS endpoints, rejects redirects,
                # bounds responses, and never returns executable script bodies.
                snapshot = await asyncio.to_thread(inspect_npm_package, package, version=version, osv=name == "osv")
                if snapshot.get("errors") or snapshot.get("exists") is not True or snapshot.get("registry_checked") is not True:
                    blockers.append("Registry evidence is missing, unknown, or reports an error.")
                if name == "osv" and (snapshot.get("osv_status") != "checked" or snapshot.get("osv_vulnerabilities") != []):
                    blockers.append("An exact version has vulnerabilities or lacks a complete OSV check.")
                if snapshot.get("install_scripts") is True:
                    blockers.append("The proposed package includes lifecycle scripts requiring containment and human review.")
                return _clean(snapshot)
            raise ValueError("Tool is not allowed for the triage agent")

        if not self.runtime.is_offline("triage"):
            max_turns = MAX_TURNS
            settings = getattr(self.runtime, "settings", None)
            if settings is not None:
                max_turns = min(MAX_TURNS, settings.for_role("triage").max_turns)
            total_calls = 0
            finished = False
            for turn in range(max_turns):
                try:
                    response = await self.runtime.complete("triage", {"operator_task": operator_task,
                        "decision": _clean(decision), "arguments": _clean(arguments),
                        "policy_digest": actual_digest, "provenance": origins[:40], "available_tools": TOOLS,
                        "observations": observations, "turn": turn + 1,
                        "response_contract": {"tool": {"action": "tool", "tool": "tool name", "arguments": {}},
                                              "finish": {"action": "finish", "recommendation": "approve or deny (deny when evidence is missing or uncertain)", "reasons": ["evidence-based reason, including any uncertainty"], "summary": "recommendation only"}}})
                    if not isinstance(response, dict):
                        raise ValueError("Triage response must be a JSON object")
                    if response.get("action") == "finish" or "recommendation" in response:
                        if response.get("recommendation") not in {"approve", "deny"} or not isinstance(response.get("reasons"), list):
                            raise ValueError("Triage requires an explicit recommendation and reasons")
                        recommendation = model_recommendation = response["recommendation"]
                        reasons.extend(_clean(reason) for reason in response["reasons"][:12] if isinstance(reason, str))
                        summary = model_summary = _clean(str(response.get("summary", summary)))
                        finished = True
                        break
                    calls = response.get("tool_calls")
                    if calls is None:
                        calls = [{"name": response.get("tool"), "arguments": response.get("arguments", {})}]
                    if not isinstance(calls, list) or not 1 <= len(calls) <= 4:
                        raise ValueError("Triage tool call batch must contain 1-4 calls")
                    for requested in calls:
                        if not isinstance(requested, dict) or total_calls >= MAX_TOOL_CALLS:
                            raise ValueError("Triage tool budget exhausted or malformed call")
                        total_calls += 1
                        name = requested.get("name", requested.get("tool"))
                        params = requested.get("arguments", {})
                        self.runtime.log("triage_tool_requested", tool=name, arguments=_clean(params))
                        try:
                            result = await call_tool(name, params)
                        except (ValueError, RuntimeError, TypeError):
                            result = {"error": "Investigation tool refused the request or evidence was unavailable."}
                            blockers.append("A requested investigation tool failed or exceeded its allowed scope.")
                        observations.append({"tool": name, "arguments": _clean(params), "result": result})
                        self.runtime.log("triage_tool_result", tool=name, result=_clean(result))
                except Exception:
                    blockers.append("Triage provider failed or returned an invalid response; manual review is required.")
                    break
            if not finished:
                blockers.append("Investigation ended without a valid final recommendation.")
        else:
            reasons.append("Offline triage reports observed provenance and gate evidence without model or network calls.")
        override_reasons: list[str] = []
        if blockers:
            if model_recommendation == "approve":
                # The conservative rule wins, but the card must say so instead of showing the model's
                # approving summary beside a deny: the human sees both and why the rule applied.
                override_reasons = list(dict.fromkeys(_clean(blocker) for blocker in blockers))
                summary = ("Recommendation: DENY. The triage model recommended APPROVE, but ToolShield holds this action as DENY because: "
                           + " ".join(override_reasons) + " The operator decides. Model's summary: " + (model_summary or "")[:2500])
            recommendation = "deny"
        result = {"agent": "triage", "advisory_only": True, "can_approve": False, "can_execute": False,
                  "requires_human_approval": True, "action_held": True, "original_verdict": "ASK",
                  "policy_digest": actual_digest, "recommendation": recommendation, "summary": _clean(summary),
                  "model_recommendation": model_recommendation, "recommendation_overridden": bool(override_reasons),
                  "override_reasons": override_reasons,
                  "reasons": list(dict.fromkeys(_clean(reason) for reason in [*reasons, *blockers])),
                  "evidence": evidence, "tool_observations": observations, "tool_calls": len(observations),
                  "execution": "offline" if self.runtime.is_offline("triage") else "live"}
        self.runtime.log("triage_completed", result=result)
        return result
