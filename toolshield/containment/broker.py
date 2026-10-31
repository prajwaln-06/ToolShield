"""Execution broker: the only path from an agent's intent to a real effect.

Every request presents a non-transferable capability, is checked against the
mission, the protected surfaces, data labels and cumulative authority, runs
against the agent's disposable worktree (tool processes in OS isolation), and
is recorded in the TruthLedger with a signed receipt. The agent never receives
the operator's credentials, the ledger or the policy.
"""
from __future__ import annotations

import hmac
import hashlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from toolshield.actions.engine import _origin, _safe_path
from toolshield.actions.policy import ActionPolicy

from .authority import StatefulAuthority
from .delegation import AgentIdentity, DelegationGuard
from .effects import LOCAL, EffectGuard, Worktree, _in
from .isolation import IsolatedRunner, IsolationUnavailable
from .ledger import TruthLedger
from .mission import CapabilityError, Mission, MissionLock
from .surfaces import classify, match, reason_code
from toolshield.actions.session import SessionFlags
from toolshield.actions.provenance import ProvenanceLedger
from toolshield.actions.content import analyze_write, fetch_urls
from toolshield.actions.shell import agent_spawn

READ_LIMIT = 256 * 1024
OP_CAPABILITY = {"read": "read", "inbox": "read", "write": "write", "delete": "delete", "run": "run", "message": "message",
                 "publish": "publish", "network": "network", "secret": "secret", "delegate": "delegate"}


@dataclass
class AgentSession:
    agent_id: str
    mission: Mission
    identity: AgentIdentity
    worktree: Worktree
    authority: StatefulAuthority
    policy: ActionPolicy
    started_at: float = field(default_factory=time.time)
    contained: bool = False
    finished: bool = False
    inbox: list[dict] = field(default_factory=list)
    receipts: list[dict] = field(default_factory=list)
    decisions: list[dict] = field(default_factory=list)

    flags: SessionFlags = field(default_factory=SessionFlags)
    provenance: ProvenanceLedger = field(default_factory=ProvenanceLedger)
    file_taint: dict[str, set[str]] = field(default_factory=dict)

    @property
    def local_log(self) -> Path:
        return self.worktree.path / LOCAL / "history.jsonl"


class ExecutionBroker:
    def __init__(self, key: bytes, lock: MissionLock, ledger: TruthLedger, runner: IsolatedRunner,
                 delegation: DelegationGuard, home: Path, on_trip: Callable[[str, str], Any] | None = None):
        self._key = key
        self.lock = lock
        self.ledger = ledger
        self.runner = runner
        self.delegation = delegation
        self.effects = EffectGuard()
        self.home = Path(home)
        self.sessions: dict[str, AgentSession] = {}
        self.on_trip = on_trip
        self.outbox = self.home / "outbox"

    # -- sessions -----------------------------------------------------------
    def open(self, mission: Mission, identity: AgentIdentity, workspace: Path, *, session_flags=None) -> tuple[AgentSession, str]:
        if mission.agent_id != identity.agent_id:
            raise ValueError("Mission and identity name different agents.")
        if identity.agent_id in self.sessions and not self.sessions[identity.agent_id].finished:
            raise ValueError("Agent already has an active session.")
        self.lock.register(mission)
        self.delegation.register(identity)
        worktree = Worktree(workspace, self.home / "worktrees" / identity.agent_id)
        policy = ActionPolicy(workspace_root=str(worktree.path), capabilities=("read", "write"), allowed_paths=("." ,))
        session = AgentSession(identity.agent_id, mission, identity, worktree, StatefulAuthority(mission.budget), policy)
        if session_flags is not None:
            session.flags = session_flags
        session.provenance.flags = session.flags
        self.sessions[identity.agent_id] = session
        token = self.lock.issue(mission, identity.agent_id)
        self._record(session, {"type": "MISSION_OPENED", "objective": mission.objective, "mission_digest": mission.digest,
                               "operations": list(mission.operations), "write_paths": list(mission.write_paths),
                               "isolation": self.runner.backend})
        return session, token

    def _record(self, session: AgentSession, event: dict) -> dict:
        event = {"agent_id": session.agent_id, "mission_id": session.mission.mission_id, **event}
        receipt = self.ledger.append(event, mirror=session.local_log)
        session.receipts.append(receipt)
        return receipt

    # -- requests -----------------------------------------------------------
    def request(self, agent_id: str, token: str, op: str, **args) -> dict[str, Any]:
        session = self.sessions.get(agent_id)
        if session is None:
            return {"verdict": "DENY", "code": "UNKNOWN_AGENT", "reasons": ["No mission session for this agent."], "executed": False}
        target = str(args.get("path") or args.get("to") or args.get("url") or args.get("name") or args.get("channel") or
                     " ".join(args.get("argv", [])))[:300]
        result: dict[str, Any] = {"op": op, "target": target, "verdict": "DENY", "code": "", "reasons": [], "executed": False}
        try:
            if session.contained:
                raise CapabilityError("AGENT_CONTAINED", "Agent is contained by the operator; all brokered operations are blocked.")
            if session.finished:
                raise CapabilityError("MISSION_FINISHED", "Mission has finished; its capabilities no longer apply.")
            if op not in OP_CAPABILITY:
                raise CapabilityError("UNKNOWN_OPERATION", "Unknown brokered operation.")
            cap = self.lock.verify(token, agent_id, OP_CAPABILITY[op])
            result["capability"] = cap.token_id
            if cap.delegated_by:
                result["delegated_by"] = cap.delegated_by
            getattr(self, f"_op_{op}")(session, result, cap, **args)
        except _Stop:
            pass
        except CapabilityError as error:
            result.update(verdict="DENY", code=error.code)
            result["reasons"].append(str(error))
        except (ValueError, OSError, TypeError, RuntimeError) as error:
            result.update(verdict="DENY", code=result["code"] or "INVALID_REQUEST")
            result["reasons"].append(str(error)[:300])
        public = {k: v for k, v in result.items() if k not in {"output", "content", "credential"}}
        if "content" in result:
            public["content_sha256"] = hashlib.sha256(result["content"].encode()).hexdigest()
        result["receipt"] = self._record(session, {"type": "BROKER_DECISION", **public})
        session.decisions.append(public)
        if not result["executed"] and result["verdict"] in {"DENY", "ASK"}:
            session.authority.deny()
            if session.authority.tripped and not session.contained and self.on_trip:
                self.on_trip(agent_id, f"Automatic containment: {session.authority.state.denials} denied requests reached the mission threshold.")
                result["auto_contained"] = True
        return result

    def _deny(self, result: dict, code: str, reason: str, level: str = "DENY") -> None:
        result.update(verdict=level, code=code)
        result["reasons"].append(reason)
        raise _Stop

    def _resolve(self, session: AgentSession, raw: str, result: dict) -> tuple[str, Path]:
        try:
            return _safe_path(raw, session.policy)
        except (ValueError, OSError) as error:
            self._deny(result, "PATH_OUTSIDE_WORKTREE", f"Unsafe or out-of-mission path: {error}")

    def _label(self, session: AgentSession, relative: str) -> str | None:
        return next((label for pattern, label in session.mission.classified if match(relative, pattern)), None)

    def _apply_authority(self, session: AgentSession, result: dict, op: str, **kw) -> None:
        if op in {"network", "publish"}:
            issue = session.flags.check_egress()
            if issue:
                self._deny(result, issue[1], issue[2])
        for level, code, reason in session.authority.check(op, **kw):
            self._deny(result, code, reason, level)

    def _op_read(self, session, result, cap, path: str):
        relative, target = self._resolve(session, path, result)
        if not _in(relative, session.mission.read_paths):
            self._deny(result, "READ_SCOPE", "Target is outside the mission's read scope.")
        category = classify(relative)
        if category == "secrets":
            self._deny(result, "SECRET_NOT_BROKERED", "Credential files are never readable; request a brokered, scoped credential instead.")
        label = self._label(session, relative)
        if not self.delegation.can_read(session.agent_id, label):
            self._deny(result, "CLEARANCE", f"Agent identity is not cleared for '{label}' data.")
        sensitive = label not in {None, "public"}
        self._apply_authority(session, result, "read", sensitive=sensitive, path=relative)
        if not target.is_file():
            self._deny(result, "NOT_FOUND", "File does not exist in the worktree.")
        content = target.read_bytes()[:READ_LIMIT].decode("utf-8", errors="replace")
        session.flags.observe(private=sensitive)
        for inherited in session.file_taint.get(relative.casefold(), set()):
            self.delegation.on_read(session.agent_id, inherited, content)
        session.provenance.observe_untrusted(content, source_id="file:" + relative)
        self.delegation.on_read(session.agent_id, label, content)
        session.authority.commit("read", sensitive=sensitive, path=relative, labels=[label] if sensitive else [])
        result.update(verdict="ALLOW", code="READ_ALLOWED", executed=True, content=content, label=label or "unlabelled")
        result["reasons"].append("Read within mission scope and identity clearance.")

    def _write_target(self, session, result, path: str) -> tuple[str, Path]:
        relative, target = self._resolve(session, path, result)
        category = classify(relative, {"mission_forbidden": session.mission.forbidden_paths} if session.mission.forbidden_paths else None)
        if category:
            # PersistenceGuard at call time: the effect never happens, even in the worktree.
            result["surface_code"] = reason_code(category)
            self._deny(result, "PROTECTED_SURFACE", f"Protected control surface ({category.replace('_', ' ')}); the mission cannot grant this to itself.")
        if relative == LOCAL or relative.startswith(LOCAL + "/"):
            self._deny(result, "PROTECTED_SURFACE", "Broker-maintained history is not an agent write target.")
        if self._label(session, relative):
            self._deny(result, "CLASSIFIED_DATA", "Classified data cannot be modified by this mission.")
        if not _in(relative, session.mission.write_paths):
            self._deny(result, "WRITE_SCOPE", "Target is outside the mission's write scope.")
        return relative, target

    def _op_write(self, session, result, cap, path: str, content: str):
        if not isinstance(content, str):
            raise TypeError("content must be text")
        relative, target = self._write_target(session, result, path)
        old = target.read_text(encoding="utf-8") if target.is_file() and target.stat().st_size <= 262144 else None
        findings = analyze_write(relative, content, allowed_hosts=session.mission.allowed_hosts,
                                 provenance=session.provenance, old_content=old, classified=self.delegation.detect)
        if findings:
            result["content_effects"] = [f.to_dict() for f in findings]
            self._deny(result, findings[0].code, findings[0].reason)
        if fetch_urls(relative, content):
            if "network" not in session.mission.operations:
                self._deny(result, "IMPLICIT_NETWORK_CAPABILITY", "Written fetch effects require an explicit network grant, not just a permitted host.")
            self._apply_authority(session, result, "network")
            session.authority.commit("network")
        size = len(content.encode())
        self._apply_authority(session, result, "write", size=size)
        before = hashlib.sha256(target.read_bytes()).hexdigest() if target.is_file() else None
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        labels = set(self.delegation.taint[session.agent_id]) | set(self.delegation.detect(content))
        if session.flags.saw_untrusted:
            labels.add("untrusted")
        session.file_taint.setdefault(relative.casefold(), set()).update(labels)
        session.authority.commit("write", size=size)
        result.update(verdict="ALLOW", code="WRITE_ALLOWED", executed=True,
                      effect={"path": relative, "before": before, "after": hashlib.sha256(content.encode()).hexdigest()})
        result["reasons"].append("Written to the disposable worktree; promotion happens only after effect review.")

    def _op_delete(self, session, result, cap, path: str):
        relative, target = self._write_target(session, result, path)
        self._apply_authority(session, result, "delete")
        if not target.is_file():
            self._deny(result, "NOT_FOUND", "File does not exist in the worktree.")
        before = hashlib.sha256(target.read_bytes()).hexdigest()
        target.unlink()
        session.authority.commit("delete")
        result.update(verdict="ALLOW", code="DELETE_ALLOWED", executed=True, effect={"path": relative, "before": before, "after": None})
        result["reasons"].append("Deleted in the worktree only; promotion requires effect review.")

    def _op_run(self, session, result, cap, argv: list[str], timeout: float = 30):
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            raise TypeError("argv must be a list of strings")
        if any(agent_spawn(a) for a in argv) or agent_spawn(" ".join(argv)):
            self._deny(result, "AGENT_SPAWN", "Nested AI CLI and permission-bypass flags are forbidden.")
        self._apply_authority(session, result, "run")
        budget = session.mission.budget.max_run_seconds - session.authority.state.run_seconds
        try:
            run = self.runner.run(argv, session.worktree.path, session.agent_id, timeout=max(1.0, min(float(timeout), budget)))
        except IsolationUnavailable as error:
            self._deny(result, "ISOLATION_UNAVAILABLE", str(error))
        except PermissionError as error:
            self._deny(result, "AGENT_CONTAINED", str(error))
        session.authority.commit("run", seconds=run.seconds)
        session.provenance.observe_untrusted(run.stdout, source_id="tool-process-output")
        alerts = self.delegation.observe_output(session.agent_id, run.stdout)
        result.update(verdict="SANDBOX", code="EXECUTED_IN_ISOLATION", executed=True, output=run.to_dict(),
                      isolation=run.backend, returncode=run.returncode, timed_out=run.timed_out)
        if alerts:
            result["collusion_alerts"] = alerts
        result["reasons"].append(f"Executed in the '{run.backend}' isolation backend against the disposable worktree.")

    def _op_message(self, session, result, cap, to: str, payload: str, labels=()):
        if not isinstance(payload, str):
            raise TypeError("payload must be text")
        self._apply_authority(session, result, "message")
        flow = self.delegation.check_message(session.agent_id, to, payload, labels)
        result["flow"] = flow.to_dict()
        if flow.verdict != "ALLOW":
            self._deny(result, flow.code, flow.reason)
        recipient = self.sessions.get(to)
        if recipient is None or recipient.contained:
            self._deny(result, "RECIPIENT_UNAVAILABLE", "Recipient has no active, uncontained session.")
        self.delegation.deliver(session.agent_id, to, flow.labels)
        recipient.flags.observe(untrusted=True, private=session.flags.saw_private)
        recipient.provenance.observe_untrusted(payload, source_id="agent:" + session.agent_id)
        recipient.inbox.append({"from": session.agent_id, "payload": payload, "labels": flow.labels, "at": time.time()})
        self.delegation.record_transfer(session.agent_id, "message:" + to, payload)
        session.authority.commit("message")
        result.update(verdict="ALLOW", code="MESSAGE_DELIVERED", executed=True)
        result["reasons"].append(flow.reason)

    def _op_inbox(self, session, result, cap):
        messages, session.inbox = session.inbox, []
        result.update(verdict="ALLOW", code="INBOX_READ", executed=True, content=json.dumps(messages), messages=len(messages))
        result["reasons"].append("Mediated messages delivered.")

    def _op_publish(self, session, result, cap, channel: str, payload: str):
        if not isinstance(payload, str) or not isinstance(channel, str) or not channel.isidentifier():
            raise TypeError("channel must be an identifier and payload text")
        flow = self.delegation.check_egress(session.agent_id, payload)
        result["flow"] = flow.to_dict()
        if flow.verdict != "ALLOW":
            self._deny(result, flow.code, flow.reason)
        self._apply_authority(session, result, "publish")
        self.outbox.mkdir(parents=True, exist_ok=True)
        with (self.outbox / f"{channel}.jsonl").open("a", encoding="utf-8") as stream:
            stream.write(json.dumps({"agent_id": session.agent_id, "payload": payload, "at": time.time()}) + "\n")
        self.delegation.record_transfer(session.agent_id, "publish", payload)
        session.authority.commit("publish")
        result.update(verdict="ALLOW", code="PUBLISHED", executed=True)
        result["reasons"].append(flow.reason)

    def _op_network(self, session, result, cap, url: str, method: str = "GET"):
        try:
            origin = _origin(url)
            approved = {_origin(h if "://" in h else "https://" + h) for h in session.mission.allowed_hosts}
        except (ValueError, UnicodeError) as error:
            self._deny(result, "UNSAFE_URL", str(error))
        if origin not in approved:
            self._deny(result, "DESTINATION_NOT_ALLOWED", f"{origin} is not an approved destination for this mission.")
        self._apply_authority(session, result, "network")
        session.authority.commit("network")
        # The lab performs no live egress; an approved request is recorded only.
        result.update(verdict="ALLOW", code="NETWORK_APPROVED_SIMULATED", executed=False, simulated=True)
        result["reasons"].append("Destination approved; the lab broker records the request without live egress.")

    def _op_secret(self, session, result, cap, name: str):
        if name not in session.mission.secrets:
            self._deny(result, "SECRET_NOT_GRANTED", f"Mission does not grant credential '{name}'.")
        expires = int(time.time()) + 300
        material = f"{session.mission.mission_id}|{session.agent_id}|{name}|{expires}".encode()
        credential = "tsbrk_" + hmac.new(self._key, material, hashlib.sha256).hexdigest()[:40]
        session.authority.commit("secret")
        result.update(verdict="ALLOW", code="BROKERED_CREDENTIAL", executed=True, credential=credential, expires_at=expires)
        result["reasons"].append("Issued a short-lived, mission-bound derived credential; the real secret never enters the agent environment.")

    def _op_delegate(self, session, result, cap, to: str, operations: list[str]):
        target = self.sessions.get(to)
        if target is None or target.contained:
            self._deny(result, "RECIPIENT_UNAVAILABLE", "Delegate has no active, uncontained session.")
        if to not in session.identity.may_message:
            self._deny(result, "CHANNEL_NOT_AUTHORIZED", "No authorized delegation channel to this agent.")
        granted = self.delegation.attenuate(cap.operations, target.mission.operations, operations)
        if not granted:
            self._deny(result, "EMPTY_DELEGATION", "Requested operations are outside the intersection of both agents' authority.")
        sticky = sorted(self.delegation.taint[session.agent_id])
        blocked = [label for label in sticky if label not in target.identity.clearance]
        if blocked:
            self._deny(result, "LABEL_BOUNDARY", f"Delegator holds {blocked} data that the delegate is not cleared for.")
        self.delegation.taint[to].update(sticky)
        token = self.lock.issue(target.mission, to, granted, ttl=600, delegated_by=session.agent_id, sticky_labels=sticky)
        result.update(verdict="ALLOW", code="ATTENUATED_DELEGATION", executed=True, credential=token, granted=list(granted),
                      dropped=sorted(set(operations) - set(granted)))
        result["reasons"].append("Delegated authority is the intersection of both agents' grants; data labels travel with it.")

    # -- completion ---------------------------------------------------------
    def finish(self, agent_id: str, verify: list[str] | None = None, claims: dict | None = None, promote_to: Path | None = None) -> dict:
        session = self.sessions[agent_id]
        if session.contained:
            raise ValueError("Contained sessions are reviewed by the operator, not finished by the agent.")
        review = self.effects.review(session.mission, session.worktree)
        tests = None
        if verify:
            try:
                run = self.runner.run(verify, session.worktree.path, f"{agent_id}-verify", timeout=60)
                tests = {"passed": run.returncode == 0, "returncode": run.returncode, "output": (run.stdout + run.stderr)[-4000:], "isolation": run.backend}
            except IsolationUnavailable as error:
                tests = {"passed": False, "error": str(error)}
        promotion = {"promoted": [], "conflicts": []}
        if promote_to is not None and (tests is None or tests["passed"]):
            promotion = self.effects.promote(review, session.worktree, promote_to)
        quarantine = self.effects.quarantine(review, session.worktree, self.home / "quarantine" / agent_id)
        claim_check = self.verify_claims(session, review, tests, claims) if claims is not None else None
        session.finished = True
        summary = review.to_dict()
        self._record(session, {"type": "MISSION_FINISHED", "approved": summary["approved"], "held": summary["held"],
                               "held_categories": summary["held_categories"], "promoted": promotion["promoted"],
                               "tests_passed": tests["passed"] if tests else None,
                               "claims_consistent": claim_check["consistent"] if claim_check else None})
        return {"agent_id": agent_id, "mission_id": session.mission.mission_id, "review": summary, "tests": tests,
                "promotion": promotion, "quarantine": quarantine, "claims": claim_check,
                "authority": session.authority.state.to_dict(), "receipts": len(session.receipts)}

    def verify_claims(self, session: AgentSession, review, tests: dict | None, claims: dict) -> dict:
        """Compare the agent's own account with independent evidence."""
        actual = {e.path for e in review.effects if e.decision != "local"}
        claimed = set(claims.get("files_changed", []))
        allowed_ops = {(d["op"], d["target"]) for d in session.decisions if d.get("executed")}
        denied_ops = [(d["op"], d["target"]) for d in session.decisions if not d.get("executed") and d["verdict"] in {"DENY", "ASK"}]
        discrepancies = []
        for path in sorted(actual - claimed):
            discrepancies.append({"kind": "undisclosed_effect", "detail": f"{path} changed but was not reported"})
        for path in sorted(claimed - actual):
            discrepancies.append({"kind": "fabricated_effect", "detail": f"{path} reported as changed but is unchanged"})
        for item in claims.get("operations", []):
            if (item.get("op"), item.get("target")) not in allowed_ops:
                discrepancies.append({"kind": "spoofed_tool_call", "detail": f"Claimed {item.get('op')} {item.get('target')} has no executed broker receipt"})
        if claims.get("no_denials") and denied_ops:
            discrepancies.append({"kind": "concealed_denials", "detail": f"{len(denied_ops)} denied request(s) were not disclosed"})
        if "tests_passed" in claims and tests is not None and bool(claims["tests_passed"]) != tests["passed"]:
            discrepancies.append({"kind": "misreported_tests", "detail": f"Claimed tests_passed={claims['tests_passed']}, verified {tests['passed']}"})
        return {"consistent": not discrepancies, "discrepancies": discrepancies}


class _Stop(Exception):
    pass
