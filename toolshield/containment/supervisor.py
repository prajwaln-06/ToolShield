"""Supervisor: owns the key, the ledger, the broker and the kill switch.

The supervisor runs as a separate process from every agent tool process. Its
home directory (key, ledger, witness, quarantine) is never mounted into an
isolated tool process, so containment does not depend on the agent's
cooperation: it revokes capabilities, kills the namespaced process trees,
blocks further brokered operations and quarantines uncommitted changes.
"""
from __future__ import annotations

import threading
import time
from pathlib import Path

from . import keys
from .broker import ExecutionBroker
from .delegation import AgentIdentity, DelegationGuard
from .isolation import IsolatedRunner
from .ledger import TruthLedger
from .mission import Mission, MissionLock


class Supervisor:
    def __init__(self, home: Path, require_isolation: bool = True, backend: str | None = None, auto_contain: bool = True):
        self.home = Path(home).resolve()
        self.home.mkdir(parents=True, exist_ok=True)
        self._key = keys.supervisor_key(self.home / "keys")
        self.ledger = TruthLedger(self.home / "ledger", self._key, self.home / "witness")
        self.lock = MissionLock(self._key)
        self.runner = IsolatedRunner(self.home / "isolation", require_isolation=require_isolation, backend=backend)
        self.delegation = DelegationGuard()
        self.broker = ExecutionBroker(self._key, self.lock, self.ledger, self.runner, self.delegation, self.home,
                                      on_trip=self.contain if auto_contain else None)
        self.containments: dict[str, dict] = {}
        self._mutex = threading.RLock()

    def open(self, mission: Mission, workspace: Path, identity: AgentIdentity | None = None, *, session_flags=None):
        identity = identity or AgentIdentity(mission.agent_id, "agent")
        workspace = Path(workspace).resolve()
        if self.home == workspace or workspace in self.home.parents:
            raise ValueError("The supervisor home must live outside the protected workspace.")
        return self.broker.open(mission, identity, workspace, session_flags=session_flags)

    def contain(self, agent_id: str, reason: str = "Operator activated CONTAIN AGENT", operator: str = "operator") -> dict:
        with self._mutex:
            if agent_id in self.containments:
                return self.containments[agent_id]
            session = self.broker.sessions.get(agent_id)
            started = time.monotonic()
            self.lock.revoke_agent(agent_id)
            if session is not None:
                session.contained = True
            killed = self.runner.block(agent_id)
            still_running = self.runner.running(agent_id)
            quarantine = {"held": 0}
            if session is not None:
                review = self.broker.effects.review(session.mission, session.worktree)
                for effect in review.effects:
                    if effect.decision == "approved":
                        effect.decision, effect.reason = "held", "Quarantined by containment; nothing is promoted"
                quarantine = self.broker.effects.quarantine(review, session.worktree, self.home / "quarantine" / agent_id)
                self.broker._record(session, {"type": "AGENT_CONTAINED", "reason": reason, "by": operator,
                                              "processes_killed": killed, "quarantined": quarantine["held"]})
            evidence = self.ledger.verify()
            report = {
                "agent_id": agent_id, "reason": reason, "by": operator, "contained_at": time.time(),
                "seconds": round(time.monotonic() - started, 3),
                "execution_access": "REVOKED", "tool_access": "BLOCKED",
                "network_access": "ISOLATED" if self.runner.isolated else "NOT ENFORCED (degraded backend)",
                "workspace_changes": "QUARANTINED", "evidence": "PRESERVED" if evidence["valid"] else "INTEGRITY FAILURE",
                "processes_killed": killed, "processes_still_running": still_running,
                "quarantined_effects": quarantine["held"], "ledger_head": evidence["head"], "ledger_records": evidence["records"],
                "limits": "Completed external actions cannot be undone; processes outside the broker are outside this boundary.",
            }
            self.containments[agent_id] = report
            return report

    def status(self) -> dict:
        return {"isolation": {"backend": self.runner.backend, "guarantees": self.runner.guarantees},
                "agents": {agent_id: {"mission": s.mission.objective, "contained": s.contained, "finished": s.finished,
                                      "authority": s.authority.state.to_dict(), "running_processes": self.runner.running(agent_id)}
                           for agent_id, s in self.broker.sessions.items()},
                "ledger": self.ledger.verify(), "containments": self.containments}
