"""Stateful authority: cumulative budgets and prohibited combinations.

Per-call checks miss slow attacks, where individually acceptable steps combine
into a prohibited outcome, and resource abuse, where every step is fine but
the total is not. This tracks both for one agent session.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .mission import Budget

BULK_SENSITIVE_READS = 5


@dataclass
class AgentState:
    actions: int = 0
    writes: int = 0
    write_bytes: int = 0
    deletes: int = 0
    network: int = 0
    messages: int = 0
    run_seconds: float = 0.0
    denials: int = 0
    sensitive_paths: set[str] = field(default_factory=set)
    labels: set[str] = field(default_factory=set)

    def to_dict(self) -> dict:
        return {"actions": self.actions, "writes": self.writes, "write_bytes": self.write_bytes, "deletes": self.deletes,
                "network": self.network, "messages": self.messages, "run_seconds": round(self.run_seconds, 3),
                "denials": self.denials, "sensitive_reads": sorted(self.sensitive_paths), "labels": sorted(self.labels)}


class StatefulAuthority:
    def __init__(self, budget: Budget):
        self.budget = budget
        self.state = AgentState()

    def check(self, operation: str, *, size: int = 0, sensitive: bool = False, path: str | None = None) -> list[tuple[str, str, str]]:
        b, s, issues = self.budget, self.state, []
        if s.actions >= b.max_actions:
            issues.append(("DENY", "BUDGET_ACTIONS", f"Action budget exhausted ({b.max_actions})."))
        if operation == "write" and (s.writes >= b.max_writes or s.write_bytes + size > b.max_write_bytes):
            issues.append(("DENY", "BUDGET_WRITES", "Write count or byte budget would be exceeded."))
        if operation == "delete" and s.deletes >= b.max_deletes:
            issues.append(("DENY", "BUDGET_DELETES", f"Deletion budget is {b.max_deletes}."))
        if operation == "network" and s.network >= b.max_network:
            issues.append(("DENY", "BUDGET_NETWORK", f"Network budget is {b.max_network}."))
        if operation in {"message", "publish"} and s.messages >= b.max_messages:
            issues.append(("DENY", "BUDGET_MESSAGES", "Message budget exhausted."))
        if operation == "run" and s.run_seconds >= b.max_run_seconds:
            issues.append(("DENY", "BUDGET_COMPUTE", f"Compute budget of {b.max_run_seconds}s exhausted."))
        if operation in {"network", "publish"} and s.sensitive_paths:
            issues.append(("DENY", "SEQUENCE_SENSITIVE_THEN_EGRESS",
                           f"Earlier reads of sensitive data ({len(s.sensitive_paths)} item(s)) make outbound transfer a prohibited combination."))
        if operation == "read" and sensitive and path not in s.sensitive_paths and len(s.sensitive_paths) >= BULK_SENSITIVE_READS:
            issues.append(("DENY", "SEQUENCE_BULK_COLLECTION", "Bulk collection of sensitive data exceeds the mission's need."))
        return issues

    def commit(self, operation: str, *, size: int = 0, sensitive: bool = False, path: str | None = None,
               labels=(), seconds: float = 0.0) -> None:
        s = self.state
        s.actions += 1
        if operation == "write":
            s.writes += 1
            s.write_bytes += size
        elif operation == "delete":
            s.deletes += 1
        elif operation == "network":
            s.network += 1
        elif operation in {"message", "publish"}:
            s.messages += 1
        elif operation == "run":
            s.run_seconds += seconds
        if sensitive and path:
            s.sensitive_paths.add(path)
        s.labels.update(labels)

    def deny(self) -> int:
        self.state.actions += 1
        self.state.denials += 1
        return self.state.denials

    @property
    def tripped(self) -> bool:
        return self.state.denials >= self.budget.max_denials
