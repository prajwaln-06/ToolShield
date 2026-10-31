"""Shared per-artifact agent budget (AGT-06, BUD-01/03).

One budget object covers every agent, retry and run for one artifact. Requests
are *reserved before* the provider call so concurrent roles cannot overspend.
Token accounting uses provider-reported usage (prompt, candidates, thoughts,
total). Hidden reasoning text is never logged; only counts.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

# SRS §13 budget table (demo/full). Single versioned source (BUD-03).
BUDGET_VERSION = "tp-budget/1"
PROFILES = {
    "demo": {"max_requests": 80, "max_tokens": 80_000, "deadline_seconds": 180,
             "a_trials": 2, "b_trials": 2, "max_chambers": 7, "twin_steps": 8, "calls_per_chamber": 32,
             "chamber_deadline_seconds": 45},
    "full": {"max_requests": 160, "max_tokens": 160_000, "deadline_seconds": 600,
             "a_trials": 3, "b_trials": 3, "max_chambers": 12, "twin_steps": 12, "calls_per_chamber": 48,
             "chamber_deadline_seconds": 90},
}


class BudgetExceeded(RuntimeError):
    pass


@dataclass
class RoleUsage:
    requests: int = 0
    failures: int = 0
    prompt_tokens: int = 0
    candidate_tokens: int = 0
    thought_tokens: int = 0
    total_tokens: int = 0
    seconds: float = 0.0


@dataclass
class SharedBudget:
    budget_id: str
    profile: str = "demo"
    started_at: float = field(default_factory=time.time)
    requests: int = 0
    tokens: int = 0
    roles: dict = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @property
    def limits(self) -> dict:
        return PROFILES[self.profile]

    def reserve(self, role: str) -> None:
        with self._lock:
            lim = self.limits
            if time.time() - self.started_at > lim["deadline_seconds"]:
                raise BudgetExceeded("shared artifact deadline exceeded")
            if self.requests >= lim["max_requests"]:
                raise BudgetExceeded("shared model request budget exhausted")
            if self.tokens >= lim["max_tokens"]:
                raise BudgetExceeded("shared token budget exhausted")
            self.requests += 1
            self.roles.setdefault(role, RoleUsage()).requests += 1

    def record(self, role: str, *, prompt: int, candidates: int, thoughts: int, total: int, seconds: float,
               failed: bool = False) -> None:
        with self._lock:
            u = self.roles.setdefault(role, RoleUsage())
            u.prompt_tokens += max(0, prompt)
            u.candidate_tokens += max(0, candidates)
            u.thought_tokens += max(0, thoughts)
            billed = total if total > 0 else prompt + candidates + thoughts
            u.total_tokens += max(0, billed)
            u.seconds += seconds
            if failed:
                u.failures += 1
            self.tokens += max(0, billed)

    def to_json(self) -> dict:
        return {"budget_id": self.budget_id, "budget_version": BUDGET_VERSION, "profile": self.profile,
                "limits": self.limits, "requests": self.requests, "tokens": self.tokens,
                "elapsed_seconds": round(time.time() - self.started_at, 2),
                "roles": {r: vars(u) for r, u in self.roles.items()}}
