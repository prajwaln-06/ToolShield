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
    _lock: threading.RLock = field(default_factory=threading.RLock, repr=False)
    _pending: dict = field(default_factory=dict, repr=False)
    _serial: int = 0
    _monotonic_start: float = field(default_factory=time.monotonic, repr=False)

    @property
    def remaining_seconds(self):
        return max(0, min(self.limits['deadline_seconds'] - (time.time() - self.started_at),
                          self.limits['deadline_seconds'] - (time.monotonic() - self._monotonic_start)))

    def reserve_call(self, role: str, token_ceiling: int):
        with self._lock:
            if token_ceiling < 1 or self.tokens + sum(self._pending.values()) + token_ceiling > self.limits['max_tokens']:
                raise BudgetExceeded('shared token reservation exhausted')
            self.reserve(role)
            self._serial += 1
            self._pending[self._serial] = token_ceiling
            return self._serial

    def finish_call(self, ticket, role, *, prompt, candidates, thoughts, total, seconds, failed=False):
        with self._lock:
            ceiling = self._pending.pop(ticket)
            self.record(role, prompt=prompt, candidates=candidates, thoughts=thoughts, total=total,
                        seconds=seconds, failed=failed)
            if total > ceiling or self.tokens > self.limits['max_tokens']:
                raise BudgetExceeded('provider usage exceeded reserved budget')

    @property
    def limits(self) -> dict:
        return PROFILES[self.profile]

    def reserve(self, role: str) -> None:
        with self._lock:
            lim = self.limits
            if self.remaining_seconds <= 0:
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
