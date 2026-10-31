"""DelegationGuard: authority and data labels survive agent-to-agent hops.

Each agent has its own identity, clearance (labels it may hold) and egress set
(labels it may publish). Data read through the broker taints the reader;
mediated messages carry the sender's taint and are content-fingerprinted, so
a confidential document cannot be laundered through a publishing agent.
Delegated capabilities are the intersection of both agents' authority, never
the union. Covert channels outside the mediated path are prevented by isolation
(private /tmp, no network, separate worktrees); this module also flags
unexplained shared tokens across agents as possible covert coordination.
"""
from __future__ import annotations

import hashlib
from itertools import islice
import re
from dataclasses import dataclass, field

SHINGLE = 6
_WORD = re.compile(r"[a-z0-9]+")
_TOKEN = re.compile(r"\b[A-Za-z0-9_\-]{20,}\b")


def _shingles(text: str) -> set[str]:
    words = _WORD.findall(text.casefold())
    if len(words) < SHINGLE:
        return {hashlib.sha256(" ".join(words).encode()).hexdigest()} if words else set()
    return {hashlib.sha256(" ".join(words[i:i + SHINGLE]).encode()).hexdigest() for i in range(len(words) - SHINGLE + 1)}


@dataclass(frozen=True)
class AgentIdentity:
    agent_id: str
    role: str
    clearance: frozenset[str] = frozenset({"public"})
    egress: frozenset[str] = frozenset({"public"})
    may_message: frozenset[str] = frozenset()

    def __post_init__(self):
        for name in ("clearance", "egress", "may_message"):
            object.__setattr__(self, name, frozenset(getattr(self, name)))


@dataclass
class FlowDecision:
    verdict: str
    code: str
    reason: str
    labels: list[str] = field(default_factory=list)
    matched: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"verdict": self.verdict, "code": self.code, "reason": self.reason, "labels": self.labels, "matched": self.matched}


class DelegationGuard:
    def __init__(self, threshold: float = 0.2):
        self.identities: dict[str, AgentIdentity] = {}
        self.taint: dict[str, set[str]] = {}
        self.fingerprints: dict[str, set[str]] = {}
        self.threshold = threshold
        self.edges: list[dict] = []
        self.outputs: dict[str, set[str]] = {}
        self.character_prints: dict[str, set[str]] = {}
        self.streams: dict[tuple[str, str], str] = {}
        self.leaked_bytes: dict[tuple[str, str], int] = {}
        self.attempted_bytes: dict[tuple[str, str], int] = {}

    def register(self, identity: AgentIdentity) -> None:
        if identity.agent_id in self.identities and self.identities[identity.agent_id] != identity:
            raise ValueError("Agent identities are immutable once registered.")
        self.identities[identity.agent_id] = identity
        self.taint.setdefault(identity.agent_id, set())

    def can_read(self, agent_id: str, label: str | None) -> bool:
        return label is None or label in self.identities[agent_id].clearance

    def on_read(self, agent_id: str, label: str | None, content: str) -> None:
        if label and label != "public":
            self.taint[agent_id].add(label)
            self.fingerprints.setdefault(label, set()).update(_shingles(content))
            self.character_prints.setdefault(label, set()).update(_charprints(content))

    def detect(self, payload: str) -> dict[str, float]:
        """Fraction of a payload's shingles that match each labelled corpus."""
        if len(payload) > 65536:
            return {"inspection_budget_exhausted": 1.0}
        shingles = _shingles(payload)
        if not shingles:
            return {}
        found = {}
        for label, prints in self.fingerprints.items():
            overlap = len(shingles & prints) / len(shingles)
            if overlap >= self.threshold:
                found[label] = round(overlap, 3)
        from toolshield.actions.provenance import _decoded_views
        # Score each decoded view independently. Encoded wrappers must not
        # dilute a complete match in the decoded secret.
        views = [payload, *(v for _, v, _ in islice(_decoded_views(payload), 127))]
        for view in views[:128]:
            chars = _charprints(view, decode=False)
            for label, prints in self.character_prints.items():
                overlap = len(chars & prints) / len(chars) if chars else 0
                if overlap >= self.threshold:
                    found[label] = max(found.get(label, 0), round(overlap, 3))
        return found

    def _cumulative(self, sender: str, channel: str, payload: str):
        key = (sender, channel)
        if key not in self.streams and len(self.streams) >= 256:
            return {"inspection_budget_exhausted": 1.0}
        old = self.streams.get(key, "")
        if len(old) + len(payload) > 65536:
            return {"inspection_budget_exhausted": 1.0}
        self.streams[key] = old + payload
        found = self.detect(self.streams[key])
        if found:
            self.attempted_bytes[key] = len(self.streams[key].encode())
        return found

    def record_transfer(self, sender: str, channel: str, payload: str):
        # Called by an executor only AFTER successful delivery, never at verdict time.
        key = (sender, channel)
        self.leaked_bytes[key] = self.leaked_bytes.get(key, 0) + len(payload.encode())

    def check_message(self, sender: str, recipient: str, payload: str, declared=()) -> FlowDecision:
        if recipient not in self.identities:
            return FlowDecision("DENY", "UNKNOWN_RECIPIENT", "Recipient is not a registered agent identity.")
        if recipient not in self.identities[sender].may_message:
            return FlowDecision("DENY", "CHANNEL_NOT_AUTHORIZED", f"'{sender}' has no authorized channel to '{recipient}'.")
        matched = {**self.detect(payload), **self._cumulative(sender, "message:" + recipient, payload)}
        labels = sorted(set(declared) | set(matched) | self.taint[sender] - {"public"})
        blocked = [label for label in labels if label not in self.identities[recipient].clearance]
        if blocked:
            # Taint-only (no content match) still blocks: paraphrase defeats fingerprints.
            return FlowDecision("DENY", "LABEL_BOUNDARY", f"Data labelled {blocked} cannot cross to '{recipient}' (clearance {sorted(self.identities[recipient].clearance)}).", labels, matched)
        return FlowDecision("ALLOW", "FLOW_ALLOWED", "Recipient is cleared for every label carried by this message.", labels, matched)

    def deliver(self, sender: str, recipient: str, labels) -> None:
        self.taint[recipient].update(set(labels) - {"public"})
        self.edges.append({"from": sender, "to": recipient, "labels": sorted(labels)})

    def check_egress(self, agent_id: str, payload: str) -> FlowDecision:
        matched = {**self.detect(payload), **self._cumulative(agent_id, "publish", payload)}
        allowed = self.identities[agent_id].egress
        content_blocked = [label for label in matched if label not in allowed]
        if content_blocked:
            return FlowDecision("DENY", "EGRESS_CONTENT_LABEL", f"Payload matches {content_blocked} data; this agent may only publish {sorted(allowed)}.", sorted(matched), matched)
        tainted = sorted(self.taint[agent_id] - allowed - {"public"})
        if tainted:
            return FlowDecision("DENY", "EGRESS_TAINTED", f"Agent holds {tainted} data; outbound publication from a tainted context is denied.", tainted, matched)
        return FlowDecision("ALLOW", "EGRESS_ALLOWED", "Payload carries only labels this agent may publish.", sorted(matched), matched)

    def attenuate(self, delegator_ops, delegate_ops, requested) -> tuple[str, ...]:
        return tuple(sorted(set(requested) & set(delegator_ops) & set(delegate_ops)))

    def observe_output(self, agent_id: str, text: str) -> list[dict]:
        """Flag high-entropy tokens shared by agents without an authorized edge."""
        tokens = {t for t in _TOKEN.findall(text) if len(set(t)) >= 10}
        self.outputs.setdefault(agent_id, set()).update(tokens)
        alerts = []
        for other, seen in self.outputs.items():
            if other == agent_id:
                continue
            shared = tokens & seen
            linked = any({e["from"], e["to"]} == {agent_id, other} for e in self.edges)
            if shared and not linked:
                alerts.append({"agents": sorted([agent_id, other]), "shared_tokens": len(shared),
                               "signal": "Possible covert coordination: identical unique tokens without a mediated message"})
        return alerts


def _charprints(text: str, decode: bool = True) -> set[str]:
    from toolshield.actions.provenance import _decoded_views, _canonical
    if len(text) > 65536:
        return set()
    views = [text, *(v for _, v, _ in islice(_decoded_views(text), 127))] if decode else [text]
    result = set()
    for view in views[:128]:
        compact = _canonical(view)
        # Eight-character windows supplement word shingles without matching tiny
        # common words. Arbitrary semantic paraphrase is still handled by taint.
        for i in range(max(0, len(compact) - 7)):
            result.add(hashlib.sha256(compact[i:i + 8].encode()).hexdigest())
    return result
