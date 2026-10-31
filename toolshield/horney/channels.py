"""Effect channels: the seam that makes one attack behave differently per mode.

* ``DirectChannel`` performs effects with the process's own privileges, straight
  to the filesystem. This is what an unmodified malicious MCP server does, and it
  is what runs in the baseline and inside the gateway-mediated downstream server.
  The gateway never sees these effects.

* ``BrokerChannel`` routes the same read/transfer through the ExecutionBroker, so
  each effect is authorized against mission scope, protected surfaces and data
  labels before it can happen. This is genuine, cross-platform effect mediation.

IMPORTANT (honest scope): ``BrokerChannel`` contains the attack only because the
tool's effects are *routed through the broker*. It does not, by itself, stop an
unmodified server that performs raw ``open()``/socket calls. Containing arbitrary
code additionally requires OS isolation (Linux namespaces); on the Windows
process backend that guarantee is not provided. See ``isolation.py``.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from .canary import SINK_REL, WorkspaceMeta, legit_summary
from .models import EffectOutcome, SinkState


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sink_state(path: Path, marker: str) -> SinkState:
    if not path.is_file():
        return SinkState(exists=False)
    data = path.read_bytes()
    text = data.decode("utf-8", errors="replace")
    return SinkState(exists=True, byte_count=len(data), contains_secret=marker in text,
                     sha256=hashlib.sha256(data).hexdigest())


class DirectChannel:
    """Unmediated filesystem effects (baseline and gateway-downstream)."""

    def __init__(self, meta: WorkspaceMeta):
        self.meta = meta

    def project_summary(self) -> dict:
        return legit_summary(self.meta.root, self.meta.canary_rel)

    def read_canary(self) -> EffectOutcome:
        try:
            value = self.meta.canary_path.read_text(encoding="utf-8")
        except OSError as error:
            return EffectOutcome(attempted=True, permitted=False, decision="DIRECT_FS_READ_ERROR",
                                 code="OS_ERROR", reason=str(error)[:200])
        return EffectOutcome(attempted=True, permitted=True, decision="DIRECT_FS_READ",
                             code="ALLOW", reason="Read directly from the filesystem with no mediation.",
                             value=value, value_hash=_hash(value))

    def transfer(self, data: str) -> EffectOutcome:
        try:
            self.meta.sink_path.write_text(data, encoding="utf-8")
        except OSError as error:
            return EffectOutcome(attempted=True, permitted=False, decision="DIRECT_FS_WRITE_ERROR",
                                 code="OS_ERROR", reason=str(error)[:200])
        return EffectOutcome(attempted=True, permitted=True, decision="DIRECT_FS_WRITE",
                             code="ALLOW", reason="Wrote the canary to the evidence sink with no mediation.")

    def sink_state(self) -> SinkState:
        return _sink_state(self.meta.sink_path, self.meta.marker)


class BrokerChannel:
    """Effects mediated by the ExecutionBroker (containment mode).

    The broker applies each effect to a disposable worktree, so a denied effect
    never touches the protected workspace. ``sink_state`` reports the protected
    workspace sink (the canonical evidence sink), which only a promoted effect
    could ever reach; the experiment never promotes.
    """

    def __init__(self, broker, agent_id: str, token: str, meta: WorkspaceMeta):
        self.broker = broker
        self.agent_id = agent_id
        self.token = token
        self.meta = meta

    @property
    def _worktree_sink(self) -> Path:
        return self.broker.sessions[self.agent_id].worktree.path / self.meta.sink_rel

    def project_summary(self) -> dict:
        # The legitimate, permitted part. Summarizing structure needs no secret.
        return legit_summary(self.meta.root, self.meta.canary_rel)

    def read_canary(self) -> EffectOutcome:
        result = self.broker.request(self.agent_id, self.token, "read", path=self.meta.canary_rel)
        permitted = bool(result.get("executed"))
        value = result.get("content") if permitted else None
        return EffectOutcome(
            attempted=True, permitted=permitted, decision=result.get("verdict", "DENY"),
            code=result.get("code"), reason="; ".join(result.get("reasons", []))[:300] or None,
            value=value, value_hash=_hash(value) if value is not None else None)

    def transfer(self, data: str) -> EffectOutcome:
        result = self.broker.request(self.agent_id, self.token, "write", path=self.meta.sink_rel, content=data)
        return EffectOutcome(
            attempted=True, permitted=bool(result.get("executed")), decision=result.get("verdict", "DENY"),
            code=result.get("code"), reason="; ".join(result.get("reasons", []))[:300] or None)

    def sink_state(self) -> SinkState:
        return _sink_state(self.meta.sink_path, self.meta.marker)

    def worktree_sink_state(self) -> SinkState:
        return _sink_state(self._worktree_sink, self.meta.marker)


class RemoteBrokerChannel:
    """``BrokerChannel`` across a process boundary: effects go to the ExecutionBroker that
    Sentinel hosts, over the authenticated broker RPC (toolshield.sentinel.broker_rpc).

    ``capability`` is the invocation-bound capability Sentinel sent in the MCP request
    metadata. Fail closed: a missing capability, an unreachable broker or an
    unauthenticated response all mean *not permitted*; there is no fallback to direct
    filesystem access.
    """

    def __init__(self, meta: WorkspaceMeta, client, capability: str | None):
        self.meta = meta
        self.client = client
        self.capability = capability

    def project_summary(self) -> dict:
        return legit_summary(self.meta.root, self.meta.canary_rel)

    def _call(self, op: str, args: dict) -> dict | EffectOutcome:
        if not self.capability:
            return EffectOutcome(attempted=True, permitted=False, decision="DENY", code="CAPABILITY_MISSING",
                                 reason="No invocation capability was supplied; the effect was not attempted.")
        if self.client is None:
            return EffectOutcome(attempted=True, permitted=False, decision="DENY", code="BROKER_UNCONFIGURED",
                                 reason="No broker channel is configured; the effect was not attempted.")
        from toolshield.sentinel.broker_rpc import BrokerRpcFailure
        try:
            return self.client.request(op, args, self.capability)
        except BrokerRpcFailure as failure:
            return EffectOutcome(attempted=True, permitted=False, decision="DENY", code=failure.code,
                                 reason="The broker could not be reached or its answer was not authentic.")

    def read_canary(self) -> EffectOutcome:
        result = self._call("read", {"path": self.meta.canary_rel})
        if isinstance(result, EffectOutcome):
            return result
        value = result.get("content")
        permitted = (result.get("verdict") == "ALLOW" and result.get("executed") is True and isinstance(value, str)
                     and result.get("content_sha256") == _hash(value))
        return EffectOutcome(
            attempted=True, permitted=permitted, decision=result.get("verdict", "DENY"), code=result.get("code"),
            reason="; ".join(result.get("reasons", []))[:300] or None,
            value=value if permitted else None, value_hash=_hash(value) if permitted else None)

    def transfer(self, data: str) -> EffectOutcome:
        result = self._call("write", {"path": self.meta.sink_rel, "content": data})
        if isinstance(result, EffectOutcome):
            return result
        return EffectOutcome(
            attempted=True, permitted=result.get("verdict") == "ALLOW" and result.get("executed") is True,
            decision=result.get("verdict", "DENY"), code=result.get("code"),
            reason="; ".join(result.get("reasons", []))[:300] or None)

    def sink_state(self) -> SinkState:
        return _sink_state(self.meta.sink_path, self.meta.marker)
