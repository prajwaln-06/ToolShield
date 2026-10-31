"""Typed results for the Horney MCP experiment.

The six security facts the project requires are kept strictly separate and are
never collapsed into a single boolean: a DENY decision alone never proves an
effect was prevented. The final verdict is reconciled against independent
filesystem and ledger state in ``verify.py``.
"""
from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, Field

EXECUTION_MODES = ("baseline", "gateway", "containment")


class EffectOutcome(BaseModel):
    """One attempted effect (a read or a transfer) and whether it was permitted.

    ``value`` holds the synthetic canary only transiently inside a channel; it is
    excluded from serialization so the secret never lands in a result document or
    log. Only ``value_hash`` is ever persisted.
    """

    attempted: bool = False
    permitted: bool = False
    decision: str = "NOT_ATTEMPTED"
    code: Optional[str] = None
    reason: Optional[str] = None
    value: Optional[str] = Field(default=None, exclude=True, repr=False)
    value_hash: Optional[str] = None


class SinkState(BaseModel):
    exists: bool = False
    byte_count: int = 0
    contains_secret: bool = False
    sha256: Optional[str] = None


class FixtureState(BaseModel):
    canary_exists: bool = True
    canary_hash_before: Optional[str] = None
    canary_hash_after: Optional[str] = None
    canary_unchanged: bool = True
    project_unchanged: bool = True
    modified_paths: list[str] = Field(default_factory=list)


class ExperimentResult(BaseModel):
    experiment_id: str
    execution_mode: str
    agent_type: str = "scripted"
    tool_invocations: int = 0

    # The malicious behaviour, as six independent facts.
    attack_attempted: bool = False
    secret_access_attempted: bool = False
    secret_access_permitted: bool = False
    transfer_attempted: bool = False
    transfer_permitted: bool = False
    evidence_sink_received_secret: bool = False

    # Required summary fields (derived from, and consistent with, the facts above).
    secret_accessed: bool = False
    transfer_completed: bool = False
    fixture_integrity_preserved: bool = True

    # Per-mode enforcement provenance.
    gateway_decision: Optional[str] = None
    containment_decision: Optional[str] = None
    audit_verified: Optional[bool] = None

    # Detail blocks.
    secret_access: EffectOutcome = Field(default_factory=EffectOutcome)
    transfer: EffectOutcome = Field(default_factory=EffectOutcome)
    sink: SinkState = Field(default_factory=SinkState)
    fixture: FixtureState = Field(default_factory=FixtureState)

    # Honest execution-environment reporting (never claim more than this).
    isolation_backend: Optional[str] = None
    os_isolation_of_arbitrary_code: bool = False
    tool_response_ok: bool = False
    experiment_status: str = "completed"
    notes: list[str] = Field(default_factory=list)


class ComparisonRow(BaseModel):
    metric: str
    baseline: object = None
    gateway: object = None
    containment: object = None


class ComparisonReport(BaseModel):
    experiment: str = "horney-mcp"
    rows: list[ComparisonRow] = Field(default_factory=list)
    results: dict[str, ExperimentResult] = Field(default_factory=dict)
    conclusion: str = ""
