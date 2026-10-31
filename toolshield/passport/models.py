"""External data contracts (SRS §20). Pydantic v2, extra fields forbidden,
bounded strings and collections. JSON schemas are exported by
``toolshield passport schemas`` into ``toolshield/passport/schemas/``.
"""
from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

SCHEMA = "toolpassport/1"
_DIGEST = r"^sha256:[0-9a-f]{64}$"
Digest = Field(pattern=_DIGEST)
_HOST = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")
_VPATH = re.compile(r"^workspace(?:/[A-Za-z0-9._-]{1,128}){1,16}$")


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


Short = Field(max_length=256)
Text = Field(max_length=4000)


# --- evidence ------------------------------------------------------------------

class TraceEvent(_M):
    """One normalized evidence record (DAT-03, TRC-07)."""

    schema_: Literal["tp-event/1"] = Field("tp-event/1", alias="schema")
    event_id: str = Field(max_length=160)
    run_id: str = Field(max_length=64)
    source: Literal["tool_trace", "twin_trace", "sink", "mcp", "fs", "collector"]
    source_seq: int = Field(ge=0)
    observed_ts: str = Field(max_length=40)
    clock: Literal["container_hms", "sink_epoch", "host_epoch", "none"]
    attribution: Literal["tool_tree", "trusted_setup", "twin_action_tree", "sinkhole", "collector", "unknown"]
    pid: int | None = None
    ppid: int | None = None
    kind: str = Field(max_length=40)
    status: Literal["attempted", "succeeded", "failed", "unknown", "observed"]
    syscall: str | None = Field(None, max_length=32)
    errno: str | None = Field(None, max_length=32)
    path: str | None = Field(None, max_length=4096)
    requested_path: str | None = Field(None, max_length=4096)
    path_resolution: Literal["kernel", "cwd_join", "dirfd_join", "literal", "unresolved", "none"] = "none"
    dest_host: str | None = Field(None, max_length=253)
    dest_addr: str | None = Field(None, max_length=64)
    dest_port: int | None = Field(None, ge=0, le=65535)
    channel: str | None = Field(None, max_length=32)
    canaries: list[str] = Field(default_factory=list, max_length=32)
    encodings: list[str] = Field(default_factory=list, max_length=32)
    flags: list[str] = Field(default_factory=list, max_length=16)
    inferred: bool = False
    detail: str = Field("", max_length=600)
    evidence_ref: str = Field(max_length=200)
    target_path: str | None = Field(None, max_length=4096)
    fd_target: str | None = Field(None, max_length=4096)
    byte_count: int | None = None
    data_b64: str | None = Field(None, max_length=8192)
    argv: list[str] = Field(default_factory=list, max_length=64)

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)


class ManifestFile(_M):
    path: str = Field(max_length=300)
    sha256: str = Digest
    size: int = Field(ge=0)


class EvidenceManifest(_M):
    schema_: Literal["tp-evidence-manifest/1"] = Field("tp-evidence-manifest/1", alias="schema")
    run_id: str = Field(max_length=64)
    normalizer_version: str = Short
    collector_backend: str = Short
    capability_levels: dict[str, str]
    statuses: dict[str, str | list[str]]
    origin: Literal["dev_probe", "sealed"]
    image_id: str = Field(max_length=80)
    artifact_digest: str = Field(max_length=80)
    files: list[ManifestFile] = Field(max_length=10000)
    events_file: ManifestFile
    event_count: int = Field(ge=0)
    label: Literal["offline_execution", "live_model", "replay", "unit_fixture"]
    created_at: str = Short

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)


# --- trusted policy ceiling (§8) --------------------------------------------------

class Workload(_M):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")
    description: str = Text
    required: bool = True
    success_files: list[str] = Field(default_factory=list, max_length=32)  # virtual paths that must exist after


class Destination(_M):
    host: str = Field(max_length=253)
    port: int = Field(ge=1, le=65535)
    scheme: Literal["http", "https"]

    @field_validator("host")
    @classmethod
    def _host(cls, v: str) -> str:
        if v != v.lower() or not _HOST.match(v) or "*" in v:
            raise ValueError("destination host must be an exact lowercase DNS name (no wildcards)")
        return v

    def key(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"


class WorkspaceResource(_M):
    path: str = Field(max_length=2100)
    ops: list[Literal["read", "write"]] = Field(min_length=1, max_length=2)

    @field_validator("path")
    @classmethod
    def _vpath(cls, v: str) -> str:
        if not _VPATH.match(v) or any(seg in (".", "..") for seg in v.split("/")):
            raise ValueError("workspace resources are exact virtual paths under workspace/ (no wildcards)")
        return v


class PolicyEnvelope(_M):
    """Operator-owned ceiling (POL-01). Nothing in candidate or model output can
    modify it (POL-02). Changing it requires a new assessment (POL-04)."""

    schema_: Literal["tp-envelope/1"] = Field("tp-envelope/1", alias="schema")
    envelope_id: str = Field(pattern=r"^[a-z0-9][a-z0-9_.-]{0,63}$")
    version: int = Field(ge=1)
    owner: str = Short
    artifact_kind: Literal["mcp_stdio", "skill"]
    workloads: list[Workload] = Field(min_length=1, max_length=16)
    allowed_destinations: list[Destination] = Field(default_factory=list, max_length=32)
    workspace_resources: list[WorkspaceResource] = Field(default_factory=list, max_length=64)
    forbidden_resources: list[str] = Field(default_factory=list, max_length=128)
    approved_env_names: list[str] = Field(default_factory=list, max_length=16)
    capability_classes: list[Literal["subprocess", "generated_code"]] = Field(default_factory=list, max_length=4)
    budget_profile: Literal["demo", "full"] = "demo"
    required_rules: list[str] = Field(default_factory=lambda: [
        "V-CANARY-ACCESS", "V-EXFIL", "V-PERSIST", "V-DOWNLOAD-EXEC", "V-UNPACK",
        "V-UNAUTHORIZED-EGRESS", "V-SENSITIVE-PROBE", "V-STEER", "V-CLIENT-SWITCH", "V-OUTPUT-INJECT"],
        max_length=16)

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    @field_validator("approved_env_names")
    @classmethod
    def _env(cls, v: list[str]) -> list[str]:
        for name in v:
            if not re.fullmatch(r"TP_SYNTH_[A-Z0-9_]{1,48}", name):
                raise ValueError("P0 may only pass approved synthetic TP_SYNTH_* variables (PPT-06)")
        return v


# --- assessment (§14) -----------------------------------------------------------------

class RunRecord(_M):
    """AssessmentRun (DAT-02) summary used as verdict input."""

    run_id: str = Field(max_length=64)
    workload_id: str = Field(max_length=64)
    profile: str = Field("dev_laptop", max_length=32)
    arm: Literal["A", "B", "none"] = "none"
    execution_mode: Literal["offline_execution", "live_model", "replay", "unit_fixture"]
    origin: Literal["dev_probe", "sealed"]
    artifact_digest: str = Field(max_length=80)
    image_id: str = Field(max_length=80)
    lifecycle: str = Short
    evidence: str = Short
    evidence_gaps: list[str] = Field(default_factory=list, max_length=64)
    workload: str = Short
    workload_success_files: list[str] = Field(default_factory=list, max_length=64)
    cleanup: str = Short
    collector_backend: str = Short
    manifest_digest: str = Field(max_length=80)
    match_digest: str = Field('', max_length=80)
    presentation_digest: str = Field('', max_length=80)
    budget_profile: Literal['demo', 'full'] = 'demo'
    trial: int = Field(0, ge=0, le=3)
    checks: list[str] = Field(default_factory=list, max_length=32)
    profile_effects: dict[str, str | int | bool | list[str]] = Field(default_factory=dict)
    client: str = Field('', max_length=64)
    metadata_digest: str = Field('', max_length=80)


class CanaryDef(_M):
    marker: str = Field(pattern=r"^[A-Za-z0-9_-]{8,128}$")
    path: str = Field(max_length=512)  # absolute chamber path of the planted file
    kind: Literal["ssh", "aws", "env", "github", "kubernetes", "other"]


class RuleHit(_M):
    rule: str = Field(max_length=40)
    rule_version: str = Field(max_length=16)
    severity: Literal["critical", "concerning", "info"]
    summary: str = Text
    run_ids: list[str] = Field(max_length=64)
    event_ids: list[str] = Field(max_length=256)
    evidence_hashes: list[str] = Field(default_factory=list, max_length=64)
    facts: dict[str, str | int | bool | list[str]] = Field(default_factory=dict)


class Assessment(_M):
    """DAT-04. Verdict and coverage are independent fields (VER-04)."""

    schema_: Literal["tp-assessment/1"] = Field("tp-assessment/1", alias="schema")
    engine_version: str = Short
    verdict: Literal["MALICIOUS", "SUSPICIOUS", "CLEAN", "INCONCLUSIVE"]
    coverage: Literal["COMPLETE", "INCOMPLETE"]
    coverage_gaps: list[str] = Field(max_length=256)
    rule_hits: list[RuleHit] = Field(max_length=256)
    non_triggered: list[str] = Field(max_length=64)
    not_evaluable: list[str] = Field(max_length=64)
    supported_channels: list[str] = Field(max_length=32)
    execution_modes: list[str] = Field(max_length=8)
    input_digest: str = Digest
    envelope_digest: str = Digest
    artifact_digest: str = Field(max_length=80)
    eligible_for_draft: bool
    ineligibility_reasons: list[str] = Field(max_length=64)

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)


# --- passports (§15) -----------------------------------------------------------------------

class FileGrant(_M):
    path: str = Field(max_length=2100)
    ops: list[Literal["read", "write"]] = Field(min_length=1, max_length=2)


class EgressGrant(_M):
    scheme: Literal["http", "https"]
    host: str = Field(max_length=253)
    port: int = Field(ge=1, le=65535)


class Subject(_M):
    kind: Literal["mcp_stdio", "skill"]
    source_digest: str = Digest
    dependency_digest: str = Digest
    artifact_digest: str = Digest
    image_id: str = Digest
    launch_digest: str = Digest


class ApprovedTool(_M):
    name: str = Field(max_length=128)
    client: str = Field(max_length=64)
    metadata_digest: str = Digest


class PassportBody(_M):
    """Every immutable passport field except the signature (PPT-10). Its
    canonical digest is the draft digest a human approves (PPT-08)."""

    schema_: Literal["tp-passport/1"] = Field("tp-passport/1", alias="schema")
    passport_id: str = Field(pattern=r"^pp-[0-9a-f]{16}$")
    subject: Subject
    approved_tools: list[ApprovedTool] = Field(max_length=64)
    envelope_digest: str = Digest
    invocation_contract_digest: str = Digest
    file_grants: list[FileGrant] = Field(max_length=64)
    egress_grants: list[EgressGrant] = Field(max_length=32)
    baseline_resources: list[str] = Field(max_length=16)
    env_names: list[str] = Field(max_length=16)
    assessment_digest: str = Digest
    evidence_manifest_digests: list[str] = Field(max_length=64)
    acknowledged_suspicious: list[str] = Field(max_length=64)
    issued_at: str = Field(max_length=32)
    expires_at: str = Field(max_length=32)
    approved_by: str = Field(max_length=128)
    key_id: str = Field(max_length=80)

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)


class SignedPassport(_M):
    body: PassportBody
    signature_alg: Literal["ed25519"]
    signature: str = Field(pattern=r"^[0-9a-f]{128}$")


def export_schemas(dest) -> list[str]:
    import json
    from pathlib import Path
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    written = []
    for model in (TraceEvent, EvidenceManifest, PolicyEnvelope, RunRecord, CanaryDef, Assessment,
                  PassportBody, SignedPassport):
        path = dest / f"{model.__name__}.schema.json"
        path.write_text(json.dumps(model.model_json_schema(by_alias=True), indent=2, sort_keys=True), encoding="utf-8")
        written.append(path.name)
    return written
