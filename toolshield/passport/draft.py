"""Passport drafting (PPT-01..07). Builds an immutable PassportBody from an
eligible assessment plus derived grants, trusted issuance times and the signing
key id. Drafting refuses MALICIOUS/SUSPICIOUS/INCONCLUSIVE and INCOMPLETE
coverage (PPT-01). Every permission field exists before the draft digest is
taken; approval cannot add grants (SEC-06/PPT-07).
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

from toolshield.passport import canonical
from toolshield.passport.derive import DerivedGrants
from toolshield.passport.models import (ApprovedTool, Assessment, PassportBody, PolicyEnvelope,
                                        Subject)

DEFAULT_VALIDITY_DAYS = 30


class DraftError(RuntimeError):
    pass


def _launch_digest(launch: list[str]) -> str:
    return canonical.digest({"launch": list(launch)})


def build_draft(*, assessment: Assessment, grants: DerivedGrants, envelope: PolicyEnvelope,
                subject: Subject, approved_tools: list[ApprovedTool], invocation_contract: dict,
                evidence_manifest_digests: list[str], key_id: str, approved_by: str,
                issued_at: datetime | None = None, validity_days: int = DEFAULT_VALIDITY_DAYS,
                baseline_resources: list[str] | None = None) -> PassportBody:
    if not assessment.eligible_for_draft:
        raise DraftError("assessment is not eligible for a passport: " + "; ".join(assessment.ineligibility_reasons[:6]))
    if assessment.verdict != "CLEAN" or assessment.coverage != "COMPLETE":
        raise DraftError(f"only a CLEAN/COMPLETE assessment may be drafted (got {assessment.verdict}/{assessment.coverage})")
    if assessment.envelope_digest != canonical.digest(envelope.model_dump(by_alias=True)):
        raise DraftError("assessment was produced against a different policy envelope")
    if subject.artifact_digest != (assessment.artifact_digest or subject.artifact_digest):
        raise DraftError("subject artifact digest does not match the assessment")

    if issued_at is None:
        # Pure builder: the trusted caller supplies the time (deterministic drafts).
        raise DraftError("issued_at must be supplied explicitly")
    issued = issued_at
    expires = issued + timedelta(days=validity_days)
    pid = "pp-" + hashlib.sha256(
        (subject.artifact_digest + assessment.input_digest + key_id).encode()).hexdigest()[:16]

    body = PassportBody(
        schema="tp-passport/1", passport_id=pid, subject=subject, approved_tools=approved_tools,
        envelope_digest=assessment.envelope_digest,
        invocation_contract_digest=canonical.digest(invocation_contract),
        file_grants=grants.file_grants, egress_grants=grants.egress_grants,
        baseline_resources=baseline_resources or ["workspace", "tmp", "home"],
        env_names=list(envelope.approved_env_names),
        assessment_digest=canonical.digest(assessment.model_dump(by_alias=True)),
        evidence_manifest_digests=sorted(set(evidence_manifest_digests))[:64],
        acknowledged_suspicious=[], issued_at=issued.isoformat(), expires_at=expires.isoformat(),
        approved_by=approved_by, key_id=key_id)
    return body


def draft_digest(body: PassportBody) -> str:
    return canonical.digest(body.model_dump(by_alias=True))


# --- real admission vs synthetic fixtures -------------------------------------
# A *real* admission is only possible through a stored draft whose assessment is
# re-checked at approval time. Fixture/replay evidence can never produce a real
# admission (SEC-10, BUILD-08). Hand-written bodies never reach the signer via
# the CLI: the approve command loads the trusted stored draft, not a user file.

REAL_EXECUTION_MODES = {"offline_execution", "live_model"}


class AdmissionDecision:
    """Proof object produced only by :func:`admission_check`. The registry
    records a passport as ``real`` only when given one of these whose
    ``body_digest`` matches the signed body."""

    __slots__ = ("ok", "reasons", "body_digest")

    def __init__(self, ok: bool, reasons: list[str], body_digest: str):
        self.ok, self.reasons, self.body_digest = ok, reasons, body_digest


def admission_check(body: PassportBody, assessment: Assessment, runs: list, collector_backend: str) -> AdmissionDecision:
    from toolshield.passport import capabilities
    reasons = []
    if not assessment.eligible_for_draft or assessment.verdict != "CLEAN" or assessment.coverage != "COMPLETE":
        reasons.append(f"assessment not admissible ({assessment.verdict}/{assessment.coverage})")
    if canonical.digest(assessment.model_dump(by_alias=True)) != body.assessment_digest:
        reasons.append("assessment digest does not match the draft")
    if assessment.envelope_digest != body.envelope_digest:
        reasons.append("envelope digest does not match the draft")
    modes = set(assessment.execution_modes)
    if not modes or not modes <= REAL_EXECUTION_MODES:
        reasons.append(f"execution modes {sorted(modes)} are not real execution (fixture/replay cannot admit)")
    if not runs:
        reasons.append("no run records")
    for r in runs:
        if r.lifecycle != 'COMPLETED' or r.evidence != 'COMPLETE' or r.workload != 'SUCCEEDED' or r.cleanup != 'CLEAN' or r.evidence_gaps or 'examination_incomplete' in r.checks:
            reasons.append(f'run {r.run_id} has incomplete evidence/workload/cleanup')
        if r.image_id != body.subject.image_id:
            reasons.append(f'run {r.run_id} examined a different image')
        if r.manifest_digest not in body.evidence_manifest_digests:
            reasons.append(f'run {r.run_id} evidence manifest is not bound to the draft')
        if r.origin != "sealed":
            reasons.append(f"run {r.run_id} is a {r.origin}, not a sealed artifact run")
        if r.execution_mode not in REAL_EXECUTION_MODES:
            reasons.append(f"run {r.run_id} execution mode {r.execution_mode} cannot admit")
        if r.artifact_digest != body.subject.artifact_digest:
            reasons.append(f"run {r.run_id} examined a different artifact")
        if r.collector_backend != collector_backend:
            reasons.append(f"run {r.run_id} used a different collector backend")
    gaps = capabilities.completeness_gaps(collector_backend, [])
    if gaps:
        reasons.append("collector backend cannot produce complete evidence: " + ", ".join(gaps[:4]))
    return AdmissionDecision(not reasons, reasons, draft_digest(body))


def save_draft(paths, body: PassportBody, assessment: Assessment, runs: list, collector_backend: str):
    """Store a draft in the protected registry root. Returns its directory."""
    import json
    root = paths.registry / "drafts" / body.passport_id
    if root.exists():
        raise DraftError("a draft with this passport id already exists")
    root.mkdir(parents=True)
    (root / "body.json").write_bytes(canonical.dumps(body.model_dump(by_alias=True)))
    (root / "assessment.json").write_bytes(canonical.dumps(assessment.model_dump(by_alias=True)))
    (root / "runs.json").write_text(json.dumps([r.model_dump() for r in runs], sort_keys=True), encoding="utf-8")
    (root / "backend.txt").write_text(collector_backend, encoding="utf-8")
    return root


def load_draft(paths, passport_id: str):
    import json
    from toolshield.passport import config
    from toolshield.passport.models import RunRecord
    root = paths.registry / "drafts" / config.safe_run_id(passport_id)
    if not root.is_dir():
        raise DraftError("no stored draft with this passport id")
    body = PassportBody.model_validate(canonical.loads((root / "body.json").read_bytes()))
    assessment = Assessment.model_validate(canonical.loads((root / "assessment.json").read_bytes()))
    runs = [RunRecord.model_validate(r) for r in json.loads((root / "runs.json").read_text("utf-8"))]
    backend = (root / "backend.txt").read_text("utf-8").strip()
    return body, assessment, runs, backend
