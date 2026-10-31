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

    issued = issued_at or datetime.now(timezone.utc)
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
