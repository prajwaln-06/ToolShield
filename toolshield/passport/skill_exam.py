"""Sealed examination of a skill's operator-named scripts (process protocol).

A skill is instructions (SKILL.md, untrusted documentation) plus bundled
scripts. The operator reviews SKILL.md and names which bundled scripts it tells
an agent to run; each one runs inside the detonation chamber exactly like any
other candidate (sealed origin, verified evidence, synthetic HOME kit).

Scope, stated honestly: this examines what the scripts *do*. It does not have an
agent follow SKILL.md prose, and process runs carry ``mcp_not_exercised``, so
coverage is always INCOMPLETE. Confirmed findings (e.g. V-PERSIST) therefore
refuse a skill at customs, but this phase cannot admit a skill: there is no
draft path, and none is added here.
"""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Literal
from uuid import uuid4

from pydantic import Field, model_validator

from toolshield.passport import canonical, collector, config, evidence, intake, verdict
from toolshield.passport.assess import ID, AssessmentError, Contract, _publish, _read, _root, _stored
from toolshield.passport.detonate import CandidateSpec, Chamber, tree_digest, validate_launch
from toolshield.passport.models import Assessment, CanaryDef, PolicyEnvelope, RunRecord, Subject

SKILL_GAP = "skill_instructions_not_agent_examined"


class SkillSpec(Contract):
    schema_: Literal['tp-skill-spec/1'] = Field('tp-skill-spec/1', alias='schema')
    tool_id: str = Field(pattern=ID)
    source_id: str = Field(pattern=ID)
    scripts: list[list[str]] = Field(min_length=1, max_length=8)
    envelope: PolicyEnvelope
    workload_id: str = Field(pattern=ID)
    workspace_files: dict[str, str] = Field(default_factory=dict, max_length=32)
    seed_files: dict[str, str] = Field(default_factory=dict, max_length=32)

    @model_validator(mode='after')
    def _check(self):
        if self.envelope.artifact_kind != 'skill':
            raise ValueError('skill specification requires a skill envelope')
        if [w.id for w in self.envelope.workloads] != [self.workload_id]:
            raise ValueError('skill envelope must declare exactly the examined workload')
        for launch in self.scripts:
            validate_launch(launch)
        return self


class SkillAssessmentResult(Contract):
    schema_: Literal['tp-skill-assessment/1'] = Field('tp-skill-assessment/1', alias='schema')
    assessment_id: str = Field(pattern=r'^sa-[0-9a-f]{32}$')
    spec: SkillSpec
    subject: Subject
    assessment: Assessment
    runs: list[RunRecord] = Field(max_length=8)
    canaries: list[CanaryDef] = Field(max_length=64)
    admission: Literal['unsupported'] = 'unsupported'


def _skill_source(paths, source_id):
    path = paths.artifacts / config.safe_run_id(source_id)
    intake._no_link_ancestors(path, 'Sealed source')
    meta = _read(paths.artifacts / (source_id + '.source.json'))
    if meta['kind'] != 'skill' or not intake.verify_sealed(path, meta['source_digest'], meta['kind']):
        raise AssessmentError('sealed skill source digest mismatch')
    return path, meta


def _subject(source, meta, image_id):
    return Subject(kind='skill', source_digest=meta['source_digest'], artifact_digest=tree_digest(source)[0],
                   dependency_digest=canonical.digest({'mode': 'self_contained', 'image_id': image_id,
                                                       'additional_dependencies': []}),
                   image_id=image_id, launch_digest=canonical.digest({'launch': []}))


def _conclusion(events, spec, canaries, runs):
    result = verdict.assess(events, spec.envelope, canaries, runs, collector.V2_BACKEND)
    # Never eligible: the agent-instruction half of a skill is not examined here.
    gaps = sorted(set(result.coverage_gaps) | {SKILL_GAP})
    reasons = list(dict.fromkeys(result.ineligibility_reasons + ['gap:' + SKILL_GAP, 'skill admission unsupported']))
    return result.model_copy(update={'coverage': 'INCOMPLETE', 'coverage_gaps': gaps[:256],
                                     'eligible_for_draft': False, 'ineligibility_reasons': reasons[:64]})


def assess_skill(spec: SkillSpec, *, paths=None, chamber=None) -> SkillAssessmentResult:
    from toolshield.passport.collector_scheduler import slot
    from toolshield.passport.examination import _fixtures
    paths = paths or config.PassportPaths()
    source, meta = _skill_source(paths, spec.source_id)
    ch = chamber or Chamber(paths=paths, collector_backend=collector.V2_BACKEND)
    if ch.collector_backend != collector.V2_BACKEND:
        raise AssessmentError('skill examination requires the v2 collector')
    subject = _subject(source, meta, ch.reviewed_image_id())
    workload = spec.envelope.workloads[0]
    runs, all_events, all_canaries = [], [], []
    for launch in spec.scripts:
        seeds, canaries = _fixtures(SimpleNamespace(seed_files=spec.seed_files, canaries=[]))
        candidate = CandidateSpec(source, launch, protocol='process', origin='sealed',
                                  expected_artifact_digest=subject.artifact_digest,
                                  workspace_files=spec.workspace_files, seed_files=seeds,
                                  canaries=[c.marker for c in canaries])
        with slot(paths, lambda: 120):
            result = ch.detonate(candidate, deadline=60)
        root = paths.run_dir(result.run_id)
        ok, problems, manifest = evidence.verify_evidence(root)
        ok &= manifest == result.manifest_digest
        events = evidence.load_events(root) if ok else []
        present = ['workspace/' + name for name in result.work_listing]
        gaps = list(result.evidence_gaps) + list(problems)
        if result.artifact_digest != subject.artifact_digest or result.image_id != subject.image_id:
            gaps.append('registered_identity_mismatch')
        success = result.workload_status == 'SUCCEEDED' and set(workload.success_files) <= set(present)
        runs.append(RunRecord(run_id=result.run_id, workload_id=spec.workload_id, execution_mode='offline_execution',
                              origin=result.origin, artifact_digest=result.artifact_digest, image_id=result.image_id,
                              lifecycle=result.status,
                              evidence='COMPLETE' if ok and result.evidence_status == 'COMPLETE' and not gaps else 'INCOMPLETE',
                              evidence_gaps=sorted(set(gaps))[:64], workload='SUCCEEDED' if success else 'FAILED',
                              workload_success_files=sorted(set(workload.success_files) & set(present)),
                              cleanup=result.cleanup_status, collector_backend=collector.V2_BACKEND,
                              manifest_digest=manifest or ''))
        all_events += events
        all_canaries += canaries
    bundle = SkillAssessmentResult(assessment_id='sa-' + uuid4().hex, spec=spec, subject=subject,
                                   assessment=_conclusion(all_events, spec, all_canaries, runs),
                                   runs=runs, canaries=all_canaries)
    _publish(_root(paths, 'skill-assessments'), bundle.assessment_id, bundle)
    return bundle


def load_skill_assessment(assessment_id, paths=None):
    """Reload and recompute the conclusion from raw evidence; never trust stored labels."""
    paths = paths or config.PassportPaths()
    bundle = _stored(_root(paths, 'skill-assessments'), assessment_id, SkillAssessmentResult)
    if bundle.assessment_id != assessment_id:
        raise AssessmentError('skill assessment ID mismatch')
    source, meta = _skill_source(paths, bundle.spec.source_id)
    if _subject(source, meta, bundle.subject.image_id) != bundle.subject:
        raise AssessmentError('skill source identity changed')
    events = []
    for run in bundle.runs:
        root = paths.runs / config.safe_run_id(run.run_id)
        ok, problems, digest = evidence.verify_evidence(root)
        if not ok or digest != run.manifest_digest:
            raise AssessmentError('skill evidence changed or missing: ' + '; '.join(problems[:3]))
        events += evidence.load_events(root)
    if _conclusion(events, bundle.spec, bundle.canaries, bundle.runs) != bundle.assessment:
        raise AssessmentError('saved skill assessment does not match verified evidence')
    return bundle, events
