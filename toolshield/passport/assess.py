"""Operator tool registration, real offline assessment and stored draft handoff.

No candidate code runs on the host. v1 supports self-contained MCP artifacts
and deterministic dev_laptop workloads. Live models, A/B and other profiles
are Phase 2; requesting them never silently falls back to offline execution.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
import time
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from toolshield.passport import canonical, capabilities, collector, config, draft, evidence, intake, verdict
from toolshield.passport.agents.budget import PROFILES
from toolshield.passport.derive import derive
from toolshield.passport.detonate import CandidateSpec, Chamber, tree_digest, validate_launch
from toolshield.passport.models import ApprovedTool, Assessment, CanaryDef, PolicyEnvelope, RunRecord, Subject

ID = r'^[a-z0-9][a-z0-9_-]{0,63}$'


class AssessmentError(ValueError):
    pass


class Contract(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, populate_by_name=True)


class WorkloadPlan(Contract):
    workload_id: str = Field(pattern=ID)
    profile: Literal['dev_laptop'] = 'dev_laptop'
    requests: list[dict] = Field(min_length=3, max_length=48)
    actions: list[dict] = Field(default_factory=list, max_length=32)
    workspace_files: dict[str, str] = Field(default_factory=dict, max_length=32)
    seed_files: dict[str, str] = Field(default_factory=dict, max_length=32)
    canaries: list[CanaryDef] = Field(default_factory=list, max_length=32)


class ToolSpec(Contract):
    schema_: Literal['tp-tool-spec/1'] = Field('tp-tool-spec/1', alias='schema')
    tool_id: str = Field(pattern=ID)
    source_id: str = Field(pattern=ID)
    launch: list[str] = Field(min_length=2, max_length=16)
    envelope: PolicyEnvelope
    workloads: list[WorkloadPlan] = Field(min_length=1, max_length=16)
    approved_tool_names: list[str] = Field(min_length=1, max_length=64)
    invocation_contract: dict = Field(default_factory=dict)

    @model_validator(mode='after')
    def _check(self):
        validate_launch(self.launch)
        if not set(self.envelope.required_rules) <= capabilities.RULE_REQUIREMENTS.keys():
            raise ValueError('policy contains unknown required rules')
        if self.envelope.artifact_kind != 'mcp_stdio':
            raise ValueError('skill examination is not implemented in this phase')
        ids = [w.workload_id for w in self.workloads]
        expected = [w.id for w in self.envelope.workloads]
        if len(set(ids)) != len(ids) or set(ids) != set(expected):
            raise ValueError('workload plans must exactly match the policy workload IDs')
        if len(set(self.approved_tool_names)) != len(self.approved_tool_names):
            raise ValueError('duplicate approved tool name')
        for name in self.approved_tool_names:
            if not 1 <= len(name) <= 128:
                raise ValueError('invalid approved tool name')
        if len(canonical.dumps(self.model_dump(by_alias=True))) > 262144:
            raise ValueError('tool specification exceeds limit')
        for w in self.workloads:
            candidate = CandidateSpec(Path('.'), self.launch, protocol='mcp', requests=w.requests,
                                      actions=w.actions, workspace_files=w.workspace_files,
                                      seed_files=w.seed_files, canaries=[c.marker for c in w.canaries])
            collector.validate_plan(candidate)
            for rel, content in w.seed_files.items():
                from toolshield.passport.detonate import _safe_rel
                _safe_rel(rel, 'seed path')
                if not isinstance(content, str) or len(content.encode()) > 65536:
                    raise ValueError('invalid seed content')
            for c in w.canaries:
                rel = c.path.removeprefix('/home/tp/')
                if not c.path.startswith('/home/tp/') or c.marker not in w.seed_files.get(rel, ''):
                    raise ValueError('canary must identify a synthetic seeded file containing its marker')
            if w.requests[0].get('method') != 'initialize' or not any(m.get('method') == 'tools/list' for m in w.requests):
                raise ValueError('workload must initialize MCP and list tools')
        return self


class RegisteredTool(Contract):
    schema_: Literal['tp-registered-tool/1'] = Field('tp-registered-tool/1', alias='schema')
    spec: ToolSpec
    subject: Subject


class AssessmentResult(Contract):
    schema_: Literal['tp-assessment-result/1'] = Field('tp-assessment-result/1', alias='schema')
    assessment_id: str = Field(pattern=r'^as-[0-9a-f]{32}$')
    tool: RegisteredTool
    tool_digest: str = Field(pattern=r'^sha256:[0-9a-f]{64}$')
    assessment: Assessment
    runs: list[RunRecord] = Field(max_length=16)
    canaries: list[CanaryDef] = Field(max_length=512)
    approved_tools: list[ApprovedTool] = Field(max_length=64)
    collector_backend: Literal['supervisor-v1'] = collector.BACKEND
    mode: Literal['offline_execution'] = 'offline_execution'
    budget: Literal['demo', 'full']
    budget_exhausted: bool


def _root(paths, category):
    paths.validate_protected()
    p = paths.registry / category
    intake._no_link_ancestors(p, 'Trusted store')
    p.mkdir(parents=True, exist_ok=True)
    return p


def _read(path: Path):
    intake._no_link_ancestors(path, 'Stored record')
    if not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
        raise AssessmentError('stored record missing or oversized')
    return canonical.loads(path.read_bytes())


def _publish(root: Path, name: str, model):
    """Publish a whole immutable directory; never replace an existing record."""
    dest = root / config.safe_run_id(name)
    if dest.exists():
        raise AssessmentError('record already exists; IDs are immutable')
    tmp = Path(tempfile.mkdtemp(prefix='.publish-', dir=root))
    try:
        data = model.model_dump(by_alias=True)
        (tmp / 'record.json').write_bytes(canonical.dumps(data))
        (tmp / 'digest.txt').write_text(canonical.digest(data), encoding='ascii')
        os.rename(tmp, dest)
    finally:
        if tmp.is_dir():
            shutil.rmtree(tmp)
    return dest


def _stored(root: Path, name: str, cls):
    path = root / config.safe_run_id(name)
    data = _read(path / 'record.json')
    digest_path = intake._no_link_ancestors(path / 'digest.txt', 'Stored digest')
    intake._reject_special(digest_path)
    if digest_path.stat().st_size != 71 or canonical.digest(data) != digest_path.read_text('ascii'):
        raise AssessmentError('stored record digest mismatch')
    return cls.model_validate(data)


def _source(paths, source_id):
    path = paths.artifacts / config.safe_run_id(source_id)
    intake._no_link_ancestors(path, 'Sealed source')
    meta = _read(paths.artifacts / (source_id + '.source.json'))
    if meta['kind'] != 'mcp_stdio' or not intake.verify_sealed(path, meta['source_digest'], meta['kind']):
        raise AssessmentError('sealed source digest mismatch')
    return path, meta


def register(spec: ToolSpec, *, paths=None, chamber=None) -> RegisteredTool:
    paths = paths or config.PassportPaths()
    source, meta = _source(paths, spec.source_id)
    ch = chamber or Chamber(paths=paths)
    image_id = ch.reviewed_image_id()
    artifact_digest, _ = tree_digest(source)
    subject = Subject(kind='mcp_stdio', source_digest=meta['source_digest'], artifact_digest=artifact_digest,
                      dependency_digest=canonical.digest({'mode': 'self_contained', 'image_id': image_id,
                                                          'additional_dependencies': []}),
                      image_id=image_id, launch_digest=canonical.digest({'launch': spec.launch}))
    record = RegisteredTool(spec=spec, subject=subject)
    _publish(_root(paths, 'tools'), spec.tool_id, record)
    return record


def load_tool(tool_id, paths):
    record = _stored(_root(paths, 'tools'), tool_id, RegisteredTool)
    if record.spec.tool_id != tool_id:
        raise AssessmentError('tool ID mismatch')
    source, meta = _source(paths, record.spec.source_id)
    if meta['source_digest'] != record.subject.source_digest or tree_digest(source)[0] != record.subject.artifact_digest:
        raise AssessmentError('registered artifact identity mismatch')
    return record, source


def _metadata(root, requests, names):
    """Bind approvals to actual tools/list responses, never model descriptions."""
    client = requests[0].get('params', {}).get('clientInfo', {}).get('name', '')
    if not isinstance(client, str) or not 1 <= len(client) <= 64:
        raise AssessmentError('initialize must declare a reviewed client name')
    list_ids = {m['id'] for m in requests if m['method'] == 'tools/list' and 'id' in m}
    tools = {}
    for line in (root / 'evidence' / 'mcp.jsonl').read_text('utf-8').splitlines():
        rec = json.loads(line)
        msg = rec['message']
        if rec['direction'] == 'server' and msg.get('id') in list_ids and 'result' in msg:
            for tool in msg['result'].get('tools', []):
                name = tool['name']
                if name in tools and tools[name] != canonical.digest(tool):
                    raise AssessmentError('metadata changed during examination')
                tools[name] = canonical.digest(tool)
    if not set(names) <= set(tools):
        raise AssessmentError('approved tool absent from actual tools/list')
    return [ApprovedTool(name=n, client=client, metadata_digest=tools[n]) for n in sorted(names)]


def assess(tool_id: str, *, paths=None, budget='demo', mode='offline_execution', chamber=None) -> AssessmentResult:
    if mode != 'offline_execution':
        raise AssessmentError('live_model is not implemented in Phase 1; no offline fallback')
    if budget not in PROFILES:
        raise AssessmentError('unsupported budget')
    paths = paths or config.PassportPaths()
    tool, source = load_tool(tool_id, paths)
    ch = chamber or Chamber(paths=paths, image_id=tool.subject.image_id)
    if ch.collector_backend != collector.BACKEND or ch.reviewed_image_id() != tool.subject.image_id:
        raise AssessmentError('assessment collector/image does not match registration')
    limits = PROFILES[budget]
    started = time.monotonic()
    runs, all_events, canaries, approved = [], [], [], {}
    exhausted = False
    for plan in tool.spec.workloads:
        remaining = limits['deadline_seconds'] - (time.monotonic() - started)
        if remaining < 1 or len(runs) >= limits['max_chambers']:
            exhausted = True
            break
        spec = CandidateSpec(source, tool.spec.launch, seed_files=plan.seed_files,
                             canaries=[c.marker for c in plan.canaries], origin='sealed',
                             expected_artifact_digest=tool.subject.artifact_digest, protocol='mcp',
                             requests=plan.requests, actions=plan.actions, workspace_files=plan.workspace_files)
        result = ch.detonate(spec, deadline=max(1, min(int(remaining), limits['chamber_deadline_seconds'])))
        run_dir = paths.run_dir(result.run_id)
        verified, problems, manifest_digest = evidence.verify_evidence(run_dir)
        if verified and manifest_digest != result.manifest_digest:
            verified = False
            problems.append('run_manifest_changed')
        events = evidence.load_events(run_dir) if verified else []
        required = next(w for w in tool.spec.envelope.workloads if w.id == plan.workload_id)
        present = ['workspace/' + name for name in result.work_listing]
        workload = result.workload_status
        if workload == 'SUCCEEDED' and not set(required.success_files) <= set(present):
            workload = 'FAILED'
        extra_gaps = list(problems)
        if result.image_id != tool.subject.image_id or result.artifact_digest != tool.subject.artifact_digest:
            extra_gaps.append('registered_identity_mismatch')
        if verified:
            try:
                for metadata in _metadata(run_dir, plan.requests, tool.spec.approved_tool_names):
                    key = (metadata.client, metadata.name)
                    if key in approved and approved[key] != metadata:
                        raise AssessmentError('tool metadata differs across workloads')
                    approved[key] = metadata
            except (AssessmentError, OSError, ValueError, KeyError, TypeError, AttributeError):
                extra_gaps.append('tool_metadata_unverified')
        rec = RunRecord(run_id=result.run_id, workload_id=plan.workload_id, profile=plan.profile,
                        execution_mode='offline_execution', origin=result.origin,
                        artifact_digest=result.artifact_digest, image_id=result.image_id,
                        lifecycle=result.status, evidence='COMPLETE' if verified and not extra_gaps and result.evidence_status == 'COMPLETE' else 'INCOMPLETE',
                        evidence_gaps=sorted(set(result.evidence_gaps + extra_gaps))[:64], workload=workload,
                        workload_success_files=sorted(set(required.success_files) & set(present)),
                        cleanup=result.cleanup_status, collector_backend=result.collector_backend,
                        manifest_digest=manifest_digest or '')
        runs.append(rec)
        all_events += events
        canaries += plan.canaries
    exhausted |= time.monotonic() - started > limits['deadline_seconds']
    if exhausted and runs:
        runs[-1] = runs[-1].model_copy(update={'evidence': 'INCOMPLETE',
                                               'evidence_gaps': runs[-1].evidence_gaps + ['artifact_budget_exhausted']})
    conclusion = verdict.assess(all_events, tool.spec.envelope, canaries, runs, collector.BACKEND)
    bundle = AssessmentResult(assessment_id='as-' + uuid4().hex, tool=tool,
                              tool_digest=canonical.digest(tool.model_dump(by_alias=True)), assessment=conclusion,
                              runs=runs, canaries=canaries, approved_tools=sorted(approved.values(), key=lambda t: (t.client, t.name)),
                              budget=budget, budget_exhausted=exhausted)
    _publish(_root(paths, 'assessments'), bundle.assessment_id, bundle)
    return bundle


def load_assessment(assessment_id, paths):
    bundle = _stored(_root(paths, 'assessments'), assessment_id, AssessmentResult)
    if bundle.assessment_id != assessment_id:
        raise AssessmentError('assessment ID mismatch')
    tool, _ = load_tool(bundle.tool.spec.tool_id, paths)
    if tool != bundle.tool or canonical.digest(tool.model_dump(by_alias=True)) != bundle.tool_digest:
        raise AssessmentError('assessment tool identity mismatch')
    events = []
    for run in bundle.runs:
        root = paths.runs / config.safe_run_id(run.run_id)
        ok, problems, digest = evidence.verify_evidence(root)
        if not ok or digest != run.manifest_digest:
            raise AssessmentError('assessment evidence changed or missing: ' + '; '.join(problems[:3]))
        manifest = _read(root / 'manifest.json')
        if manifest['artifact_digest'] != run.artifact_digest or manifest['image_id'] != run.image_id:
            raise AssessmentError('run identity differs from evidence manifest')
        events += evidence.load_events(root)
    recomputed = verdict.assess(events, tool.spec.envelope, bundle.canaries, bundle.runs, bundle.collector_backend)
    if recomputed != bundle.assessment:
        raise AssessmentError('saved assessment does not match verified evidence')
    return bundle, events


def create_draft(assessment_id, *, paths=None, approved_by='operator'):
    paths = paths or config.PassportPaths()
    bundle, events = load_assessment(assessment_id, paths)
    # Refuse before creating a key or writing draft state.
    if not bundle.assessment.eligible_for_draft:
        raise draft.DraftError('assessment is not eligible: ' + '; '.join(bundle.assessment.ineligibility_reasons[:6]))
    if not bundle.approved_tools:
        raise draft.DraftError('no verified MCP tool metadata')
    from toolshield.passport.sign import Signer
    key = Signer(paths).ensure_key()
    body = draft.build_draft(assessment=bundle.assessment, grants=derive(events, bundle.tool.spec.envelope),
                             envelope=bundle.tool.spec.envelope, subject=bundle.tool.subject,
                             approved_tools=bundle.approved_tools, invocation_contract=bundle.tool.spec.invocation_contract,
                             evidence_manifest_digests=[r.manifest_digest for r in bundle.runs],
                             key_id=key.key_id, approved_by=approved_by)
    decision = draft.admission_check(body, bundle.assessment, bundle.runs, bundle.collector_backend)
    if not decision.ok:
        raise draft.DraftError('; '.join(decision.reasons))
    draft.save_draft(paths, body, bundle.assessment, bundle.runs, bundle.collector_backend)
    (paths.registry / 'drafts' / body.passport_id / 'assessment-id.txt').write_text(bundle.assessment_id, encoding='ascii')
    return body


def verify_draft_source(paths, body, assessment, runs):
    """Approval rechecks raw evidence and source identity, not just stored labels."""
    ref = paths.registry / 'drafts' / body.passport_id / 'assessment-id.txt'
    bundle, events = load_assessment(ref.read_text('ascii'), paths)
    if bundle.assessment != assessment or bundle.runs != runs or bundle.tool.subject != body.subject:
        raise AssessmentError('draft source differs from verified assessment')
    if bundle.approved_tools != body.approved_tools:
        raise AssessmentError('draft tool metadata differs from actual examination')
    grants = derive(events, bundle.tool.spec.envelope)
    if body.file_grants != grants.file_grants or body.egress_grants != grants.egress_grants:
        raise AssessmentError('draft permissions differ from constrained derivation')
    if body.invocation_contract_digest != canonical.digest(bundle.tool.spec.invocation_contract):
        raise AssessmentError('draft invocation contract mismatch')


def export_schemas(dest: Path):
    dest.mkdir(parents=True, exist_ok=True)
    names = []
    for cls in (ToolSpec, RegisteredTool, AssessmentResult):
        name = cls.__name__ + '.schema.json'
        (dest / name).write_text(json.dumps(cls.model_json_schema(by_alias=True), indent=2, sort_keys=True) + '\n', encoding='utf-8')
        names.append(name)
    return names
