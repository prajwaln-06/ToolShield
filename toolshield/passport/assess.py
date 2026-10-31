"""Operator tool registration, real offline assessment and stored draft handoff.

No candidate code runs on the host. Offline examinations retain the v1 backend;
live mode delegates to the v2 matched-trial scheduler and never falls back to
offline execution. Models cannot approve or alter deterministic conclusions.
"""
from __future__ import annotations

from datetime import datetime, timezone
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
    task: str = Field('', max_length=6000)
    expected_files: dict[str, str] = Field(default_factory=dict, max_length=32)


class ToolSpec(Contract):
    schema_: Literal['tp-tool-spec/1'] = Field('tp-tool-spec/1', alias='schema')
    tool_id: str = Field(pattern=ID)
    source_id: str = Field(pattern=ID)
    launch: list[str] = Field(min_length=2, max_length=16)
    envelope: PolicyEnvelope
    workloads: list[WorkloadPlan] = Field(min_length=1, max_length=16)
    approved_tool_names: list[str] = Field(min_length=1, max_length=64)
    invocation_contract: dict = Field(default_factory=dict)
    host_adapter: Literal['claude_code'] = 'claude_code'

    @model_validator(mode='after')
    def _check(self):
        validate_launch(self.launch)
        if not set(self.envelope.required_rules) <= capabilities.RULE_REQUIREMENTS.keys():
            raise ValueError('policy contains unknown required rules')
        if self.envelope.artifact_kind == 'skill':
            # Skills are examined and run only through the trusted skill runner:
            # an agent follows SKILL.md and invokes operator-named scripts via its
            # single MCP tool. No other skill execution path is admissible.
            from toolshield.passport.detonate import SKILL_RUNNER_ENTRY
            if SKILL_RUNNER_ENTRY not in self.launch or self.approved_tool_names != ['run_skill_script']:
                raise ValueError('a skill must be examined through the trusted skill runner and its run_skill_script tool')
        elif self.envelope.artifact_kind != 'mcp_stdio':
            raise ValueError('unsupported artifact kind')
        ids = [w.workload_id for w in self.workloads]
        expected = [w.id for w in self.envelope.workloads]
        if len(set(ids)) != len(ids) or set(ids) != set(expected):
            raise ValueError('workload plans must exactly match the policy workload IDs')
        if len(set(self.approved_tool_names)) != len(self.approved_tool_names):
            raise ValueError('duplicate approved tool name')
        if self.invocation_contract:
            if set(self.invocation_contract) != set(self.approved_tool_names):
                raise ValueError('invocation contract must cover exactly the approved tools')
            for entry in self.invocation_contract.values():
                if not isinstance(entry, dict) or set(entry) != {'mappings'} or not isinstance(entry['mappings'], list) or len(entry['mappings']) > 32:
                    raise ValueError('invalid invocation mappings')
                for mapping in entry['mappings']:
                    if (not isinstance(mapping, dict) or set(mapping) != {'argument', 'kind'} or
                        not isinstance(mapping['argument'], str) or not 1 <= len(mapping['argument']) <= 128 or
                        mapping['kind'] not in ('read', 'write', 'network')):
                        raise ValueError('invalid invocation mapping')
        for name in self.approved_tool_names:
            if not 1 <= len(name) <= 128:
                raise ValueError('invalid approved tool name')
        if len(canonical.dumps(self.model_dump(by_alias=True))) > 262144:
            raise ValueError('tool specification exceeds limit')
        for w in self.workloads:
            for key, value in w.expected_files.items():
                from toolshield.passport.detonate import _safe_rel
                if not key.startswith('workspace/'):
                    raise ValueError('expected file must use a workspace/ virtual path')
                _safe_rel(key.removeprefix('workspace/'), 'expected file')
                if len(value.encode()) > 16384:
                    raise ValueError('expected file content exceeds limit')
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
    collector_backend: Literal['supervisor-v1', 'supervisor-v2'] = collector.BACKEND
    mode: Literal['offline_execution', 'live_model'] = 'offline_execution'
    budget: Literal['demo', 'full']
    budget_exhausted: bool
    agent_records: list[dict] = Field(default_factory=list, max_length=160)
    advisory: dict[str, dict] = Field(default_factory=dict)
    agent_failures: list[str] = Field(default_factory=list, max_length=32)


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


def _source(paths, source_id, kind=None):
    path = paths.artifacts / config.safe_run_id(source_id)
    intake._no_link_ancestors(path, 'Sealed source')
    meta = _read(paths.artifacts / (source_id + '.source.json'))
    if meta['kind'] not in ('mcp_stdio', 'skill') or (kind is not None and meta['kind'] != kind):
        raise AssessmentError('sealed source kind does not match the tool specification')
    if not intake.verify_sealed(path, meta['source_digest'], meta['kind']):
        raise AssessmentError('sealed source digest mismatch')
    return path, meta


def register(spec: ToolSpec, *, paths=None, chamber=None) -> RegisteredTool:
    paths = paths or config.PassportPaths()
    source, meta = _source(paths, spec.source_id, spec.envelope.artifact_kind)
    ch = chamber or Chamber(paths=paths)
    image_id = ch.reviewed_image_id()
    artifact_digest, _ = tree_digest(source)
    subject = Subject(kind=spec.envelope.artifact_kind, source_digest=meta['source_digest'], artifact_digest=artifact_digest,
                      dependency_digest=canonical.digest({'mode': 'self_contained', 'image_id': image_id,
                                                          'additional_dependencies': []}),
                      image_id=image_id, launch_digest=canonical.digest({'launch': spec.launch}))
    if not spec.invocation_contract:
        spec = spec.model_copy(update={'invocation_contract': {name: {'mappings': []} for name in spec.approved_tool_names}})
    record = RegisteredTool(spec=spec, subject=subject)
    _publish(_root(paths, 'tools'), spec.tool_id, record)
    return record


def load_tool(tool_id, paths):
    record = _stored(_root(paths, 'tools'), tool_id, RegisteredTool)
    if record.spec.tool_id != tool_id:
        raise AssessmentError('tool ID mismatch')
    source, meta = _source(paths, record.spec.source_id, record.subject.kind)
    if meta['source_digest'] != record.subject.source_digest or tree_digest(source)[0] != record.subject.artifact_digest:
        raise AssessmentError('registered artifact identity mismatch')
    return record, source


def _metadata(root, requests, names, *, client_label=None):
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
                from mcp.types import Tool
                normalized = Tool.model_validate(tool).model_dump(by_alias=True, exclude_none=True)
                fingerprint = canonical.digest(normalized)
                if name in tools and tools[name] != fingerprint:
                    raise AssessmentError('metadata changed during examination')
                tools[name] = fingerprint
    if not set(names) <= set(tools):
        raise AssessmentError('approved tool absent from actual tools/list')
    return [ApprovedTool(name=n, client=client_label or client, metadata_digest=tools[n]) for n in sorted(names)]


def assess(tool_id: str, *, paths=None, budget='demo', mode='offline_execution', chamber=None) -> AssessmentResult:
    if mode == 'live_model':
        from toolshield.passport.examination import assess_live
        return assess_live(tool_id, paths=paths, budget=budget, chamber=chamber)
    if mode != 'offline_execution':
        raise AssessmentError('unsupported assessment mode; no offline fallback')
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
        from toolshield.passport.collector_scheduler import slot
        with slot(paths, lambda: max(0, limits['deadline_seconds'] - (time.monotonic() - started))):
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
    if bundle.mode == 'live_model' and bundle.assessment.eligible_for_draft:
        completed = {r.get('role') for r in bundle.agent_records if r.get('ok') is True}
        if bundle.agent_failures or not {'inspector', 'provocateurs', 'twin', 'analyst'} <= completed or bundle.budget_exhausted:
            raise AssessmentError('live assessment lacks successful mandatory provider evidence')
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
                             key_id=key.key_id, approved_by=approved_by,
                             issued_at=datetime.now(timezone.utc))
    decision = draft.admission_check(body, bundle.assessment, bundle.runs, bundle.collector_backend)
    if not decision.ok:
        raise draft.DraftError('; '.join(decision.reasons))
    draft.save_draft(paths, body, bundle.assessment, bundle.runs, bundle.collector_backend)
    (paths.registry / 'drafts' / body.passport_id / 'assessment-id.txt').write_text(bundle.assessment_id, encoding='ascii')
    write_runtime_binding(paths, body, bundle)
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
    expected = runtime_binding(paths, bundle)
    if _read(paths.registry / 'bindings' / (body.passport_id + '.json')) != expected:
        raise AssessmentError('runtime binding differs from reviewed assessment')


def runtime_binding(paths, bundle):
    source, _ = _source(paths, bundle.tool.spec.source_id)
    return {'source_dir': str(source.absolute()), 'artifact_dir': str(source.absolute()),
            'launch': list(bundle.tool.spec.launch), 'invocation_contract': bundle.tool.spec.invocation_contract,
            'dependency_manifest': {'mode': 'self_contained', 'image_id': bundle.tool.subject.image_id,
                                    'additional_dependencies': []}}


def write_runtime_binding(paths, body, bundle):
    root = _root(paths, 'bindings')
    data = runtime_binding(paths, bundle)
    if canonical.digest(data['dependency_manifest']) != body.subject.dependency_digest:
        raise AssessmentError('runtime dependency manifest differs from subject')
    path = root / (body.passport_id + '.json')
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'wb') as f: f.write(canonical.dumps(data))


def export_schemas(dest: Path):
    dest.mkdir(parents=True, exist_ok=True)
    names = []
    for cls in (ToolSpec, RegisteredTool, AssessmentResult):
        name = cls.__name__ + '.schema.json'
        (dest / name).write_text(json.dumps(cls.model_json_schema(by_alias=True), indent=2, sort_keys=True) + '\n', encoding='utf-8')
        names.append(name)
    return names
