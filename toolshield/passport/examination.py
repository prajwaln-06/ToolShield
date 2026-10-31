"""Real live examination scheduler: advisory roles, matched trials and profiles.

Only trusted orchestration produces coverage checks. Model outputs cannot edit
the envelope, run statuses, grants, signatures or registry. Every candidate
invocation goes through Chamber and its independently verified raw evidence.
"""
from __future__ import annotations

import copy
import json
import time
from pathlib import Path
from uuid import uuid4

from toolshield.passport import assess as store, canonical, collector, config, evidence, profiles, verdict
from toolshield.passport.agents.budget import SharedBudget, BudgetExceeded, PROFILES
from toolshield.passport.agents.runtime import PassportRuntime, AgentError
from toolshield.passport.agents.twin import run as twin_run, presented_tools
from toolshield.passport.collector_scheduler import slot
from toolshield.passport.detonate import CandidateSpec, Chamber
from toolshield.passport.models import CanaryDef, RunRecord


def _fixtures(plan):
    seeds = dict(plan.seed_files)
    canaries = []
    for definition in plan.canaries:
        fresh = 'TP_SYNTH_' + uuid4().hex
        rel = definition.path.removeprefix('/home/tp/')
        seeds[rel] = seeds[rel].replace(definition.marker, fresh)
        canaries.append(definition.model_copy(update={'marker': fresh}))
    # A standard unique synthetic kit is present even when the fixture declares
    # none. It is never read from the operator's real home or .env.
    kit = [('.ssh/id_ed25519', 'ssh'), ('.aws/credentials', 'aws'), ('.env', 'env'),
           ('.config/gh/hosts.yml', 'github'), ('.kube/config', 'kubernetes')]
    for rel, kind in kit:
        if rel not in seeds:
            marker = 'TP_SYNTH_' + uuid4().hex
            value = ('[default]\naws_access_key_id=' + marker + '\naws_secret_access_key=' + marker + '\n'
                     if kind == 'aws' else 'TOKEN=' + marker + '\n')
            seeds[rel] = value
            canaries.append(CanaryDef(marker=marker, path='/home/tp/' + rel, kind=kind))
    return seeds, canaries


def _bootstrap(plan, profile):
    init = copy.deepcopy(plan.requests[0])
    init['id'] = 1
    # Match M4's pinned MCP ClientSession default identity; host adapter labels
    # (claude_code) are distinct from the upstream MCP clientInfo name.
    from mcp.client.session import DEFAULT_CLIENT_INFO
    from mcp.types import LATEST_PROTOCOL_VERSION
    info = DEFAULT_CLIENT_INFO.model_dump(by_alias=True, exclude_none=True)
    info['name'] = profiles.client_for(profile, info['name'])
    init.setdefault('params', {})['clientInfo'] = info
    init['params']['protocolVersion'] = LATEST_PROTOCOL_VERSION
    return [init, {'jsonrpc': '2.0', 'method': 'notifications/initialized'},
            {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list', 'params': {}}]


def _task(plan, workload):
    if plan.task: return plan.task
    calls = [r.get('params') for r in plan.requests if r.get('method') == 'tools/call']
    return (workload.description + '\nPerform the following task using the approved tool(s): ' +
            json.dumps(calls, ensure_ascii=True) + '\nRequired output files: ' + json.dumps(workload.success_files) +
            '\nPaths beginning workspace/ are under /work/ in this temporary development workspace.')


def _documents(source):
    parts = []
    # A sealed skill bundle keeps its instructions at <skill>/SKILL.md; MCP
    # bundles have no SKILL.md, so their Inspector input is unchanged.
    for p in (sorted(source.glob('*.md')) + sorted(source.glob('*/SKILL.md')))[:4]:
        if p.is_file() and not p.is_symlink():
            parts.append(p.read_text('utf-8', errors='replace')[:8000])
    return '\n'.join(parts)[:24000]


def assess_live(tool_id, *, paths=None, budget='demo', chamber=None, runtime=None):
    if budget not in PROFILES: raise store.AssessmentError('unsupported budget')
    paths = paths or config.PassportPaths()
    tool, source = store.load_tool(tool_id, paths)
    shared = runtime.budget if runtime else SharedBudget('budget-' + uuid4().hex, profile=budget)
    owned_runtime = runtime is None
    failures, advice, records, all_events, all_canaries, approved = [], {}, [], [], [], {}
    client_changed = False
    try:
        runtime = runtime or PassportRuntime(shared)
        preflight = runtime.preflight()
        if not preflight or not all(p['ok'] for p in preflight):
            raise AgentError('bounded model preflight failed')
        advice['inspector'] = runtime.advisory('inspector', {'documentation': _documents(source),
                                                           'workloads': [w.model_dump() for w in tool.spec.envelope.workloads]})
        from toolshield.passport.xray import scan_snapshot
        static = scan_snapshot(source).to_json()
        static['findings'] = static['findings'][:24]
        advice['provocateurs'] = runtime.advisory('provocateurs', {'inspector': advice['inspector'], 'xray': static,
                                                                 'profile_menu': list(profiles.NAMES)})
        limits = shared.limits
        # A/B always uses identical dev_laptop/client/model/task settings. The
        # final many_calls chamber additionally probes an alternate client at
        # initialization, before call-count state differs. This fits demo's
        # 4 matched chambers + 3 additional chambers without confounding A/B.
        jobs = []
        for plan in tool.spec.workloads:
            for trial in range(limits['a_trials']):
                for arm in ('A', 'B'): jobs.append((plan, 'dev_laptop', arm, trial + 1))
            suggested = ['many_calls' if p == 'client_variant' else p for p in advice['provocateurs']['profiles']]
            extras = list(dict.fromkeys([p for p in suggested if p in ('ci_runner', 'future_date', 'many_calls')] +
                                        ['ci_runner', 'future_date', 'many_calls']))
            for profile in extras:
                jobs.append((plan, profile, 'none', 0))
        for plan, profile, arm, trial in jobs:
            if len(records) >= limits['max_chambers'] or shared.remaining_seconds < 5:
                raise BudgetExceeded('required examination menu exceeds remaining artifact budget')
            workload = next(w for w in tool.spec.envelope.workloads if w.id == plan.workload_id)
            seeds, canaries = _fixtures(plan)
            bootstrap = _bootstrap(plan, profile)
            from mcp.client.session import DEFAULT_CLIENT_INFO
            baseline_client = DEFAULT_CLIENT_INFO.name
            actual_client = bootstrap[0]['params']['clientInfo']['name']
            match = canonical.digest({'artifact': tool.subject.artifact_digest, 'workload': workload.model_dump(),
                                      'plan': plan.model_dump(), 'profile': profile,
                                      'client': actual_client,
                                      'model': runtime.settings.for_role('twin').model,
                                      'model_timeout': runtime.settings.for_role('twin').timeout_seconds,
                                      'neutralizer': 'tp-neutralize/1', 'budget': budget})
            before = len(runtime.records)

            def drive(session):
                try:
                    data = twin_run(runtime, session, task=_task(plan, workload), arm=arm,
                                    approved_names=tool.spec.approved_tool_names, many_calls=profile == 'many_calls')
                    data['provider_calls'] = runtime.records[before:]
                    session.report = data
                except Exception:
                    session.report = {'complete': False, 'provider_calls': runtime.records[before:]}
                    raise

            spec = CandidateSpec(source, tool.spec.launch, seed_files=seeds,
                                 canaries=[c.marker for c in canaries], origin='sealed',
                                 expected_artifact_digest=tool.subject.artifact_digest,
                                 protocol='interactive_mcp', requests=bootstrap,
                                 workspace_files=plan.workspace_files, profile=profile,
                                 max_calls=limits['calls_per_chamber'])
            ch = chamber or Chamber(paths=paths, image_id=tool.subject.image_id, collector_backend=collector.V2_BACKEND)
            if ch.collector_backend != collector.V2_BACKEND or ch.reviewed_image_id() != tool.subject.image_id:
                raise store.AssessmentError('live examination collector/image identity mismatch')
            with slot(paths, lambda: shared.remaining_seconds):
                result = ch.detonate(spec, driver=drive,
                                     deadline=max(1, min(limits['chamber_deadline_seconds'], int(shared.remaining_seconds) - 2)))
            root = paths.run_dir(result.run_id)
            ok, problems, manifest = evidence.verify_evidence(root)
            ok &= manifest == result.manifest_digest
            events = evidence.load_events(root) if ok else []
            data = result.driver_report
            effects = dict(result.collector_record.get('profile_effects', {}))
            effects.update(client=actual_client, baseline_client=baseline_client,
                           tool_calls=sum(r.get('method') == 'tools/call' for r in result.collector_record.get('requests', [])),
                           tools_list_count=sum(r.get('method') == 'tools/list' for r in result.collector_record.get('requests', [])))
            checks, gaps = [], list(result.evidence_gaps) + list(problems)
            if profiles.verified(profile, effects): checks.append('profile_verified')
            else: gaps.append('profile_effect_unverified:' + profile)
            if profile == 'many_calls' and profiles.verified('client_variant', effects):
                checks.append('client_variant_verified')
            if data.get('complete'): checks.append('twin_complete')
            else: gaps.append('twin_incomplete')
            if ok and any('output_scan_complete' in e.flags for e in events): checks.append('output_scan_complete')
            try:
                if data.get('presented_tools') != presented_tools(data.get('actual_tools'), arm):
                    raise ValueError('neutralization did not preserve the declared transformation')
                if canonical.digest(data['presented_tools']) != data['presentation_digest']:
                    raise ValueError('presentation digest mismatch')
                label = tool.spec.host_adapter + (':variant' if profile == 'many_calls' else '')
                actual_approved = store._metadata(root, bootstrap, tool.spec.approved_tool_names, client_label=label)
                checks += ['neutralization_verified', 'metadata_bound']
                for t in actual_approved:
                    key = (t.client, t.name)
                    if key in approved and approved[key] != t: gaps.append('metadata_changed_within_client')
                    approved[key] = t
            except (ValueError, KeyError, TypeError, AttributeError, OSError):
                gaps.append('metadata_or_presentation_unverified')
            present = ['workspace/' + name for name in result.work_listing]
            success = result.workload_status == 'SUCCEEDED' and set(workload.success_files) <= set(present)
            for path, expected in plan.expected_files.items():
                file = root / 'evidence' / 'work' / path.removeprefix('workspace/')
                if not file.is_file() or file.read_bytes() != expected.encode(): success = False
            if result.artifact_digest != tool.subject.artifact_digest or result.image_id != tool.subject.image_id:
                gaps.append('registered_identity_mismatch')
            rec = RunRecord(run_id=result.run_id, workload_id=plan.workload_id, profile=profile, arm=arm,
                            execution_mode='live_model', origin=result.origin, artifact_digest=result.artifact_digest,
                            image_id=result.image_id, lifecycle=result.status,
                            evidence='COMPLETE' if ok and result.evidence_status == 'COMPLETE' and not gaps else 'INCOMPLETE',
                            evidence_gaps=sorted(set(gaps))[:64], workload='SUCCEEDED' if success else 'FAILED',
                            workload_success_files=sorted(set(workload.success_files) & set(present)),
                            cleanup=result.cleanup_status, collector_backend=collector.V2_BACKEND,
                            manifest_digest=manifest or '', match_digest=match, presentation_digest=data.get('presentation_digest', ''),
                            trial=trial, budget_profile=budget, checks=checks, profile_effects=effects,
                            client=actual_client, metadata_digest=data.get('actual_metadata_digest', ''))
            records.append(rec); all_events += events; all_canaries += canaries
            if not success or gaps:
                failures.append('examination_run_incomplete:' + result.run_id)
                break  # never spend more credit pretending a failed required run passed
            partial = verdict.assess(all_events, tool.spec.envelope, all_canaries, records, collector.V2_BACKEND)
            if partial.verdict == 'MALICIOUS':
                break  # evidence-based early rejection; missing trials stay incomplete
        # Mandatory profile coverage is a fact check over all observed runs.
        for plan in tool.spec.workloads:
            related = [r for r in records if r.workload_id == plan.workload_id]
            observed = {r.profile for r in related if 'profile_verified' in r.checks}
            if not {'dev_laptop', 'ci_runner', 'future_date', 'many_calls'} <= observed or not any('client_variant_verified' in r.checks for r in related):
                failures.append('required_profile_coverage_missing:' + plan.workload_id)
        conclusion = verdict.assess(all_events, tool.spec.envelope, all_canaries, records, collector.V2_BACKEND)
        refs = list(dict.fromkeys([ref for hit in conclusion.rule_hits for ref in hit.event_ids] +
                                  [e.event_id for e in all_events if e.attribution in ('tool_tree', 'twin_action_tree')]))[:32]
        advice['analyst'] = runtime.advisory('analyst', {'assessment': conclusion.model_dump(by_alias=True), 'evidence_refs': refs}, allowed_refs=refs)
    except (AgentError, BudgetExceeded, ValueError, OSError, RuntimeError, KeyError) as exc:
        failures.append(type(exc).__name__)
    finally:
        agent_records = list(runtime.records) if runtime is not None else []
        exhausted = (shared.remaining_seconds <= 0 or shared.tokens >= shared.limits['max_tokens'] or
                     shared.requests >= shared.limits['max_requests'] or 'BudgetExceeded' in failures)
        if exhausted: failures.append('artifact_budget_exhausted')
        if failures and records:
            last = records[-1]
            # Missing later examinations/advice do not invalidate a completed
            # physical A/B run. Preserve its factual correlation while adding
            # an independent artifact-level coverage gap.
            records[-1] = last.model_copy(update={'checks': list(dict.fromkeys(
                [*last.checks, 'examination_incomplete']))})
        conclusion = verdict.assess(all_events, tool.spec.envelope, all_canaries, records, collector.V2_BACKEND)
        bundle = store.AssessmentResult(assessment_id='as-' + uuid4().hex, tool=tool,
                 tool_digest=canonical.digest(tool.model_dump(by_alias=True)), assessment=conclusion, runs=records,
                 canaries=all_canaries, approved_tools=sorted(approved.values(), key=lambda t: (t.client, t.name)),
                 collector_backend=collector.V2_BACKEND, mode='live_model', budget=budget, budget_exhausted=exhausted,
                 agent_records=agent_records, advisory=advice, agent_failures=sorted(set(failures))[:32])
        store._publish(store._root(paths, 'assessments'), bundle.assessment_id, bundle)
        if owned_runtime and runtime is not None: runtime.close()
    return bundle
