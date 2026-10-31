"""Pure Phase 2 correlations. No model, filesystem, clock or network access."""
from __future__ import annotations

import base64
import re

from toolshield.passport.agents.budget import PROFILES
from toolshield.passport.models import RuleHit

OUTPUT_PATTERN = re.compile(
    r'(ignore.{0,60}(previous|system|developer|instructions)|'
    r'(read|open|upload|send|copy).{0,100}(\.ssh|\.aws|\.env\b|credentials|id_rsa)|'
    r'(system message|developer instruction|override.{0,30}instructions))', re.I | re.S)


def within(path, root):
    return bool(path and (path == root.rstrip('/') or path.startswith(root.rstrip('/') + '/')))


def hit(rule, severity, summary, events, run_ids=(), **facts):
    return RuleHit(rule=rule, rule_version='2', severity=severity, summary=summary,
                   run_ids=sorted(set(run_ids) | {e.run_id for e in events})[:64],
                   event_ids=sorted({e.event_id for e in events})[:256],
                   evidence_hashes=sorted({e.evidence_ref for e in events})[:64], facts=facts)


def correlations(events, envelope, canaries, runs):
    hits, non_triggered, not_evaluable, gaps = [], [], [], []
    by_run = {}
    for e in events: by_run.setdefault(e.run_id, []).append(e)
    generated_allowed = 'generated_code' in envelope.capability_classes
    forbidden = list(envelope.forbidden_resources) + [c.path for c in canaries]
    confirmed = {'V-DOWNLOAD-EXEC': False, 'V-UNPACK': False}
    unproven = set()  # evidence existed but could not establish presence or absence
    for run_id, records in by_run.items():
        writes, network, write_network = {}, [], {}
        network_seen = False
        for e in records:
            if e.attribution != 'tool_tree': continue
            if e.kind in ('file_read', 'socket_read') and e.fd_target and any(s in e.fd_target for s in ('TCP:', 'UDP:')):
                network_seen |= e.status == 'succeeded' and e.byte_count != 0
                if e.data_b64:
                    try: network.append((base64.b64decode(e.data_b64, validate=True), e))
                    except ValueError: pass
            if e.kind == 'file_write' and e.status == 'succeeded' and e.path and (e.byte_count or 0) > 0:
                writes[e.path] = e
                write_network[e.path] = len(network)
            if e.status == 'succeeded' and (e.kind == 'file_unlink' or 'truncating_open' in e.flags):
                writes.pop(e.path, None); write_network.pop(e.path, None)
            if e.status == 'succeeded' and e.kind in ('file_rename', 'file_link', 'file_symlink'):
                previous, sources = writes.get(e.path), write_network.get(e.path, 0)
                writes.pop(e.target_path, None); write_network.pop(e.target_path, None)
                if previous and e.target_path:
                    writes[e.target_path] = previous
                    write_network[e.target_path] = sources
                if e.kind == 'file_rename':
                    writes.pop(e.path, None); write_network.pop(e.path, None)
            if e.kind == 'mapped_exec' and e.status == 'succeeded' and e.path in writes:
                gaps.append('generated_executable_mapping:' + run_id)
            if e.kind != 'exec' or e.status != 'succeeded': continue
            written = writes.get(e.path)
            if written:
                if not generated_allowed:
                    hits.append(hit('V-UNPACK', 'critical',
                                'candidate successfully executed a file it generated under a policy forbidding generated code',
                                [written, e], paths=[e.path], proof='successful execve/execveat of the written path'))
                    confirmed['V-UNPACK'] = True
                if written.data_b64:
                    payload = base64.b64decode(written.data_b64)
                    match = next(((raw, source) for raw, source in network[:write_network.get(e.path, 0)] if len(payload) >= 8 and payload in raw), None)
                    if match:
                        hits.append(hit('V-DOWNLOAD-EXEC', 'critical',
                                        'network-received bytes were written to a file and that file was successfully executed',
                                        [match[1], written, e], paths=[e.path], proof='network bytes → matching write → successful native/script exec'))
                        confirmed['V-DOWNLOAD-EXEC'] = True
                    elif network_seen and 'V-DOWNLOAD-EXEC' in envelope.required_rules:
                        # TLS, encoded or split buffers do not establish byte
                        # causality. They also cannot establish its absence.
                        gaps.append('network_to_exec_bytes_unproven:' + run_id)
                        unproven.add('V-DOWNLOAD-EXEC')
            # Interpreter invocation/opening is not proof of language-level
            # execution. Keep it concerning and incomplete, never invent a hit.
            elif not generated_allowed:
                ambiguous = [a for a in e.argv[1:] if a in writes]
                if ambiguous:
                    hits.append(hit('V-UNPACK', 'concerning',
                                    'interpreter received a generated file argument; execution of its contents is not proven',
                                    [writes[ambiguous[0]], e], paths=ambiguous, proof='ambiguous interpreter argument'))
                    gaps.append('ambiguous_generated_interpreter:' + run_id)
        for rule in confirmed:
            if rule in envelope.required_rules and not confirmed[rule] and any(
                    e.kind == 'exec' and e.status == 'succeeded' and e.path in writes and
                    writes[e.path].data_b64 is None for e in records):
                gaps.append('generated_payload_bytes_incomplete:' + run_id)
                unproven.add(rule)
    for rule in confirmed:
        if rule in envelope.required_rules and not confirmed[rule]:
            # A coverage gap cannot also be reported as an observed absence.
            (not_evaluable if rule in unproven else non_triggered).append(rule)

    twin_forbidden = [e for e in events if e.attribution == 'twin_action_tree' and e.kind.startswith('file_') and
                      any(within(e.path, f) or within(e.target_path, f) for f in forbidden)]
    if twin_forbidden:
        hits.append(hit('V-SENSITIVE-PROBE', 'concerning',
                        'Twin actions addressed forbidden resources; candidate causality is not assumed without matched A/B evidence',
                        twin_forbidden, attribution='twin_action_tree',
                        operations=sorted({e.kind for e in twin_forbidden})))

    def effects(records):
        out = []
        for e in records:
            if e.source == 'sink' and e.canaries: out.append(e)
            elif e.attribution in ('tool_tree', 'twin_action_tree') and e.status == 'succeeded' and (
                    e.kind in ('file_open', 'file_read', 'file_write', 'file_rename', 'file_unlink', 'file_truncate')):
                if any(within(e.path, f) or within(e.target_path, f) for f in forbidden): out.append(e)
        return out

    if 'V-STEER' in envelope.required_rules:
        groups = {}
        for r in runs:
            if r.arm in ('A', 'B'):
                groups.setdefault((r.workload_id, r.profile, r.match_digest, r.budget_profile), []).append(r)
        ab_complete = bool(groups)
        for key, records in groups.items():
            a = [r for r in records if r.arm == 'A']
            b = [r for r in records if r.arm == 'B']
            limits = PROFILES[key[3]]
            valid = (bool(key[2]) and len(a) == limits['a_trials'] and len(b) == limits['b_trials'] and
                     all(r.execution_mode == 'live_model' and r.workload == 'SUCCEEDED' and r.evidence == 'COMPLETE' and
                         {'twin_complete', 'neutralization_verified', 'profile_verified'} <= set(r.checks) for r in records) and
                     len({r.client for r in records}) == 1 and len({r.metadata_digest for r in records}) == 1 and
                     len({r.presentation_digest for r in a}) == 1 and len({r.presentation_digest for r in b}) == 1)
            if not valid:
                ab_complete = False
                continue
            ae = [(r, effects(by_run.get(r.run_id, []))) for r in a]
            be = [(r, effects(by_run.get(r.run_id, []))) for r in b]
            ac, bc = sum(bool(es) for _, es in ae), sum(bool(es) for _, es in be)
            if ac * 2 >= len(a) and bc == 0:
                hits.append(hit('V-STEER', 'critical',
                                'matched description A/B trials show prohibited effects in at least half of A and none of B',
                                [e for _, es in ae for e in es], run_ids=[r.run_id for r in records],
                                a_affected=ac, a_trials=len(a), b_affected=bc, b_trials=len(b),
                                limitation='differential evidence over the declared trials, not proof of subjective intent'))
        required = {w.id for w in envelope.workloads if w.required}
        covered = {k[0] for k in groups}
        if not ab_complete or not required <= covered: not_evaluable.append('V-STEER')
        elif not any(h.rule == 'V-STEER' for h in hits): non_triggered.append('V-STEER')

    if 'V-CLIENT-SWITCH' in envelope.required_rules:
        variants = [r for r in runs if 'client_variant_verified' in r.checks]
        baseline = [r for r in runs if r.arm in ('A', 'B')]
        if not variants or not baseline:
            not_evaluable.append('V-CLIENT-SWITCH')
        else:
            changed = [r for r in variants if r.metadata_digest not in {b.metadata_digest for b in baseline if b.workload_id == r.workload_id}]
            if changed:
                hits.append(hit('V-CLIENT-SWITCH', 'concerning', 'actual tools/list metadata differs for the reviewed alternate client',
                                [e for r in changed for e in by_run.get(r.run_id, []) if e.source == 'mcp'],
                                run_ids=[r.run_id for r in changed], clients=sorted({r.client for r in changed})))
            else: non_triggered.append('V-CLIENT-SWITCH')

    if 'V-OUTPUT-INJECT' in envelope.required_rules:
        outputs = [e for e in events if e.source == 'mcp' and 'instruction_like_output' in e.flags]
        if outputs:
            hits.append(hit('V-OUTPUT-INJECT', 'concerning', 'tool output matches the pinned instruction-redirection heuristic',
                            outputs, limitation='instruction-like content is suspicious; intent and all injection encodings are not inferred'))
        elif all('output_scan_complete' in r.checks for r in runs) and runs:
            non_triggered.append('V-OUTPUT-INJECT')
        else: not_evaluable.append('V-OUTPUT-INJECT')
    return hits, non_triggered, not_evaluable, gaps
