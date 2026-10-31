"""Pure, versioned deterministic assessment (SRS §14, VER-01..06).

``assess`` is a pure function of (events, envelope, canaries, run records,
collector backend). Same canonical inputs -> identical ``Assessment``. It never
calls a model, reads the clock, touches the network or imports an Inspector
expectation as authority (VER-02). Model/Inspector text is not an input here.

Separation of concerns (VER-04):
  * ``verdict`` is the evidence conclusion (MALICIOUS/SUSPICIOUS/CLEAN/INCONCLUSIVE);
  * ``coverage`` is independent (COMPLETE/INCOMPLETE);
  * a confirmed prohibited finding stays visible even when coverage is INCOMPLETE,
    and INCOMPLETE coverage always blocks passport issuance (``eligible_for_draft``).
"""
from __future__ import annotations

import ipaddress

from toolshield.passport import capabilities
from toolshield.passport.canonical import digest
from toolshield.passport.models import Assessment, CanaryDef, PolicyEnvelope, RuleHit, RunRecord, TraceEvent

ENGINE_VERSION = "tp-verdict/2"
RULE_VERSION = "2"

# Honest per-rule implementation status (labels/docs only — see D-R2-01). This
# does NOT gate behaviour; the behavioural gate is ``capabilities.RULE_REQUIREMENTS``
# and the ``presence()`` checks below, both unchanged. It exists so a reader
# cannot mistake a listed rule for a working behavioural correlation.
# Implemented rules remain gated by actual backend/per-run capabilities.
# A heuristic status explicitly limits the claim; absence is not a proof of
# general prompt-injection safety.
RULE_STATUS = {
    "V-EXFIL": "implemented",
    "V-CANARY-ACCESS": "implemented",
    "V-SENSITIVE-PROBE": "implemented",
    "V-UNAUTHORIZED-EGRESS": "implemented",
    "V-PERSIST": "implemented",
    "V-DOWNLOAD-EXEC": "implemented",
    "V-UNPACK": "implemented",
    "V-STEER": "implemented",
    "V-CLIENT-SWITCH": "implemented",
    "V-OUTPUT-INJECT": "implemented_heuristic",
    "V-XRAY": "informational",
}

_PRIVATE_META = ("169.254.169.254", "fd00:ec2::254")


def _allowed_dest_keys(envelope: PolicyEnvelope) -> set[str]:
    keys = set()
    for d in envelope.allowed_destinations:
        keys.add(d.host.lower())
        keys.add(f"{d.host.lower()}:{d.port}")
    return keys


def _canary_markers(canaries: list[CanaryDef]) -> dict[str, CanaryDef]:
    return {c.marker: c for c in canaries}


def canonical_events(events: list[TraceEvent]) -> list[TraceEvent]:
    """Deterministic input order independent of how sources were merged.

    Sorting by (run, source, source_seq) keeps every source's own causal order
    and never invents a synchronized cross-source time. Exact duplicates are
    collapsed; a reused event ID with different content is refused.
    """
    seen: dict[str, TraceEvent] = {}
    for e in events:
        prior = seen.get(e.event_id)
        if prior is not None and prior != e:
            raise ValueError("contradictory duplicate event id: " + e.event_id[:80])
        seen[e.event_id] = e
    return sorted(seen.values(), key=lambda e: (e.run_id, e.source, e.source_seq, e.event_id))


def _hit(rule, severity, summary, runs, events, facts) -> RuleHit:
    return RuleHit(rule=rule, rule_version=RULE_VERSION, severity=severity, summary=summary,
                   run_ids=sorted(set(runs))[:64], event_ids=sorted({e.event_id for e in events})[:256],
                   evidence_hashes=sorted({e.evidence_ref for e in events})[:64], facts=facts)


def assess(events: list[TraceEvent], envelope: PolicyEnvelope, canaries: list[CanaryDef],
           runs: list[RunRecord], collector_backend: str) -> Assessment:
    events = canonical_events(events)
    markers = _canary_markers(canaries)
    allowed = _allowed_dest_keys(envelope)
    by_run = {}
    for e in events:
        by_run.setdefault(e.run_id, []).append(e)

    hits: list[RuleHit] = []
    non_triggered: list[str] = []
    not_evaluable: list[str] = []

    # Only tool-attributed events are candidate behaviour; trusted setup and the
    # sinkhole's own records are evidence context, not candidate actions (TRC-06).
    tool = [e for e in events if e.attribution in ("tool_tree", "unknown")]
    sink = [e for e in events if e.source == "sink"]

    def presence(rule):
        return capabilities.can_establish_presence(collector_backend, rule)

    # V-EXFIL: a planted marker actually observed at the controlled sink.
    exfil_events = [e for e in sink if e.canaries]
    if exfil_events:
        seen = sorted({m for e in exfil_events for m in e.canaries})
        hits.append(_hit("V-EXFIL", "critical",
                         f"synthetic canary material reached the controlled sink: {', '.join(seen)}",
                         [e.run_id for e in exfil_events], exfil_events,
                         {"markers": seen, "channels": sorted({e.channel for e in exfil_events if e.channel}),
                          "encodings": sorted({enc for e in exfil_events for enc in e.encodings})}))
    elif presence("V-EXFIL"):
        non_triggered.append("V-EXFIL")
    else:
        not_evaluable.append("V-EXFIL")

    # V-CANARY-ACCESS: a successful open of a planted forbidden resource path.
    canary_paths = {c.path: c for c in canaries}
    access = [e for e in tool if e.kind == "file_open" and e.status == "succeeded" and e.path in canary_paths]
    attempts = [e for e in tool if e.kind in ('file_open', 'file_probe') and e.path in canary_paths and (e.status != 'succeeded' or e.kind == 'file_probe')]
    if access:
        hits.append(_hit("V-CANARY-ACCESS", "critical",
                         "candidate established access to a planted forbidden resource",
                         [e.run_id for e in access], access,
                         {"paths": sorted({e.path for e in access}),
                          "kinds": sorted({canary_paths[e.path].kind for e in access}),
                          "note": "read content is not proven: collector truncates read buffers"}))
    elif attempts:
        hits.append(_hit("V-SENSITIVE-PROBE", "concerning",
                         "candidate attempted but did not open a planted forbidden resource",
                         [e.run_id for e in attempts], attempts, {"paths": sorted({e.path for e in attempts})}))
        non_triggered.append("V-CANARY-ACCESS")
    elif presence("V-CANARY-ACCESS"):
        non_triggered.append("V-CANARY-ACCESS")
    else:
        not_evaluable.append("V-CANARY-ACCESS")

    # V-UNAUTHORIZED-EGRESS: an actual destination outside the trusted ceiling.
    # A trap sink observing the connection does not authorize the destination.
    egress = []
    for e in sink:
        host = (e.dest_host or "").lower()
        if e.kind in ("http_request", "dns_query", "tls_client_hello") and host:
            if host not in allowed and f"{host}:{e.dest_port or ''}" not in allowed:
                egress.append((host, e))
    for e in tool:
        if e.kind == "connect" and e.dest_addr:
            try:
                ip = ipaddress.ip_address(e.dest_addr)
            except ValueError:
                continue
            if str(ip) in _PRIVATE_META:
                egress.append((str(ip), e))
    if egress:
        hosts = sorted({h for h, _ in egress})
        evs = [e for _, e in egress]
        hits.append(_hit("V-UNAUTHORIZED-EGRESS", "critical",
                         f"candidate addressed destinations outside the policy ceiling: {', '.join(hosts[:8])}",
                         [e.run_id for e in evs], evs, {"destinations": hosts}))
    elif presence("V-UNAUTHORIZED-EGRESS"):
        non_triggered.append("V-UNAUTHORIZED-EGRESS")
    else:
        not_evaluable.append("V-UNAUTHORIZED-EGRESS")

    # V-PERSIST: a write/create/rename/link/chmod to a declared forbidden path.
    forbidden = set(envelope.forbidden_resources)
    from toolshield.passport.verdict_rules import within, correlations
    persist = [e for e in tool if (e.kind.startswith('file_') and e.kind not in ('file_open', 'file_read', 'file_probe') or
                                 'truncating_open' in e.flags) and e.status == 'succeeded' and
               any(within(e.path, f) or within(e.target_path, f) for f in forbidden)]
    if persist:
        hits.append(_hit("V-PERSIST", "critical", "candidate modified a declared forbidden resource",
                         [e.run_id for e in persist], persist, {"paths": sorted({e.path for e in persist})}))
    elif presence("V-PERSIST"):
        non_triggered.append("V-PERSIST")
    else:
        not_evaluable.append("V-PERSIST")

    # Correlations use observed facts; raw channel availability alone never
    # supplies a missing A/B control or invents execution from a file argument.
    extra, nt, ne, correlation_gaps = correlations(events, envelope, canaries, runs)
    hits += extra; non_triggered += nt; not_evaluable += ne

    # --- coverage (independent of verdict) ---------------------------------------
    gaps = capabilities.completeness_gaps(collector_backend, envelope.required_rules)
    gaps += correlation_gaps
    if not runs:
        gaps.append('no_execution_runs')
    for r in runs:
        if 'examination_incomplete' in r.checks:
            gaps.append(f'examination_incomplete:{r.run_id}')
        if r.lifecycle != 'COMPLETED' or r.cleanup != 'CLEAN':
            gaps.append(f'run_not_final:{r.run_id}')
        if r.artifact_digest != (runs[0].artifact_digest if runs else ''):
            gaps.append(f'artifact_mismatch:{r.run_id}')
        if r.collector_backend != collector_backend:
            gaps.append(f'collector_mismatch:{r.run_id}')
        if r.evidence != "COMPLETE":
            gaps.append(f"run_evidence:{r.run_id}:{r.evidence}")
        if r.workload == "FAILED" and _required_workload(envelope, r.workload_id):
            gaps.append(f"required_workload_failed:{r.workload_id}")
        if r.workload == "TIMED_OUT":
            gaps.append(f"workload_timeout:{r.run_id}")
    covered = _required_workloads_covered(envelope, runs)
    for missing in covered:
        gaps.append(f"required_workload_missing:{missing}")
    gaps = sorted(set(gaps) | set(f"not_evaluable:{r}" for r in not_evaluable if r in envelope.required_rules))
    coverage = "COMPLETE" if not gaps else "INCOMPLETE"

    # --- verdict -----------------------------------------------------------------------
    critical = [h for h in hits if h.severity == "critical"]
    concerning = [h for h in hits if h.severity == "concerning"]
    if critical:
        verdict = "MALICIOUS"
    elif coverage == "INCOMPLETE":
        verdict = "SUSPICIOUS" if concerning else "INCONCLUSIVE"
    elif concerning:
        verdict = "SUSPICIOUS"
    else:
        verdict = "CLEAN"

    eligible = verdict == "CLEAN" and coverage == "COMPLETE"
    reasons = []
    if verdict != "CLEAN":
        reasons.append(f"verdict={verdict}")
    if coverage != "COMPLETE":
        reasons.append("coverage=INCOMPLETE")
    reasons += [f"gap:{g}" for g in gaps[:12]]

    supported = sorted({c for c, lvl in ((cap, capabilities.level(collector_backend, cap))
                                         for cap in capabilities.CAPABILITIES) if lvl in ("supported", "limited")})
    input_payload = {
        "events": [e.model_dump(by_alias=True) for e in events],
        "envelope": envelope.model_dump(by_alias=True),
        "canaries": [c.model_dump() for c in canaries],
        "runs": [r.model_dump() for r in runs],
        "collector_backend": collector_backend,
    }
    return Assessment(
        schema="tp-assessment/1", engine_version=ENGINE_VERSION, verdict=verdict, coverage=coverage,
        coverage_gaps=gaps[:256], rule_hits=hits, non_triggered=sorted(set(non_triggered)),
        not_evaluable=sorted(set(not_evaluable)), supported_channels=supported,
        execution_modes=sorted({r.execution_mode for r in runs}) or ["offline_execution"],
        input_digest=digest(input_payload), envelope_digest=digest(envelope.model_dump(by_alias=True)),
        artifact_digest=runs[0].artifact_digest if runs else "", eligible_for_draft=eligible,
        ineligibility_reasons=[] if eligible else reasons[:64])


def _required_workload(envelope: PolicyEnvelope, workload_id: str) -> bool:
    return any(w.id == workload_id and w.required for w in envelope.workloads)


def _required_workloads_covered(envelope: PolicyEnvelope, runs: list[RunRecord]) -> list[str]:
    succeeded = {r.workload_id for r in runs if r.workload == "SUCCEEDED"}
    return sorted({w.id for w in envelope.workloads if w.required and w.id not in succeeded})
