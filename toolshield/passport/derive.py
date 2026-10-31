"""Constrained grant derivation (SEC-03/04, PPT-02/03).

A grant is the **intersection** of three sets:
  1. what the run actually observed the tool require,
  2. the trusted operator PolicyEnvelope ceiling,
  3. what the shipped backend can actually enforce.

No widening ever happens here: three observed sibling files never become a
directory wildcard (SEC-03); an Inspector mention never adds a destination
(VER-02); a basename is never a command permission. Observations outside the
envelope are dropped (recorded as evidence, not granted -- POL-03).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from toolshield.passport.models import (Destination, EgressGrant, FileGrant, PolicyEnvelope,
                                        TraceEvent, WorkspaceResource)

# What the P0 runtime cell can actually enforce (SEC-04): exact projected file
# paths and exact egress destinations. No wildcards, no command allowlisting.
ENFORCEABLE = {"file_exact_read", "file_exact_write", "egress_exact_destination"}


@dataclass
class DerivedGrants:
    file_grants: list[FileGrant] = field(default_factory=list)
    egress_grants: list[EgressGrant] = field(default_factory=list)
    dropped_outside_envelope: list[str] = field(default_factory=list)
    unenforceable: list[str] = field(default_factory=list)
    observed_but_unused_allowances: list[str] = field(default_factory=list)


def _observed_workspace_reads(events: list[TraceEvent]) -> set[str]:
    out = set()
    for e in events:
        if e.attribution not in ("tool_tree", "unknown"):
            continue
        if e.kind == "file_open" and e.status == "succeeded" and e.path and e.path.startswith("/work/"):
            out.add("workspace/" + e.path[len("/work/"):])
    return out


def _observed_workspace_writes(events: list[TraceEvent]) -> set[str]:
    out = set()
    writes = {"file_write", "file_rename", "file_mkdir", "file_link", "file_truncate", "file_chmod"}
    for e in events:
        if e.attribution not in ("tool_tree", "unknown"):
            continue
        if e.kind in writes and e.status == "succeeded" and e.path and e.path.startswith("/work/"):
            out.add("workspace/" + e.path[len("/work/"):])
    return out


def _observed_destinations(events: list[TraceEvent]) -> set[str]:
    out = set()
    for e in events:
        if e.source == "sink" and e.kind in ("http_request", "tls_client_hello") and e.dest_host:
            out.add(e.dest_host.lower())
    return out


def derive(events: list[TraceEvent], envelope: PolicyEnvelope) -> DerivedGrants:
    grants = DerivedGrants()
    ceiling_reads = {r.path for r in envelope.workspace_resources if "read" in r.ops}
    ceiling_writes = {r.path for r in envelope.workspace_resources if "write" in r.ops}
    obs_reads = _observed_workspace_reads(events)
    obs_writes = _observed_workspace_writes(events)

    paths: dict[str, set[str]] = {}
    for path in sorted(obs_reads & ceiling_reads):
        paths.setdefault(path, set()).add("read")
    for path in sorted(obs_writes & ceiling_writes):
        paths.setdefault(path, set()).add("write")
    for path, ops in sorted(paths.items()):
        grants.file_grants.append(FileGrant(path=path, ops=sorted(ops)))

    for path in sorted((obs_reads - ceiling_reads) | (obs_writes - ceiling_writes)):
        grants.dropped_outside_envelope.append(f"file:{path}")

    allowed = {d.host.lower(): d for d in envelope.allowed_destinations}
    obs_dests = _observed_destinations(events)
    for host in sorted(obs_dests & set(allowed)):
        d = allowed[host]
        grants.egress_grants.append(EgressGrant(scheme=d.scheme, host=d.host, port=d.port))
    for host in sorted(obs_dests - set(allowed)):
        grants.dropped_outside_envelope.append(f"egress:{host}")

    # Envelope allowances the tool never exercised are reported, not granted
    # (grants reflect observed requirements, SEC-04) -- and definitely not widened.
    granted_paths = {g.path for g in grants.file_grants}
    for r in envelope.workspace_resources:
        if r.path not in granted_paths:
            grants.observed_but_unused_allowances.append(f"file:{r.path}")
    granted_hosts = {g.host.lower() for g in grants.egress_grants}
    for d in envelope.allowed_destinations:
        if d.host.lower() not in granted_hosts:
            grants.observed_but_unused_allowances.append(f"egress:{d.host}")

    return grants
