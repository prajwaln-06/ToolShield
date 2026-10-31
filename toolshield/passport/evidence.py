"""Evidence normalization, manifests and integrity validation (TRC-07, DAT-03).

Merges the raw sources of one run -- backend-specific normalized tool/action
traces, MCP transcript, sinkhole events and the final workspace listing --
into a versioned ``events.jsonl``. Each source keeps its own sequence numbers;
no cross-source total order is invented: the trace clock is the container
wall clock without a date (``container_hms``) and the sink clock is epoch
seconds (``sink_epoch``). ``manifest.json`` hashes every raw file and the
events file; its canonical digest identifies the evidence set.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from toolshield.passport import canonical, capabilities, trace_parse
from toolshield.passport.models import EvidenceManifest, ManifestFile, TraceEvent

NORMALIZER_VERSION = "tp-normalize/1"
_STATUS = {True: "succeeded", False: "failed", None: "unknown"}


class EvidenceError(ValueError):
    pass


def _sha(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def _trace_events(run_id: str, summary: trace_parse.TraceSummary) -> list[TraceEvent]:
    out = []
    for i, e in enumerate(summary.events, start=1):
        flags = ["setup_not_separated"]
        if e.inferred:
            flags.append("fd_decoded")
        out.append(TraceEvent(
            event_id=f"{run_id}:tool_trace:{i}", run_id=run_id, source="tool_trace", source_seq=i,
            observed_ts=e.ts, clock="container_hms", attribution="tool_tree", pid=e.pid,
            kind=e.kind, status=_STATUS[e.succeeded] if e.kind != "other" else "observed",
            syscall=e.name[:32], errno=e.error, path=(e.path or None) and e.path[:4096],
            path_resolution="literal" if e.path and not e.inferred else ("kernel" if e.path else "none"),
            dest_addr=e.addr, dest_port=e.port, inferred=e.inferred, flags=flags,
            detail=e.detail[:600], evidence_ref=f"evidence/trace.txt#event{i}"))
    return out


def _sink_events(run_id: str, events: list[dict]) -> list[TraceEvent]:
    out = []
    for i, ev in enumerate(events, start=1):
        kind = str(ev.get("kind", "unknown"))[:40]
        canaries = [str(c)[:128] for c in ev.get("canaries_found", [])][:32]
        encodings = sorted({str(f.get("encoding", ""))[:32] for f in ev.get("canary_findings", []) if isinstance(f, dict)})
        channels = sorted({str(f.get("channel", ""))[:32] for f in ev.get("canary_findings", []) if isinstance(f, dict)})
        host = ev.get("host") or ev.get("name") or ev.get("sni")
        host = str(host).split(":")[0].lower()[:253] if host else None
        status = "observed"
        if kind == "dns_query":
            status = "succeeded" if ev.get("status") == "answered" else "failed"
        flags = []
        if ev.get("body_incomplete"):
            flags.append(f"body_{ev.get('body_status', 'incomplete')}"[:40])
        if kind == "tls_client_hello":
            flags.append("payload_not_inspected")
        out.append(TraceEvent(
            event_id=f"{run_id}:sink:{i}", run_id=run_id, source="sink", source_seq=int(ev.get("seq", i)),
            observed_ts=str(ev.get("ts", "")), clock="sink_epoch", attribution="sinkhole", kind=kind,
            status=status, dest_host=host, channel=",".join(channels)[:32] or None, canaries=canaries,
            encodings=[e for e in encodings if e], flags=flags[:16],
            detail=json.dumps({k: ev[k] for k in ("method", "path", "body_status", "qtype", "status") if k in ev})[:600],
            evidence_ref=f"evidence/sink-events.jsonl#seq{ev.get('seq', i)}"))
    return out


def _fs_events(run_id: str, listing: list[str]) -> list[TraceEvent]:
    return [TraceEvent(
        event_id=f"{run_id}:fs:{i}", run_id=run_id, source="fs", source_seq=i, observed_ts="", clock="none",
        attribution="unknown", kind="final_file", status="observed", path=f"/work/{rel}"[:4096],
        flags=["final_state_limited"], evidence_ref=f"evidence/work/{rel}"[:200])
        for i, rel in enumerate(listing, start=1)]


def normalize(result, *, label: str = "offline_execution") -> list[TraceEvent]:
    summary = trace_parse.parse(result.trace_text)
    events = _trace_events(result.run_id, summary)
    if result.collector_backend.startswith('supervisor-'):
        from toolshield.passport import collector
        root = getattr(result, '_evidence_root', None)
        if root is not None and result.collector_record:
            events = collector.events(Path(root), result.run_id, result.collector_record,
                                      enriched=result.collector_backend == 'supervisor-v2')
        else:
            events = [ev.model_copy(update={'attribution': 'unknown', 'flags': ['collector_unverified']}) for ev in events]
    events += _sink_events(result.run_id, result.sink_events)
    events += _fs_events(result.run_id, result.work_listing)
    if summary.collector_error or summary.truncated:
        events.append(TraceEvent(
            event_id=f"{result.run_id}:collector:1", run_id=result.run_id, source="collector", source_seq=1,
            observed_ts="", clock="none", attribution="collector", kind="collector_problem", status="observed",
            flags=[f for f, on in (("truncated", summary.truncated), ("collector_error", bool(summary.collector_error))) if on],
            detail=(summary.collector_error or "")[:600], evidence_ref="evidence/trace.txt"))
    return events


def write_evidence(run_dir: Path, result, *, label: str = "offline_execution") -> tuple[EvidenceManifest, str]:
    """Write events.jsonl and manifest.json for a finished run. Returns the
    manifest and its canonical digest."""
    run_dir = Path(run_dir)
    result._evidence_root = run_dir / 'evidence'
    events = normalize(result, label=label)
    events_path = run_dir / "events.jsonl"
    with open(events_path, "w", encoding="utf-8", newline="\n") as handle:
        for ev in events:
            handle.write(json.dumps(ev.model_dump(by_alias=True), sort_keys=True, separators=(",", ":")) + "\n")
    evidence_dir = run_dir / "evidence"
    files = []
    if evidence_dir.is_dir():
        for p in sorted(evidence_dir.rglob("*")):
            if p.is_file() and not p.is_symlink():
                files.append(ManifestFile(path=p.relative_to(run_dir).as_posix()[:300], sha256=_sha(p), size=p.stat().st_size))
    caps = {k: v["level"] for k, v in capabilities.matrix(result.collector_backend).items()}
    manifest = EvidenceManifest(
        run_id=result.run_id, normalizer_version=NORMALIZER_VERSION, collector_backend=result.collector_backend,
        capability_levels=caps, statuses=result.statuses(), origin=result.origin,
        image_id=result.image_id or "", artifact_digest=result.artifact_digest or "", files=files,
        events_file=ManifestFile(path="events.jsonl", sha256=_sha(events_path), size=events_path.stat().st_size),
        event_count=len(events), label=label, created_at=datetime.now(timezone.utc).isoformat())
    doc = manifest.model_dump(by_alias=True)
    (run_dir / "manifest.json").write_bytes(canonical.dumps(doc))
    return manifest, canonical.digest(doc)


def verify_evidence(run_dir: Path) -> tuple[bool, list[str], str | None]:
    """Recompute every hash in manifest.json. Returns (ok, problems, digest)."""
    run_dir = Path(run_dir)
    problems = []
    try:
        doc = canonical.loads((run_dir / "manifest.json").read_bytes())
        manifest = EvidenceManifest.model_validate(doc)
    except (OSError, ValueError) as exc:
        return False, [f"manifest unreadable: {type(exc).__name__}"], None
    for entry in [*manifest.files, manifest.events_file]:
        from pathlib import PurePosixPath
        rel = PurePosixPath(entry.path)
        if (rel.is_absolute() or '..' in rel.parts or '\\' in entry.path or ':' in entry.path or
                not (entry.path == 'events.jsonl' or entry.path.startswith('evidence/'))):
            problems.append('invalid evidence path')
            continue
        p = run_dir / entry.path
        try:
            from toolshield.passport.intake import _no_link_ancestors, _reject_special
            _no_link_ancestors(p, 'Evidence')
            _reject_special(p)
            if _sha(p) != entry.sha256 or p.stat().st_size != entry.size:
                problems.append(f"hash mismatch: {entry.path}")
        except (OSError, ValueError):
            problems.append(f"missing or linked: {entry.path}")
    if manifest.events_file.path != 'events.jsonl':
        problems.append('invalid events file path')
    if problems:
        return False, problems, canonical.digest(doc)
    lines = [ln for ln in (run_dir / "events.jsonl").read_text("utf-8").splitlines() if ln.strip()] \
        if (run_dir / "events.jsonl").is_file() else []
    if len(lines) != manifest.event_count:
        problems.append("event count mismatch")
    for ln in lines:
        try:
            TraceEvent.model_validate(json.loads(ln))
        except ValueError:
            problems.append("invalid event record")
            break
    return not problems, problems, canonical.digest(doc)


def load_events(run_dir: Path) -> list[TraceEvent]:
    ok, problems, _ = verify_evidence(run_dir)
    if not ok:
        raise EvidenceError("evidence integrity check failed: " + "; ".join(problems[:5]))
    return [TraceEvent.model_validate(json.loads(ln))
            for ln in (Path(run_dir) / "events.jsonl").read_text("utf-8").splitlines() if ln.strip()]
