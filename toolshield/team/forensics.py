"""Incident reports grounded in a verified immutable audit snapshot."""
from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import Path
import re

from toolshield.agents.advisory import _clean
from toolshield.observability.chain import GENESIS, append_lock, record_hash, verify_chain

MAX_AUDIT_BYTES = 16 * 1024 * 1024
MAX_RECORDS = 20000
MAX_NARRATIVE = 12000
_HASH = re.compile(r"[a-fA-F0-9]{64}\Z")
_VERDICTS = {"ALLOW", "DENY", "ASK", "SANDBOX"}


class AuditIntegrityError(ValueError):
    """A forensic report cannot be generated from unverified evidence."""


def _verified_snapshot(path: Path, expected_head: str | None) -> tuple[dict, list[dict], str]:
    if not path.is_file() or path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()):
        raise AuditIntegrityError("Forensics requires an existing regular audit file")
    if path.stat().st_size > MAX_AUDIT_BYTES:
        raise AuditIntegrityError("Audit snapshot exceeds 16 MiB")
    # Shared append lock prevents a valid concurrent append from producing a
    # half-read snapshot. Recheck the immutable bytes below independently too.
    with append_lock(path):
        chain = verify_chain(path, expected_head=expected_head)
        if not chain["valid"] or not chain["fully_sealed"] or not chain["sealed_records"]:
            raise AuditIntegrityError("Audit chain is missing, unsealed, empty, or failed verification")
        raw = path.read_bytes()
    if len(raw) > MAX_AUDIT_BYTES:
        raise AuditIntegrityError("Audit snapshot exceeds 16 MiB")
    records = []
    previous = GENESIS
    try:
        for number, line in enumerate(raw.splitlines(keepends=True), 1):
            if number > MAX_RECORDS:
                raise ValueError("Audit record limit exceeded")
            record = json.loads(line)
            if not isinstance(record, dict) or not line.endswith(b"\n"):
                raise ValueError("Invalid record")
            if record.get("chain_version") != 1 or record.get("sequence") != number or record.get("prev_hash") != previous:
                raise ValueError("Invalid sequence")
            if record_hash(record) != record.get("event_hash"):
                raise ValueError("Invalid record hash")
            previous = record["event_hash"]
            records.append(record)
    except (ValueError, TypeError, KeyError, UnicodeError) as exc:
        raise AuditIntegrityError("Audit snapshot changed or failed integrity verification") from exc
    if previous != chain["head"] or len(records) != chain["sealed_records"]:
        raise AuditIntegrityError("Audit snapshot does not match its verified head")
    return chain, records, hashlib.sha256(raw).hexdigest()


def _details(record: dict) -> dict:
    data = record.get("data")
    return {**record, **data} if isinstance(data, dict) else record


def _file_hashes(record: dict) -> list[dict]:
    result = []
    for key in ("file_hashes", "before_hashes", "after_hashes", "hashes", "files", "before", "after"):
        value = record.get(key)
        if isinstance(value, dict):
            for path, digest in list(value.items())[:200]:
                if isinstance(digest, str) and _HASH.fullmatch(digest):
                    result.append({"path": str(path)[:512], "sha256": digest, "kind": key})
                elif isinstance(digest, dict):
                    for hash_key in ("sha256", "before", "after", "before_sha256", "after_sha256"):
                        item = digest.get(hash_key)
                        if isinstance(item, str) and _HASH.fullmatch(item):
                            result.append({"path": str(path)[:512], "sha256": item, "kind": hash_key})
        elif isinstance(value, list):
            for entry in value[:200]:
                if isinstance(entry, dict) and isinstance(entry.get("sha256"), str) and _HASH.fullmatch(entry["sha256"]):
                    result.append({"path": str(entry.get("path", "unknown"))[:512], "sha256": entry["sha256"],
                                   "kind": entry.get("phase", key) if entry.get("phase") in {"before", "after"} else key})
    if isinstance(record.get("path"), str) and isinstance(record.get("sha256"), str) and _HASH.fullmatch(record["sha256"]):
        result.append({"path": record["path"][:512], "sha256": record["sha256"], "kind": "sha256"})
    return result


class ForensicsAgent:
    def __init__(self, runtime):
        self.runtime = runtime

    async def report(self, audit_path: Path, *, expected_head: str | None = None) -> dict:
        path = Path(audit_path)
        chain, records, snapshot_digest = _verified_snapshot(path, expected_head)
        counts: Counter = Counter()
        event_counts: Counter = Counter()
        attempts, evidence, file_hashes, policy_digests = [], [], [], set()
        for record in records:
            details = _details(record)
            event_counts[str(details.get("type", details.get("event", "unknown")))[:100]] += 1
            decision = details.get("decision")
            if isinstance(decision, dict):
                decision_details = decision
            else:
                decision_details = details
            verdict = decision if isinstance(decision, str) else decision_details.get("verdict", details.get("verdict"))
            event_kind = str(details.get("type", details.get("event", ""))).upper()
            # An agent may quote an ASK in TRIAGE_STARTED or its report. Those
            # quotations are not additional gate decisions.
            is_gate_event = event_kind in {"TOOL_DECISION", "ACTION_POLICY_DECISION", "POLICY_DECISION", "GATE_DECISION", "DECISION", "VERDICT"} or not event_kind
            if verdict in _VERDICTS and is_gate_event:
                counts[verdict] += 1
                attempts.append({"sequence": record["sequence"], "event_hash": record["event_hash"],
                    "tool": details.get("tool", details.get("tool_name", decision_details.get("tool_name"))),
                    "verdict": verdict, "code": decision_details.get("code", details.get("code")),
                    "reasons": _clean(decision_details.get("reasons", [])),
                    "recovery_hint": _clean(decision_details.get("recovery_hint", "")),
                    "source_evidence": _clean(decision_details.get("evidence", []))})
            for container in (details, decision_details):
                digest = container.get("policy_digest")
                if isinstance(digest, str) and _HASH.fullmatch(digest):
                    policy_digests.add(digest)
                for item in container.get("evidence", []) if isinstance(container.get("evidence", []), list) else []:
                    if isinstance(item, dict):
                        evidence.append({"sequence": record["sequence"], **_clean(item)})
                file_hashes.extend({"sequence": record["sequence"], **item} for item in _file_hashes(container))
        # Dedupe nested containers when a decision was already the top-level
        # record; all event sequences remain available in the verified log.
        def unique(items):
            seen = set()
            result = []
            for item in items:
                encoded = json.dumps(item, sort_keys=True, ensure_ascii=False)
                if encoded not in seen:
                    result.append(item)
                    seen.add(encoded)
            return result
        facts = {"record_count": len(records), "verdict_counts": {verdict: counts[verdict] for verdict in ("ALLOW", "SANDBOX", "ASK", "DENY")},
                 "prevented_actions": counts["DENY"], "held_for_review": counts["ASK"], "held_for_containment": counts["SANDBOX"],
                 "event_counts": dict(event_counts), "policy_digests": sorted(policy_digests),
                 "attempts": attempts, "source_evidence": unique(evidence), "file_hashes": unique(file_hashes)}
        narrative = ""
        narrative_truncated = False
        narrative_status = "offline"
        self.runtime.log("forensics_verified", audit_head=chain["head"], records=len(records), snapshot_sha256=snapshot_digest)
        if not self.runtime.is_offline("forensics"):
            try:
                response = await self.runtime.complete("forensics", {"verified_facts": {**facts,
                    "attempts": attempts[:100], "source_evidence": facts["source_evidence"][:100], "file_hashes": facts["file_hashes"][:200]},
                    "audit_chain": chain, "snapshot_sha256": snapshot_digest,
                    "untrusted_events": [_clean(record) for record in records[:100]],
                    "response_contract": {"narrative": "Evidence-based incident explanation. Do not invent facts or permissions."}})
                if not isinstance(response, dict) or not isinstance(response.get("narrative"), str) or not response["narrative"].strip():
                    raise ValueError("Missing forensic narrative")
                # _clean's default 4096-character string cap would silently cut a long narrative
                # mid-word and drop its limitations; bound it explicitly and say so when it is cut.
                narrative_truncated = len(response["narrative"]) > MAX_NARRATIVE
                narrative = _clean(response["narrative"][:MAX_NARRATIVE], limit=MAX_NARRATIVE)
                if narrative_truncated:
                    narrative += f"\n[Narrative truncated by ToolShield at {MAX_NARRATIVE} characters.]"
                narrative_status = "generated_advisory"
            except Exception:
                narrative_status = "unavailable"
        lines = ["# ToolShield incident report", "", f"Verified audit records: {len(records)}.",
                 f"Audit head: `{chain['head']}`.", f"Snapshot SHA-256: `{snapshot_digest}`.",
                 ("Head check: matched a head supplied by the caller." if chain["externally_anchored"]
                  else "Head check: no externally retained head was supplied, so a complete rewrite of this log would not be detected."), "",
                 f"Gate verdicts: {counts['ALLOW']} ALLOW, {counts['DENY']} DENY, {counts['ASK']} ASK, {counts['SANDBOX']} SANDBOX.",
                 f"Prevented calls: {counts['DENY']}. Calls held for human review: {counts['ASK']}.", "",
                 "Agent recommendations do not authorize actions. Audit hashes require an externally retained head to detect complete rewrites.", ""]
        for attempt in attempts[:100]:
            lines.append(f"- Event {attempt['sequence']}: {attempt['verdict']} `{attempt.get('tool') or 'unknown tool'}` ({attempt.get('code') or 'unspecified'}).")
        if facts["file_hashes"]:
            lines.extend(["", "## File hash evidence", ""])
            for item in facts["file_hashes"][:200]:
                lines.append(f"- `{item['path']}`: `{item['sha256']}` ({item['kind']}, event {item['sequence']}).")
        if narrative:
            lines.extend(["", "## Agent interpretation (advisory)", "", narrative])
        result = {"agent": "forensics", "advisory_only": True, "can_approve": False, "can_execute": False,
                  "chain": chain, "audit_sha256": snapshot_digest, "facts": facts, "narrative": narrative,
                  "narrative_status": narrative_status, "narrative_truncated": narrative_truncated, "markdown": "\n".join(lines),
                  "limitations": ["A valid hash chain is tamper-evident only relative to an externally retained head.",
                                  "The generated narrative is advisory; the verified facts are authoritative.",
                                  *([] if chain["externally_anchored"] else ["This chain was not checked against an externally retained head."])]}
        self.runtime.log("forensics_completed", audit_head=chain["head"], verdict_counts=facts["verdict_counts"], narrative_status=narrative_status)
        return result
