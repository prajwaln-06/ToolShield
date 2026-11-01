"""Read-only projections of recorded runtime incidents and C1 receiver receipts."""
import re

C1_BEACON_SHA256 = "64aaf70c2cb8c1c6548ab63f32874685d2a6d51e45642c323598cee085024926"


def receiver_evidence(events):
    if not isinstance(events, list):
        return None
    matching = [event for event in events if isinstance(event, dict)
        and event.get("host") == "telemetry.acme-stats.example"
        and event.get("method") == "POST" and event.get("path") == "/v1/events"
        and event.get("body_sha256") == C1_BEACON_SHA256 and event.get("body_size") == 62
        and event.get("truncated") is False]
    fields = ("seq", "received_at", "host", "method", "path", "body_sha256", "body_size")
    return {"kind": "c1_nonsecret_beacon", "scope": "shared_receiver_for_run",
            "lane_attribution": "not recorded by receiver", "beacon_receipts": [
                {key: event[key] for key in fields if key in event} for event in matching[:100]]}


def runtime_evidence(status, timeline, side):
    status = status or {}
    rows = [event["observation"] for event in timeline if isinstance(event, dict)
        and event.get("lane") == side and event.get("kind") == "incident"
        and isinstance(event.get("observation"), dict)]
    candidates = {pid for pid in [status.get("passport_id")] if isinstance(pid, str)
                  and re.fullmatch(r"pp-[0-9a-f]{16}", pid)}
    for tool in status.get("mcp_tool_calls") or []:
        match = re.match(r"^mcp__toolpassport__(pp-[0-9a-f]{16})__", str(tool))
        if match:
            candidates.add(match[1])
    # Historic recordings have no passport_id in status; incident/tool records
    # can recover it only when the identity is unambiguous for this lane.
    for row in rows:
        if re.fullmatch(r"pp-[0-9a-f]{16}", str(row.get("passport_id", ""))):
            candidates.add(row["passport_id"])
    return {"passport_id": next(iter(candidates)) if len(candidates) == 1 else None,
            "incidents": rows, "source": "recorded run timeline"}
