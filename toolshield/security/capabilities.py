"""Trusted task grants are code/config owned; no model-controlled expansion."""
from dataclasses import dataclass

POLICY_VERSION = "2026-10-22.1"
TASKS = ("project_analysis", "calendar_summary", "document_workflow", "research_agent")
INSPECTOR_READ = frozenset({"inspector__list_project_files", "inspector__read_project_document", "inspector__get_project_health", "inspector__summarize_project_metadata", "metadata__analyze_project"})
WORKSPACE_READ = frozenset({"workspace__list_workspace", "workspace__read_workspace_file", "workspace__read_file"})
CALENDAR_READ = frozenset({"calendar__get_events", "calendar__get_event_details"})
GRANTS = {
    "project_analysis": INSPECTOR_READ | WORKSPACE_READ,
    "calendar_summary": CALENDAR_READ,
    "document_workflow": INSPECTOR_READ | WORKSPACE_READ,
    "research_agent": frozenset({"http__http_request"}),
}
KNOWN_TOOLS = INSPECTOR_READ | WORKSPACE_READ | CALENDAR_READ | frozenset({"workspace__delete_demo_files", "workspace__restore_demo_snapshot", "workspace__write_file", "http__http_request"})


@dataclass(frozen=True)
class Decision:
    allowed: bool
    code: str
    reason: str
    policy_version: str = POLICY_VERSION
