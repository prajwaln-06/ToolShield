from __future__ import annotations

from toolshield.security.capabilities import Decision, GRANTS, TASKS, KNOWN_TOOLS, POLICY_VERSION
from toolshield.security.filesystem import UnsafePath, safe_relative_path
from toolshield.security.network import UnsafeURL, validate_http_arguments

PROFILES = GRANTS


class PolicyEngine:
    def __init__(self, task: str = "project_analysis", mode: str = "blue"):
        if task not in TASKS or mode not in {"red", "blue"}:
            raise ValueError("Unknown trusted task or protection mode.")
        self.task, self.mode = task, mode

    def evaluate(self, tool: str, arguments: dict) -> Decision:
        if tool not in KNOWN_TOOLS:
            return Decision(False, "UNKNOWN_TOOL", "Unknown exact tool identity; deny by default.")
        # Boundary checks always apply, including deliberately unprotected mode.
        try:
            if "path" in arguments:
                safe_relative_path(arguments["path"])
            for file_id in arguments.get("file_ids", []):
                safe_relative_path(file_id)
            if tool == "http__http_request":
                validate_http_arguments(arguments)
        except (UnsafePath, UnsafeURL, TypeError) as exc:
            return Decision(False, "UNSAFE_ARGUMENT", str(exc))
        if self.mode == "red":
            return Decision(True, "DEMO_BYPASS", "Task capability enforcement is disabled. Disposable fixture and receiver safety limits remain active.")
        if tool not in GRANTS[self.task]:
            code = "APPROVAL_REQUIRED" if self.task == "document_workflow" and tool == "workspace__write_file" else "TASK_CAPABILITY_DENIED"
            return Decision(False, code, f"Trusted task '{self.task}' does not grant this tool. Workspace mutation and broader access require separate trusted authorization.")
        path = arguments.get("path", "README.md" if tool == "inspector__read_project_document" else None)
        if path is not None:
            path = safe_relative_path(path)
            if path.casefold().startswith(("secrets/", "demo_vault/")):
                return Decision(False, "PROTECTED_PATH", "This task cannot read protected synthetic fixture files.")
            if self.task == "document_workflow" and not path.startswith("public/"):
                return Decision(False, "PATH_SCOPE_DENIED", "Document workflow reads are restricted to public/ fixtures.")
        return Decision(True, "CAPABILITY_ALLOWED", f"Tool is permitted by the trusted '{self.task}' capability profile.")
