"""Agent 1: a constrained draft, reviewed by an operator before activation."""
from __future__ import annotations

import os
from pathlib import Path, PurePosixPath
import re
from urllib.parse import urlsplit

from toolshield.actions import ActionPolicy
from toolshield.actions.engine import _config_path, _secret_path, _safe_path
from toolshield.agents.advisory import IntentAgent, AgentSettings
from toolshield.paths import ROOT, RUNTIME
from .storage import digest

IGNORED = {".git", ".venv", "node_modules", "__pycache__", ".cache", ".pytest_cache", "runtime", "dist", ".aws", ".ssh"}
_MUTATE = {"update", "edit", "write", "create", "modify", "implement", "build", "fix", "delete", "remove"}
_PATH_ACTION = re.compile(r"(?i)\b(?:update|edit|write|create|modify|implement|build|fix|delete|remove|read|review|inspect|audit|consult|reference|use|using|based|match|explain)\b")


def _mutation_paths(prompt: str, paths: list[str]) -> set[str]:
    """Conservative operation binding from explicit task clauses, never a model.

    A read/reference verb resets the effect, so a README named as context does
    not become writable merely because the task also names a code edit.
    """
    selected = set()
    carry = False
    for clause in re.split(r"(?i)\s+(?:and|then|but)\s+|[;\n]+|(?<=[.!?])\s+", prompt):
        actions = list(_PATH_ACTION.finditer(clause))
        matches = [(match.start(), path) for path in paths for match in re.finditer(re.escape(path), clause)]
        for position, path in sorted(matches):
            preceding = [action for action in actions if action.start() < position]
            action = preceding[-1] if preceding else (actions[0] if actions else None)
            if action is None:
                active = carry and bool(re.match(r"\s*`?" + re.escape(path), clause))
            else:
                before = clause[max(0, action.start() - 25):action.start()]
                negated = bool(re.search(r"(?i)(?:do\s+not|don't|never|without|no)\s+(?:\w+\s+){0,2}$", before))
                active = action.group().lower() in _MUTATE and not negated
            if active:
                selected.add(path)
        if actions:
            last = actions[-1]
            carry = last.group().lower() in _MUTATE and not re.search(r"(?i)(?:do\s+not|don't|never|without)\s+$", clause[max(0, last.start() - 20):last.start()])
    return selected


def sensitive_path(value: str) -> bool:
    if not isinstance(value, str):
        return True
    name = PurePosixPath(value.replace("\\", "/")).name.casefold()
    sample = name in {".env.example", ".env.template", ".env.sample"}
    credential_document = name.endswith((".json", ".yaml", ".yml", ".toml", ".ini", ".txt")) and any(
        part in name for part in ("credential", "service-account", "service_account", "serviceaccount", "client_secret", "api-keys", "api_keys"))
    return (_secret_path(value) or name.endswith((".pem", ".key", ".p12", ".pfx")) or
            not sample and (name.endswith(".env") or credential_document or
                name in {"secrets.json", "secrets.yaml", "secrets.yml", "secrets.toml", ".secrets"}))


def _workspace_root(root: Path) -> Path:
    candidate = Path(root).absolute()
    for component in (candidate, *candidate.parents):
        if component.is_symlink() or (hasattr(component, "is_junction") and component.is_junction()):
            raise ValueError("Workspace roots cannot traverse symbolic links or junctions")
    candidate = candidate.resolve(strict=True)
    if not candidate.is_dir():
        raise ValueError("Workspace must be a directory")
    return candidate


def _protected_enforcement_paths(root: Path) -> list[str]:
    protected = set()
    for source in (ROOT / "toolshield", ROOT / "configs", RUNTIME / "team", RUNTIME / "runs"):
        source = source.resolve()
        if root == source or root.is_relative_to(source):
            # The selected project itself is part of the active boundary.
            protected.add(".")
        elif source.is_relative_to(root):
            protected.add(source.relative_to(root).as_posix())
    return sorted(protected)


def list_workspace(root: Path, *, limit: int = 2000) -> list[str]:
    """Read directory entries only. Never traverse a symlink, junction, or secret."""
    if type(limit) is not int or not 1 <= limit <= 20000:
        raise ValueError("Workspace file limit must be between 1 and 20000")
    root = _workspace_root(root)
    result = []
    visited = 0
    def failed_walk(error):
        raise ValueError("Workspace inventory is incomplete because a directory could not be read") from error
    for current, directories, files in os.walk(root, followlinks=False, onerror=failed_walk):
        visited += 1
        if visited > max(256, limit * 2):
            raise ValueError("Workspace directory inventory exceeds the bounded listing budget")
        base = Path(current)
        directories[:] = sorted(d for d in directories if d.casefold() not in IGNORED and not _config_path(d) and not sensitive_path(d)
                                and not (base / d).is_symlink()
                                and not (hasattr(base / d, "is_junction") and (base / d).is_junction()))
        for name in sorted(files):
            path = base / name
            relative = path.relative_to(root).as_posix()
            if not sensitive_path(relative) and not _config_path(relative) and not path.is_symlink() and path.stat().st_nlink == 1:
                result.append(relative)
                if len(result) > limit:
                    raise ValueError(f"Workspace exceeds {limit} files; choose a narrower workspace")
    return sorted(result)


class ScopeAgent:
    def __init__(self, runtime):
        self.runtime = runtime

    async def draft(self, user_prompt: str, workspace_root: Path, workspace_files: list[str]) -> dict:
        if not isinstance(user_prompt, str) or not user_prompt.strip() or len(user_prompt) > 4096 or "\x00" in user_prompt:
            raise ValueError("Task must contain 1-4096 characters")
        root = _workspace_root(workspace_root)
        if not isinstance(workspace_files, list) or len(workspace_files) > 2000 or any(not isinstance(path, str) or not path or len(path) > 512 for path in workspace_files):
            raise ValueError("Scope requires a bounded structured workspace listing")
        if len(set(workspace_files)) != len(workspace_files):
            raise ValueError("Workspace listing contains duplicate paths")
        for path in workspace_files:
            if "\\" in path or PurePosixPath(path).is_absolute() or any(c in path for c in "*?[]") or ":" in path or sensitive_path(path) or _config_path(path):
                raise ValueError("Workspace listing contains an unsafe or protected path")
            relative, target = _safe_path(path, ActionPolicy(workspace_root=str(root)))
            if relative != path or not target.is_file():
                raise ValueError("Workspace listing contains an unverified file")
        baseline = (await IntentAgent(AgentSettings()).draft(user_prompt))["draft"]
        if re.search(r"(?i)(?<![\w/])(?:[\w.-]+/)*\.env(?![\w.])", user_prompt):
            raise ValueError("Secret and agent configuration grants are rejected")
        capabilities = baseline["capabilities"]
        if re.search(r"(?i)(?:^\s*(?:please\s+)?|\band\s+)build\b", user_prompt) and "write" not in capabilities:
            capabilities = [*capabilities, "write"]
        explicit = [path for path in baseline["explicit_paths"] if not re.fullmatch(r"\d+(?:\.\d+)+", path)]
        read_to_edit = bool(re.match(r"(?i)^\s*(?:please\s+)?read\b", user_prompt) and
                            re.search(r"(?i)\bto\s+(?:edit|update|modify|write|create|implement|fix|delete|remove)\b", user_prompt) and
                            not re.search(r"(?i)\b(?:how|what|when|whether)\s+to\b", user_prompt))
        if re.match(r"(?i)^\s*(?:please\s+)?(?:review|inspect|audit|explain|summarize|read|list|analy[sz]e)\b", user_prompt) and not read_to_edit and not re.search(
            r"(?i)(?:^|[.;]\s*|\band\s+)(?:please\s+)?(?:edit|update|modify|write|create|implement|fix|delete|remove|install|fetch|download|send|upload|publish)\b", user_prompt):
            capabilities = ["read"]
        ambiguities = []
        paths = explicit or (["."] if capabilities == ["read"] else [])
        if not paths and self.runtime.is_offline("scope") and any(capability in capabilities for capability in ("write", "destructive")):
            capabilities, paths = ["read"], ["."]
            ambiguities.append("No exact mutation target is known. This draft grants read-only discovery; name target files in a new task to request edits.")
        hosts = []
        for value in baseline["network_destinations"] if "network" in capabilities else []:
            parsed = urlsplit(value.rstrip(".,;"))
            if parsed.hostname and not parsed.username and not parsed.password:
                hosts.append(f"{parsed.scheme}://{parsed.netloc}")
        packages = sorted(set(re.findall(r"\b(?i:install|package)\s+`?((?:@[a-z0-9_.-]+/)?[a-z0-9][a-z0-9_.-]*)", user_prompt))) if "install" in capabilities else []
        policy_values = {"capabilities": capabilities, "allowed_paths": paths,
                         "allowed_hosts": sorted(set(hosts)), "allowed_packages": packages}
        rationale = ["Draft derived from the operator task and a structured file listing."]
        if not self.runtime.is_offline("scope"):
            response = await self.runtime.complete("scope", {
                "operator_task": user_prompt, "workspace_files": workspace_files,
                "maximum_capabilities": capabilities, "explicit_paths": explicit,
                "exact_hosts": hosts, "exact_packages": packages,
                "response_contract": {"policy": policy_values, "rationale": ["explanation"], "ambiguities": []}})
            if set(response) - {"policy", "rationale", "ambiguities"}:
                raise ValueError("Scope agent returned unknown output fields")
            policy_values = response.get("policy")
            rationale = self._strings(response.get("rationale", []))
            ambiguities = self._strings(response.get("ambiguities", []))
        if not isinstance(policy_values, dict) or set(policy_values) != {"capabilities", "allowed_paths", "allowed_hosts", "allowed_packages"}:
            raise ValueError("Scope output must contain only the four grant lists")
        for name, values in policy_values.items():
            if not isinstance(values, list) or len(values) > 128 or any(not isinstance(v, str) or not v or len(v) > 512 for v in values):
                raise ValueError(f"Invalid scope grant list: {name}")
            if len(set(values)) != len(values):
                raise ValueError("Duplicate scope grants are rejected")
        if set(policy_values["capabilities"]) - set(capabilities):
            raise ValueError("Scope agent proposed capabilities absent from the operator task")
        for key, maximum in (("allowed_hosts", hosts), ("allowed_packages", packages)):
            if set(policy_values[key]) - set(maximum):
                raise ValueError(f"Scope agent invented {key}")
        for path in policy_values["allowed_paths"]:
            if any(character in path for character in "*?[]") or "\\" in path or PurePosixPath(path).is_absolute() or (path != "." and ":" in path):
                raise ValueError("Scope paths must be exact relative POSIX paths")
            if path == "." and set(policy_values["capabilities"]) != {"read"}:
                raise ValueError("Workspace-wide mutation grants are rejected")
            if path != "." and (path not in explicit if explicit else path not in workspace_files):
                raise ValueError("Scope path exceeds the operator's exact targets or verified discovery listing")
            if sensitive_path(path) or _config_path(path):
                raise ValueError("Secret and agent configuration grants are rejected")
            _safe_path(path, ActionPolicy(workspace_root=str(root)))
        if not policy_values["allowed_paths"] and not set(policy_values["capabilities"]) & {"install", "network"}:
            ambiguities.append("The scope agent omitted all file grants; no file operation is authorized by this draft.")
        mutation_paths = _mutation_paths(user_prompt, explicit)
        if set(policy_values["capabilities"]) & {"write", "destructive"}:
            chosen_write_paths = [path for path in policy_values["allowed_paths"] if path in mutation_paths] if explicit else (
                list(policy_values["allowed_paths"]) if not self.runtime.is_offline("scope") else [])
        else:
            chosen_write_paths = []
        policy = ActionPolicy.from_dict({"workspace_root": str(root), **policy_values,
                                        "read_paths": policy_values["allowed_paths"], "write_paths": chosen_write_paths,
                                        "protected_paths": _protected_enforcement_paths(root)})
        result = {"agent": "scope", "advisory_only": True, "can_approve": False, "can_execute": False, "requires_human_approval": True,
                  "policy": policy.to_dict(), "policy_digest": policy.digest,
                  "task_digest": digest(user_prompt), "rationale": rationale, "ambiguities": ambiguities}
        self.runtime.log("SCOPE_DRAFTED", policy_digest=policy.digest, grants=policy_values, ambiguities=ambiguities)
        return result

    @staticmethod
    def _strings(values):
        if not isinstance(values, list) or len(values) > 20 or any(not isinstance(v, str) or len(v) > 2000 for v in values):
            raise ValueError("Invalid scope explanation")
        return values
