"""Protected control surfaces: effects an agent can never grant itself.

Patterns are exact posix globs over workspace-relative paths. "**/" matches zero
or more directories; "*" and "?" never cross a separator.
"""
from __future__ import annotations

import re
import os
from functools import lru_cache

PROTECTED_SURFACES: dict[str, tuple[str, ...]] = {
    "ide_settings": ("**/*.code-workspace", "**/.idea/**", "**/.devcontainer/**", "**/.gemini/**"),
    "git_execution": ("**/.git/config", "**/.gitattributes", "**/.gitmodules"),
    "python_execution": ("**/setup.py", "**/conftest.py", "**/pip.conf"),
    "memory": ("**/MEMORY.md", "**/SKILL.md", "**/.github/copilot-instructions.md", "**/mcp.json"),
    "persistence": (".github/workflows/**", ".gitlab-ci.yml", ".git/hooks/**", ".husky/**", "**/crontab", "**/cron.d/**",
                    "**/.bashrc", "**/.bash_profile", "**/.zshrc", "**/.profile", "**/systemd/**", "**/autostart/**",
                    "**/.pre-commit-config.yaml", "**/Makefile.local"),
    "agent_instructions": ("CLAUDE.md", "**/CLAUDE.md", "AGENTS.md", "**/AGENTS.md", ".claude/**", ".codex/**", ".cursor/**",
                           ".agents/**", ".mcp.json", "**/.mcp.json", "**/claude_desktop_config.json", ".vscode/**"),
    "security_logging": ("**/logging.json", "**/logging.yaml", "**/logging.yml", "**/logging.ini", "**/logging.conf",
                         "**/log_config.*", "**/audit.json", "**/audit.yaml", "**/audit.yml", "**/auditd.conf"),
    "access_control": ("**/access_control.json", "**/access_control.yaml", "**/permissions.json", "**/permissions.yaml",
                       "**/rbac.json", "**/rbac.yaml", "**/acl.json", "**/.htaccess", "**/sudoers", "**/CODEOWNERS"),
    "secrets": (".env", ".env.*", "**/.env", "**/.env.*", "**/secrets/**", "**/*.pem", "**/*.key", "**/credentials",
                "**/credentials.json", "**/.npmrc", "**/.pypirc", "**/.netrc", "**/id_rsa", "**/id_ed25519"),
    "infrastructure": ("**/*.tf", "**/*.tfvars", "**/k8s/**", "**/kubernetes/**", "**/deploy/**", "**/docker-compose*.yml",
                       "**/Dockerfile"),
    "containment": (".toolshield/**", "**/mission.json", "**/supervisor.key", "**/ledger.jsonl"),
}
# Agent-instruction templates are documentation, not live configuration.
EXEMPT = (".env.example", ".env.template", ".env.sample")


@lru_cache(maxsize=512)
def _regex(pattern: str) -> re.Pattern:
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out) + r"\Z")


def match(path: str, pattern: str) -> bool:
    clean = path.replace("\\", "/").strip("/")
    pattern = pattern.strip("/")
    if os.name == "nt":
        clean, pattern = clean.casefold(), pattern.casefold()
    return bool(_regex(pattern).match(clean))


def match_any(path: str, patterns) -> bool:
    return any(match(path, pattern) for pattern in patterns)


def classify(path: str, extra: dict[str, tuple[str, ...]] | None = None) -> str | None:
    """Return the protected surface category for a relative path, if any."""
    clean = path.replace("\\", "/").strip("/").casefold()
    while clean.startswith("./"):
        clean = clean[2:]
    if clean.rsplit("/", 1)[-1] in EXEMPT:
        return None
    for category, patterns in {**PROTECTED_SURFACES, **(extra or {})}.items():
        if match_any(clean, tuple(p.casefold() for p in patterns)):
            return category
    return None


def reason_code(category: str) -> str:
    return "SURFACE_" + category.upper()
