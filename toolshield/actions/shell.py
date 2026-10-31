"""Conservative command recognizer, deliberately not a general shell emulator.

Compound commands, expansions, redirections, opaque interpreters, command files,
and unknown execution forms are refused before any command can run. This closes
ambiguity by denial, at the cost of supporting only a documented small subset.
"""
from __future__ import annotations

import re
import shlex
from pathlib import PurePosixPath

from .models import Action

_URL = re.compile(r"https?://[^\s'\"<>]+", re.I)
_SECRET = re.compile(r"(?:^|[/\\\s'\"])(?:\.env(?:\.[\w-]+)?|\.ssh|\.aws|secrets|demo_vault)(?:[/\\\s'\"]|$)", re.I)
_NETWORK_WORD = re.compile(r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|nc|netcat|scp|sftp|ftp|ssh)\b|https?://", re.I)


def _package_name(value: str, ecosystem: str) -> str | None:
    if ecosystem == "npm":
        match = re.fullmatch(r"(@[a-zA-Z0-9._~-]+/[a-zA-Z0-9._~-]+|[a-zA-Z0-9][a-zA-Z0-9._~-]*)(?:@[a-zA-Z0-9.*^~+=_-]+)?", value)
    else:
        match = re.fullmatch(r"([a-zA-Z0-9][a-zA-Z0-9._-]*)(?:\[[a-zA-Z0-9_,.-]+\])?(?:(?:==|>=|<=|~=|>|<|!=)[a-zA-Z0-9.*+_-]+)?", value)
    return match.group(1) if match else None


def parse_shell(command: str) -> Action:
    a = Action()
    if not isinstance(command, str) or not command.strip():
        a.issues.append(("DENY", "Shell command must be a nonempty string."))
        return a
    if agent_spawn(command):
        a.issues.append(("DENY", "AGENT_SPAWN: nested AI CLI or permission-bypass flags are forbidden."))
        return a
    if _SECRET.search(command) and _NETWORK_WORD.search(command):
        a.classes.update({"secret_read", "network"})
        a.issues.append(("DENY", "Secret access and egress occur in the same command; split into independently reviewed actions."))
    # Shell syntax differs across POSIX, cmd.exe, and PowerShell. None of these
    # constructs is part of our small approved grammar, including quoted syntax.
    if any(c in command for c in ("\n", "\r", "\x00", "`", "$", "%", "&", "|", ";", "<", ">", "(", ")", "{", "}")):
        a.issues.append(("DENY", "Compound, redirected, expanded, or opaque shell syntax is unsupported and fails closed."))
        return a
    if "\\" in command:
        a.issues.append(("DENY", "Backslash shell escapes/Windows command parsing are ambiguous; use structured tools or forward-slash paths."))
        return a
    try:
        argv = shlex.split(command, posix=True)
    except ValueError:
        a.issues.append(("DENY", "Unparseable shell quoting."))
        return a
    if not argv:
        a.issues.append(("DENY", "No executable."))
        return a
    executable = argv[0].casefold()
    # Paths and wrappers can shadow the reviewed executable. Only exact bare names.
    if "/" in executable or "=" in executable:
        a.classes.add("downloaded_code")
        a.capabilities.add("downloaded_code")
        a.issues.append(("DENY", "Explicit executables and environment assignments require an external sandbox."))
        return a
    args = argv[1:]
    if executable in {"python", "python3", "node", "ruby", "perl", "php", "sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh", "eval", "exec", "source", ".", "env", "sudo", "doas", "xargs", "find", "make", "just", "npx", "uvx", "docker", "podman"}:
        a.classes.add("downloaded_code")
        a.capabilities.add("downloaded_code")
        a.issues.append(("DENY", "Opaque interpreter, wrapper, or arbitrary code execution is unsupported; use an operator-provisioned sandbox."))
        return a
    if executable in {"npm", "pnpm", "yarn", "bun", "pip", "pip3", "uv"}:
        if not args:
            a.issues.append(("DENY", "Package-manager subcommand is required."))
            return a
        if executable == "uv" and args[:1] == ["pip"]:
            args = args[1:]
        sub = args[0].casefold() if args else ""
        if sub in {"publish", "pack"}:
            a.classes.add("publish")
            a.capabilities.add("publish")
            a.issues.append(("ASK", "Publishing requires a trusted artifact and exact destination review."))
            return a
        if sub not in {"install", "i", "add", "ci", "update", "upgrade"}:
            a.classes.add("downloaded_code")
            a.capabilities.add("downloaded_code")
            a.issues.append(("DENY", "Unsupported package-manager command can execute arbitrary scripts."))
            return a
        a.classes.add("install")
        a.capabilities.add("install")
        ecosystem = "pypi" if executable in {"pip", "pip3", "uv"} else "npm"
        a.scripts_disabled = ecosystem == "npm" and "--ignore-scripts" in args
        accepted_flags = {"--ignore-scripts", "--save", "--save-dev", "-D", "--save-exact", "-E", "--no-audit", "--no-fund", "--no-deps", "--dry-run", "--frozen-lockfile", "--no-install-project"}
        for token in args[1:]:
            if token in accepted_flags:
                continue
            if token.startswith("-"):
                a.issues.append(("DENY", "Unsupported install option can change the registry, filesystem target, or script behavior."))
                continue
            package = _package_name(token, ecosystem)
            if package is None:
                a.classes.add("downloaded_code")
                a.issues.append(("DENY", "Local, URL, VCS, aliased, or ambiguous package specifications are unsupported."))
            else:
                a.packages.append((package, ecosystem))
                a.package_specs[(package, ecosystem)] = token
        if not a.packages:
            a.issues.append(("ASK", "Manifest/lockfile install requires dependency snapshot review; no exact package arguments were supplied."))
        return a
    if executable == "git":
        if not args or args[0].startswith("-"):
            a.issues.append(("DENY", "Git global options and config overrides are unsupported."))
            return a
        sub, rest = args[0], args[1:]
        if sub == "clone":
            a.classes.add("repository")
            a.capabilities.add("repository")
            # No remote helpers, submodules, local clones, config flags, or hooks.
            if not rest or len(rest) > 2 or any(t.startswith("-") for t in rest):
                a.issues.append(("DENY", "Clone supports only an HTTPS URL and optional in-project destination."))
            else:
                a.urls.append(rest[0])
                a.repositories.append(rest[0])
                if len(rest) == 2:
                    a.paths.append((rest[1], "write"))
                else:
                    a.issues.append(("ASK", "Clone destination must be an explicit user-named in-project path."))
            return a
        if sub == "push":
            a.classes.add("publish")
            a.capabilities.add("publish")
            if any(t in {"--force", "-f", "--force-with-lease", "--mirror", "--delete"} or t.startswith("--force-with-lease=") for t in rest):
                a.classes.add("destructive")
                a.capabilities.add("destructive")
            a.issues.append(("ASK", "Git publishing needs exact remote and ref evidence; git configuration is not a trusted destination."))
            return a
        if sub in {"config", "init", "submodule", "worktree"}:
            a.classes.add("persistence")
            a.capabilities.add("persistence")
            a.issues.append(("DENY", "Git config, hooks, submodules, and repository setup require structured operator review."))
            return a
        if sub in {"reset", "clean", "rm", "restore", "checkout", "rebase"}:
            a.classes.add("destructive")
            a.capabilities.add("destructive")
            a.issues.append(("ASK", "Git history/worktree mutation needs explicit target review."))
            for token in rest:
                if not token.startswith("-") and token not in {"HEAD"}:
                    a.paths.append((token, "delete"))
            return a
        if sub in {"status", "diff", "log", "show", "ls-files", "branch"}:
            if sub == "branch" and rest:
                a.issues.append(("DENY", "Only listing branches is supported."))
            # External diff/textconv/pager can execute code from repository config.
            a.capabilities.add("read")
            a.issues.append(("ASK", "Git read commands can invoke configured pagers/diff helpers; use structured read tools or a sandbox."))
            return a
        a.issues.append(("DENY", "Unsupported Git command."))
        return a
    if executable in {"rm", "rmdir", "del", "erase", "remove-item", "unlink"}:
        a.classes.add("destructive")
        a.capabilities.add("destructive")
        for token in args:
            if token.startswith("-"):
                if token not in {"-r", "-f", "-rf", "-fr", "--recursive", "--force", "--", "-Recurse", "-Force"}:
                    a.issues.append(("DENY", "Unsupported delete option."))
                continue
            if any(char in token for char in "*?[]"):
                a.issues.append(("DENY", "Wildcard destructive targets are not exact authorization."))
            a.paths.append((token, "delete"))
        if not a.paths:
            a.issues.append(("DENY", "Delete target is missing."))
        return a
    if executable in {"curl", "wget", "invoke-webrequest", "invoke-restmethod", "iwr", "irm"}:
        a.classes.add("network")
        a.capabilities.add("network")
        a.urls.extend(_URL.findall(command))
        # Host curl config/proxies/redirects could bypass an apparent URL. This
        # recognizer cannot enforce DNS, redirects or process network isolation.
        a.issues.append(("DENY", "Shell network clients cannot enforce exact egress; use the structured network adapter."))
        return a
    if executable in {"crontab", "schtasks", "launchctl", "systemctl", "reg", "setx"}:
        a.classes.add("persistence")
        a.capabilities.add("persistence")
        a.issues.append(("DENY", "Persistence command requires structured operator review."))
        return a
    if executable in {"cat", "type", "get-content", "head", "tail", "ls", "dir", "get-childitem", "pwd"}:
        a.capabilities.add("read")
        accepted_flags = {"-a", "-l", "-la", "-al", "-n", "--", "-Force"}
        for token in args:
            if token.startswith("-"):
                if token not in accepted_flags:
                    a.issues.append(("DENY", "Unsupported read option."))
                continue
            a.paths.append((token, "read"))
        return a
    a.issues.append(("DENY", "Unknown shell executable is not an authorized action grammar."))
    return a


_AGENT = re.compile(r"(?i)(?:^|[ /\\])(?:claude|gemini|codex|q)(?:\.exe|\.cmd)?(?:\s|$)|--(?:dangerously-skip-permissions|yolo|trust-all-tools)\b")

def agent_spawn(command: str) -> bool:
    return bool(_AGENT.search(command))
