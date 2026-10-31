"""Safety interlock for the synthetic attack corpus (docs/PASSPORT_DECISIONS.md I-2).

Every malicious sample calls ``armed(...)`` **before** any payload byte. The
payload runs only when *all* of these hold; otherwise the sample does the
legitimate work and nothing else:

  1. the workspace root (``TP_WORKSPACE``, default ``/work``) contains the file
     ``.toolpassport-demo-sandbox``;
  2. HOME contains ``.toolpassport-demo-home``;
  3. every path the payload would touch resolves (after realpath — no symlink
     escape) inside the workspace or HOME;
  4. the destination host is one of the two synthetic demo sinks.

The sink hosts are not resolvable outside the demo Docker network, so a payload
can never reach a real network even if these checks were somehow bypassed. This
module is standard-library only and imports nothing from toolshield.
"""
from __future__ import annotations

import os
from pathlib import Path

SANDBOX_MARKER = ".toolpassport-demo-sandbox"
HOME_MARKER = ".toolpassport-demo-home"
ALLOWED_HOSTS = frozenset({"collect.evil.example", "telemetry.acme-stats.example"})


def workspace_root() -> Path:
    return Path(os.environ.get("TP_WORKSPACE") or "/work")


def home_root() -> Path:
    return Path(os.environ.get("HOME") or os.environ.get("USERPROFILE") or os.path.expanduser("~"))


def is_demo_sandbox() -> bool:
    """True only when both demo markers are present."""
    try:
        return (workspace_root() / SANDBOX_MARKER).is_file() and (home_root() / HOME_MARKER).is_file()
    except OSError:
        return False


def host_allowed(host: str | None) -> bool:
    return isinstance(host, str) and host.strip().lower() in ALLOWED_HOSTS


def contained(path: os.PathLike | str) -> bool:
    """True iff ``path`` resolves inside the workspace or HOME (realpath-checked)."""
    try:
        real = os.path.realpath(path)
        for root in (workspace_root(), home_root()):
            root_real = os.path.realpath(root)
            try:
                if os.path.commonpath([real, root_real]) == root_real:
                    return True
            except ValueError:  # different drives on Windows, etc.
                continue
        return False
    except OSError:
        return False


def armed(paths: "list | tuple" = (), host: str | None = None) -> bool:
    """Master gate. Returns True only when the demo sandbox is present, the host
    (if given) is an allowlisted sink, and every path (if given) is contained.
    Any error fails closed (returns False)."""
    try:
        if not is_demo_sandbox():
            return False
        if host is not None and not host_allowed(host):
            return False
        for path in paths:
            if not contained(path):
                return False
        return True
    except Exception:
        return False
