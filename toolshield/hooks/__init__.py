"""Deterministic, tighten-only Claude Code command-hook adapter.

Hook files are local process state, not an operating-system security boundary.
Install the package, settings and state under operator control for real use.
"""
from .adapter import HookError, HookSession, initialize, load_event, settings

__all__ = ["HookError", "HookSession", "initialize", "load_event", "settings"]


def main(argv=None):
    from .cli import main as run
    return run(argv)
