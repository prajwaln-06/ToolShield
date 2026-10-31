"""ToolShield 2.0 containment engine.

An agent can decide what it wants to do. The containment engine determines what
it can actually affect: mission-bound capabilities, a brokered execution path,
OS-isolated tool processes, effect review before promotion, controlled
delegation between agents, and evidence the agent cannot rewrite.
"""
from .mission import Budget, CapabilityError, Mission, MissionLock

__all__ = ["Budget", "CapabilityError", "Mission", "MissionLock", "Supervisor"]


def __getattr__(name):
    if name == "Supervisor":
        from .supervisor import Supervisor
        return Supervisor
    raise AttributeError(name)
