"""ToolShield's six-agent team. Only the deterministic gate authorizes tools."""

__all__ = ["TeamEngine", "AgentRuntime", "TeamSettings"]


def __getattr__(name):
    if name == "TeamEngine":
        from .engine import TeamEngine
        return TeamEngine
    if name == "AgentRuntime":
        from .providers import AgentRuntime
        return AgentRuntime
    if name == "TeamSettings":
        from .settings import TeamSettings
        return TeamSettings
    raise AttributeError(name)
