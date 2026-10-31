"""Advisory assistants with no ability to approve or execute actions.

The default implementation is explicitly rule based. Provider-backed assistants
are opt-in, text only, and receive no tools or filesystem access.
"""
from .advisory import (
    AgentProviderError,
    AgentSettings,
    IntentAgent,
    InvestigatorAgent,
    RedTeamAgent,
    agent_status,
    draft_intent,
    generate_variants,
    investigate_package,
)

__all__ = [
    "AgentProviderError", "AgentSettings", "IntentAgent", "InvestigatorAgent",
    "RedTeamAgent", "agent_status", "draft_intent", "generate_variants",
    "investigate_package",
]
