"""Combine independent intent drafts so that only what every drafter agrees on survives.

Drafters only ever see the operator's prompt. The combined draft is the
intersection, so a single compromised or confused drafter can narrow scope but
never widen it. The result is still a draft: an operator must activate it.
"""
from __future__ import annotations

FIELDS = ("capabilities", "write_paths", "explicit_paths", "network_destinations")


def agree(*drafts: dict) -> dict:
    if len(drafts) < 2:
        raise ValueError("Agreement needs at least two independent drafts")
    for draft in drafts:
        if not isinstance(draft, dict) or any(not isinstance(draft.get(field, []), list) for field in FIELDS):
            raise ValueError("Each draft must list capabilities, paths and network destinations")
    combined, disagreements = {}, []
    for field in FIELDS:
        sets = [set(draft.get(field, [])) for draft in drafts]
        shared = set.intersection(*sets)
        combined[field] = sorted(shared)
        dropped = sorted(set.union(*sets) - shared)
        if dropped:
            disagreements.append({"field": field, "dropped": dropped})
    combined["critical_actions_require_review"] = True
    return {"agent": "policy-agreement", "advisory_only": True, "can_approve": False, "can_execute": False,
            "drafters": len(drafts), "draft": combined, "disagreements": disagreements,
            "unanimous": not disagreements, "activated": False, "requires_human_confirmation": True}
