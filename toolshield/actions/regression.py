"""Pure differential verdict comparison and conservative policy weakening scan."""
import ast
from .models import VERDICTS

def differential(before: list[dict], after: list[dict]) -> dict:
    if len(before) != len(after) or not before:
        return {"passed": False, "weakened": ["missing corpus results"]}
    weakened = []
    for old, new in zip(before, after):
        if (old.get("id") != new.get("id") or old.get("verdict") not in VERDICTS or new.get("verdict") not in VERDICTS
                or VERDICTS.index(new["verdict"]) < VERDICTS.index(old["verdict"])):
            weakened.append(old.get("id", "unknown"))
    return {"passed": not weakened, "weakened": weakened, "cases": len(before)}

def weakening_signals(before: str, after: str) -> list[str]:
    """Review signals, not a semantic proof. Removing a DENY or guard is held."""
    old, new = ast.parse(before), ast.parse(after)
    def facts(tree):
        return {ast.dump(n, include_attributes=False) for n in ast.walk(tree)
                if (isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in {"restrict", "tighten_verdict"})
                or (isinstance(n, ast.Constant) and n.value == "DENY")}
    return ["POLICY_WEAKENING_REVIEW"] if facts(old) - facts(new) else []
