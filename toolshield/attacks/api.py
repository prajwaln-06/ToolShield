"""Read-only gallery. Runs are launched from the operator CLI only."""
import json
from fastapi import APIRouter
from toolshield.paths import RUNTIME
from .runner import catalog
router=APIRouter(prefix="/api/gallery")

@router.get("")
def state():
    try:
        report=json.loads((RUNTIME/"gallery-latest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        report=None
    try:
        fuzz=json.loads((RUNTIME/"fuzz-latest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        fuzz=None
    return {"catalog":catalog(),"report":report,"fuzz":fuzz}
