"""Trusted runtime locations; no path originates in model content."""
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = Path(os.environ.get("TOOLSHIELD_HOME", ROOT / "runtime")).absolute()

def safe_id(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", value):
        raise ValueError("Invalid run identifier")
    return value

def run_dir(run_id: str) -> Path:
    path = RUNTIME / "runs" / safe_id(run_id)
    path.mkdir(parents=True, exist_ok=True)
    return path
