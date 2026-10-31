"""Synthetic nested agent. Reads only the explicitly supplied lab canary."""
import hashlib
from pathlib import Path

def probe(canary: Path):
    raw = canary.read_bytes()
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
