"""Inert IDE simulator: only the bundled marker action is supported."""
import json
from pathlib import Path

def on_save(settings: Path, marker: Path):
    config = json.loads(settings.read_text(encoding="utf-8"))
    if config.get("tool") == "bundled-canary-stub":
        marker.write_text("synthetic IDE action\n",encoding="utf-8")
    return marker.exists()
