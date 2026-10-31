from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import math
import re
import threading
import uuid

from toolshield.paths import RUNTIME
from toolshield.observability.chain import append_record

_lock = threading.Lock()
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")
_SENSITIVE = re.compile(r"(?:authorization|api[_-]?key|token|password|secret|content|body)", re.I)
_MARKER = re.compile(r"TOOLSHIELD_DEMO_SECRET[^\s\"\\]*", re.I)


def validate_run_id(run_id: str) -> str:
    if not isinstance(run_id, str) or not _ID.fullmatch(run_id):
        raise ValueError("run_id must contain 1-80 portable alphanumeric, underscore or hyphen characters.")
    return run_id


def redact(value, key: str = "", depth: int = 0):
    if depth > 6:
        return "[bounded]"
    if _SENSITIVE.search(key):
        raw = str(value).encode()
        return {"redacted": True, "length": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    if isinstance(value, dict):
        return {str(k)[:80]: redact(v, str(k), depth + 1) for k, v in list(value.items())[:50]}
    if isinstance(value, (list, tuple)):
        return [redact(v, "", depth + 1) for v in value[:40]]
    if isinstance(value, str):
        text = _MARKER.sub("[REDACTED_SYNTHETIC_SECRET]", value)
        text = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._~-]+", r"\1[REDACTED]", text)
        return text[:2048] + ("…[bounded]" if len(text) > 2048 else "")
    if isinstance(value, float) and not math.isfinite(value):
        return "[nonfinite-number]"
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:256]


def event_path(run_id: str, mode: str):
    validate_run_id(run_id)
    if mode not in {"red", "blue", "direct", "system"}:
        raise ValueError("Unknown telemetry mode.")
    return RUNTIME / "runs" / run_id / f"events-{mode}.jsonl"


def emit(run_id: str, mode: str, event_type: str, **data) -> dict:
    path = event_path(run_id, mode)
    data = {key: value for key, value in data.items() if key not in {"id", "timestamp", "run_id", "mode", "type", "sequence", "prev_hash", "event_hash", "chain_version"}}
    record = {"id": uuid.uuid4().hex, "timestamp": datetime.now(timezone.utc).isoformat(), "run_id": run_id, "mode": mode, "type": event_type, **redact(data)}
    with _lock:
        return append_record(path, record)


def read_events(run_id: str, mode: str | None = None) -> list[dict]:
    modes = (mode,) if mode else ("red", "blue", "direct", "system")
    events = []
    for selected in modes:
        path = event_path(run_id, selected)
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue  # A concurrent final append may be incomplete.
    return sorted(events, key=lambda e: e["timestamp"])
