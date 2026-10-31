"""Operator-owned session snapshots and a redacted, hash-chained team journal."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from uuid import uuid4

from toolshield.fsutil import replace
from toolshield.observability.chain import append_record, verify_chain, append_lock
from toolshield.observability.events import redact
from toolshield.paths import safe_id


def digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + "." + uuid4().hex + ".tmp")
    try:
        temporary.write_text(json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False), encoding="utf-8")
        replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


class SessionStore:
    def __init__(self, root: Path):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def directory(self, session_id: str) -> Path:
        path = self.root / safe_id(session_id)
        if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()):
            raise ValueError("Session directories cannot be links")
        return path

    def read(self, session_id: str) -> dict:
        path = self.directory(session_id) / "session.json"
        if path.is_symlink() or path.stat().st_size > 2_000_000:
            raise ValueError("Unsafe or oversized session snapshot")
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict) or value.get("session_id") != session_id:
            raise ValueError("Invalid session snapshot")
        return value

    def save(self, value: dict):
        write_json(self.directory(value["session_id"]) / "session.json", value)

    @contextmanager
    def lock(self, session_id: str):
        path = self.directory(session_id)
        path.mkdir(parents=True, exist_ok=True)
        with append_lock(path / "session"):
            yield

    def journal(self, session_id: str):
        return Journal(self.directory(session_id) / "audit.jsonl", session_id)


class Journal:
    def __init__(self, path: Path, session_id: str):
        self.path, self.session_id = path, session_id

    def __call__(self, event: str, **data) -> dict:
        if not isinstance(event, str) or not event or len(event) > 100:
            raise ValueError("Invalid audit event")
        # Verify before every append: never hide corruption behind a new head.
        integrity = verify_chain(self.path)
        if not integrity["valid"] or integrity.get("legacy_records"):
            raise ValueError("Refusing to append to an invalid or unsealed team journal")
        record = {"timestamp": datetime.now(timezone.utc).isoformat(), "type": event,
                  "session_id": self.session_id, "data": redact(data)}
        return append_record(self.path, record)
