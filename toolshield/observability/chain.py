"""Hash-chained audit records with an interprocess append lock.

Chains detect edits against a retained head. They are not signatures: a writer
who controls the whole log can rewrite it unless its head is anchored elsewhere.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path

GENESIS = "0" * 64


def record_hash(record: dict) -> str:
    value = {key: item for key, item in record.items() if key != "event_hash"}
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                    separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()


@contextmanager
def append_lock(path: Path):
    lock_path = path.with_suffix(path.suffix + ".lock")
    with lock_path.open("a+b") as lock:
        lock.seek(0, os.SEEK_END)
        if lock.tell() == 0:
            lock.write(b"0")
            lock.flush()
        lock.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            lock.seek(0)
            if os.name == "nt":
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


def append_record(path: Path, record: dict) -> dict:
    path.parent.mkdir(parents=True, exist_ok=True)
    with append_lock(path):
        previous = None
        if path.exists() and path.stat().st_size:
            # Event redaction bounds records; cap the tail read as well.
            with path.open("rb") as stream:
                stream.seek(max(0, path.stat().st_size - 4 * 1024 * 1024))
                tail = stream.read()
            if not tail.endswith(b"\n"):
                raise ValueError("Audit log has an incomplete append; refusing to hide it.")
            previous = json.loads(tail.splitlines()[-1])
        chained = bool(previous and "event_hash" in previous)
        record = {**record, "chain_version": 1,
                  "sequence": previous["sequence"] + 1 if chained else 1,
                  "prev_hash": previous["event_hash"] if chained else GENESIS}
        record["event_hash"] = record_hash(record)
        with path.open("a", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(record, ensure_ascii=False, allow_nan=False) + "\n")
            stream.flush()
        return record


def verify_chain(path: Path, expected_head: str | None = None) -> dict:
    result = {"valid": True, "sealed_records": 0, "legacy_records": 0,
              "head": GENESIS, "errors": [], "externally_anchored": expected_head is not None}
    previous, sequence = GENESIS, 0
    if not path.exists():
        result["exists"] = False
        if expected_head and expected_head != GENESIS:
            result["errors"].append("Expected log is missing.")
    else:
        result["exists"] = True
        with path.open("rb") as stream:
            for number, line in enumerate(stream, 1):
                try:
                    record = json.loads(line)
                    if not isinstance(record, dict) or not line.endswith(b"\n"):
                        raise ValueError("Incomplete or invalid record")
                    if "event_hash" not in record:
                        result["legacy_records"] += 1
                        if sequence:
                            raise ValueError("Unsealed record inside sealed chain")
                        continue
                    if record.get("chain_version") != 1 or record.get("sequence") != sequence + 1:
                        raise ValueError("Invalid chain version or sequence")
                    if record.get("prev_hash") != previous or record_hash(record) != record["event_hash"]:
                        raise ValueError("Hash mismatch")
                    sequence += 1
                    previous = record["event_hash"]
                    result["sealed_records"] += 1
                except (ValueError, TypeError, KeyError) as exc:
                    result["errors"].append(f"Line {number}: {exc}")
                    break
    result["head"] = previous
    if expected_head is not None and expected_head != previous:
        result["errors"].append("Retained head does not match: log may be truncated or rewritten.")
    result["valid"] = not result["errors"]
    result["fully_sealed"] = bool(result["exists"] and not result["legacy_records"] and result["valid"])
    return result


def otel_record(event: dict) -> dict:
    """OTLP JSON log record for file/collector ingestion (no automatic egress)."""
    from datetime import datetime
    stamp = int(datetime.fromisoformat(event["timestamp"]).timestamp() * 1_000_000_000)
    attributes = {key: event[key] for key in ("id", "run_id", "mode", "type", "tool", "decision", "code", "event_hash") if key in event}
    return {"timeUnixNano": str(stamp), "severityText": "WARN" if event.get("decision") in {"ASK", "DENY", "SANDBOX"} else "INFO",
            "body": {"stringValue": json.dumps(event, ensure_ascii=False)},
            "attributes": [{"key": f"toolshield.{key}", "value": {"stringValue": str(value)}} for key, value in attributes.items()]}
