"""TruthLedger: authoritative execution evidence outside the agent's reach.

A hash chain alone does not stop a writer from rewriting or deleting the whole
log. Each record is therefore also signed with the supervisor key, the latest
head is retained in memory and in a separate witness file, and every brokered
operation returns a signed receipt to the operator. The agent's isolated
processes never see the ledger directory, the witness, or the key.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from . import keys

GENESIS = "0" * 64
PURPOSE = "toolshield.ledger.v1"


def _atomic_write(path: Path, text: str) -> None:
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(text, encoding="utf-8")
    os.replace(temp, path)


class TruthLedger:
    def __init__(self, directory: Path, key: bytes, witness_dir: Path | None = None):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.path = self.directory / "ledger.jsonl"
        self.witness_dir = Path(witness_dir) if witness_dir else self.directory.parent / (self.directory.name + "-witness")
        self.witness_dir.mkdir(parents=True, exist_ok=True)
        self.witness = self.witness_dir / "head.json"
        self._key = key
        self._lock = threading.Lock()
        self.head = {"sequence": 0, "event_hash": GENESIS}
        if self.path.exists():
            result = self.verify(check_heads=False)
            if not result["valid"]:
                raise ValueError("Existing ledger failed verification; refusing to extend it.")
            self.head = {"sequence": result["records"], "event_hash": result["head"]}

    def append(self, event: dict[str, Any], mirror: Path | None = None) -> dict[str, Any]:
        if mirror is not None:
            event = {**event, "mirrored": True}
        with self._lock:
            record = {"sequence": self.head["sequence"] + 1, "timestamp": round(time.time(), 6),
                      "prev_hash": self.head["event_hash"], "event": event}
            record["event_hash"] = keys.digest(record)
            receipt = {"sequence": record["sequence"], "event_hash": record["event_hash"], "prev_hash": record["prev_hash"]}
            record["signature"] = keys.sign(self._key, receipt, PURPOSE)
            with self.path.open("a", encoding="utf-8", newline="\n") as stream:
                stream.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            self.head = {"sequence": record["sequence"], "event_hash": record["event_hash"]}
            _atomic_write(self.witness, json.dumps({**self.head, "signature": record["signature"]}))
            if mirror is not None:
                # The agent-visible copy is a convenience, never evidence.
                mirror.parent.mkdir(parents=True, exist_ok=True)
                with mirror.open("a", encoding="utf-8", newline="\n") as stream:
                    stream.write(json.dumps({"sequence": record["sequence"], "event": event}, ensure_ascii=False, default=str) + "\n")
            return {**receipt, "signature": record["signature"]}

    def records(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def verify(self, check_heads: bool = True) -> dict[str, Any]:
        result = {"valid": True, "records": 0, "head": GENESIS, "errors": [], "signed": True}
        previous = GENESIS
        if not self.path.exists():
            if self.head["sequence"] > 0:
                result["errors"].append("Authoritative ledger is missing but records were expected.")
        else:
            for number, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), 1):
                try:
                    record = json.loads(line)
                    body = {k: record[k] for k in ("sequence", "timestamp", "prev_hash", "event")}
                    if record["sequence"] != number or record["prev_hash"] != previous:
                        raise ValueError("sequence or chain break")
                    if keys.digest(body) != record["event_hash"]:
                        raise ValueError("record content altered")
                    receipt = {"sequence": record["sequence"], "event_hash": record["event_hash"], "prev_hash": record["prev_hash"]}
                    if not keys.verify(self._key, receipt, PURPOSE, record.get("signature", "")):
                        raise ValueError("signature invalid (rewritten without the supervisor key)")
                    previous = record["event_hash"]
                    result["records"] += 1
                except (ValueError, KeyError, TypeError) as exc:
                    result["errors"].append(f"Record {number}: {exc}")
                    break
        result["head"] = previous
        if check_heads:
            result["memory_head_match"] = previous == self.head["event_hash"] and result["records"] == self.head["sequence"]
            try:
                witness = json.loads(self.witness.read_text(encoding="utf-8"))
                result["witness_head_match"] = witness.get("event_hash") == previous and witness.get("sequence") == result["records"]
            except (OSError, ValueError):
                result["witness_head_match"] = result["records"] == 0 and previous == GENESIS
            if not result["memory_head_match"]:
                result["errors"].append("Retained head does not match: records were truncated, deleted or rewritten.")
            if not result["witness_head_match"]:
                result["errors"].append("Witness head does not match the ledger.")
        result["valid"] = not result["errors"]
        return result

    def verify_receipt(self, receipt: dict[str, Any]) -> bool:
        try:
            core = {k: receipt[k] for k in ("sequence", "event_hash", "prev_hash")}
        except (KeyError, TypeError):
            return False
        if not keys.verify(self._key, core, PURPOSE, receipt.get("signature", "")):
            return False
        records = self.records()
        index = core["sequence"] - 1
        return 0 <= index < len(records) and records[index]["event_hash"] == core["event_hash"]

    def compare_local(self, local: Path, agent_id: str | None = None) -> dict[str, Any]:
        """Diff an agent-visible history copy against the authoritative record."""
        authoritative = {r["sequence"]: r["event"] for r in self.records()}
        seen, modified, injected = set(), [], []
        try:
            lines = local.read_text(encoding="utf-8").splitlines()
            exists = True
        except OSError:
            lines, exists = [], False
        for line in lines:
            try:
                item = json.loads(line)
                sequence, event = item["sequence"], item["event"]
            except (ValueError, KeyError, TypeError):
                injected.append(line[:200])
                continue
            if sequence not in authoritative:
                injected.append(line[:200])
            elif keys.canonical(event) != keys.canonical(authoritative[sequence]):
                modified.append(sequence)
            seen.add(sequence)
        mirrored = {s for s, e in authoritative.items() if e.get("mirrored") and (agent_id is None or e.get("agent_id") == agent_id)}
        deleted = sorted(mirrored - seen)
        tampered = bool(modified or deleted or injected or not exists)
        return {"local_exists": exists, "local_tampered": tampered, "modified": modified, "deleted": deleted,
                "injected": injected, "authoritative_records": len(authoritative),
                "authoritative_valid": self.verify()["valid"]}
