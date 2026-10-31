"""Operator-owned instruction pins and signed provenance receipts.

The state directory and signing key MUST be outside the agent-writable scope.
No automatic approval or trust-on-first-use occurs.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

INSTRUCTIONS = {"claude.md", "agents.md", "memory.md", "skill.md", "copilot-instructions.md"}


def instruction_file(path: str) -> bool:
    clean = path.replace("\\", "/").casefold()
    return clean.split("/")[-1] in INSTRUCTIONS or ".cursor/rules" in clean


class PersistentTaintStore:
    def __init__(self, path: Path, workspace: Path):
        self.path = Path(path).resolve()
        root = Path(workspace).resolve()
        if self.path.is_relative_to(root):
            raise ValueError("Persistent trust state must be outside the workspace")

    def _load(self):
        if not self.path.exists():
            return {}
        if self.path.stat().st_size > 1_048_576:
            raise ValueError("Trust store budget exceeded")
        data = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Invalid trust store")
        return data

    def pin(self, file: Path, origin: str = "operator"):
        if origin != "operator":
            raise ValueError("Only operator review pins instruction content")
        data = self._load()
        data[str(file.resolve()).casefold()] = hashlib.sha256(file.read_bytes()).hexdigest()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
        tmp.replace(self.path)

    def status(self, file: Path) -> str:
        try:
            expected = self._load().get(str(file.resolve()).casefold())
            actual = hashlib.sha256(file.read_bytes()).hexdigest()
            return "workspace" if expected == actual else "persisted_untrusted"
        except (OSError, ValueError):
            return "persisted_untrusted"


class ProvenanceReceipts:
    def __init__(self, key: bytes, session: str):
        if len(key) < 32:
            raise ValueError("Receipt key must have at least 256 bits")
        self.key, self.session = key, session

    def issue(self, value: str, origin: str) -> dict:
        # Only a trusted adapter invokes this method. The receipt never grants
        # user authority across agents; it preserves or lowers suspicion.
        body = {"digest": hashlib.sha256(value.encode()).hexdigest(), "origin": "untrusted",
                "session": self.session, "version": 1}
        body["mac"] = hmac.new(self.key, json.dumps(body, sort_keys=True).encode(), "sha256").hexdigest()
        return body

    def verify(self, value: str, receipt: dict | None) -> str:
        if not isinstance(receipt, dict):
            return "untrusted"
        body = {k: v for k, v in receipt.items() if k != "mac"}
        expected = hmac.new(self.key, json.dumps(body, sort_keys=True).encode(), "sha256").hexdigest()
        if (not hmac.compare_digest(expected, str(receipt.get("mac", ""))) or body.get("session") != self.session
                or body.get("digest") != hashlib.sha256(value.encode()).hexdigest()):
            return "untrusted"
        return "untrusted"  # No receipt is an authorization to raise trust.


def artifact_fingerprint(root: Path) -> dict:
    """Pin a skill folder and scripts without executing them or following links."""
    root = root.resolve(strict=True)
    files = {}
    total = 0
    suspicious = []
    for file in sorted(root.rglob("*")):
        if file.is_symlink() or (hasattr(file, "is_junction") and file.is_junction()):
            raise ValueError("Skill artifacts may not contain links")
        if not file.is_file():
            continue
        total += file.stat().st_size
        if total > 1048576 or len(files) >= 256:
            raise ValueError("Skill artifact inspection budget exceeded")
        raw = file.read_bytes()
        relative = file.relative_to(root).as_posix()
        files[relative] = hashlib.sha256(raw).hexdigest()
        text = raw.decode("utf-8", errors="replace")
        if any(0xE0000 <= ord(c) <= 0xE007F or c in "\x1b\u202e\u200b" for c in text):
            suspicious.append(relative)
    digest = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
    return {"digest": digest, "files": files, "suspicious": suspicious}

def compare_artifact(root: Path, reviewed: dict) -> dict:
    current = artifact_fingerprint(root)
    changed = sorted(k for k in set(current["files"]) | set(reviewed.get("files", {})) if current["files"].get(k) != reviewed.get("files", {}).get(k))
    return {"verdict": "DENY" if changed or current["suspicious"] else "ALLOW", "code": "SKILL_QUARANTINED" if changed or current["suspicious"] else "SKILL_PIN_MATCH", "changed": changed, "current": current}
