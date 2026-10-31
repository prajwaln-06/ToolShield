"""Passport status registry (PPT-12/13/14, SEC-09/10, DAT-06).

Immutable signed passport documents are written once under the registry root and
never edited. Mutable status lives in a separate, audited status file with
atomic compare-and-swap transitions and a per-passport lock. State machine:

    Draft -> Active
    Active -> Suspended | Revoked | Expired | Superseded
    Suspended -> Revoked | Expired | Superseded

Draft is not executable. Revoked/Expired/Superseded are terminal and
non-executable. Expiry is checked on read even if the stored status says Active.
There is no automatic restoration from Suspended (PPT-14): a human revokes it or
issues a new passport. No model/API path can activate or restore (SEC-10).
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from toolshield.passport import canonical, config
from toolshield.passport.models import SignedPassport
from toolshield.passport.sign import SigningError, verify

ACTIVE, DRAFT, SUSPENDED, REVOKED, EXPIRED, SUPERSEDED = \
    "Active", "Draft", "Suspended", "Revoked", "Expired", "Superseded"
TERMINAL = {REVOKED, EXPIRED, SUPERSEDED}
_TRANSITIONS = {
    DRAFT: {ACTIVE},
    ACTIVE: {SUSPENDED, REVOKED, EXPIRED, SUPERSEDED},
    SUSPENDED: {REVOKED, EXPIRED, SUPERSEDED},
}


class RegistryError(RuntimeError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts)


class _Lock:
    """Cross-process lock via O_EXCL lock file with stale takeover."""

    def __init__(self, path: Path, timeout: float = 10.0):
        self.path = path
        self.timeout = timeout

    def __enter__(self):
        end = time.time() + self.timeout
        while True:
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(fd, str(os.getpid()).encode())
                os.close(fd)
                return self
            except FileExistsError:
                try:
                    if time.time() - self.path.stat().st_mtime > 30:
                        self.path.unlink(missing_ok=True)
                        continue
                except OSError:
                    pass
                if time.time() > end:
                    raise RegistryError("could not acquire passport lock")
                time.sleep(0.05)

    def __exit__(self, *exc):
        self.path.unlink(missing_ok=True)


@dataclass
class StatusRecord:
    passport_id: str
    status: str
    version: int
    issued_at: str
    expires_at: str
    updated_at: str
    reason: str = ""
    audit_head: str = ""
    admission_class: str = "synthetic_fixture"  # real | synthetic_fixture

    def effective(self) -> str:
        if self.status in (ACTIVE, SUSPENDED) and _now() > _parse(self.expires_at):
            return EXPIRED
        return self.status

    def executable(self) -> bool:
        return self.effective() == ACTIVE


class Registry:
    def __init__(self, paths: config.PassportPaths | None = None):
        self.paths = paths or config.PassportPaths()
        self.paths.validate_protected()
        self.root = self.paths.registry
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "passports").mkdir(exist_ok=True)
        (self.root / "status").mkdir(exist_ok=True)
        (self.root / "locks").mkdir(exist_ok=True)
        (self.root / "incidents").mkdir(exist_ok=True)

    # -- immutable documents ---------------------------------------------------
    def _doc_path(self, pid: str) -> Path:
        return self.root / "passports" / f"{config.safe_run_id(pid)}.passport.json"

    def _status_path(self, pid: str) -> Path:
        return self.root / "status" / f"{config.safe_run_id(pid)}.status.json"

    def _lock(self, pid: str) -> _Lock:
        return _Lock(self.root / "locks" / f"{config.safe_run_id(pid)}.lock")

    def _audit(self, pid: str, prev_head: str, event: dict) -> str:
        event = {**event, "ts": _now().isoformat(), "prev": prev_head}
        head = canonical.digest(event)
        path = self.root / "status" / f"{pid}.audit.jsonl"
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"head": head, **event}, sort_keys=True, separators=(",", ":")) + "\n")
        return head

    def register(self, passport: SignedPassport, *, public_key_hex: str, admission=None) -> StatusRecord:
        """Write the immutable document and an Active status (PPT-12). Verifies
        the signature first; fails if the document already exists.

        Without an ``AdmissionDecision`` from :func:`draft.admission_check` that
        is ``ok`` and matches this exact body, the passport is recorded as a
        ``synthetic_fixture``: usable only by callers that explicitly opt in to
        fixtures, never by real tool admission (SEC-10, BUILD-08)."""
        pid = passport.body.passport_id
        verify(passport, public_key_hex=public_key_hex, trusted_key_id=passport.body.key_id)
        admission_class = "synthetic_fixture"
        if admission is not None:
            body_digest = canonical.digest(passport.body.model_dump(by_alias=True))
            if not getattr(admission, "ok", False) or getattr(admission, "body_digest", None) != body_digest:
                raise RegistryError("admission decision is not ok or does not match this passport body")
            admission_class = "real"
        with self._lock(pid):
            doc_path = self._doc_path(pid)
            if doc_path.exists():
                raise RegistryError("passport document already exists; immutable documents are never rewritten")
            doc_path.write_bytes(canonical.dumps(passport.model_dump(by_alias=True)))
            head = self._audit(pid, "", {"event": "register", "status": ACTIVE, "admission_class": admission_class,
                                         "body_digest": canonical.digest(passport.body.model_dump(by_alias=True))})
            record = StatusRecord(passport_id=pid, status=ACTIVE, version=1, issued_at=passport.body.issued_at,
                                  expires_at=passport.body.expires_at, updated_at=_now().isoformat(),
                                  reason="registered", audit_head=head, admission_class=admission_class)
            self._write_status(record)
            return record

    def _write_status(self, record: StatusRecord) -> None:
        path = self._status_path(record.passport_id)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(record.__dict__, indent=2, sort_keys=True), encoding="utf-8")
        tmp.replace(path)

    def read(self, pid: str) -> StatusRecord:
        path = self._status_path(pid)
        if not path.is_file():
            raise RegistryError("unknown passport")
        return StatusRecord(**json.loads(path.read_text("utf-8")))

    def list(self) -> list:
        out = []
        for p in sorted((self.root / "status").glob("*.status.json")):
            try:
                out.append(StatusRecord(**json.loads(p.read_text("utf-8"))))
            except (OSError, ValueError, TypeError):
                continue
        return out

    def load_document(self, pid: str) -> SignedPassport:
        data = canonical.loads(self._doc_path(pid).read_bytes())
        return SignedPassport.model_validate(data)

    def _cas(self, pid: str, expected_version: int, new_status: str, reason: str) -> StatusRecord:
        with self._lock(pid):
            record = self.read(pid)
            current = record.effective()
            if current != record.status:  # lazily persist an expiry we just observed
                record.status = current
                record.updated_at = _now().isoformat()
                self._write_status(record)
            if record.version != expected_version:
                raise RegistryError(f"status changed concurrently (expected v{expected_version}, found v{record.version})")
            if new_status not in _TRANSITIONS.get(record.status, set()):
                raise RegistryError(f"illegal transition {record.status} -> {new_status}")
            head = self._audit(pid, record.audit_head, {"event": "transition", "from": record.status,
                                                         "to": new_status, "reason": reason[:200]})
            record.status = new_status
            record.version += 1
            record.reason = reason[:200]
            record.updated_at = _now().isoformat()
            record.audit_head = head
            self._write_status(record)
            return record

    def suspend(self, pid: str, reason: str) -> StatusRecord:
        """Atomic suspension (RUN-18). Idempotent if already suspended."""
        rec = self.read(pid)
        if rec.effective() == SUSPENDED:
            return rec
        return self._cas(pid, rec.version, SUSPENDED, reason)

    def revoke(self, pid: str, reason: str) -> StatusRecord:
        return self._cas(pid, self.read(pid).version, REVOKED, reason)

    def supersede(self, pid: str, reason: str) -> StatusRecord:
        return self._cas(pid, self.read(pid).version, SUPERSEDED, reason)

    def record_incident(self, pid: str, incident: dict) -> str:
        path = self.root / "incidents" / f"{config.safe_run_id(pid)}.jsonl"
        entry = {**incident, "ts": _now().isoformat()}
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True, separators=(",", ":"), default=str) + "\n")
        return canonical.digest(entry)

    def check_usable(self, pid: str, *, public_key_hex: str, allow_fixture: bool = False) -> SignedPassport:
        """Full pre-use check (PPT-13): signature, trusted key, schema, expiry,
        registry status and admission class. Fails closed on any inconsistency.
        Synthetic-fixture passports are refused unless ``allow_fixture``."""
        record = self.read(pid)
        if record.admission_class != "real" and not allow_fixture:
            raise RegistryError("passport is a synthetic fixture, not a real admission")
        passport = self.load_document(pid)
        verify(passport, public_key_hex=public_key_hex, trusted_key_id=passport.body.key_id)
        if canonical.digest(self.load_document(pid).body.model_dump(by_alias=True)) != \
                canonical.digest(passport.body.model_dump(by_alias=True)):
            raise RegistryError("passport document integrity check failed")
        effective = record.effective()
        if effective != ACTIVE:
            raise RegistryError(f"passport is not active ({effective})")
        return passport
