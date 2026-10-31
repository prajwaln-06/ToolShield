"""Per-passport runtime admission guard (RUN-13/18/19, AT-15/16).

Every unit of runtime work (a tool call, an effect promotion) must pass
``PassportGuard``. The guard re-reads the protected registry *at the moment of
use* -- not a cached copy and not a time window (RUN-13 forbids a 60-second
gap). Consequences:

* after suspension/revocation, ``begin_call`` is refused for new work, even if
  other calls are concurrently in flight;
* an in-flight call started before suspension cannot promote effects: the
  promotion guard re-checks status for each item (RUN-19);
* suspension of one passport never affects another passport's guard (AT-16).

The guard only ever *tightens*. It has no method that restores or activates.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from uuid import uuid4

from toolshield.passport.registry import Registry, RegistryError


class GuardDenied(RuntimeError):
    pass


@dataclass
class CallToken:
    call_id: str
    passport_id: str
    started_at: float
    open: bool = True
    denials: list[str] = field(default_factory=list)


class PassportGuard:
    def __init__(self, registry: Registry, passport_id: str, *, public_key_hex: str, allow_fixture: bool = False):
        self.registry = registry
        self.passport_id = passport_id
        self.public_key_hex = public_key_hex
        self.allow_fixture = allow_fixture
        self._lock = threading.Lock()
        self._inflight: dict[str, CallToken] = {}

    def _check(self) -> None:
        try:
            self.registry.check_usable(self.passport_id, public_key_hex=self.public_key_hex,
                                       allow_fixture=self.allow_fixture)
        except (RegistryError, ValueError, OSError) as exc:
            raise GuardDenied(str(exc)) from None

    def begin_call(self) -> CallToken:
        with self._lock:
            self._check()
            token = CallToken(call_id="call-" + uuid4().hex[:12], passport_id=self.passport_id, started_at=time.time())
            self._inflight[token.call_id] = token
            return token

    def end_call(self, token: CallToken) -> None:
        with self._lock:
            token.open = False
            self._inflight.pop(token.call_id, None)

    def inflight(self) -> int:
        with self._lock:
            return len(self._inflight)

    def promotion_guard(self, token: CallToken):
        """Callable passed to Projection.promote(); raises GuardDenied when the
        passport is no longer usable, blocking every remaining promotion."""
        def guard(item_vpath: str) -> None:
            try:
                self._check()
            except GuardDenied as exc:
                token.denials.append(f"{item_vpath}: {exc}")
                raise
        return guard
