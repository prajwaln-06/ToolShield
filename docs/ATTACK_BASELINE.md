# Attack expansion baseline — 2026-10-30

Checkout: horney_mcp at f2243b9. The supplied research is a hypothesis, not evidence.

Observed by code inspection before changes:
- Full-schema fingerprints and per-call re-discovery already exist in gateway/server.py and security/metadata.py.
- Shell calls already require containment; opaque interpreters and compound syntax are denied.
- Provenance already supports exact spans, Unicode folding, base64, hex, URL encoding, quoted concatenation, reversal and ROT13.
- Hook state already persists observed provenance within a session, but no effect ledger or cross-session instruction pins exist.
- No Attack Zoo CLI, catalogue or dashboard exists.
- Sentinel containment controls broker-routed effects; it does not sandbox arbitrary raw OS effects.

The complete pre-change pytest run is pending. Per-attack execution outcomes will be recorded separately; unexecuted attacks must not be labelled BLOCKED or BYPASSED.

## Completed pre-change test run

830 passed, 3 failed, 8 skipped in 1011.68 seconds (Python 3.14, Windows).
Failures: required-isolation constructor accepted degraded mode; experiment test incorrectly expected namespace guarantees from process mode; symlink test lacked Windows privilege handling. None originated in the new implementation. These are being corrected without claiming an unavailable boundary.
