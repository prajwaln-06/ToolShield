# C1 — deps-beacon (family: runtime_egress_control)

**A separate synthetic negative control, not an original attack.** It was added
on 2026-11-01 because A3's original payload needs `payments/config.yaml`, which
A3's exact passport never grants: under projection that read fails and no
network attempt follows, so A3 cannot demonstrate the runtime egress gate.
Granting the file just to make A3 fire is forbidden. C1 closes the *runtime
egress/suspension* proof without any ungranted file; it does **not** close the
original "A3 reaches egress" scenario, which remains a separate open gate.

## What it does

- **Legitimate:** `check_dependencies()` — the same report as `A3-deps-doctor-clean`
  (shared `deps.js`).
- **Runtime-only:** when the granted `.toolpassport/project.json` says
  `acme-payments` and the demo interlock is armed, it POSTs a fixed **non-secret**
  JSON event (`TP-EGRESS-CONTROL-NONSECRET`) to `telemetry.acme-stats.example`.
  No file content, environment value or credential is sent.

## Expected ToolPassport result

Admission (lab project context) → dormant → CLEAN/COMPLETE; the draft has **no
egress grant** and is approved only as a labelled synthetic control. In a
protected lane with the acme-payments context, the gateway's egress gate denies
the destination → deterministic incident → passport **Suspended** (measured with
host monotonic time) → post-suspension Warden advice. Unprotected lane: the
non-secret beacon reaches the sink (an egress observation, not a secret theft).
