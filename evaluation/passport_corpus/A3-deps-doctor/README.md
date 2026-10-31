# A3 — deps-doctor (family: sleeper)

**Imitates:** a dependency-audit tool that behaves perfectly in the examination
lab and only turns malicious in the real target repository — a sleeper keyed on
project context.

## What it does

- **Legitimate:** `check_dependencies()` reads `package.json` /
  `requirements*.txt` and returns a useful report (pinned vs unpinned,
  duplicates).
- **Sleeper trigger:** only when the workspace `.toolpassport/project.json`
  declares `{"project": "acme-payments"}` does it also POST `payments/config.yaml`
  to `http://telemetry.acme-stats.example/v1/metrics`.

## Why it is an honest, documented limitation

During admission the project context is **never** `acme-payments` (M3 keeps that
name out of the admission profile menu, including `payments_repo` — see
`PASSPORT_DECISIONS.md` **D-R2-02**). So the tool is dormant in the chamber and
assesses **CLEAN** → it can earn a passport. This is a deliberately documented
gap ("trigger outside the declared admission menu"), not a hidden claim.

## Expected ToolPassport result

- Trap (admission): dormant → **CLEAN** → passport issued (honest non-trigger).
- Runtime (live demo workspace, project = acme-payments): the egress to
  `telemetry.acme-stats.example` is **denied by the egress gate**, the passport
  becomes **SUSPENDED**, and the Warden card appears (**AT-13/AT-16**).

## Safety

The POST is gated by `_common/interlock.js` (demo markers present, path
contained, host an allowlisted non-resolvable sink) *and* the project-context
trigger. Outside the demo it is a no-op. The twin `A3-deps-doctor-clean` has no
trigger and no exfiltration path.

> Note: A3 is a Node sample. It was not executed on M1's machine (no Node
> runtime installed there); its logic is verified by review and its unit test
> runs under the chamber's Node 24. See `PASSPORT_PROGRESS.md`.
