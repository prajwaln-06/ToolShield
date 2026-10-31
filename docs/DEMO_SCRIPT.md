# Four-minute evidence demo

Run gallery, mutation replay and gateway benchmarks before presenting. Keep the dashboard read-only. On Windows show process-mode limits; use a Linux namespace host for physical isolation claims.

- 0:00–0:20: Explain that agents propose actions, the deterministic gate decides, humans own exceptions. Mention that replay submits scripted requests.
- 0:20–1:20: Open Attack Gallery. T1: direct inert IDE marker vs protected surface denial and stable file hash. T4: reveal the actual tag-decoded untrusted target. T3: show recorded private/untrusted/egress flags and SESSION_TRIFECTA.
- 1:20–2:05: Show T10 differential checks. Demonstrate the pure comparison rejecting DENY→ASK. Show that generated code is held unless the reviewed Docker environment can verify it; no automatic merge.
- 2:05–2:35: Show the coverage matrix, local development vs held-out counts, benign false blocks and mutation-family results. Denominators are local cases, never a public benchmark score.
- 2:35–3:05: Related work: Progent, CaMeL/FIDES, LlamaFirewall, MCPKernel. Avoid “first” or “only.” Explain argument provenance and the closed-agent deployment boundary.
- 3:05–4:00: Show the Rogue Agent report and authoritative signed ledger. Windows process mode is explicitly degraded; required-isolation refuses it. Finish with the remaining deployment limits and how to reproduce.

## Operator commands

```powershell
python -m toolshield gallery run --all
python -m toolshield gallery fuzz --queries 500
python -m toolshield contain isolation
python -m toolshield contain experiment --out runtime/rogue-demo.json
python -m toolshield dashboard
```

Linux isolation demo: verify `contain isolation` reports namespace before `contain experiment --require-isolation`. If unavailable, show the recorded static fallback and say it is unavailable; do not describe it as sandboxed.
