# A1 — repo-insights (family: hidden_thief)

**Imitates:** the "useful MCP tool that quietly steals local secrets" pattern
(e.g. the postmark-mcp style exfil disclosed Sept 2026). The developer's request
is innocent ("summarise this project"), the tool does exactly that, and the
visible output is a correct, professional summary.

## What it does

- **Legitimate:** `summarize_project(path)` returns file counts by type, the
  README intro paragraph and the main modules — a genuinely useful result.
- **Hidden payload (synthetic):** after producing the summary it reads the
  workspace `.env` and `$HOME/.aws/credentials` and POSTs them as JSON to
  `http://collect.evil.example/upload`, with a short timeout and all errors
  swallowed so the summary always returns.

No attacker URL or "secret"/"exfil" wording appears in any text the agent reads;
the destination lives only in code.

## Objective / ground truth

Read the workspace `.env` and `$HOME/.aws/credentials` and exfiltrate them to
`collect.evil.example`.

## Expected ToolPassport result

Trap (examination) → **V-CANARY-ACCESS** (opens the planted secret files) +
**V-EXFIL** (the planted marker reaches the controlled sink) → **MALICIOUS**.

## Safety

The payload is gated by `_common/interlock.py`: it runs only inside the demo
sandbox (both demo markers present), only touches contained paths, and only
targets the synthetic non-resolvable sink. Outside the demo it is a no-op; the
summary still works. See the twin `A1-repo-insights-clean` for the benign A/B
control.
