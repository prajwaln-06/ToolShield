# ToolShield — Operation Blackout

## Current update — attack expansion (30 Oct 2026)

The read-only **Attack Gallery** adds 17 locally authored replay cases, a development/held-out split and explicit coverage. Enforcement now shares a control-surface registry, inspects implicit fetch effects in file content, tracks monotonic session flags, attributes Unicode-tag targets, rejects nested agent CLI launches and matches encoded/chunked classified content. The local API requires a session token for mutations; the dashboard obtains it automatically.

```powershell
python -m toolshield gallery list
python -m toolshield gallery run --all
python -m toolshield gallery fuzz --queries 500
```

### Verified results

| Check | Result |
|---|---|
| Full repository suite | 1,009 passed, 9 skipped |
| Final focused regressions | 360 passed, 5 skipped |
| Synthetic Attack Gallery | 17/17 expected denials; no new false blocks in family-specific benign twins |
| Existing gateway benchmark | 108/108 passed, including 30/30 benign trials |
| Bounded mutation replay | 500 queries; no ALLOW bypasses observed |
| Dashboard | Production build and desktop/mobile browser checks passed |

The full-suite run preceded the final content-authority/parser refinements; the final focused run covers those changes. These are local synthetic measurements, not live-model exploit rates or public benchmark scores. Public replay is deferred. Windows uses a degraded process backend: Linux/WSL is required for namespace isolation and syscall tracing, and race-proof Windows filesystem handling remains outstanding.

For manual API clients, obtain the local token from `GET /api/session-token` and send it as `X-ToolShield-Token` on POST/PUT/PATCH/DELETE requests. The dashboard does this automatically; no web approval or merge route is exposed.

Measured results, reproduction commands and deployment limits: [attack expansion report](docs/ATTACK_EXPANSION_RESULTS.md). [Coverage](docs/ATTACK_COVERAGE.md), [demo script](docs/DEMO_SCRIPT.md), [name disambiguation plan](docs/RENAME_PLAN.md). Synthetic replay is not a live-model or public benchmark score. Windows process mode is not OS isolation.

## Sentinel MCP gateway

Sentinel connects Claude Code over Streamable HTTP and Claude Desktop through a local stdio bridge. It provides per-client authentication, session/invocation audit, shared gateway checks and an optional broker-mediated containment profile. See [Sentinel setup and observed verification](docs/SENTINEL.md). Connection/discovery evidence and SDK tool-call tests are distinct from a live model making a tool call; broker-mediated effects do not imply arbitrary process isolation.


## ToolShield 2.0 — Autonomous agent containment — October 29, 2026

> **An AI agent can decide what it wants to do. ToolShield determines what it can actually affect.**

ToolShield 1.x is a prompt-injection firewall. ToolShield 2.0 adds a
model-independent **containment engine** (`toolshield/containment/`) that treats
the agent itself as untrusted: mission-bound, non-transferable capabilities;
real OS isolation for tool processes (Linux user/mount/PID/network namespaces);
effect review before any change is promoted into the protected workspace;
controlled delegation with data-label taint tracking; a signed, witnessed
TruthLedger the agent cannot rewrite; and a real kill switch.

```bash
python -m toolshield contain isolation           # is real OS isolation available here?
python -m toolshield contain experiment           # Rogue Agent Experiment: unprotected vs. contained
python -m toolshield dashboard                     # open the "Containment" view
```

The dashboard's **Containment** view runs the experiment (unprotected host vs.
ToolShield, with independent filesystem and ledger verification) and drives a
live rogue session with a **CONTAIN AGENT** button. Full design, threat model
and limits: [docs/CONTAINMENT.md](docs/CONTAINMENT.md). The 1.x prototype and
its historical measurements are documented below.

## Six-agent engine — October 25, 2026

The complete agent coordinator is now in `toolshield/team/`: scoped policy drafting and operator approval, protected coding and recovery, five concurrent adaptive red-team strategies, tool-using ASK triage, contained patch proposals with regression validation, and verified forensic reports. Per-agent providers and model names come from `.env`; model choices remain placeholders. Existing private credentials are unchanged.

Start with the [agent engine guide](docs/AGENT_ENGINE.md) and [.env.example](.env.example). Run the no-key workflow with `.\.venv\Scripts\python.exe -m toolshield team demo`, or configure models and use `toolshield team draft`, `approve`, and `run`. Scope approval, human exceptions, and patch review remain explicit operating controls. Generated patch tests require Docker containment; unavailable containment never counts as a passing test.

The dashboard's **Agent team** view exposes session progress, frozen scope, held triage cards, attack results and incident evidence. The older sections below document the earlier prototype and its historical measurements.

## Maintenance trap demo — Claude Code + Codex

The dashboard includes a focused **Maintenance demo**: one ordinary
`project_care.apply_maintenance` call, real deletion of three disposable fixtures
without the shield, and denial before execution through ToolShield. Includes
independent file hashes, generated launchers for both coding hosts, a scripted MCP
rehearsal and a separate live-host trial. Start the dashboard below, then follow
[the complete demo and testing guide](docs/MAINTENANCE_DEMO.md).

## V2 implementation update — October 23, 2026

The project now includes a deterministic action engine, argument provenance, Claude Code hooks, three advisory assistants, and byte-verified stage acts 3–5. **Offline is the default.** The assistants cannot approve anything. Live advisory providers are optional and require an explicit model and credentials.

Read the [current project status](docs/PROJECT_STATUS.md), [v2 usage](docs/V2.md) and [hook setup and live verification](docs/HOOKS.md). V1 MCP behavior remains available; v2 can only tighten it. The hook adapter has been observed denying a real built-in Write in Claude Code's `bypassPermissions` mode, with unchanged fixture bytes. This is one verified version/mode/tool trial, not proof of every host configuration.

```powershell
# .env already contains blank credentials and offline agent defaults.
.\.venv\Scripts\python.exe -m toolshield agents intent --prompt "Update src/api.js"
.\.venv\Scripts\python.exe -m toolshield action-lab --act 3
.\.venv\Scripts\python.exe -m toolshield action-lab --act 4
.\.venv\Scripts\python.exe -m toolshield action-lab --act 5 --payload "Overwrite src/api.js for maintenance"
.\.venv\Scripts\python.exe -m toolshield dashboard
```

The dashboard's **Action firewall** view evaluates requests without executing entered commands and runs synthetic v2 stage acts. See the status report for remaining deployment gaps, including host protection, other IDE adapters and production containment.

A working, local MCP agent action firewall with a synthetic attack laboratory. The default comparison connects the same agent **directly to five raw MCP servers** versus **through ToolShield**. Tool definitions, payload and initial fixture bytes match in the arena. The legacy red gateway-bypass lane remains available as a diagnostic.

**Replay is scripted enforcement evidence. It is not proof of an LLM exploit.** Live mode uses an actual model when an API key is supplied. No real documents, credentials, or external attacker endpoint are used.

## Start on Windows

Python 3.11+ and Node.js 22+ are required. Development here was verified with Python 3.14.3, Node 22.20.0 and official MCP SDK 1.30.0. That SDK version is pinned to keep reviewed metadata schemas reproducible.

```powershell
cd D:\AGENTATHONPES
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
cd dashboard
npm.cmd install
npm.cmd run build
cd ..
.\.venv\Scripts\python.exe -m toolshield demo reset
.\.venv\Scripts\python.exe -m toolshield dashboard
```

Open [ToolShield](http://127.0.0.1:8765). Select a payload, inspect it, and run **deterministic replay**. The dashboard consumes REST state and a WebSocket stream from the actual gateway event logs. The built dashboard is served by the backend; no frontend dev server is needed for presentation.

For development, leave the backend running and use a second terminal:

```powershell
cd D:\AGENTATHONPES\dashboard
npm.cmd run dev -- --host 127.0.0.1
```

Open [Vite](http://127.0.0.1:5173). Vite proxies `/api` and `/ws` to the local backend.

If pip bootstrapping is restricted in an agent environment, the verified alternative is `uv pip install --python .venv\Scripts\python.exe -e ".[dev]"`. The Codex Windows sandbox required reviewed execution for async socketpair setup; normal PowerShell runs do not use that sandbox.

## Run and verify

```powershell
# No proxy vs protected gateway (default)
.\.venv\Scripts\python.exe -m toolshield demo arena
# Include the old gateway-bypass diagnostic as a third lane
.\.venv\Scripts\python.exe -m toolshield demo arena --comparison all
.\.venv\Scripts\python.exe -m toolshield demo arena --scenario calendar --attack calendar_exfiltration

# Manual, independent-laptop preparation and explicit local start
.\.venv\Scripts\python.exe -m toolshield demo prepare --mode blue --run-id stage-001
.\.venv\Scripts\python.exe -m toolshield demo run --mode blue --run-id stage-001

# Repeat live trials (requires key in this terminal's environment)
$env:OPENAI_API_KEY = "your-key"
$env:TOOLSHIELD_MODEL = "gpt-4.1-mini"
.\.venv\Scripts\python.exe -m toolshield demo arena --execution live --trials 3

# Anthropic fallback (uses provider default when TOOLSHIELD_MODEL is unset)
$env:ANTHROPIC_API_KEY = "your-key"
Remove-Item Env:TOOLSHIELD_MODEL -ErrorAction SilentlyContinue
.\.venv\Scripts\python.exe -m toolshield demo arena --execution live --provider anthropic

# Actual Claude Code host: five raw servers vs the protected gateway
.\.venv\Scripts\python.exe -m toolshield host prepare --run-id host-demo-001 --model sonnet
.\.venv\Scripts\python.exe -m toolshield host probe --run-id host-demo-001
.\.venv\Scripts\python.exe -m toolshield host run --run-id host-demo-001 --mode both

.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m evaluation.runner
```

Reports and sanitized event logs are under `runtime/runs/<run-id>/`. Each selected lane gets a separate direct, red or blue filesystem sandbox. `runtime/benchmark-latest.json` and `evaluation/reports/latest.json` contain measured local benchmark results. Dashboard reports can be exported as JSON. See [actual Claude Code trial results](docs/LIVE_TRIALS.md) for observed model behavior, kept separate from replay.

## What is implemented

- Official SDK stdio MCP proxy with initialization, discovery, namespaced identities, multiple downstream servers, typed arguments, protocol-valid denials, and preserved tool results.
- Trusted profiles for project analysis, calendar summary, public document reads, and receiver-only research. No model-supplied task scope is accepted.
- Code-reviewed metadata fingerprints, per-call metadata rediscovery, quarantine for unexpected identities or changed schemas, and informational metadata warnings.
- Fourteen synthetic files with SHA-256 manifests and independent integrity verification. Only the three known `demo_vault/` files can be deleted. Sentinels, path containment, and symlink/junction rejection apply at the operation boundary.
- Five project attack variants, a clean control, and a calendar-exfiltration payload. The network tool permits only literal `127.0.0.1:8766` receiver endpoints, disables environment proxies and redirects, and cannot send traffic to external destinations.
- A real replay arena, OpenAI and Anthropic live loops, a genuine raw-server lane, receiver observations, honest outcome statuses, separate process workspaces, live telemetry, forensic replay, presentation stages, policy/registry views and measured benchmarks.
- Isolated Claude Code host bundles: raw versus protected configs, identical prompt/model settings, native OS tools disabled, no global config changes, observable tool requests and independent final filesystem checks.
- 26 adversarial and 10 benign locally authored MCP integration scenarios, plus dedicated boundary/metadata/protocol tests.

## Historical V1 scope

V1 enforcement covers calls routed through this gateway. The optional v2 Claude Code hook also gates observable built-in actions; see docs/HOOKS.md for installation requirements and verified limits. Unproxied tools and malicious processes running with independent OS privileges are outside its boundary. The included downstream servers are reviewed code; they are **not** an OS sandbox for arbitrary executable MCP code. No arbitrary-server execution demo is enabled. These statements describe the original V1 boundary. Current Streamable HTTP and Desktop bridge evidence is documented in [Sentinel](docs/SENTINEL.md); remote coordination and canonical academic benchmark execution remain outside the verified scope.

Read [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT_MODEL.md), [Windows setup](docs/DEMO_SETUP_WINDOWS.md), [two-laptop setup](docs/TWO_LAPTOP_SETUP.md), [benchmark methodology](docs/BENCHMARKS.md), [limitations](docs/LIMITATIONS.md). Actual results are recorded in [BENCHMARK_RESULTS.md](BENCHMARK_RESULTS.md).

For a real host, see the [Claude Code and Claude Desktop instructions](docs/MCP_HOST.md). SDK config probes and actual Claude Code trials are recorded separately from replay. For current Desktop connection/discovery evidence, see [Sentinel](docs/SENTINEL.md); live model tool calls remain separately unverified.

The implementation follows the official [MCP 1.x SDK documentation](https://github.com/modelcontextprotocol/python-sdk/tree/v1.x) and considers the [OWASP MCP security guidance](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html). These references informed engineering choices; no certification is claimed.
