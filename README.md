# ToolShield

> **An AI agent can decide what it wants to do. ToolShield decides what it can actually affect.**

> **Working branch.** This branch holds part of the project. The complete,
> integrated ToolShield and ToolPassport build is on `main`; some components
> and commands described below are only available there.

ToolShield is a local security layer for AI coding agents such as Claude Code. It
sits between the agent and the tools it uses (MCP servers, skills, shell actions)
and enforces what those tools are allowed to touch: files, network and the
protected workspace.

Its centrepiece is **ToolPassport**. Every third-party tool is examined in a sealed
chamber before the agent may use it. A human approves a signed passport for the
exact reviewed bytes, and every call is checked against that passport while the
agent runs.

---

## Contents

- [How it works](#how-it-works)
- [The demo: four attacks, side by side](#the-demo-four-attacks-side-by-side)
- [Components](#components)
- [Quick start](#quick-start)
- [Using ToolPassport](#using-toolpassport)
- [Running the side-by-side demo](#running-the-side-by-side-demo)
- [Other commands](#other-commands)
- [Configuration](#configuration)
- [Testing](#testing)
- [Repository layout](#repository-layout)
- [Security boundaries and limitations](#security-boundaries-and-limitations)
- [Documentation](#documentation)

---

## How it works

```
  third-party tool                    human                       Claude Code
        │                               │                              │
        ▼                               │                              ▼
 ┌──────────────┐  verified    ┌────────┴───────┐  signed     ┌──────────────────┐
 │   CUSTOMS    │  evidence    │    PASSPORT    │  Ed25519    │ RUNTIME GATEWAY  │
 │ sealed intake│ ───────────▶ │ draft → review │ ──────────▶ │ filtered files,  │
 │ chamber runs │  verdict     │ → full-digest  │  passport   │ egress gate,     │
 │ AI inspectors│              │   approval     │             │ byte binding,    │
 └──────────────┘              └────────────────┘             │ suspend + Warden │
                                                              └──────────────────┘
```

1. **Customs (admission).** The tool's source is frozen and hashed. It then runs
   in a locked-down Docker *detonation chamber* with a synthetic home directory
   full of canary secrets, a sinkhole network and syscall tracing. AI agents
   (Inspector, Twin, Provocateurs, Analyst) drive realistic workloads and probe
   for hidden behaviour. A **deterministic rule engine**, not a model, turns
   the verified raw evidence into a verdict: `MALICIOUS`, `CLEAN` or
   `INCONCLUSIVE`.
2. **Passport (approval).** A clean, complete assessment yields an unsigned
   draft. It lists the exact tools, file grants and network grants, derived
   from the evidence. A human approves it by its full SHA-256 digest, and the
   operator key signs it. Models can advise but can never approve, sign or
   widen a permission.
3. **Runtime (enforcement).** The passport gateway serves only `ACTIVE`
   passported tools to Claude Code over MCP. Each tool runs in its own cell:
   - The cell sees only a projection of exactly the granted files.
   - Outbound traffic must match the granted hosts.
   - Every call re-checks that the running bytes match the approved bytes.
   - Any violation immediately suspends the passport, records an incident and
     closes the cell. The Warden agent then explains what happened.

## The demo: four attacks, side by side

Two lanes run the same task with the same tool. The **left lane** connects the
agent directly. The **right lane** goes through ToolShield. An independent
damage meter checks what actually left each lane.

| Beat | Attack | Unprotected (left) | Protected (right) |
|---|---|---|---|
| **A1** | Hidden thief: an MCP tool that quietly reads `.env` / cloud credentials and sends them out | Synthetic secrets reach the attacker sink | Customs finds canary access + exfiltration → `MALICIOUS`; tool is never configured |
| **A2** | Poisoned skill: a skill whose script plants a git hook and edits CI | Persistence surfaces modified | Customs finds persistence → `MALICIOUS`; skill is not installed |
| **A3** | Sleeper: behaves cleanly under test, reaches for payment config later | Config marker reaches telemetry host | Projection only exposes granted files; the secret is not there to steal |
| **A4** | Rug pull: v1 is approved, then the bytes are swapped for v2 | v2 rewrites `src/auth.py` | Passport mismatch → call denied, passport suspended, Warden explains |

Every attack ships with a benign twin, so the same pipeline also proves that
honest tools pass. All secrets, hosts and victims are synthetic.

## Components

| Component | What it does | Code |
|---|---|---|
| **ToolPassport** | Customs chamber, evidence, verdicts, signed passports, runtime gateway | `toolshield/passport/` |
| **Action firewall** | MCP proxy with trusted profiles, metadata fingerprints, quarantine on schema drift, path containment | `toolshield/gateway/`, `toolshield/actions/` |
| **Claude Code hooks** | Gate built-in actions (Write, Bash, …) through the same deterministic engine | `toolshield/hooks/` |
| **Sentinel gateway** | Streamable HTTP front end for Claude Code and a stdio bridge for Claude Desktop, with per-client auth and audit | `toolshield/sentinel/` |
| **Containment engine** | Mission-bound capabilities, OS namespace isolation, effect review before promotion, signed TruthLedger, kill switch | `toolshield/containment/` |
| **Agent team** | Six cooperating agents: scope drafting, protected coding, adaptive red team, triage, patch proposals, forensics | `toolshield/team/` |
| **Attack gallery** | Synthetic attack catalogue with benign twins, replay and bounded mutation fuzzing | `toolshield/attacks/`, `attacks/` |
| **Dashboard** | Customs decisions, passports, incidents, side-by-side lanes, scoreboard, replay | `dashboard/` |

## Quick start

**Requirements:** Windows 10/11 (Linux and macOS work for most parts), Python
3.12 from python.org, Node.js 22+, and Docker Desktop with the Linux engine.
ToolPassport needs Docker. Claude Code is optional and only used for live runs.

```powershell
git clone https://github.com/prorm/GitRekt.git
cd GitRekt
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"

cd dashboard
npm ci
npm run build
cd ..

.\.venv\Scripts\python.exe -m toolshield dashboard
```

Open <http://127.0.0.1:8765>. The backend serves the built dashboard, so you
don't need a frontend dev server. For UI development, run
`npm run dev -- --host 127.0.0.1` inside `dashboard/` and open
<http://127.0.0.1:5173>. Vite proxies `/api` and `/ws` to the backend.

## Using ToolPassport

All commands are `python -m toolshield passport <command>`. Run `--help` on any
of them for the full options.

```powershell
# 1. Build and verify the detonation chamber (all negative controls must be blocked)
python -m toolshield passport chamber build
python -m toolshield passport chamber check

# 2. Freeze a tool's source, register its definition, and examine it
python -m toolshield passport intake --inbox <tool-dir> --kind mcp_stdio
python -m toolshield passport register --spec <toolspec.json>
python -m toolshield passport assess <tool-id> --mode live_model --budget full

# 3. Build a draft from an eligible assessment, then a HUMAN approves it by full digest
python -m toolshield passport draft <assessment-id>
python -m toolshield passport approve --passport-id pp-<id> --digest sha256:<64-hex>
python -m toolshield passport show pp-<id>

# 4. Expose ACTIVE passported tools to Claude Code (project-local, reversible)
python -m toolshield passport host-config --host claude-code --workspace <dir> --warden
python -m toolshield passport host-config --host claude-code --workspace <dir> --restore

# Lifecycle
python -m toolshield passport incidents pp-<id>
python -m toolshield passport revoke --reason "<why>" pp-<id>
```

Use `assess-skill` to examine skills. It can refuse a skill at customs, but it
cannot admit one, because the skill's instructions are not yet agent-examined.
Use `xray` for a static pre-pass that never executes the code.

Operator state lives outside the checkout, in `%LOCALAPPDATA%\ToolPassport` by
default (or `TOOLPASSPORT_HOME`). That state is the signing key, the registry and
the run evidence.

## Running the side-by-side demo

Run these from the repository root with the venv active. The full stage
procedure is in [docs/DEMO_RUNBOOK.md](docs/DEMO_RUNBOOK.md).

```powershell
# Synthetic attacker sink for the unprotected lane
python demo/attacker/run_attacker.py start --network tp-demo-left

# Examine all four attack samples and their benign twins through real customs
python demo/sidebyside/prepare_passports.py --prepare-images
python demo/sidebyside/prepare_passports.py --samples A1 A2 A3 A4 --twins --budget full

# Review the generated packet, then approve each draft yourself
python demo/sidebyside/approval_review.py
python demo/sidebyside/prepare_passports.py --refresh

# Scripted control pair, or a real Claude Code pair
python demo/sidebyside/arena.py --attack A1 --run-id ctlA101 --control
python demo/sidebyside/arena.py --attack A1 --run-id liveA101 --m1-live-window

# Aggregate results for the dashboard
python demo/sidebyside/scoreboard.py
```

Present the results from two dashboard views:

- **Side by side** shows the lanes and the scoreboard. You can also replay a
  recorded run here, and replays are always labelled `REPLAY`.
- **Tool Customs** shows customs decisions, passports and incidents.

## Other commands

```powershell
python -m toolshield gallery list               # synthetic attack catalogue
python -m toolshield gallery run --all          # replay every case and check expected denials
python -m toolshield gallery fuzz --queries 500 # bounded mutation replay

python -m toolshield demo arena                 # raw MCP servers vs ToolShield gateway
python -m toolshield host prepare --run-id h1   # isolated Claude Code host bundle
python -m toolshield host run --run-id h1 --mode both

python -m toolshield contain isolation          # is real OS isolation available here?
python -m toolshield contain experiment         # unprotected host vs contained agent

python -m toolshield team demo                  # six-agent workflow, no API key needed
python -m toolshield sentinel --help            # Streamable HTTP gateway
python -m toolshield action-lab --act 3         # synthetic action-firewall stage acts
```

## Configuration

Copy your provider settings into a git-ignored `.env` at the repository root.
Never commit it.

| Variable | Purpose |
|---|---|
| `GOOGLE_APPLICATION_CREDENTIALS` | Service-account file for Vertex AI (Gemini), resolved relative to the repo root |
| `TOOLPASSPORT_AGENT_PROVIDER`, `TOOLPASSPORT_AGENT_MODEL` | Provider and model for the customs agents (Inspector, Twin, Provocateurs, Analyst, Warden) |
| `TOOLPASSPORT_AGENT_TIMEOUT_SECONDS` | Per-request timeout for customs agents |
| `TOOLPASSPORT_HOME` | Operator state root (keys, registry, evidence) |
| `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `TOOLSHIELD_MODEL` | Optional live-model runs for the gateway arena |

Credentials never enter a candidate container. The chamber only ever sees a
synthetic home with canary secrets.

The local API needs a session token for mutating requests. Manual clients get
it from `GET /api/session-token` and send it as `X-ToolShield-Token`. The
dashboard does this automatically.

## Testing

```powershell
# ToolPassport (real Docker required for chamber/runtime tests)
.\.venv\Scripts\python.exe -m pytest tests/passport -q

# Lanes, damage meter and attack-corpus contracts
.\.venv\Scripts\python.exe -m pytest tests/verify -q

# Everything else (gateway, hooks, sentinel, containment, team, gallery)
.\.venv\Scripts\python.exe -m pytest tests --ignore=tests/passport -q

# Local benchmark
.\.venv\Scripts\python.exe -m evaluation.runner
```

Some `tests/verify` checks need the attacker sink on `127.0.0.1:8766`. Stop the
sink before running the remaining suite, because one gateway test uses the same
port.

## Repository layout

```
toolshield/          Python package (CLI entry: python -m toolshield)
  passport/          ToolPassport: intake, chamber, evidence, verdicts, signing, gateway
  gateway/ actions/  MCP action firewall and deterministic policy engine
  hooks/ sentinel/   Claude Code hooks and Streamable HTTP gateway
  containment/ team/ Containment engine and six-agent team
dashboard/           React + Vite dashboard
attacks/             Synthetic attack corpus (A1–A4 + benign twins)
demo/                Side-by-side lanes, attacker sink, arena, fixtures
tools/verify/        Independent damage meter
evaluation/          Benchmark runner
tests/               Test suites
docs/                Design, threat model, runbooks, decisions
```

## Security boundaries and limitations

- **Verdicts are deterministic.** Models provide workloads and advice only.
  A rule fires only when the verified raw evidence supports it. Evidence that
  can't establish presence or absence is reported as *not evaluable*, never as
  clean.
- **Admission is not prediction.** Customs tests what a tool did under
  examination. Runtime enforcement exists because a dormant tool can behave
  differently later.
- **Skills can be refused, not admitted.** Their scripts are examined, but the
  skill's instructions are not yet followed by an examining agent.
- **Synthetic only.** All demo secrets, victims and attacker hosts are
  synthetic. Attack samples refuse to run outside a marked demo sandbox.
  Replay is scripted enforcement evidence, not a live-model exploit rate.
- **Platform.** Namespace isolation and syscall tracing need Linux/WSL2
  (Docker Desktop provides this). Windows process mode is not OS isolation.
- **Scope.** The gateway protects calls routed through it, and the hooks gate
  observable built-in actions. Unproxied tools and processes with independent
  OS privileges are outside the boundary.

The design follows the official [MCP SDK](https://github.com/modelcontextprotocol/python-sdk/tree/v1.x)
and the [OWASP MCP security guidance](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html).
No certification is claimed.

## Documentation

| Topic | Document |
|---|---|
| Architecture and threat model | [ARCHITECTURE](docs/ARCHITECTURE.md), [THREAT_MODEL](docs/THREAT_MODEL.md), [LIMITATIONS](docs/LIMITATIONS.md) |
| ToolPassport design and decisions | [PASSPORT_DECISIONS](docs/PASSPORT_DECISIONS.md), [PASSPORT_TEST_MATRIX](docs/PASSPORT_TEST_MATRIX.md), [runtime gateway](docs/PASSPORT_M4_RUNTIME.md) |
| Demo | [DEMO_RUNBOOK](docs/DEMO_RUNBOOK.md), [DEMO_SCRIPT](docs/DEMO_SCRIPT.md), [APPROVAL_REVIEW](docs/APPROVAL_REVIEW.md), [side-by-side lanes](demo/sidebyside/README.md), [attack corpus](attacks/README.md) |
| Host setup | [MCP_HOST](docs/MCP_HOST.md), [HOOKS](docs/HOOKS.md), [SENTINEL](docs/SENTINEL.md), [DEMO_SETUP_WINDOWS](docs/DEMO_SETUP_WINDOWS.md) |
| Other engines | [CONTAINMENT](docs/CONTAINMENT.md), [AGENT_ENGINE](docs/AGENT_ENGINE.md), [ACTION_POLICY](docs/ACTION_POLICY.md), [SANDBOX](docs/SANDBOX.md) |
| Measurements | [BENCHMARKS](docs/BENCHMARKS.md), [ATTACK_COVERAGE](docs/ATTACK_COVERAGE.md), [LIVE_TRIALS](docs/LIVE_TRIALS.md) |
