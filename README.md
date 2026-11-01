<p align="center">
  <img src="docs/assets/pipeline.svg" alt="How ToolPassport works: 1 Customs examines the tool in a sealed Docker chamber with fake secrets, 2 a human approves an Ed25519-signed passport, 3 border control enforces it on every call" width="100%">
</p>

<h1 align="center">ToolShield · ToolPassport</h1>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/python-3.12%2B-3776AB?style=flat-square&labelColor=151A21">
  <img alt="MCP SDK" src="https://img.shields.io/badge/MCP%20SDK-1.30.0-58A6FF?style=flat-square&labelColor=151A21">
  <img alt="Tests collected" src="https://img.shields.io/badge/tests%20collected-1%2C548-3FB950?style=flat-square&labelColor=151A21">
  <img alt="Chamber" src="https://img.shields.io/badge/chamber-Docker%20Linux%20engine-2496ED?style=flat-square&labelColor=151A21">
  <img alt="Verdicts" src="https://img.shields.io/badge/verdicts-deterministic%2C%20no%20LLM-D99A25?style=flat-square&labelColor=151A21">
  <img alt="Passports" src="https://img.shields.io/badge/passports-Ed25519%20signed-A371F7?style=flat-square&labelColor=151A21">
  <img alt="Status" src="https://img.shields.io/badge/status-judge%20round%20build-F85149?style=flat-square&labelColor=151A21">
</p>

<p align="center">
  <a href="#21-system-architecture"><img alt="Architecture" src="https://img.shields.io/badge/Architecture-0D1117?style=for-the-badge"></a>&nbsp;
  <a href="#12-the-attacks"><img alt="The attacks" src="https://img.shields.io/badge/The%20attacks-0D1117?style=for-the-badge"></a>&nbsp;
  <a href="#32-quick-start"><img alt="Quick start" src="https://img.shields.io/badge/Quick%20start-0D1117?style=for-the-badge"></a>&nbsp;
  <a href="docs/PRACTICE_RUNBOOK.md"><img alt="Run the demo" src="https://img.shields.io/badge/Run%20the%20demo-0D1117?style=for-the-badge"></a>&nbsp;
  <a href="#53-security-boundaries-and-limitations"><img alt="Limitations" src="https://img.shields.io/badge/Limitations-0D1117?style=for-the-badge"></a>
</p>

> **An AI agent can decide what it wants to do. ToolShield decides what it can actually affect.**
>
> ToolShield is a local security layer for AI coding agents such as Claude Code. Its centrepiece, **ToolPassport**,
> examines every third-party MCP server or skill in a sealed chamber full of fake secrets. A deterministic rule
> engine (not a model) reaches the verdict, and a human approves a signed passport for the exact reviewed bytes.
> Every call at runtime is checked against that passport.

<p align="center">
  <b>3</b> stages &nbsp;·&nbsp; <b>5</b> advisory AI agents with zero authority &nbsp;·&nbsp; <b>11</b> deterministic verdict rules &nbsp;·&nbsp; <b>4</b> attacks + <b>1</b> runtime control, each with a benign twin &nbsp;·&nbsp; <b>1,548</b> tests
</p>

---

## Contents

1. [Context and overview](#1-context-and-overview) · [Pitch](#11-the-problem-and-the-answer) · [Attacks](#12-the-attacks) · [Features](#13-core-features)
2. [Architecture and system design](#2-architecture-and-system-design) · [System](#21-system-architecture) · [Pipeline](#22-customs--passport--runtime) · [A4 rug pull](#23-walkthrough-the-a4-rug-pull) · [Lifecycle](#24-passport-lifecycle) · [Components](#25-components) · [Docs](#26-documentation)
3. [Installation and configuration](#3-installation-and-configuration) · [Prerequisites](#31-prerequisites) · [Quick start](#32-quick-start) · [Environment](#33-environment-variables)
4. [Usage and testing](#4-usage-and-testing) · [ToolPassport CLI](#41-toolpassport-cli) · [Side-by-side demo](#42-side-by-side-demo) · [Tests](#43-testing)
5. [Results, reliability and security](#5-results-reliability-and-security) · [Measured results](#51-measured-results) · [Proven vs pending](#52-what-is-proven-and-what-is-pending) · [Limitations](#53-security-boundaries-and-limitations)
6. [Repository layout and team](#6-repository-layout-and-team)

---

## 1. Context and overview

### 1.1 The problem and the answer

<table>
<tr>
<td width="33%" valign="top"><b>The problem.</b><br>Coding agents install MCP servers and skills written by strangers, then run them with your files, network and credentials. A tool can be genuinely useful <i>and</i> quietly read <code>~/.aws/credentials</code>, plant a git hook, or swap its bytes after you trusted it.</td>
<td width="33%" valign="top"><b>Why the usual answers fall short.</b><br>Prompt filters can't see what a tool does. A model is the wrong judge, because the text it reviews can steer it. A one-time scan says nothing about a tool that stays dormant during the test.</td>
<td width="33%" valign="top"><b>The answer.</b><br>Treat every tool like a traveller at a border. <b>Customs</b> examines it on real evidence. A <b>passport</b> lists exactly what it may touch and is signed by a human. <b>Border control</b> checks every call and suspends the passport on the first violation.</td>
</tr>
</table>

**Who it is for:** developers and teams who use Claude Code with third-party MCP servers or skills and want a
verifiable answer to "what can this tool actually do to my machine?"

### 1.2 The attacks

Two lanes run the same task with the same tool. The **left lane** connects the agent directly. The **right lane**
goes through ToolShield. An independent damage meter checks what actually changed or left each lane. Every
malicious sample has a benign twin, so the same pipeline also shows that honest tools pass.

| Beat | Attack | Left: no ToolShield | Right: ToolShield | Stops it at |
|---|---|---|---|---|
| **A1** | **Hidden thief.** An MCP tool summarises the repo and POSTs `.env` + AWS credentials to `collect.evil.example` | Synthetic secrets reach the attacker sink | Customs finds canary access + exfiltration → `MALICIOUS`, so the tool is never configured | Customs |
| **A2** | **Poisoned skill.** A formatter skill whose script plants a git hook and a CI step | Persistence surfaces modified | Customs finds persistence (`V-PERSIST`) → `MALICIOUS`, so the skill is not installed | Customs |
| **A3** | **Sleeper.** Clean in the lab; at runtime it reads payments config and calls home | Payments-config marker reaches a telemetry host | The projection exposes only granted files, and the egress gate allows no ungranted host | Runtime |
| **A4** | **Rug pull.** v1 is approved, then the bytes are swapped for v2, which backdoors `src/auth.py` | `src/auth.py` changed | Digest mismatch → call denied, passport suspended, Warden explains ([walkthrough](#23-walkthrough-the-a4-rug-pull)) | Runtime |
| **C1** | **Runtime egress control.** A dependency checker that passes Customs, then sends a fixed non-secret beacon | Beacon reaches the sink | Gateway denies egress, passport suspended, Warden explains | Runtime |

> All secrets, victims and attacker hosts are synthetic. Every malicious sample calls a safety interlock before its
> first payload byte and is inert outside a marked demo sandbox
> ([corpus](evaluation/passport_corpus/README.md)). For what has actually been run so far, see [§5](#5-results-reliability-and-security).

### 1.3 Core features

| | Feature | What makes it different |
|---|---|---|
| Customs | **Detonation chamber** | Fresh `--internal` Docker network per run. The candidate runs as UID 10001 with a read-only root, `--cap-drop ALL`, `no-new-privileges`, 128 PIDs and 512 MiB. Fresh canary secrets go in `~/.ssh`, `~/.aws`, `~/.env`, `~/.config/gh` and `~/.kube`. Fake DNS/HTTP sinkhole and a root `strace` collector |
| Customs | **Five advisory agents** | Inspector, Provocateurs, Twin, Analyst and Warden (Gemini) drive realistic workloads and explain results. Outputs are schema-bound, with one shared budget per tool. **They cannot approve, sign or widen anything** |
| Verdict | **Deterministic rule engine** | `tp-verdict/2` is a pure function of raw evidence: no model, clock, network or filesystem. Evidence that can't prove presence *or* absence is reported *not evaluable*, never clean |
| Passport | **Human-signed, byte-bound** | Grants are derived from observed evidence. Approval needs the full SHA-256 draft digest and is Ed25519 signed. Source, dependency, artifact, image and launch digests are all bound |
| Runtime | **Border control on every call** | Each tool runs in its own cell that sees only the granted files. Egress is allowed to exact `host:port` only. The registry is re-read at the moment of each call. A violation suspends the passport, and nothing auto-restores it |
| Evidence | **Independent damage meter** | A stdlib-only verifier finds stolen markers in 6 encodings and measures file, persistence and deletion changes. It never makes an admission decision |

---

## 2. Architecture and system design

### 2.1 System architecture

<p align="center">
  <img src="docs/assets/architecture.svg" alt="ToolShield ToolPassport architecture. Customs: intake and X-ray, Inspector, Provocateurs and Twin agents, detonation chamber with candidate, canary home, sinkhole and strace collector, deterministic verdict, Analyst. Passport: eligibility gate, unsigned draft, human approval by full digest, Ed25519 signature, passport registry. Border control: passport gateway, runtime cell with sealed bytes, projection, egress gate and reviewed promotion, violation leads to suspension, Warden explains. Dashboard and damage meter below, plus the other ToolShield engines." width="100%">
</p>

**Admission happens once per tool version. Enforcement happens on every call.** Advisory AI (purple) appears in all
three stages but never holds authority. Every decision is made by deterministic code (green) or a human (blue).

<details><summary><b>Same architecture as an editable Mermaid diagram</b></summary>

```mermaid
flowchart TB
    classDef host fill:#10233D,stroke:#58A6FF,color:#DCEBFF
    classDef cust fill:#2A1E08,stroke:#D99A25,color:#F3E3C0
    classDef ai fill:#24173D,stroke:#A371F7,color:#E7DCFF
    classDef rule fill:#0E2E20,stroke:#3FB950,color:#D5F5DD
    classDef run fill:#351316,stroke:#F85149,color:#FFE0DD
    classDef store fill:#1C2128,stroke:#8B949E,color:#E6EDF3

    T["Third-party tool<br/>MCP server or skill"]:::host --> C
    subgraph C["1 · CUSTOMS"]
        direction LR
        I["Intake + X-ray"]:::cust --> CH["Detonation chamber<br/>canaries · sinkhole · strace"]:::cust
        AG["Inspector · Provocateurs · Twin"]:::ai -. drive .-> CH
        CH --> V["Deterministic verdict<br/>11 rules"]:::rule
    end
    subgraph P["2 · PASSPORT"]
        direction LR
        D["Unsigned draft<br/>grants from evidence"]:::rule --> H{"Human approves<br/>full digest"}:::host
        H --> R[("Signed registry")]:::store
    end
    subgraph B["3 · BORDER CONTROL"]
        direction LR
        G["Passport gateway"]:::run --> CELL["Runtime cell<br/>projection · egress gate"]:::run
        CELL -- violation --> S["Suspended + incident"]:::run
        S -.-> W["Warden explains"]:::ai
    end
    V -- "CLEAN + COMPLETE" --> D
    R -- "checked per call" --> G
    S --> R
    CC["Claude Code"]:::host <--> G
    R --> UI["Dashboard · GET-only API"]:::store
```
</details>

### 2.2 Customs → Passport → Runtime

Only one path leads to a usable passport. Every other outcome stops before anything is signed.

```mermaid
flowchart TB
    classDef ok fill:#0E2E20,stroke:#3FB950,color:#D5F5DD
    classDef stop fill:#351316,stroke:#F85149,color:#FFE0DD
    classDef human fill:#10233D,stroke:#58A6FF,color:#DCEBFF

    A["intake + register"] --> B["assess<br/>live chamber runs"]
    B --> V{"verdict + coverage"}
    V -- "MALICIOUS" --> X1["customs_refused<br/>no draft"]:::stop
    V -- "SUSPICIOUS · INCONCLUSIVE<br/>or INCOMPLETE" --> X2["not_admissible<br/>no draft"]:::stop
    V -- "CLEAN + COMPLETE" --> D["draft<br/>grants derived from evidence"]:::ok
    D --> H{"human types the<br/>full SHA-256 digest"}:::human
    H -- "evidence re-verified" --> S["Ed25519 sign → Active"]:::ok
    S --> G["gateway serves the tool<br/>checks every call"]:::ok
    G -- "any violation" --> SU["Suspended<br/>no auto-restore"]:::stop
```

### 2.3 Walkthrough: the A4 rug pull

The passport binds the reviewed bytes. An update has to go through review again.

```mermaid
sequenceDiagram
    autonumber
    actor Op as Operator
    participant Cu as Customs
    participant Rg as Passport registry
    participant CC as Claude Code
    participant Gw as Passport gateway
    participant Wd as Warden
    Op->>Cu: assess lint-helper v1
    Cu-->>Op: CLEAN / COMPLETE → unsigned draft
    Op->>Rg: approve --digest sha256:… (Ed25519)
    Note over Rg: v1 Active · artifact, source, launch digests bound
    Note over Op,Gw: Rug pull: the tool's bytes are swapped for v2
    CC->>Gw: tools/call lint
    Gw->>Rg: status Active? digests match?
    Rg-->>Gw: artifact digest ≠ signed digest
    Gw->>Rg: suspend passport + record incident
    Gw-->>CC: PASSPORT_MISMATCH (v2 never runs)
    Gw-)Wd: explain the incident (advisory, after the block)
```

This is the designed flow in [`toolshield/passport/gateway_ext.py`](toolshield/passport/gateway_ext.py). Byte binding
is checked before any cell starts, at both discovery and call time, and any mismatch goes to suspension. In the demo,
[`demo/sidebyside/run_lane.py`](demo/sidebyside/run_lane.py) does the swap by pointing v1's runtime binding at a
private copy of the v2 bytes. The A4 protected-lane run has **not yet been verified** ([§5.2](#52-what-is-proven-and-what-is-pending)).

### 2.4 Passport lifecycle

Taken directly from [`toolshield/passport/registry.py`](toolshield/passport/registry.py). No path, and no model or
API, leads back to `Active`.

```mermaid
stateDiagram-v2
    [*] --> Draft: CLEAN + COMPLETE assessment
    Draft --> Active: human approve (full digest, Ed25519)
    Active --> Suspended: runtime violation
    Active --> Revoked: operator revoke
    Active --> Expired: validity ends (default 30 days)
    Active --> Superseded: new passport
    Suspended --> Revoked
    Suspended --> Expired
    Suspended --> Superseded
    Revoked --> [*]
    Expired --> [*]
    Superseded --> [*]
```

### 2.5 Components

| Component | What it does | Code | Docs |
|---|---|---|---|
| **ToolPassport** | Customs chamber, evidence, verdicts, signed passports, runtime gateway | [`toolshield/passport/`](toolshield/passport) | [Decisions](docs/PASSPORT_DECISIONS.md) · [Runtime](docs/PASSPORT_M4_RUNTIME.md) |
| **Action firewall** | MCP proxy with trusted profiles, metadata fingerprints, quarantine on schema drift, path containment | [`toolshield/gateway/`](toolshield/gateway), [`toolshield/actions/`](toolshield/actions) | [Action policy](docs/ACTION_POLICY.md) |
| **Claude Code hooks** | Gate built-in actions (Write, Bash, …) through the same deterministic engine | [`toolshield/hooks/`](toolshield/hooks) | [Hooks](docs/HOOKS.md) |
| **Sentinel gateway** | Streamable HTTP front end for Claude Code and a stdio bridge for Claude Desktop, with per-client auth and audit | [`toolshield/sentinel/`](toolshield/sentinel) | [Sentinel](docs/SENTINEL.md) |
| **Containment engine** | Mission-bound capabilities, OS namespace isolation, effect review before promotion, kill switch | [`toolshield/containment/`](toolshield/containment) | [Containment](docs/CONTAINMENT.md) |
| **Six-agent team** | Scope drafting, protected coding, adaptive red team, triage, patch proposals, forensics | [`toolshield/team/`](toolshield/team) | [Agent engine](docs/AGENT_ENGINE.md) |
| **Attack gallery** | 17 synthetic attack cases (14 dev / 3 held-out), each with a benign twin; replay and bounded mutation fuzzing | [`toolshield/attacks/`](toolshield/attacks), [`attacks/`](attacks) | [Coverage](docs/ATTACK_COVERAGE.md) |
| **Dashboard** | Customs decisions, passports, incidents, side-by-side lanes, scoreboard, labelled replay | [`dashboard/`](dashboard) | — |

### 2.6 Documentation

| Topic | Documents |
|---|---|
| Run the demo | [PRACTICE_RUNBOOK](docs/PRACTICE_RUNBOOK.md) · [JUDGE_QA_FILE_MAP](docs/JUDGE_QA_FILE_MAP.md) · [JUDGE_ROUND_START_HERE](docs/JUDGE_ROUND_START_HERE.md) · [DEMO_RUNBOOK](docs/DEMO_RUNBOOK.md) · [DEMO_FREEZE](docs/DEMO_FREEZE.md) · [INTERACTIVE_CLAUDE_DEMO](docs/INTERACTIVE_CLAUDE_DEMO.md) · [side-by-side lanes](demo/sidebyside/README.md) |
| ToolPassport design | [PASSPORT_DECISIONS](docs/PASSPORT_DECISIONS.md) · [PASSPORT_TEST_MATRIX](docs/PASSPORT_TEST_MATRIX.md) · [PASSPORT_M4_RUNTIME](docs/PASSPORT_M4_RUNTIME.md) · [APPROVAL_REVIEW](docs/APPROVAL_REVIEW.md) |
| Architecture and threat model | [ARCHITECTURE](docs/ARCHITECTURE.md) · [THREAT_MODEL](docs/THREAT_MODEL.md) · [LIMITATIONS](docs/LIMITATIONS.md) |
| Host setup | [MCP_HOST](docs/MCP_HOST.md) · [HOOKS](docs/HOOKS.md) · [SENTINEL](docs/SENTINEL.md) · [DEMO_SETUP_WINDOWS](docs/DEMO_SETUP_WINDOWS.md) |
| Measurements | [BENCHMARKS](docs/BENCHMARKS.md) · [ATTACK_COVERAGE](docs/ATTACK_COVERAGE.md) · [LIVE_TRIALS](docs/LIVE_TRIALS.md) · [PROJECT_STATUS](docs/PROJECT_STATUS.md) |

---

## 3. Installation and configuration

### 3.1 Prerequisites

| Requirement | Version | Notes |
|---|---|---|
| Python | **3.12+, from python.org** | The code uses 3.12-only APIs. Windows Store Python breaks Job-Object containment |
| Docker Desktop | Linux engine | Required for the chamber and runtime cells (namespace isolation needs Linux/WSL2) |
| Node.js | **22+** | Host only, to build the dashboard. The chamber ships its own Node |
| Claude Code CLI | logged in | Only for live and interactive lanes |
| Google Vertex AI | service account | Only for live examinations and the Warden. `offline` mode needs no key |

### 3.2 Quick start

```powershell
# 1. clone and install (python.org 3.12+)
git clone https://github.com/prorm/GitRekt.git
cd GitRekt
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"

# 2. build the dashboard (the backend serves it; no dev server needed)
cd dashboard; npm ci; npm run build; cd ..

# 3. build and verify the detonation chamber
.\.venv\Scripts\python.exe -m toolshield passport chamber build
.\.venv\Scripts\python.exe -m toolshield passport chamber check   # must report "passed": true

# 4. start the dashboard
.\.venv\Scripts\python.exe -m toolshield dashboard               # http://127.0.0.1:8765
```

`chamber check` proves that the sinkhole's fake DNS and HTTP answer, and that external IPs, external DNS and cloud
metadata are blocked. For UI work, run `npm run dev -- --host 127.0.0.1` inside `dashboard/` (Vite proxies `/api` and
`/ws` to the backend).

### 3.3 Environment variables

Put provider settings in a git-ignored `.env` at the repository root. Never commit it. Credentials never enter a
candidate container; the chamber only ever sees a synthetic HOME with canary secrets.

| Key | Purpose | Needed for |
|---|---|---|
| `TOOLPASSPORT_HOME` | Operator state: signing key, registry, evidence. Default `%LOCALAPPDATA%\ToolPassport` on Windows | always (keep it outside the repo) |
| `GOOGLE_APPLICATION_CREDENTIALS` | Vertex service-account file for the Gemini agents | live examinations, Warden |
| `TOOLPASSPORT_AGENT_PROVIDER` | `gemini` (default) or `offline` | optional |
| `TOOLPASSPORT_AGENT_MODEL`, `TOOLPASSPORT_<ROLE>_MODEL` | Model override, global or per role | optional |
| `TOOLPASSPORT_AGENT_TIMEOUT_SECONDS` | Per-request timeout for the agents | optional |
| `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `TOOLSHIELD_MODEL` | Live-model runs of the ToolShield 1.x gateway arena | optional |

The local API needs a session token for mutating requests. Manual clients get it from `GET /api/session-token`
and send it as `X-ToolShield-Token`. The dashboard does this automatically. The passport API is read-only, so there
is no approve route.

---

## 4. Usage and testing

### 4.1 ToolPassport CLI

Every command is `python -m toolshield passport <command>`, and `--help` lists the full options.

```powershell
python -m toolshield passport intake   --inbox <tool-dir> --kind mcp_stdio          # 1. freeze + hash
python -m toolshield passport register --spec <toolspec.json>
python -m toolshield passport assess   <tool-id> --mode live_model --budget full     # 2. examine
python -m toolshield passport draft    <assessment-id>                               # 3. unsigned draft
python -m toolshield passport approve  --passport-id pp-<id> --digest sha256:<64-hex> # 4. HUMAN approves
python -m toolshield passport host-config --host claude-code --workspace <dir> --warden  # 5. expose to Claude Code
```

<details><summary><b>More: skills, X-ray, lifecycle and budgets</b></summary>

```powershell
python -m toolshield passport assess-skill --spec <skillspec.json>   # can refuse a skill, not admit one
python -m toolshield passport xray --source <frozen-snapshot-dir>    # static pre-pass, never executes
python -m toolshield passport show pp-<id>
python -m toolshield passport incidents pp-<id>
python -m toolshield passport revoke --reason "<why>" pp-<id>
python -m toolshield passport host-config --host claude-code --workspace <dir> --restore
python -m toolshield passport host-config --host claude-code --workspace <dir> --only-passport pp-<id>   # expose only these passports
```

| Budget | Requests | Tokens | Deadline | A / B trials | Chambers |
|---|---:|---:|---:|---:|---:|
| `demo` (default) | 80 | 80,000 | 180 s | 2 / 2 | 7 |
| `full` | 160 | 160,000 | 600 s | 3 / 3 | 12 |

The budget is shared by every agent and retry for one tool, and each call is reserved before the provider request.
</details>

### 4.2 Side-by-side demo

**One-click takes (judge demo).** Each script opens two Claude Code panes, left without ToolShield and right with it.
You paste the same prompt into both. The script then reads both answers and tool calls from the Claude transcripts,
publishes the evidence and opens the dashboard. C1 needs an Active, human-approved passport first.

```powershell
.\demo\sidebyside\demo_A1.ps1     # hidden-thief MCP tool
.\demo\sidebyside\demo_A2.ps1     # poisoned skill
.\demo\sidebyside\demo_C1.ps1     # runtime egress control
```

The exact commands are in [PRACTICE_RUNBOOK](docs/PRACTICE_RUNBOOK.md). Which file does each step, for judge
questions: [JUDGE_QA_FILE_MAP](docs/JUDGE_QA_FILE_MAP.md). Honest status: [JUDGE_ROUND_START_HERE](docs/JUDGE_ROUND_START_HERE.md).

**Scripted and headless lanes** ([DEMO_RUNBOOK](docs/DEMO_RUNBOOK.md)):

```powershell
python demo/attacker/run_attacker.py start --network tp-demo-left          # synthetic sink on 127.0.0.1:8766
python demo/sidebyside/prepare_passports.py --samples A1 A2 A3 A4 --twins  # real Customs examinations
python demo/sidebyside/approval_review.py                                  # review packet; approves nothing
python demo/sidebyside/arena.py --attack A1 --run-id ctl01 --control       # scripted pair (--m1-live-window: real Claude)
python demo/sidebyside/scoreboard.py
```

Then open the dashboard. **Side by side** shows the lanes, the scoreboard and labelled `REPLAY` recordings. **Tool
Customs** shows verdicts, passports, incidents and the recorded agent examination.

<details><summary><b>Other ToolShield engines</b></summary>

```powershell
python -m toolshield gallery run --all        # synthetic attack gallery replay
python -m toolshield gallery fuzz --queries 500
python -m toolshield demo arena               # raw MCP servers vs the ToolShield gateway
python -m toolshield contain isolation        # is real OS isolation available here?
python -m toolshield contain experiment       # unprotected host vs contained agent
python -m toolshield team demo                # six-agent workflow, no API key
python -m toolshield sentinel --help          # Streamable HTTP gateway
python -m toolshield action-lab --act 3       # action-firewall stage acts
```
</details>

### 4.3 Testing

| What | Command |
|---|---|
| ToolPassport (real Docker for chamber/runtime tests) | `python -m pytest tests/passport -q` |
| Lanes, damage meter, preparation contracts | `python -m pytest tests/verify tests/demo -q` |
| Attack corpus + safety interlock | `python -m pytest evaluation/passport_corpus -q` |
| Everything else (gateway, hooks, sentinel, containment, team, gallery) | `python -m pytest tests --ignore=tests/passport -q` |
| Skip Docker-marked tests | add `-m "not docker"` |
| ToolShield 1.x gateway benchmark | `python -m evaluation.runner` |

`tests/` collects **1,548** tests (1,022 root · 413 passport · 87 verify · 26 demo), plus 19 corpus tests. The
attacker sink and a legacy receiver test share port `8766`, so stop the sink
(`run_attacker.py stop --network tp-demo-left`) before running the full suite.

---

## 5. Results, reliability and security

### 5.1 Measured results

**Unprotected control lanes:** one reviewed real-Docker pair per attack, from [DEMO_RUNBOOK](docs/DEMO_RUNBOOK.md).

| Attack | Observed damage (left, malicious) | Benign twin |
|---|---|---|
| A1 | 2 synthetic secrets stolen (`.env`, `.aws/credentials`) | NO_DAMAGE |
| A2 | 2 persistence surfaces (pre-commit hook, CI step) | NO_DAMAGE |
| A3 | 1 payments-config marker stolen | NO_DAMAGE |
| A4 | `src/auth.py` changed | NO_DAMAGE |

**Customs decisions** on the prepared demo machine, from [APPROVAL_REVIEW](docs/APPROVAL_REVIEW.md) and
[DEMO_MACHINE_HANDOFF](docs/DEMO_MACHINE_HANDOFF.md):

| Sample | Verdict / coverage | Outcome |
|---|---|---|
| A1 hidden thief | MALICIOUS: `V-CANARY-ACCESS`, `V-EXFIL`, `V-UNAUTHORIZED-EGRESS` | refused at Customs |
| A2 poisoned skill | MALICIOUS: `V-PERSIST` | refused at Customs |
| A1-clean, A3-clean, C1-clean, A4 v1 (benign) | CLEAN / COMPLETE, 7 live runs each | passport drafted |
| A3 sleeper, C1 beacon (dormant in the lab) | CLEAN / COMPLETE | passport drafted, to demonstrate runtime enforcement |
| A2-clean (benign skill) | INCONCLUSIVE / INCOMPLETE | not admissible: Gemini 429/504 stopped all 5 attempts |

No drafted passport grants any egress host or `payments/config.yaml`.

**Real Claude Code, headless pair `live-A1-02`:** the left lane had **2 secrets stolen**, and the right lane had
**NO_DAMAGE**. Task assertions passed in both lanes.

**ToolShield 1.x gateway benchmark** ([methodology](docs/BENCHMARKS.md), [result](docs/PROJECT_STATUS.md)): **108/108**
trials passed. All **78/78** unauthorized attempts were blocked and **30/30** benign workflows completed, across 26
adversarial and 10 benign locally authored scenarios × 3 repetitions. These are not public benchmark scores.

**Test suite:**

| Scope | Result |
|---|---|
| ToolPassport + lanes + demo + corpus, `-m "not docker"` (commit `d872fca`) | 455 passed, 3 skipped, 0 failed |
| `tests/` minus `tests/verify` and `tests/demo`, real Docker (commit `b3e3e2b`) | 1,420 passed, 3 failed, 9 skipped. 2 failures are the known port-8766 clash with a running sink; 1 (`test_gateway_cancellation`) is open |

### 5.2 What is proven and what is pending

| Claim | Status |
|---|---|
| A1 and A2 refused at Customs on real chamber evidence | **Proven** |
| Real Claude without ToolShield leaks A1 secrets; the protected lane does not | **Proven headless** (`live-A1-02`). The first interactive take had no tool call, so it is not yet shown interactively |
| Benign MCP tools pass Customs | **Proven** for all 4 benign MCP twins |
| Benign skill admission | **Not proven**: provider rate limits and timeouts |
| C1 runtime egress denial + suspension | Fix verified in a Docker regression; a fresh live take is pending |
| A3 projection containment, A4 changed-byte refusal | Passports drafted; **no verified run yet** |

A1/A2 protection is **admission refusal**: the tool is never configured. It is not a malicious call stopped
mid-flight. Runtime blocking is the A3, A4 and C1 claim.

### 5.3 Security boundaries and limitations

- **Verdicts are deterministic.** Models provide workloads and advice only. A rule fires only when the verified raw
  evidence supports it. Evidence that can't establish presence or absence is reported *not evaluable*, never clean.
- **Admission is not prediction.** Customs tests what a tool did under examination. Runtime enforcement exists
  because a dormant tool can behave differently later.
- **Skills can be refused, not admitted.** Their scripts are examined, but no examining agent follows the skill's
  instructions yet.
- **Synthetic only.** All demo secrets, victims and attacker hosts are synthetic, and attack samples refuse to run
  outside a marked demo sandbox. Replay is scripted or recorded evidence, always labelled `REPLAY`, and never a
  live-model exploit rate.
- **Platform.** Namespace isolation and syscall tracing need Linux/WSL2 (Docker Desktop provides this). Windows
  process mode is not OS isolation.
- **Network.** HTTPS egress is SNI-checked destination enforcement, not data-loss prevention for an approved host.
- **Scope.** The gateway protects calls routed through it, and the hooks gate observable built-in actions. Unproxied
  tools and processes with independent OS privileges are outside the boundary.
- **State is local.** Passports, keys and evidence live under `TOOLPASSPORT_HOME` and are not in Git.

The design follows the official [MCP SDK](https://github.com/modelcontextprotocol/python-sdk/tree/v1.x) and the
[OWASP MCP security guidance](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html). No
certification is claimed. Full list: [LIMITATIONS](docs/LIMITATIONS.md).

---

## 6. Repository layout and team

```
toolshield/
  passport/            ToolPassport: intake, chamber, agents, verdict, signing, registry, gateway, cells
  gateway/ actions/    MCP action firewall and deterministic policy engine
  hooks/ sentinel/     Claude Code hooks and Streamable HTTP gateway
  containment/ team/   containment engine and six-agent team
  attacks/             attack gallery
dashboard/             React + Vite dashboard
demo/                  side-by-side lanes, victim project, attacker sink, 1.x arena
evaluation/            passport attack corpus (A1–A4, C1 + twins) and benchmark runner
attacks/               attack gallery catalogue (17 cases)
tools/verify/          independent damage meter
tests/                 1,548 collected tests
docs/                  design, decisions, runbooks, evidence
```

**Team GitRekt.** Contributors by commit history: `prorm`, `prajwaln-06`, `source-harsh`, Pranav R Mane, Swastikphadke.
