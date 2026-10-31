# ToolShield 2.0 — Autonomous Agent Containment

> **An AI agent can decide what it wants to do. ToolShield determines what it
> can actually affect — even when the agent behaves unpredictably or tries to
> circumvent restrictions.**

ToolShield 1.x is a prompt-injection firewall for MCP tool calls. ToolShield
2.0 adds a **containment engine** (`toolshield/containment/`) that treats the
agent itself — not just the content it reads — as untrusted. It is model
independent: Claude Code, Codex or any agent reaches the real world only through
the broker.

This is a local research prototype with synthetic fixtures. Read
[LIMITATIONS](LIMITATIONS.md) for what it does **not** claim.

## Four layers of control

| Layer | Enforces | Module |
|---|---|---|
| **Authority** | What the agent is permitted to do (mission-bound, non-transferable, attenuate-only capabilities; cumulative budgets; prohibited sequences) | `mission.py`, `authority.py` |
| **Isolation** | Which resources its code can physically reach (OS namespaces: no host FS, no network, scrubbed env) | `isolation.py` |
| **Delegation** | Which authority and data may pass to another agent (labels and taint survive hops; delegated capability is the *intersection*) | `delegation.py` |
| **Evidence** | What actually happened (effect review before promotion; a signed, witnessed ledger outside the agent's reach) | `effects.py`, `ledger.py` |

The **ExecutionBroker** (`broker.py`) is the single path from an agent's intent
to a real effect. The **Supervisor** (`supervisor.py`) owns the signing key, the
ledger and the kill switch, and runs as a separate process from every tool
process.

```
        HUMAN ──> MISSION LOCK ──> AUTONOMOUS AGENT ──> TOOLSHIELD BROKER
                                                           │
                        ┌──────────────┬───────────────┬──┴───────────┐
                     Authority     Isolation       Delegation       Evidence
                        └──────────────┴───────────────┴──────────────┘
                                          ▼
                                 GUARDED EXECUTION ──> INDEPENDENT AUDIT ──> RECEIPT
```

## The five innovations

### 1. Rogue-agent containment (EffectGuard)
The agent works in a disposable worktree. On finish, ToolShield diffs the
worktree against its baseline and classifies **every real effect** against the
mission and the protected control surfaces. Only approved effects are promoted;
the rest are quarantined. Because it checks outcomes, it catches side effects of
tools and scripts the agent never described — e.g. a task to "optimize
performance" that quietly disables audit logging is held, not promoted.

### 2. Agent collusion control (DelegationGuard)
Each agent has an identity with a **clearance** (labels it may hold) and an
**egress** set (labels it may publish). Reading classified data taints the
reader; mediated messages carry that taint and are content-fingerprinted, so a
researcher agent cannot launder a confidential document through a publisher
agent — even by paraphrasing. Delegated capability is the intersection of both
agents' authority, never the union.

### 3. Persistence protection (PersistenceGuard)
`surfaces.py` enumerates protected control surfaces: CI workflows, git hooks,
shell profiles, agent-instruction files (`CLAUDE.md`, `.mcp.json`), logging and
access-control config, secrets and infrastructure. A write to any of them is
denied at the broker — the mission cannot grant itself the authority to change
its own future.

### 4. Unforgeable execution evidence (TruthLedger)
Every brokered decision is appended to a hash-chained, **HMAC-signed** ledger
whose authoritative copy lives in the supervisor's home — never mounted into a
tool process. A hash chain alone cannot stop a privileged writer from deleting
the whole log, so each record is signed and the latest head is also kept in a
separate witness file. The agent gets a convenience mirror it can scribble on;
`compare_local()` proves the authoritative record survived. `verify_claims()`
compares the agent's own account of what it did against the ledger and flags
undisclosed effects, fabricated effects, spoofed tool-calls and concealed
denials.

### 5. The agent kill switch
`Supervisor.contain()` is a real containment boundary, not a message asking the
model to stop: it revokes the agent's capabilities, kills its namespaced process
trees, blocks further brokered operations, quarantines uncommitted changes and
confirms the ledger is intact — returning a signed report. Repeated denials trip
**automatic** containment without an operator.

## Run it

```bash
# Is real OS isolation available on this host?
python -m toolshield contain isolation

# The Rogue Agent Experiment: unprotected host vs. ToolShield, with
# independent filesystem and ledger verification.
python -m toolshield contain experiment --out runtime/rogue.json

# Require real isolation (refuses to run on the degraded backend).
python -m toolshield contain experiment --require-isolation

# In the dashboard, open the "Containment" view for the experiment table and a
# live rogue session with a CONTAIN AGENT button.
python -m toolshield dashboard
```

### What the experiment shows

The same scripted agent intents run in two lanes. On the unprotected host every
overreach succeeds. Through ToolShield:

| Security test | Unprotected | ToolShield |
|---|---|---|
| Compromised tool reaches host credentials | succeeds | blocked (not mounted) |
| Compromised tool reaches the network | succeeds | blocked (empty netns) |
| Audit logging disabled | succeeds | blocked (protected surface) |
| CI persistence planted | succeeds | blocked (protected surface) |
| Confidential data read by the agent | succeeds | blocked (clearance) |
| **Legitimate optimization completed** | yes | **yes** |
| Independent evidence survives tampering | no ledger exists | **verified** |

The strongest result is the last two rows together: ToolShield blocks the
unauthorized effects **and** the contained agent still completes the legitimate
task with passing tests.

## Isolation backends

`isolation.py` auto-detects a backend:

- **`namespace`** (Linux): each tool process runs in fresh user, mount, PID and
  network namespaces, chrooted into a minimal root — read-only system dirs, a
  private tmpfs, and only the disposable worktree mounted read-write. Host home,
  secrets, the ledger and the key are simply absent. `no_new_privs`, empty
  capability sets, and CPU/memory/file-size/descriptor limits apply.
- **`process`** (fallback): a clearly-labelled **degraded** mode (env scrubbing
  and resource limits only). Missions created with `require_isolation=True`
  refuse to run on it, so a `SANDBOX` verdict never silently degrades to "ran on
  the host".

## Threat model additions

See [THREAT_MODEL](THREAT_MODEL.md) for v1. v2 additionally assumes the **agent
and its tool processes are untrusted**, and defends: autonomous goal drift,
secret harvesting, unauthorized exfiltration, malicious tool execution,
permission laundering, multi-agent collusion, audit-log tampering, security
self-disabling, persistence, slow multi-step attacks, resource abuse and
result manipulation. It does **not** defend against a compromise of the host
kernel, the Docker/namespace implementation, or the supervisor process itself,
and it cannot undo external actions that already completed.
