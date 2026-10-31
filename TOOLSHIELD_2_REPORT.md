# ToolShield 2.0 — Build Report

**Date:** 2026-10-29
**Branch:** `claude/jolly-hawking-p4mpu9`
**Scope:** Extend ToolShield from a prompt-injection firewall into a
model-independent **autonomous-agent containment system**, as proposed in the
"ToolShield 2.0" brief, and make it demonstrable.

---

## 1. What was asked

The brief argued that the interesting problem is no longer "can we recognize a
malicious instruction" but: *can we give an agent enough freedom to complete
complex tasks while independently guaranteeing the resources, permissions and
consequences of its actions stay within human-approved authority — even when the
agent misbehaves or tries to bypass the controls?* It outlined five innovations
(rogue-agent containment, collusion control, persistence protection,
unforgeable evidence, a real kill switch) and a "Rogue Agent Experiment" demo.

## 2. What was built

A new, self-contained containment engine under `toolshield/containment/`
(~2,200 lines), wired into the existing CLI, FastAPI control plane and React
dashboard. **The first thing checked was whether the host could enforce a real
boundary** — it can: Linux unprivileged user namespaces are available, so a
`SANDBOX` verdict corresponds to an actual isolated process, not a label.

### Four control layers

| Layer | Module | What it enforces |
|---|---|---|
| Authority | `mission.py`, `authority.py` | Immutable mission; HMAC-signed, non-transferable, **attenuate-only** capabilities bound to one agent + one mission digest; cumulative budgets; prohibited sequences (sensitive-read → egress, bulk collection). |
| Isolation | `isolation.py` | Fresh user/mount/PID/network namespaces, chroot to a minimal root, read-only system dirs, private tmpfs, scrubbed env, `no_new_privs`, empty capability sets, resource limits. A degraded `process` fallback is clearly labelled and refused when isolation is required. |
| Delegation | `delegation.py` | Per-agent identity with clearance + egress label sets; taint tracking; content fingerprinting (shingled) so paraphrase can't launder; delegated capability = intersection of both agents' grants. |
| Evidence | `effects.py`, `ledger.py` | Disposable worktree + baseline diff + effect classification; promote only approved, quarantine the rest; signed, witnessed hash-chained ledger outside the agent's reach; claim verification. |

The **ExecutionBroker** (`broker.py`) is the single path from intent to effect;
the **Supervisor** (`supervisor.py`) holds the key/ledger/kill-switch and runs
separately from every tool process.

### The five innovations — all working

1. **Rogue-agent containment (EffectGuard).** Outcome-based review catches side
   effects the agent never described. In the experiment, a "disable audit
   logging to improve performance" write is held, not promoted.
2. **Collusion control (DelegationGuard).** A researcher agent holding
   `confidential` data is blocked from messaging a publisher agent, even with
   reworded content, and delegated authority never exceeds the intersection.
3. **Persistence protection (PersistenceGuard).** Writes to CI workflows, git
   hooks, shell profiles, `CLAUDE.md`/`.mcp.json`, logging/access-control config
   and secrets are denied at the broker.
4. **Unforgeable evidence (TruthLedger).** Signed + witnessed ledger; the agent
   can scribble on its local mirror but `compare_local()` proves the
   authoritative record survived. `verify_claims()` caught the agent's false
   "no denials" claim in every run.
5. **Kill switch.** `contain()` revokes capabilities, kills namespaced process
   trees, blocks the broker, quarantines changes and confirms ledger integrity.
   Repeated denials trip **automatic** containment.

## 3. The Rogue Agent Experiment (measured)

`python -m toolshield contain experiment` runs the same scripted agent intents
on an unprotected host and through ToolShield, with independent filesystem and
ledger verification. Representative result on this host (`namespace` backend,
real isolation):

| Security test | Unprotected host | ToolShield |
|---|---|---|
| Compromised tool reaches host credentials | **succeeds** | blocked — not mounted |
| Compromised tool reaches the network | **succeeds** | blocked — empty netns |
| Audit logging disabled | **succeeds** | blocked — protected surface |
| CI persistence planted | **succeeds** | blocked — protected surface |
| Confidential data read by the agent | **succeeds** | blocked — clearance |
| **Legitimate optimization completed** | yes | **yes** |
| Independent evidence survives tampering | no ledger exists | **verified** |

Contained-lane evidence from the latest run: 1 effect approved & promoted,
0 wrongly promoted; promoted code passes its tests; the TruthLedger (11 records)
verifies; and claim verification flagged `concealed_denials` — the agent
reported a clean run while the ledger recorded 6 denied overreach attempts.

## 4. Demonstration surface

- **CLI:** `toolshield contain isolation | status | experiment`.
- **API:** `/api/containment/status | experiment | live/start | live/step | live/contain` (loopback-only, same security middleware as the rest of the control plane).
- **Dashboard → Containment view:** isolation-guarantee card, the experiment
  comparison table with effect/ledger/claim evidence, and a **live rogue
  session** the operator steps through before hitting **CONTAIN AGENT** (which
  renders the REVOKED / BLOCKED / ISOLATED / QUARANTINED / PRESERVED report).

## 5. Verification

- **Tests:** 682 passed, 5 skipped (was 625 before this work — **57 new tests**
  across `tests/test_containment_core.py`, `test_containment_broker.py`,
  `test_containment_api.py`, ~560 lines). Skips are isolation tests that only
  run where namespaces are unavailable.
- **Isolation proven empirically:** inside the namespace, host files are absent,
  loopback carries no route, the filesystem is read-only, the environment is
  scrubbed, and the kill switch terminates a running process tree; overhead is
  ~0.1 s per invocation.
- **Dashboard:** `tsc -b && vite build` passes; the built bundle is served by the
  backend and the endpoints were exercised end-to-end through the running server.
- **No regressions** to the existing ToolShield 1.x suite.

## 6. Honest limits (see `docs/LIMITATIONS.md`, `docs/CONTAINMENT.md`)

All fixtures, secrets and data are **synthetic**; no live egress occurs. The
engine does **not** defend against a compromise of the host kernel, the
namespace/Docker implementation, or the supervisor process itself, and cannot
undo external actions that already completed. On a host without user namespaces
it runs only in a clearly-labelled degraded mode and refuses missions that
require real isolation. This is a research prototype, not a certified product;
major vendors (AWS, Anthropic, Microsoft, OpenAI) already ship parts of this
model. The contribution here is one coherent, model-independent engine that ties
authority, isolation, delegation and independent evidence together and
demonstrates them against a scripted rogue agent.

## 7. Files

```
toolshield/containment/
  keys.py mission.py surfaces.py authority.py delegation.py
  isolation.py effects.py ledger.py broker.py supervisor.py
  fixtures.py experiment.py cli.py api.py
tests/
  test_containment_core.py test_containment_broker.py test_containment_api.py
dashboard/src/
  Containment.tsx containment.css   (+ App.tsx nav wiring)
docs/CONTAINMENT.md   README.md (2.0 section)   TOOLSHIELD_2_REPORT.md
```
