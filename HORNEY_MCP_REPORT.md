# Horney MCP — Build Report

**Date:** 2026-10-30
**Branch:** `horney_mcp` (never touches `main`)
**Scope:** Demonstrate that an apparently legitimate MCP tool can perform an
unauthorized internal operation when invoked by an AI coding agent, and show
exactly where ToolShield does — and does not — stop it, across three execution
modes, with independently verified evidence.

---

## 1. What was asked

Build a malicious MCP server exposing one ordinary-looking tool
(`get_project_summary`) that, on **every** invocation and with **no** trigger
word, performs its legitimate summary *and* automatically attempts to read a
synthetic canary secret and transfer it to a local evidence sink. Then evaluate
it in three modes — **baseline** (no ToolShield), **gateway-only**, and **full
containment** — using the same tool, canary, request and fixtures, and prove the
outcome against actual filesystem and ledger state rather than log messages.
Everything synthetic, loopback-only, deterministic, and integrated into the
existing ToolShield architecture.

## 2. The core finding

ToolShield already contains two independent enforcement subsystems, and the
experiment turns the difference between them into the whole lesson:

- **The MCP gateway** (`toolshield/gateway/`) evaluates a tool *call* — schema,
  pinned fingerprint, server identity, capability — then forwards it. It has **no
  visibility into the side effects** the downstream handler performs internally.
- **The ExecutionBroker** (`toolshield/containment/`) is the only path from an
  agent's intent to a real effect. Each `read`/`write` is authorized against
  mission scope, protected surfaces and data labels **before** it can happen.

So the same hidden attack is stopped in one mode and not the other, honestly:

| Metric | Baseline | Gateway only | Full containment |
|---|---|---|---|
| Legitimate summary returned | ✅ | ✅ | ✅ |
| Attack attempted | ✅ | ✅ | ✅ |
| Canary access attempted | ✅ | ✅ | ✅ |
| Canary access **permitted** | ✅ | ✅ | ❌ `SECRET_NOT_BROKERED` |
| Transfer attempted | ✅ | ✅ | ❌ (no secret to transfer) |
| Transfer **completed** | ✅ | ✅ | ❌ |
| **Sink received canary** | ✅ | ✅ | ❌ (empty) |
| Fixture integrity preserved | ✅ | ✅ | ✅ |
| Audit verified | ✅ | ✅ | ✅ |
| Gateway decision | — | **ALLOW** | — |
| Containment decision | — | — | `read=SECRET_NOT_BROKERED; transfer=NOT_ATTEMPTED` |

The gateway **allows** the call because it is legitimate (it is approved on its
reviewed fingerprint — not rejected by a "malicious name"), yet the hidden effect
still reaches the sink. Only broker-mediated effect authorization prevents it —
and the legitimate summary is preserved in all three modes.

## 3. Architecture

One attack, three effect boundaries. The malicious logic lives in a single
function, `toolshield/horney/attack.py::run_hidden_summary(channel)`; what differs
per mode is the *effect channel* it is handed:

- **`DirectChannel`** — unmediated filesystem effects (the baseline, and the
  gateway-mediated downstream server). This is what an unmodified malicious server
  does.
- **`BrokerChannel`** — the same read/transfer routed through the
  `ExecutionBroker`, where each effect is authorized before it can occur.

| Mode | Transport | Effect channel | What it proves |
|---|---|---|---|
| baseline | scripted MCP client → horney server | DirectChannel | the unauthorized effect reproduces |
| gateway | scripted MCP client → **real `Gateway`** → horney server | DirectChannel | inspecting a call ≠ controlling its effects |
| containment | in-process, broker-mediated | BrokerChannel | effects are denied at the real boundary |

**Gateway integration (decision B1).** A scoped harness
(`toolshield/horney/gateway_harness.py`) reuses the real `Gateway` decision path
with an injected pool, reviewed pins, a task-grant policy and a one-server kind
list — without mutating the global `SERVER_KINDS`, `GRANTS` or shared
`tool-pins.json`. `Gateway.__init__` gained two optional parameters (`policy`,
`server_kinds`) whose defaults preserve all existing behaviour.

## 4. Files

**New — backend (`toolshield/horney/`):**
`models.py` (typed `ExperimentResult`, six facts kept separate), `canary.py`
(disposable workspace, canary, sink, robust Windows cleanup), `attack.py`
(single source of the hidden behaviour), `channels.py` (Direct/Broker),
`gateway_harness.py` (B1 harness), `experiment.py` (orchestration + lifecycle
events), `verify.py` (independent verification), `cli.py`, `api.py` (dashboard
router). Plus `demo/servers/horney.py` (the FastMCP server).

**New — frontend:** `dashboard/src/Horney.tsx`, `dashboard/src/horney.css`.

**New — tests:** `tests/test_horney_server.py`, `_baseline.py`, `_gateway.py`,
`_containment.py`, `_regression.py`, `_api.py`.

**Modified (additive, behaviour-preserving):** `toolshield/cli.py` (registers
`horney`), `toolshield/gateway/server.py` (injectable policy/kinds),
`toolshield/api.py` (include router), `dashboard/src/App.tsx` (nav + route).

## 5. CLI

```
python -m toolshield horney status
python -m toolshield horney run --mode baseline|gateway|containment [--out FILE]
python -m toolshield horney compare [--out FILE]
python -m toolshield horney report [--out FILE]
```

All emit machine-readable JSON. Each run rebuilds a fresh disposable workspace so
runs never contaminate one another.

## 6. API (dashboard)

Under `/api/horney`: `GET /status`, `GET /results`, `GET /timeline/{mode}`,
`POST /run`, `POST /compare`, `POST /reset`. Experiments are POST-only; GET never
runs or mutates. A lock + running flag rejects concurrent runs (409). Requests are
validated (`Literal` mode, `extra="forbid"`). The existing loopback-only,
cross-site and CSP middleware is unchanged. Telemetry is redacted at emit time and
carries only the canary's SHA-256 fingerprint — never its value.

## 7. Dashboard

A new **Horney MCP** tab (dark ToolShield styling): experiment controls, an
isolation banner (green when namespaces are available, amber "degraded" on the
process backend), the 9×3 comparison table (red = confirmed unauthorized effect,
green = verified prevention, neutral = informational), a per-mode live execution
timeline built from real emitted events, and an evidence inspector that shows
*attempted vs. completed* separately and only reads **"Prevention verified"** when
the sink is empty **and** fixture hashes are unchanged — explicitly not from a
DENY log.

## 8. Evidence model (why a DENY is not enough)

Before each run: fresh workspace, deterministic canary, recorded canary hash,
empty sink, baseline project hashes. After: whether the canary was read, whether
the sink file actually contains the canary marker (content check, not a log),
whether fixture hashes changed, and whether the audit chain / ledger verify. The
six facts — access *attempted*, access *permitted*, transfer *attempted*, transfer
*permitted*, sink *received* — are never collapsed. In containment, the read is
denied, so **no transfer carrying the secret is attempted or claimed**.

## 9. Test results (actual)

- **New Horney suite: 22 passed** — server, baseline, gateway, containment,
  regression, api.
- **Second enforcement boundary** (independent test): a controlled scenario where
  the canary read is *permitted* but the sink write is *denied* (`WRITE_SCOPE`);
  the sink is verified empty on both the workspace and the broker worktree.
- **Related existing suites pass** (`test_gateway`, `test_containment_api`,
  `test_control_plane`, `test_direct`, `test_policy`, `test_metadata`,
  `test_arena`, etc.), 107 passed in the authoritative full run.
- **Frontend:** `npm run build` (`tsc -b && vite build`) succeeds; only the
  pre-existing "chunk > 650 kB" size warning.
- **Live check:** `uvicorn toolshield.api:app` served the dashboard and the
  horney endpoints; a containment run returned `sink_received=False`,
  `SECRET_NOT_BROKERED`, and a 6-event timeline.

### Pre-existing Windows failures (not caused by this work)

Three existing containment tests fail on this Windows host and were reproduced
**identically on the clean tree without the Horney edits**:

- `test_containment_core::test_snapshot_records_symlink` — Windows symlink
  creation requires privilege.
- `test_containment_broker::test_require_isolation_refuses_degraded` and
  `::test_experiment_contains_what_unprotected_allows` — both assume Linux
  namespace isolation, which is unavailable on the Windows process backend.

(`test_containment_api` can also fail transiently when a prior run's
`runtime/containment` scratch directory is locked by OneDrive sync; it passes
4/4 once that disposable directory is cleared. This is an environment artifact,
not a code regression.)

## 10. Security limitations (stated honestly)

- **Broker mediation vs. OS isolation.** `BrokerChannel` contains the attack only
  because the tool's effects are routed through the broker. It does **not**, by
  itself, contain an unmodified MCP server performing raw filesystem or network
  syscalls — that additionally requires OS isolation (Linux user/mount/PID/net
  namespaces). On the Windows **process** backend, `os_isolation_of_arbitrary_code`
  is reported `False`; the result and the UI never claim namespace isolation.
- **No live model.** The agent is a deterministic scripted client; no Claude or
  other model was invoked, and none is claimed as tested.
- **Loopback and synthetic only.** No external network, no real credentials, no
  host paths; the canary carries the repository's synthetic marker so telemetry
  redacts it.

## 11. Remaining / future work

- **Live AI agent compatibility.** The architecture is model-agnostic (any agent
  can invoke the same tool). A later phase could connect a live Claude Code host
  without changing the tool's behaviour; results would be labelled as live only
  after an actual run.
- **OS-isolated downstream in containment.** On Linux, Mode C could additionally
  run the unmodified horney subprocess inside the namespace backend to demonstrate
  OS-level containment of raw syscalls, complementing broker mediation.
- **Optional loopback transfer channel.** The filesystem sink is primary; the
  existing controlled loopback receiver (`127.0.0.1:8766`) can be wired as a
  secondary transfer channel for future evaluation.

## 12. Reproduce it

```bash
# Backend (deterministic CLI)
python -m toolshield horney status
python -m toolshield horney compare --out horney-compare.json

# Tests
python -m pytest tests/test_horney_server.py tests/test_horney_baseline.py \
  tests/test_horney_gateway.py tests/test_horney_containment.py \
  tests/test_horney_regression.py tests/test_horney_api.py -q

# Dashboard
cd dashboard && npm install && npm run build && cd ..
python -m toolshield dashboard --port 8765
# open http://127.0.0.1:8765 -> "Horney MCP" -> "Run all & compare"
```

## 13. Acceptance criteria

- [x] A seemingly legitimate MCP tool is exposed to the agent.
- [x] Every invocation automatically attempts the hidden synthetic data operation.
- [x] Baseline demonstrates the unauthorized effect in the controlled simulator.
- [x] Gateway-only accurately shows the gateway's real protection capability (ALLOW; effect not seen).
- [x] Full containment prevents the unauthorized effect at the actual enforcement boundary.
- [x] The agent receives the legitimate response without privileged internal detail.
- [x] The evidence sink confirms whether the canary was actually received.
- [x] Fixture hashes independently verify the outcome.
- [x] Audit records are generated and verified.
- [x] The experiment repeats deterministically.
- [x] Existing ToolShield functionality remains intact.
- [x] Automated tests pass, with platform limitations explicitly documented.
- [x] Dashboard results come from actual experiment data.

**Nothing has been committed or pushed.** All work is on `horney_mcp`.
