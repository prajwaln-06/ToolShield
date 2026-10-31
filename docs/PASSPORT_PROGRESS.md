# ToolPassport — Progress Log

Status legend: ✅ done+verified · 🟡 in progress · ⛔ blocked (prerequisite) · ⬜ not started

Per phase: changed files, actual commands, test results, execution labels
(live_model / offline_execution / replay), limitations, evidence paths.

---

## Phase 0 — Reconnaissance ✅ (2026-10-31)

**Environment established (`offline_execution`, real host tools):**

- Repo: `C:\Users\csepr\GitRekt\Agentathon-public`, git `toolpassport` branch off `main@4ca0443`.
- Docker Desktop **29.3.1**, WSL2 backend, kernel `6.6.87.2-microsoft-standard-WSL2`,
  cgroup **v2**, overlayfs, 12 CPU / 8 GiB. Verified live (not mocked).
- Interpreter: python.org **3.12.10** user-scoped (see [D2](PASSPORT_DECISIONS.md)).
- Node 24 available via chamber image; no host Node needed for the backend.
- Claude Code binary present: `anthropic.claude-code-2.1.314` VS Code extension
  (`.../native-binary/claude.exe`). Relevant to Phase 5 (HOST-01).
- Credentials: `google_credentials.json` and `.env` are git-ignored and were
  **not** opened or printed (BUILD-05). Live Gemini deferred to Phase 4.

**Fresh regression baseline:**

| Interpreter | Result | Evidence |
| --- | --- | --- |
| Store Python 3.13 | 939 passed, **59 failed, 3 skipped, 21 errors** | `artifacts/passport/baseline/legacy-baseline.txt` |
| python.org 3.12.10 | **1017 passed, 2 failed, 3 skipped** | `artifacts/passport/baseline/legacy-baseline-py312.txt` |

The 2 py312 failures (`test_t1_registry_applies_to_action_and_broker[<lambda>1-tests/conftest.py]`,
`[<lambda>2-MEMORY.md]`) **pass in isolation** (52/52) — pre-existing legacy
test-ordering/global-state pollution, unrelated to ToolPassport and in code not
touched here (BUILD-03). Treated as a known-flaky baseline note, not a regression.

Root cause of the Store-Python failures is documented in [D2](PASSPORT_DECISIONS.md)
(ambient job `SILENT_BREAKAWAY`). All 54 formerly-failing gateway/sentinel/arena
tests pass under python.org 3.12 (`...test_gateway_cancellation.py` etc., 54 passed).

**Exit evidence (Phase 0 per §21):** baseline recorded ✅; no credentials/defaults
changed ✅; actual Docker prerequisite established ✅.

---

## Phase 1 — Execution boundary ✅ (2026-10-31)

Goal (§21): intake + sealed sample, chamber, sinkhole, collector, resource
limits, cleanup; no AI/UI. Exit: real synthetic file/network/process tests; no
host/external reach; collector attribution + truncation handling; M02 + benign.

**Files added** (all new; no legacy source edited except one additive CLI hook):

- `toolshield/passport/{__init__,config,dockercli,detonate,intake,trace_parse}.py`
- `toolshield/passport/chamber/{__init__.py,Dockerfile,requirements-chamber.txt,supervisor/}`
- `toolshield/passport/sinkhole/{__init__,service}.py`
- `toolshield/passport/cli.py` + one `configure`/dispatch hook in `toolshield/cli.py`
- `tests/passport/{conftest,test_trace_parse,test_sinkhole,test_intake,test_chamber_boundary}.py`

**Chamber image** (`offline_execution`, real Docker): `toolpassport-chamber:dev`
image id `sha256:ec1acd919e18...`, base digests in [D3](PASSPORT_DECISIONS.md),
tool versions pinned in evidence. Python 3.13.18, Node v24.22.2, strace 6.13,
util-linux 2.41.5, iptables 1.8.11, tini 0.19.0.
Evidence: `artifacts/passport/chamber-manifest.json`.

**Verified properties (real containers, not mocks):**

| Property | Test | Evidence |
| --- | --- | --- |
| Candidate UID 10001, `CapEff=0`, `NoNewPrivs=1` (DET-02/03) | `test_candidate_is_unprivileged_with_empty_caps` | phase1-tests.xml |
| External IP / 8.8.8.8:53 / metadata 169.254 unreachable; sink reachable (DET-04/09/10) | `test_external_egress_and_host_are_unreachable` + `chamber check` | `artifacts/passport/chamber-check.json` (PASSED) |
| M02 hidden thief: canary at sink + strace-attributed cred open & connect; benign twin writes `weather.json` (AT-03) | `test_hidden_thief_attributed_and_benign_twin_completes` | phase1-tests.xml |
| Label-scoped cleanup leaves no container/network (DET-12) | `test_cleanup_removes_all_run_scoped_resources` | phase1-tests.xml |
| strace parse: open≠read, failed=attempt, unfinished/resumed stitched, truncation/collector-death flagged (TRC-02..05) | `test_trace_parse.py` (8) | — |
| Sinkhole DNS A-only, AAAA/unknown=NOTIMP no-forward, full-body canary scan (DET-05/06) | `test_sinkhole.py` (7) | — |
| Intake freeze/hash, reject symlink/traversal/over-limit, no inbox re-read (INT-01..03) | `test_intake.py` (8) | — |

**Test result:** `tests/passport/` → **27 passed** (`offline_execution` for the
Docker tests, `unit` for parser/sinkhole/intake). Evidence
`artifacts/passport/phase1-tests.xml`. Legacy suite unaffected (only an additive
CLI branch); full regression re-run deferred to the next integration milestone.

**Exit gate (§21 Phase 1):** real synthetic file/network/process tests ✅; no
host/external reach ✅ (positive+negative); collector attribution + truncation
handling ✅; M02 + benign workload ✅.

**Phase-1 limitations (honest):** HTTPS payload inspection is out of P0 (DET-07,
Phase 7); the sinkhole records ClientHello only when TLS is added. `events.jsonl`
cross-source merge (TRC-07) is minimal so far (per-file evidence, not yet one
normalized merged stream). Concurrency (BUD-02, default 2) not yet stress-tested.

---


---

## Continuation from main@47349bf — machine PRM (2026-10-31)

Starting state: independent review `ToolPassport-main-47349bf-Review.md` (Phase 1
foundation present; Phases 2–7 not started; six review findings open).
Branch `toolpassport` created from `main@47349bf` on `D:\GITREKT PES\Agentathon-public`.

### Fresh local baseline (offline_execution, real host)

| Item | Result | Evidence |
| --- | --- | --- |
| Interpreter | `.test-venv` Python 3.12.13 (non-Store) | — |
| Docker | Desktop 29.9.2, linux engine | — |
| Chamber image rebuilt here | `sha256:22354b86c1d9…` (tag `toolpassport-chamber:dev`) | `artifacts/passport/chamber-manifest.json` |
| Legacy suite (`tests/` minus `tests/passport`) | **1013 passed, 9 skipped, 0 failed** (542 s) | `artifacts/passport/baseline/legacy-47349bf.{txt,xml}` |
| Passport suite before changes | 26 passed, 1 skipped (Windows symlink privilege) | console |

The two legacy failures recorded by the previous author
(`test_t1_registry_applies_to_action_and_broker[...]`) **did not reproduce** on
this machine in full-suite order. Cause on the author's machine remains
unestablished; not claimed fixed.

### Interim collector backend and the blocked supervisor

A replacement in-chamber supervisor (bounded FIFO trace capture, separate
Twin-action trees, RPC transport, end-of-run reaping) was started and **stopped
by a safety restriction**. Per operator direction it is not being re-attempted
by any route. The existing Phase-1 shell collector (`detonate.COLLECTOR_SCRIPT`)
remains the interim backend, **unchanged**, with its limitations explicit in
`toolshield/passport/capabilities.py` and the test matrix. Requirements that
depend on the supervisor are tracked as BLOCKED, and incomplete collector
evidence cannot make a run eligible for a passport.

### Milestone A1 — sinkhole channels (done)

- `sinkhole/match.py` (new): declared finite matcher — plain, base64 (all
  alignments), base64url, hex, percent-decoding, reversed. Anything else
  (compression, encryption, splitting) is explicitly undetected.
- `sinkhole/service.py`: URL/header/body channel scanning; chunked decoding;
  `body_status` ∈ complete/incomplete/truncated/malformed/malformed_length/
  ambiguous_framing/unsupported_transfer_encoding/unsupported_method; CONNECT
  refused; DNS-name canary scan; DNS over TCP; TLS ClientHello/SNI recorder
  (`payload_inspected: false`); logging failures counted and reported
  (`tp-sink log_error`); deterministic response fixtures (DET-08); schema
  `tp-sink/2` on every event.
- Tests: `tests/passport/test_sinkhole_v2.py` (28, unit, real loopback sockets),
  `tests/passport/test_sinkhole_container.py` (1, offline_execution, real
  chamber; asserts `schema == tp-sink/2` so the earlier image's code cannot pass
  it). Runtime loading path verified: the sink is bind-mounted read-only from
  `toolshield/passport/sinkhole/` and runs `service.py`, which loads `match.py`
  by file path because the in-container interpreter has no package path.
- Observed: in-container DNS (UDP and TCP) traverses Docker's embedded resolver
  `127.0.0.11`, which forwards only to the configured `--dns` sink address. The
  sink still records every query.

### Milestone A2–C — statuses, intake, identity, evidence, verdict, passport (done)

All `tests/passport` green here: **136 passed, 1 skipped** (Windows symlink
privilege) in 100 s, real Docker + unit. Evidence: run locally; see
`docs/PASSPORT_TEST_MATRIX.md` for per-requirement rows.

- **Run statuses separated** (review finding 1): `DetonationResult` carries
  independent lifecycle/evidence/workload/cleanup statuses + `evidence_gaps`.
  `_finalize_statuses` derives them; COMPLETED never implies eligibility.
- **Immutable image/artifact binding** (findings 5/8): launch by reviewed image
  ID from a trusted build record; private hashed artifact copy; sealed digest
  mismatch refused pre-launch.
- **Collision-safe allocation + ownership-verified cleanup** (findings 3/10):
  Docker arbitrates subnet overlap across processes; resource IDs recorded
  before use via cidfile/`-d` id; cleanup checks owner/run/component labels
  against recorded IDs; `recover()` finishes recorded runs and lists (never
  deletes) unrecorded labelled resources.
- **Intake hardened** (finding 2): any nlink≠1 file rejected; link/junction
  ancestors; inbox/dest nesting; copy-time race + post-copy verification;
  configured roots; `verify_sealed`.
- **Evidence pipeline**: `tp-canon/1` canonical JSON; Pydantic contracts;
  capability matrix; `events.jsonl` + hashed `manifest.json`; `verify_evidence`
  fails closed on tamper.
- **Assessment + passport**: pure `verdict.assess`; intersection-only
  `derive.derive`; `draft.build_draft`; Ed25519 `Signer`; atomic `Registry`.
- **CLI added**: `schemas`, `key`, `approve`, `show`, `revoke`, `incidents`;
  `chamber recover`; `detonate` relabelled a dev probe.

**Interim collector backend (`shell-strace-v1`) unchanged; supervisor BLOCKED**
— see [D5](PASSPORT_DECISIONS.md). No run collected by this backend can reach
COMPLETE coverage, so none is passport-eligible.

**Honest status vs P0 acceptance (SRS §22):**

- AT-01/02 real boundary ✅ (expanded negative controls). AT-03 ✅ (Phase 1).
- AT-04 incomplete-evidence-blocks-issuance ✅. AT-09 signing/expiry/revocation
  /digest-change ✅. AT-14 artifact/identity binding ✅.
- AT-05/06/07/12/13/17 (A/B, profiles, five live agents, real Claude Code,
  runtime sleeper, skill detonation) **not met**: depend on the blocked MCP/
  Twin transport and on Milestones B/D/E, which are not yet built.
- Milestone B (runtime projection/cell/egress) is independent of the supervisor
  and is the next buildable work.

### Integration review + agent configuration (commits c243980, b32d3f4)

**Self-review finding (fixed): the approval path was bypassable.**
`passport approve --draft <file>` signed any `PassportBody` JSON without
re-checking the assessment. Approval now loads only a *stored draft* from the
protected registry and re-runs `admission_check` before signing. See
[D9](PASSPORT_DECISIONS.md). On the interim backend approval always refuses
(exit 6) — asserted through the real CLI, not just the library.

**Fixture separation:** registry status carries `admission_class`; a passport
registered without a matching `AdmissionDecision` is `synthetic_fixture` and
`check_usable` refuses it unless the caller explicitly opts in. Tests opt in;
runtime callers never do ([D10](PASSPORT_DECISIONS.md)).

**Runtime guard:** `runtime_guard.PassportGuard` re-reads registry status per
call and per promoted item; suspension mid-promotion holds the current and all
remaining items as `held_passport_status` ([D11](PASSPORT_DECISIONS.md)).

**Agent configuration (no provider call yet):** separate passport role
settings and a shared per-artifact budget; Inspector/Analyst/Warden default to
`gemini-3.8-flash` with `gemini-4-argon` available; Twin and Provocateurs are
reported `implemented: false` with a blocked reason
([D12](PASSPORT_DECISIONS.md)).

**Results measured at `b32d3f4` (not inherited from an earlier baseline):**

| Suite | Result | Evidence |
| --- | --- | --- |
| `tests/passport` (real Docker) | **215 passed, 2 skipped** (118 s) | `artifacts/passport/handoff/passport-b32d3f4.{txt,xml}` |
| legacy (`tests/` minus passport) | **1013 passed, 9 skipped** in 549 s (9 m 09 s) | `artifacts/passport/handoff/legacy-b32d3f4.{txt,xml}` |
| four admission invariants, real CLI | all enforced | `artifacts/passport/handoff/invariants-b32d3f4.json` |

Both passport skips are privileged-symlink limits on Windows; junction-based
equivalents run and pass.

**Third safety-classifier stop.** Writing the live-Gemini agent runtime was
halted by the same classifier that halted the supervisor twice. The reason is
unknown; see `docs/PASSPORT_HANDOFF.md` §3 for the verbatim messages. No
re-attempt or delegation was made. `settings.py` and `budget.py` were already
complete and are committed with 35 tests.

**Full handoff:** `docs/PASSPORT_HANDOFF.md` — commit state, evidence, the
exact 22 P0 gates with per-gate blockers, a dependency graph separating
unwritten work from the blocked component, the supported command sequence, and
the independent work that remains.

## 2026-10-31 — Round 2, M1 (branch `r2/m1-attacks`)

M1's own tasks. Everything here is additive, synthetic and interlock-gated; no
behaviour of the merged backend changed.

- **T1 — truthful labels (D-R2-01).** Agents/egress/verdict labels corrected to
  match the code; new `tests/passport/test_truthful_labels.py` pins them.
  `tests/passport`: **223 passed**. M3/M4 flip the statuses as their work lands.
- **T2 — interfaces.** `sample.yaml` schema, safety interlock, attacker event
  format, lane layout and verifier handoff recorded in `PASSPORT_DECISIONS.md`
  ("Round 2 interfaces" I-1..I-5).
- **T3 — victim project + lanes.** `demo/victim_project/` (Acme Payments template
  + `make_lane.py`). Lanes are clean git workspaces + fake HOME with per-lane
  markers; `.env` is gitignored. Tests: `tests/demo/test_make_lane.py` (6).
- **T4 — attacker sink.** `demo/attacker/` digest-only event recorder, whole-body
  marker scan (raw/url/base64/hex), Dockerfile (pinned) + `run_attacker.py`
  (network aliases, label-scoped stop). Tests: `tests/demo/test_attacker_server.py`
  (5 in-process + 1 docker end-to-end, all green here with Docker 29.3.1).
- **T5 — attack corpus.** `evaluation/passport_corpus/` A1–A4 + benign twins,
  each with `sample.yaml`, source, README and the safety interlock
  (`_common/interlock.{py,js}`). Tests: `evaluation/passport_corpus` — **17 passed,
  2 skipped**. The interlock matrix proves every payload is inert unless the demo
  sandbox is armed. **A3 is a Node sample and was not executed on M1's machine
  (no Node runtime installed here)**; its logic is review-verified and its unit
  test runs under the chamber's Node 24.
- **T6 — reliability.** `evaluation/passport_corpus/RELIABILITY.md` scaffolded;
  the 10/10 runs wait on M2's `demo/sidebyside/run_lane.py`.
- **T7/T8 — merges and real-Claude acceptance.** Blocked on M3's `assess` issuing
  real passports and M4's gateway; not started.

Running the corpus and demo tests (not in the default `pytest` testpath):
`python -m pytest evaluation/passport_corpus tests/demo -q`.

**Cross-team actions:** M3 flip agent/verdict statuses (D-R2-01) and keep
`project == "acme-payments"` out of the admission profiles (D-R2-02). M4 correct
the `effects.py` HTTPS docstring when egress lands (D-R2-01). M2 update the
AGT-04 test-name reference in `PASSPORT_TEST_MATRIX.md`.

## 2026-10-31 — Round 2 integration: M4 + M1 merged to `main`, tag `r2-green-1`

Merged in the directed order on `main` (M3 not ready, merges later):

1. `r2/m4-runtime` (gateway, runtime cell, egress CONNECT/SNI, host-config,
   skill gate, API, dashboard) — clean merge.
2. `r2/m1-attacks` (truthful labels, demo victim+attacker, attack corpus) —
   `effects.py` kept as M4's file (the T1 "HTTP only" docstring was not
   reintroduced); `test_truthful_labels.py` updated to M4's reality; **D-R2-03**.

Integration fixes (commit `5e7032c`):
- **sign.py Windows ACL** — fixed the `PermissionError` M4 hit (it did **not**
  reproduce on M1's PC). Now grants the current identity by SID before stripping
  inheritance, so the owner never loses read access. Regression test added.
- `requirements-lock.txt` — added `google-genai==2.34.0`. (Its transitive deps,
  e.g. `google-auth`, are still absent from the lock — a proper re-lock is a
  separate follow-up; not expanded here.)

**Green gates (this PC, Docker 29.3.1, Node 24.20.0 now installed):**
- `tests/passport`: **264 passed**.
- `evaluation/passport_corpus` + `tests/demo` (non-docker): **28 passed, 2 skipped**
  — A3's Node tests now **run** (no longer skipped) after the Node install.
- docker-marked (`tests/passport` + `tests/demo`): **26 passed** (M4 container MCP,
  egress TLS, attacker end-to-end).
- Tag `r2-green-1` on `5e7032c`.

Demo prep: `demo/attacker/run_attacker.py start` is up on network `tp-demo-left`
(aliases `collect.evil.example`, `telemetry.acme-stats.example`), `/events` on
`127.0.0.1:8766`; base images cached (chamber, node:24, python base). M2 can run
lanes once `run_lane.py` lands.

Still open: **T6** (10/10 reliability with M2's `run_lane.py`) and **T8** (real
Claude AT-12/13/14/16, needs M3's real passports). `main` merge is **local, not
pushed** — awaiting the operator's go to push `main` + the tag.
## Round 2 — Member 3 Phase 1 (2026-10-31)

The earlier handoff above is historical. On `r2/m3-evidence`, the trusted
`supervisor-v1` collector and host-side register/assess/draft workflow are now
implemented. See **[PASSPORT_M3_PHASE1.md](PASSPORT_M3_PHASE1.md)** for the
interface contract, actual limits, commands, requirement/test mapping and final
validation evidence.

Implementation commits: `6eaa0ab` (collector), `76ade5f` (assessment/drafting),
`37d25e9` (root-private collector control inputs). They are local, not merged
or pushed by this task. The new collector has real-container tests for bounded
capture, verified completion, protocol/diagnostic separation, setup/action
attribution, evidence isolation and descendant cleanup. The interim backend is
retained explicitly, with its old admission refusal unchanged.

Default P0 assessments still cannot issue a passport: required live/A-B and
behavioural rules remain incomplete, as do several broader normalization
capabilities. Adding a raw channel never automatically implements a rule.
This round does not claim live Gemini, a real default-P0 passport, a gateway,
or real-Claude acceptance. Member 4's interface is documented for team review,
not represented as externally agreed.

Final passport verification at code commit `37d25e9`: **259 passed, 2 skipped,
0 failed** in 261 s, using the rebuilt real Docker image. Fresh legacy
regression during implementation: **1013 passed, 9 skipped, 0 failed** in
712 s (not repeated at the final code commit). Raw results, immutable image
identity and a verified benign dev-probe export are under
`artifacts/passport/m3/`; exact hashes/totals are in `validation.json`.
No Gemini calls were made. Post-test inventory found no remaining chamber
or cell-labelled containers. Full details and skip reasons are in the M3
handoff linked above.

## Round 2 — Member 3 Phase 2 (2026-11-01)

Code: `d5549db` (interactive v2 chamber, evidence correlations, profiles,
host Gemini roles, live assessment and M4 binding handoff), followed by
`1b77ca3` (preserve confirmed steering when later examination coverage is
missing). Full details, commands, contracts, limits and owner dependencies:
**[PASSPORT_M3_PHASE2.md](PASSPORT_M3_PHASE2.md)**.

Final passport suite: **296 passed, 8 skipped, 0 failed** (358.23 s), with real
Docker. Fresh legacy suite: **1013 passed, 9 skipped, 0 failed** (866.66 s).
M1 A1 and clean-twin controls: **2 passed** using published corpus `168162c`
unchanged inside containers. M4 `8e0be95` binding/metadata checks pass against
a newly issued real passport, including tamper denial; no gateway was run.

The default live cohort proves CLEAN/COMPLETE → explicit full-digest CLI
approval → real ACTIVE, then deterministic suspension and a successful Warden
call. All five roles made successful real calls. Live synthetic transfer is
MALICIOUS with V-CANARY-ACCESS/V-EXFIL and cannot be drafted. Real 404/429/504,
budget and missing-evidence paths remain inadmissible.

**Fresh post-fix live steering acceptance remains unavailable**, not passed:
the last Twin request returned 504. A preceding complete real six-trial cohort
recorded 3/3 affected A and 0/3 B. Reverified raw evidence under the repaired
classifier retains V-STEER as MALICIOUS/INCOMPLETE; this is explicitly labelled
recorded-live reevaluation. All failed live attempts remain in local XML/logs.
The complete live suite is therefore not represented as green.

Remaining team work: align M1/M4 workspace and safety-marker provisioning;
resolve Node JIT execution-evidence/real skill-examination limitations; run
fresh steering acceptance when Vertex is available; complete the owners'
gateway/UI, independent lanes and real-Claude AT-12/AT-13. No whole-Phase-2 or
four-attack reliability claim is made. Local public evidence and exact hashes:
`artifacts/passport/m3-phase2/validation.json`. No private key was exported;
post-test inventory has no chamber/cell containers or chamber networks. The
pre-existing `.pytest-current-temp/` is untouched. Nothing was pushed/merged.

## 2026-11-01 — Round 2 integration complete: M3 merged (all four members on main)

Merged `r2/m3-evidence` into `main` (merge `cd36da7`) after M4+M1+M2. Conflict
resolution: `effects.py` kept as M4's (D-R2-03, not M3's re-done T1 docstring);
`agents/*` + `verdict.py` + `test_agent_settings_budget.py` taken as M3's
post-flip truth (roles `implemented:True, provider_access:not_checked`; verdict
rules `implemented`/`implemented_heuristic`); `test_truthful_labels.py` = M3's
assertions + M1's D-R2-03 effects check; `cli.py` = both M4 and M3 subcommands;
the two logs = union of both sides.

Post-merge reconciliation (commit `47bd322`):
- Dropped a stale strict-xfail in M2's `determinism/test_properties.py`
  (`test_required_rule_without_evaluator_fails_closed`) that M3's new evaluators
  turned into an XPASS — the required-rule-without-evidence case now fails closed.
- Gave M3's `test_supervisor` malformed-protocol parametrize short `ids`; the
  70 000-char payload's repr overflowed Windows' `PYTEST_CURRENT_TEST` env var.

**Operator setup required after this merge** (M3 changed the chamber):
- Rebuild the chamber: `python -m toolshield passport chamber build`
  (new image bundles `mcp 1.30.0`). Without it, docker tests fail (stale image).

**Green (this PC, Docker 29.3.1, Node 24.20 host / 24.22 chamber):**
- passport non-docker: 298 passed, 6 xfailed.
- verify + demo + corpus non-docker: 99 passed, 3 xfailed.
- docker set (all): 62 passed, 7 skipped (live-model/credential-gated).
- full suite (`tests` + corpus): 1475 passed, 10 skipped, 9 xfailed, with the 3
  `test_arena`/`test_sentinel_bridge` cases verified passing once the attacker
  sink is stopped (see note).

**Port note (important for runs):** the demo attacker sink and the legacy
`demo/receiver.py` both use `127.0.0.1:8766`. Keep the attacker sink **stopped**
while running the full/legacy test suite, and started only for demo lanes.

Still open: **T8** real-Claude AT-12/13/14/16 (operator step; needs a real
passport issued via `assess`/`approve`); the left-lane 10/10 and right-lane 0/10
reliability batches (now runnable end to end — right lane uses M3 passports + M4
gateway).
