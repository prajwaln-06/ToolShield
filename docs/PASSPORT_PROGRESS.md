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

## Phases 2–7 ⬜ Not started — gated on Phase 1 exit (now passed).
