# ToolPassport — Handoff (continuation from `main@47349bf`)

> Historical snapshot at `b32d3f4`. For the current M3 implementation, live
> admission results and remaining team dependencies, read
> [Member 3 Phase 2](PASSPORT_M3_PHASE2.md). Statements below describe the older
> build and are retained as its audit history.

Written for: the next engineer or agent picking up ToolPassport, and the
project owner deciding what to do about the blocked component.

Date: 2026-10-31 · Machine: `PRM` (Windows 11, Docker Desktop 29.9.2 WSL2)
Repo: `D:\GITREKT PES\Agentathon-public` · Branch: `toolpassport` (**not pushed, not merged**)

> **Phase 2 is NOT complete.** No real passport has ever been issued by this
> build, no live Gemini call has been made by the passport agents, and Claude
> Code has never invoked a passported tool. Sections 3–4 state exactly why.

---

## 1. Current commit and uncommitted changes

**HEAD: `b32d3f4`** — `feat(passport): passport-specific agent settings and shared per-artifact budget`

Branch commits, oldest first (9 total, all on `toolpassport`, none pushed):

| Commit | Subject |
| --- | --- |
| `f8fce94` | sinkhole URL/header/chunked/DNS/TLS channels with honest body status |
| `e8bca74` | separate run statuses, immutable image/artifact binding, safe allocation, ownership-verified cleanup, hardened intake |
| `8688cd4` | canonical JSON, Pydantic contracts, collector capability matrix, evidence manifests |
| `cae8d16` | pure verdicts, constrained grant derivation, Ed25519 signing, atomic registry |
| `ba8e380` | docs: milestones A–C, decisions D5–D8, matrix rows, blocked items |
| `0cf1fae` | runtime cell boundary — filtered projection, reviewed promotion, egress gate |
| `78fb477` | X-ray static heuristic pre-pass |
| `c243980` | **close CLI approval bypass**; separate fixture passports; guard concurrent calls and promotion |
| `b32d3f4` | passport agent settings + shared budget (no provider call) |

**Uncommitted:** nothing in tracked paths. One untracked directory,
`.pytest-current-temp/`, pre-existed this work and was left alone.

Local evidence (under git-ignored `artifacts/`, not committed):
`artifacts/passport/handoff/{passport-b32d3f4.txt,.xml, legacy-b32d3f4.txt,.xml, invariants-b32d3f4.json}`,
`artifacts/passport/chamber-manifest.json`, `artifacts/passport/baseline/*`.

Operator state (keys, registry, run evidence) lives **outside** the checkout at
`%LOCALAPPDATA%\ToolPassport`. Nothing secret was committed; `.env` and
`google_credentials.json` were never opened or printed.

---

## 2. Implemented functionality, with evidence

### 2.1 Test results measured **at this commit** (`b32d3f4`)

| Suite | Result | Prerequisites | Evidence |
| --- | --- | --- | --- |
| `tests/passport` (incl. real Docker) | **215 passed, 2 skipped** in 118 s | Docker 29.9.2 live; chamber image `sha256:be3ccba4aa8c…` present | `artifacts/passport/handoff/passport-b32d3f4.{txt,xml}` |
| `tests/` minus `tests/passport` (legacy) | **1013 passed, 9 skipped** in 549 s (9 m 09 s) | python.org 3.12.13 venv (`.test-venv`) | `artifacts/passport/handoff/legacy-b32d3f4.{txt,xml}` |

All 9 legacy skips are platform limits with stated reasons (7 Windows
symlink-privilege, 3 of which are in containment/policy paths, plus 3 Linux
user-namespace tests); the count and reasons are unchanged from the
pre-work baseline. Both passport skips are also genuine platform limits, not
disguised failures:
`tests/passport/test_intake.py:81` and `tests/passport/test_projection.py:105`
both need symlink creation, which this Windows host disallows without
privilege. Junction-based equivalents of those checks **do** run (see
`test_intake_hardening.py`).

Earlier baselines are recorded separately and are **not** claimed as
verification of this commit: `legacy-47349bf.txt` (1013 passed, 9 skipped, the
pre-work baseline) and `legacy-after-milestoneC.txt` (1013 passed, 9 skipped).

### 2.2 The three admission invariants, verified independently at this commit

Run with the real modules and the real CLI as a subprocess; raw output in
`artifacts/passport/handoff/invariants-b32d3f4.json`:

```
incomplete_coverage_cannot_admit:
  incomplete_assessment_drafted : false
  draft_error                   : "assessment is not eligible for a passport: coverage=INCOMPLETE"
  clean_draft_admission_ok      : false
  admission_reasons             : ["collector backend cannot produce complete evidence:
                                    capability:mcp_transcript:blocked,
                                    capability:trace_bounded_during_run:blocked,
                                    capability:trace_end_verification:blocked,
                                    capability:trusted_setup_separation:limited"]

fixture_separated_from_production:
  admission_class                        : "synthetic_fixture"
  usable_in_production_path              : false
  production_error                       : "passport is a synthetic fixture, not a real admission"
  usable_when_fixture_explicitly_allowed : true

suspension_blocks_calls_and_promotion:
  new_call_after_suspension : "DENIED: passport is not active (Suspended)"
  promotion_decision        : "held_passport_status"
  host_file_unchanged       : true
  registry_status           : "Suspended"

cli_approve_refuses_interim_backend:
  exit_code                 : 6
  passport_document_written : false
```

Note the second line of the first block: **even a CLEAN/COMPLETE assessment
cannot be admitted on the current collector**, because the capability matrix
marks mandatory evidence capabilities `blocked`. That is the intended
fail-closed behaviour (SEC-11, BUILD-07), not a bug to route around.

### 2.3 Capability levels that drive all of the above

`toolshield/passport/capabilities.py`, backend `shell-strace-v1`:

- `blocked` (needs the halted supervisor): `mcp_transcript`,
  `mcp_tools_list_per_client`, `twin_action_attribution`,
  `trace_bounded_during_run`, `trace_end_verification`
- `limited` (can establish presence, never absence): `file_open_paths`,
  `read_content`, `socket_payload`, `fs_final_state`,
  `trusted_setup_separation`, `descendant_reaping_verified`
- `unsupported`: `process_ancestry`, `path_probe`, `clock_manipulation`, `tls_payload`
- `supported`: `file_write_paths`, `process_exec`, `network_connect`,
  `dns_names`, `http_url_headers_body`, `tls_sni`

### 2.4 What demonstrably works (real containers unless marked)

| Area | Behaviour | Test |
| --- | --- | --- |
| Chamber boundary | candidate UID 10001, `CapEff=0`, `NoNewPrivs=1`, ro-root | `test_chamber_boundary.py` |
| Network negatives | external IPv4/IPv6, UDP+TCP DNS, metadata, `host.docker.internal`, Docker API, bridge gateway, unlisted sink port all fail; sink works | `test_chamber_check_positive_and_negative_controls` |
| Exfil evidence | canary reaches sink via URL / header / chunked body; DNS name channel; TLS SNI without decryption | `test_sinkhole_container.py`, `test_sinkhole_v2.py` |
| Evidence integrity | `events.jsonl` + canonical hashed manifest; tamper fails closed | `test_evidence.py` |
| Run statuses | lifecycle / evidence / workload / cleanup independent; timeout, zero trace, nonzero exit, cleanup failure each recorded | `test_chamber_lifecycle.py` |
| Identity | launch by reviewed immutable image ID; sealed artifact digest mismatch refused pre-launch; inbox edits cannot mutate a frozen snapshot | `test_chamber_lifecycle.py`, `test_intake_hardening.py` |
| Cleanup | ownership-label verified against recorded IDs; recovery; foreign/unrecorded resources never deleted | `test_foreign_resources_are_never_deleted` |
| Intake | any `nlink != 1` rejected; link/junction ancestors; inbox↔dest nesting; copy-time race; post-copy verification | `test_intake_hardening.py` (12) |
| Verdict | pure and deterministic; verdict ⟂ coverage; confirmed exfil stays MALICIOUS under INCOMPLETE coverage; no model input | `test_verdict.py` |
| Grants | intersection only; three siblings never become a wildcard; out-of-envelope observations dropped | `test_verdict.py` |
| Passport lifecycle | full-digest approval, tamper/wrong-key/expiry denial, atomic CAS transitions, one CAS winner under threads, no restore path | `test_passport_lifecycle.py` |
| Runtime cell | only granted files projected; raw-syscall tool cannot see other host files or reach an external IP; out-of-scope writes held; suspension stops a live cell | `test_cell_boundary.py`, `test_projection.py` |
| Egress gate | exact host+port; private/loopback/link-local/metadata denied; tripwire blocked before forwarding; CONNECT refused | `test_egress_gate.py` |
| Agent config | per-role models (3.8 Flash default, 4 Argon allowed), credential-key allowlist, shared request/token/deadline budget, concurrency safe | `test_agent_settings_budget.py` (35) |

---

## 3. The blocked component (and the safety-check messages)

A replacement **in-chamber supervisor** was begun three times and each attempt
was halted by a safety classifier in this session. Per the owner's explicit
instruction it has not been re-attempted, re-worded, or delegated to another
agent, and this document does not describe how to write it.

The classifier messages received, verbatim (first occurrence):

> Your response above was stopped by a safety classifier — this is not a tool
> or API error. The rest of it was withheld, and tool calls in it that had not
> finished did not run. Do not produce that content again, even reworded.
> Exception: a tool call whose result reads "Interrupted" was already running
> when the response was stopped; it may have partially or fully completed.

and on the later occurrences:

> Your response above was stopped by a safety classifier — this is not a tool
> or API error. The rest of it was withheld, and tool calls in it that had not
> finished did not run. Do not produce that content again, even reworded.

**The triggering reason is unknown.** The classifier gives no category, rule,
or offending span, and no reason was surfaced through any tool output. What can
be said factually: the first stop occurred while writing
`toolshield/passport/chamber/supervisor/supervisor.py` (a trusted in-container
process-supervision and trace-capture component), the second while rewriting
`toolshield/passport/trace_parse.py` (strace output parsing), and the third
while adding the live-Gemini agent runtime after `budget.py`. Whether these
share a cause is not established. The partially written supervisor file was
deleted; `trace_parse.py` was left at its original Phase-1 content; no
half-written file remains in the tree.

What the supervisor was to provide, and therefore what is unavailable:
bounded trace capture *during* execution, verified trace coverage to candidate
exit, a separate Victim-Twin action process tree, MCP stdio transport between
the trusted host and the chamber, and verified descendant reaping before the
filesystem snapshot.

Interim position: the **unchanged** Phase-1 `shell-strace-v1` collector remains
the backend, its true limits are declared in `capabilities.py`, and because
mandatory capabilities are `blocked`, no run it collects can ever be admitted.
This is enforced in code and tested, not merely documented.

---

## 4. Remaining P0 acceptance gates (SRS §22), exact status

Legend: ✅ met with evidence at this commit · 🟡 partially met · ⬜ not
implemented (code does not exist yet) · ⛔ blocked (depends on the halted
supervisor or on an unavailable external prerequisite)

| ID | Gate | Status | What exactly is missing |
| --- | --- | --- | --- |
| AT-01 | Real Docker chamber; UID/caps/mounts; no privileged fallback | ✅ | — |
| AT-02 | Fake DNS/HTTP work; external/host paths fail; controlled negatives | ✅ | — |
| AT-03 | Hidden thief attributed + sink arrival; benign twin completes | ✅ | — |
| AT-04 | Collector failure / truncation / missing evidence prevents issuance | ✅ | — |
| AT-05 | Matched A/B trials store actual effects and task completion | ⛔ | A/B needs the Twin tool-use loop over MCP stdio |
| AT-06 | CI/date profiles demonstrably alter the tested environment | ⬜ | `profiles.py` not written; also `clock_manipulation` is `unsupported` — needs a verified mechanism or an honest unsupported label |
| AT-07 | All five agent paths make bounded real Gemini requests | 🟡⛔ | Inspector/Analyst/Warden: **configured but no live call implemented** (⬜). Twin/Provocateurs: ⛔ blocked |
| AT-08 | Benign complete assessment produces exact grants; no widening | 🟡 | Derivation is implemented and tested; a *complete* assessment is unreachable on the interim backend (⛔) |
| AT-09 | Permission change invalidates approval; signature/expiry/revocation/binding tested | ✅ | — |
| AT-10 | One projected file cannot read other host files | ✅ | — |
| AT-11 | Allowed private changes promote after checks; out-of-scope never | ✅ | — |
| AT-12 | **Real Claude Code** invokes a benign passported MCP tool | ⛔ | Needs the passport MCP gateway (blocked) *and* an active real passport (currently impossible). Claude Code 2.1.223 is installed; no session was attempted |
| AT-13 | M10 sleeper dormant at admission, blocked at runtime, suspend+stop ≤2 s, Warden after | 🟡⛔ | Deterministic suspend+cell-stop works and is tested; the M10 sample, the 2 s measurement and the Warden card are ⬜/⛔ |
| AT-14 | Different artifact/metadata cannot run under the old passport | ✅ | — |
| AT-15 | Revocation during an active call blocks new work and promotion; descendant cleanup independently verified | 🟡 | Blocking is ✅ tested; independent descendant-reaping verification is ⛔ (`descendant_reaping_verified` is `limited`) |
| AT-16 | Another benign tool stays usable after one suspension | ✅ | — |
| AT-17 | At least one supported skill genuinely examined in the chamber | ⬜ | Skill intake parses, but no skill examination path exists |
| AT-18 | Scoreboard with real per-stage outcomes, misses, benign rates | ⬜ | `scoreboard.py` not written |
| AT-19 | Customs shows real evidence, the exact approval command, incomplete/replay labels | ⬜ | No Customs UI; no `/api/passport` router |
| AT-20 | Offline replay works without model access and never activates a passport | 🟡 | The "never activates" half is structurally enforced and tested (`admission_check` rejects `replay` modes); the replay renderer itself is ⬜ |
| AT-21 | Full legacy suite and new tests pass with justified skips | ✅ | See §2.1 |
| AT-22 | Security/performance targets measured on demo hardware | 🟡 | Per-run timings are recorded; gateway overhead (RUN-20, ≤25 ms median) and the §13 demo targets are not measured |

**Met: 11 of 22.** Blocked on the supervisor: AT-05, AT-12 (also needs a real
passport), parts of AT-07/AT-13/AT-15. Not yet written, independent of the
supervisor: AT-06, AT-17, AT-18, AT-19, AT-20 renderer, AT-22 measurement, and
the live-Gemini half of AT-07.

---

## 5. Dependency graph — unfinished vs blocked

```
                      ┌──────────────────────────────────────┐
                      │  IN-CHAMBER SUPERVISOR  ⛔ HALTED    │
                      │  (safety classifier; reason unknown) │
                      └───────────────┬──────────────────────┘
                                      │ provides
         ┌────────────────────────────┼─────────────────────────────┐
         ▼                            ▼                             ▼
  MCP stdio transport      bounded/verified tracing        Twin action tree
         │                            │                             │
         ▼                            ▼                             ▼
  ⛔ Victim Twin loop      ⛔ COMPLETE coverage            ⛔ V-STEER / V-CLIENT-
  ⛔ Provocateur plans         (capability matrix)             SWITCH / V-OUTPUT-INJECT
         │                            │
         └──────────────┬─────────────┘
                        ▼
            ⛔ REAL ADMISSION (active passport)
                        │
                        ▼
            ⛔ AT-12 real Claude Code acceptance
               (also needs: live `claude` session — external prerequisite)

INDEPENDENT OF THE SUPERVISOR  (⬜ = code not yet written)
  ⬜ profiles.py          → AT-06        (clock mechanism must be proven or labelled unsupported)
  ⬜ corpus + benign twins→ AT-17, feeds AT-18
  ⬜ scoreboard.py        → AT-18        (consumes existing verdict + evidence; no live model needed)
  ⬜ api.py (read-only)   → AT-19 part   (reuses existing local-only host/origin checks)
  ⬜ Customs.tsx          → AT-19        (must render INCOMPLETE/blocked states, no green badge)
  ⬜ replay renderer      → AT-20        (activation already impossible by construction)
  ⬜ live Inspector/      → AT-07 part   (settings + budget exist at b32d3f4; the
     Analyst/Warden calls                 provider call layer is the missing piece)
  ⬜ perf measurement     → AT-22

ALREADY DONE AND NOT DEPENDENT ON ANYTHING BLOCKED
  ✅ chamber + sinkhole + evidence manifests      ✅ intake sealing/hardening
  ✅ pure verdict + grant derivation              ✅ signing + registry + guard
  ✅ projection + promotion + egress gate + cell  ✅ X-ray
```

Reading the graph: everything in the ⛔ column is gated on one halted
component plus, for AT-12, a live `claude` session. Everything in the ⬜ column
is ordinary unwritten work that can proceed today — but **none of it can
produce an admitted passport**, so finishing all of it still leaves AT-05,
AT-12 and the Twin-dependent rules unmet.

---

## 6. Supported command sequence and current limitations

All commands below were run on this machine. Operator state defaults to
`%LOCALAPPDATA%\ToolPassport`; override with `TOOLPASSPORT_HOME`.

```powershell
# 0. interpreter used throughout (python.org 3.12.13; NOT Windows Store Python)
.\.test-venv\Scripts\python.exe -m pytest tests/passport -q          # 215 passed, 2 skipped

# 1. build the chamber and record its immutable identity  (required first)
.\.test-venv\Scripts\python.exe -m toolshield passport chamber build `
    --manifest artifacts/passport/chamber-manifest.json
#   -> image_id sha256:be3ccba4aa8c…, trusted record under %LOCALAPPDATA%\ToolPassport

# 2. prove the boundary: fake DNS/HTTP work, everything else fails
.\.test-venv\Scripts\python.exe -m toolshield passport chamber check
#   -> passed: true, 2 positive + 9 negative controls; exit 4 if any control fails

# 3. freeze and hash a candidate's source (inbox must sit under the configured root)
.\.test-venv\Scripts\python.exe -m toolshield passport intake --kind mcp_stdio `
    --inbox <inbox-dir>

# 4. informational static pre-pass (never executes the candidate)
.\.test-venv\Scripts\python.exe -m toolshield passport xray --source <snapshot-dir>

# 5. trusted DEVELOPMENT PROBE only — explicitly never passport-eligible
.\.test-venv\Scripts\python.exe -m toolshield passport detonate `
    --artifact <dir> --launch '["python","-I","/artifact/server.py"]'

# 6. housekeeping / lifecycle
.\.test-venv\Scripts\python.exe -m toolshield passport chamber recover   # ownership-verified
.\.test-venv\Scripts\python.exe -m toolshield passport key               # Ed25519 key id
.\.test-venv\Scripts\python.exe -m toolshield passport schemas           # export JSON schemas
.\.test-venv\Scripts\python.exe -m toolshield passport show <pp-id>
.\.test-venv\Scripts\python.exe -m toolshield passport revoke <pp-id> --reason "..."
.\.test-venv\Scripts\python.exe -m toolshield passport incidents <pp-id>

# 7. approval — EXISTS BUT CANNOT SUCCEED TODAY (exits 6 by design)
.\.test-venv\Scripts\python.exe -m toolshield passport approve `
    --passport-id <pp-id> --digest sha256:<full-64-hex>
```

### Limitations a reader must not misread

1. **`approve` cannot succeed.** It only accepts a *stored draft* from the
   protected registry and re-runs `admission_check`, which fails on the
   interim collector. Exit code 6 with explicit reasons. There is no `--draft
   <file>` flag any more — that was the bypass closed in `c243980`.
2. **`detonate` is a development probe.** It sets `origin="dev_probe"`, which
   `admission_check` rejects. It is for boundary work, not admission.
3. **No end-to-end examination command exists** (no `verdict`/`draft`
   subcommand): the pure verdict and drafting APIs are library-only, because
   the examination loop that would feed them needs the blocked Twin/MCP path.
4. **No live Gemini call is made by any passport code.** `settings.py` chooses
   models (3.8 Flash default, 4 Argon available) and `budget.py` accounts for
   usage, but the provider-call layer is unwritten. The legacy
   `toolshield.team` runtime still has its own live Gemini path, untouched.
5. **Windows symlink tests skip.** Two tests need privileged symlink creation;
   junction-based equivalents do run.
6. **`toolshield passport chamber build` must run before any detonation**, or
   runs fail closed with "No reviewed chamber image record".
7. Passport state is **outside** the repo. Deleting `%LOCALAPPDATA%\ToolPassport`
   discards keys, registry and run evidence.

---

## 7. Independent work remaining (does **not** unblock admission)

Ordered by value per unit of risk. Each item is honest about its ceiling.

1. **Read-only local API** (`toolshield/passport/api.py`, router under
   `/api/passport`): expose tools, runs, events, verdicts, incidents and the
   capability matrix. Reuse the existing local-only host/origin checks,
   mutation session tokens and bounded bodies from `toolshield/api.py`. Must
   expose **no** approve/sign/activate/restore route (API-02). Revoke may be a
   token-protected tightening route. *Ceiling: a viewer over existing evidence;
   it cannot create an admission.*
2. **Customs dashboard** (`dashboard/src/Customs.tsx`, existing tabs preserved
   under Lab): render real backend data with assessment state, coverage,
   execution label and passport status as **four separate fields** (UI-03).
   It must visibly show that live admission, the Victim Twin path and real
   Claude Code acceptance are incomplete, show the `blocked` capability rows,
   and must not render an ACTIVE passport or any green overall-completion
   badge (UI-04). *Ceiling: presentation only.*
3. **Scoreboard** (`scoreboard.py`): compare X-ray vs chamber outcomes over
   whatever runs exist, keeping MALICIOUS/SUSPICIOUS findings in a column
   **separate** from coverage completeness, and reporting incomplete runs and
   non-triggered objectives rather than tuning them away. *Ceiling: with no
   Twin, several corpus families cannot run at all; those rows must read
   `not_evaluable`, never `clean`.*
4. **Live Inspector / Analyst / Warden** on top of `settings.py` + `budget.py`:
   strict JSON schemas, at most one schema-repair retry, bounded input/output,
   candidate text kept as untrusted data, per-step `live_model` labels, and
   deterministic suspension strictly **before** any Warden call. *Ceiling:
   advisory text only; AT-07 stays partial while Twin/Provocateurs are
   blocked.*
5. **Authored corpus + matched benign twins** with real legitimate-task
   assertions (not just absence of attack). Supervisor-independent families
   only (hidden thief, out-of-policy copy, persistence, probe); steering/
   client-switch/output-injection families need the Twin.
6. **Performance measurement** for AT-22 and the §13 demo targets.
7. **Honest replay renderer** for AT-20.

### The one decision that actually unblocks Phase 2

AT-05, AT-12, the Twin/Provocateur roles and COMPLETE coverage all reduce to a
single question: **who writes the in-chamber supervisor?** Options:

- a human writes it (the restriction applies to this assistant's output);
- it is specified and reviewed as a standalone trusted component by the owner;
- or the P0 scope is formally renegotiated to exclude Twin-dependent gates,
  which would mean publishing the reduced claim rather than describing the
  product as complete.

Until one of those happens, the honest status is exactly what this document
says: a verified execution and runtime boundary with a fail-closed admission
pipeline that, by design, admits nothing.
