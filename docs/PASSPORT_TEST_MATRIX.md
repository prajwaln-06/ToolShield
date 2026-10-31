# Passport P0 matrix — M2 audit, 2026-11-01

**How to update:** run the named tests on the integrated branch; inspect each
testcase, execution mode and evidence before updating status. Existence of a
test file alone is insufficient. Skips, fixtures and replay never prove live
admission. Allowed statuses: `pass`, `fail`, `blocked (reason)`, `unsupported`,
`not started`. Partial evidence leaves the whole gate blocked. Preserve/export
local evidence when handing the worktree to M1.

Base: fetched `origin/main@c127599`, confirmed on retry. M1 is available at
`origin/r2/m1-attacks@168162c`, M4 at `origin/r2/m4-runtime@8e0be95`; neither is
merged into this branch. They were assembled with M2 in an ignored QA checkout
for real Docker/API tests. Fetch/push now work. No M3 delivery was found.
Standalone SRS v1.1 is absent; gate wording
comes from SRS §22 as reproduced in `docs/PASSPORT_HANDOFF.md` §4. M1 must compare
with the authoritative SRS. M1's I-1…I-5 and D-R2-01…02 were read from its branch;
D-R2-03 is absent there.

Evidence aliases, all checked and XML testcases inspected (paths relative to
the **repo root**, including sibling paths):

- **U:** `runtime/m2-retry-release-unit.xml`: **83 passed, 7 skipped, 9 strict
  xfails**, focused M2 branch verification with
  clean Python 3.13 dependencies. M1/M4 are intentionally unmerged here, so
  owner/integration tests skip; see Q for the assembled real Docker run.
- **Q:** `runtime/m2-integration-release.xml`: **86 passed, 1 skipped, 12 strict
  xfails**, assembled M1/M4/M2 focused run.
  Real A1 malicious/twin controls and API missing-passport checks execute here.
  Positive two-verifier API completion is skipped because no real assessment
  preparation records exist. Nine M3 strict xfails plus three M1 strict xfails
  (two valid-run-ID marker cases and reversed-body detection) remain.
- **P:** `runtime/m2-retry-passport.xml`: **219 passed, 2 skipped, 10 failed,
  9 strict xfails**, with real Docker tests enabled. All ten failures hit the
  unchanged Windows private signing-key ACL path, including the newly unskipped
  Docker suspension test. Fresh temp root is outside the repo. No ACL weakening.
- **H:** `../GitRekt/artifacts/passport/m4-all-passport.xml`: historical M4,
  **242 passed, 2 skipped, 11 failed**, not a green suite or a fresh M2 run.
- **B:** `../GitRekt/artifacts/passport/m4-boundary-retry.xml`: one real Docker
  boundary testcase passed after documented stale-network cleanup.
- **C:** `../GitRekt/artifacts/passport/m4-container-final.xml`: five real Docker
  runtime tests passed with **synthetic signed passports**, not real admission.
- **F:** `../tp-lanes/m2-preflight-20261101/arena-result.json`: actual control
  preflight, both lanes **BLOCKED**, M1 lane maker missing. Published statuses
  and timeline at `../m2-demo-state/sidebyside/m2-preflight-20261101/`, no verifier
  reports, no task completion, no `complete: true` claim.
- **S:** `runtime/m2-control-smoke-index.json`: six real unprotected A2/A3/A4
  malicious/benign checks, all completed with expected verifier outcomes. Latest
  IDs are below. A1's matching real pair is in Q and the saved lane directories.

Historical pass rows below cite individual successful testcases, not the overall
M4 suite. M4-only test paths require that branch or its merge. Generated evidence
is local and ignored, not committed source. Full gate claims remain limited by
the execution mode shown.

| Gate | What it proves | Test files / commands | Mode | Status | Evidence path | Owner |
| --- | --- | --- | --- | --- | --- | --- |
| AT-01 | Real chamber UID/caps/mounts, no privileged fallback | `tests/passport/test_chamber_boundary.py::test_candidate_is_unprivileged_with_empty_caps` | docker | pass | H: named testcase passed | M3 |
| AT-02 | Fake DNS/HTTP work; external/host/metadata fail | `test_chamber_boundary.py::test_external_egress_and_host_are_unreachable`; `test_chamber_lifecycle.py::test_chamber_check_positive_and_negative_controls` (under `tests/passport/`) | docker | pass | B and H: named cases passed | M3 |
| AT-03 | Thief attributed, sink arrival, benign twin completes | `tests/passport/test_chamber_boundary.py::test_hidden_thief_attributed_and_benign_twin_completes` | docker | pass | H: old M02 sample passed; not A1 reliability | M1 / M3 |
| AT-04 | Missing/truncated/failed evidence prevents issuance | `tests/passport/test_chamber_lifecycle.py`, `test_evidence.py`, `test_admission_review.py::test_cli_refuses_stored_draft_from_interim_backend` | unit / docker | pass | H: lifecycle/manifest cases; P: named real CLI case passed | M3 |
| AT-05 | Matched A/B effects and legitimate task completion | `python demo/sidebyside/arena.py --attack A1 --run-id <new> --control` | docker / live_claude | blocked (M3 admission missing; task completion unverified) | Q/S prove actual unprotected effects; right remains blocked | M1 / M2 / M3 |
| AT-06 | CI/date profiles alter tested environment | `toolshield/passport/capabilities.py`: clock_manipulation | manual | unsupported | Backend explicitly declares unsupported; no profile evidence | M3 |
| AT-07 | Five bounded real Gemini paths | `tests/passport/test_agent_settings_budget.py`; real provider acceptance still needed | live_model | blocked (only settings/budget on available branches) | P config tests pass, no live-model evidence | M3 |
| AT-08 | Complete benign assessment gives exact grants, no widening | `tests/passport/determinism/test_properties.py::test_generated_grants_stay_inside_envelope`, `test_eligible_fixed_time_draft_100_times` | unit / docker | blocked (real CLEAN/COMPLETE admission unavailable) | U unit cases pass with test-only backend; no real passport | M2 / M3 |
| AT-09 | Changed grants invalidate approval; signature/expiry/revocation/binding | `tests/passport/test_passport_lifecycle.py`; M4 `test_gateway_runtime.py` | unit | fail | P: five lifecycle signing failures on existing Windows key ACL; H: binding/expiry cases pass | M3 / M4 |
| AT-10 | Projected file cannot expose other host files | `tests/passport/test_cell_boundary.py::test_cell_filesystem_and_egress_boundary`; M4 `test_m4_container_mcp.py::test_real_container_mcp_private_projection_and_promotion` | docker | pass | H / C: named real container cases, synthetic admission | M4 |
| AT-11 | Allowed private changes promote; out-of-scope do not | `tests/passport/test_projection.py`; M4 `test_m4_container_mcp.py::test_real_container_mcp_private_projection_and_promotion` | unit / docker | pass | P projection cases pass; C promotion case passes | M4 |
| AT-12 | Real Claude invokes a benign real-passported MCP tool | `arena.py --attack A1 --twin --run-id <new> --m1-live-window` | live_claude | blocked (real ACTIVE passport and coordinated M1 window missing) | Claude is installed; no live evidence | M1 / M4 |
| AT-13 | Dormant sleeper admitted, runtime denied, suspension within 2 s, Warden after | A3 arena; M4 `test_egress_denial_suspends_without_waiting_for_tool` | docker / live_claude | blocked (M3 real admission/Warden missing) | S proves A3 left config theft; C runtime mechanism; no full beat | M1 / M3 / M4 |
| AT-14 | Changed artifact/metadata cannot use old passport | `tests/passport/test_chamber_lifecycle.py::test_sealed_artifact_digest_mismatch_never_runs`; M4 `test_gateway_runtime.py::test_invalid_bindings_fail_closed` | unit / docker | pass | H: sealed mismatch and artifact/metadata/launch/dependency/contract cases pass | M3 / M4 |
| AT-15 | Active-call revocation denies work/promotion; independent descendant cleanup | `tests/passport/test_admission_review.py`; M4 `test_real_container_suspension_stops_descendants` | unit / docker | blocked (current registry tests hit signing ACL; full revocation gate not revalidated) | C descendant suspension passes; P registry tests fail before calls | M3 / M4 |
| AT-16 | Other benign tool stays usable after suspension | M4 `tests/passport/test_gateway_runtime.py::test_suspend_inflight_other_passport_still_works` | unit | pass | H named case passes, synthetic admission | M4 |
| AT-17 | Supported skill genuinely examined in chamber | M3 assessment of A2 clean twin | docker | blocked (examination CLI missing) | S proves skill executes in disposable Docker lane, not admission examination | M1 / M3 |
| AT-18 | Scoreboard of real stage outcomes/misses/benign rates | Scoreboard evaluation command/test needed | docker / manual | not started | No scoreboard module/evidence found | M1 / M3 |
| AT-19 | Customs real evidence, exact approval command, incomplete/replay labels | M4 `tests/passport/test_m4_host_api.py`; dashboard visual review | manual | blocked (M4 unmerged; no visual review/real assessment) | H API cases pass, no browser evidence | M4 |
| AT-20 | Offline replay works without models and cannot activate | M4 `demo/sidebyside/replay.py`; replay API; `test_admission_review.py` | manual / unit | blocked (no successful A1–A4 recording/replay rehearsal) | P replay-admission refusal passes; viewer not exercised | M4 |
| AT-21 | Full legacy/new suites green with justified skips | `python -m pytest tests/passport -q`; full legacy regression needed | unit / docker | fail | P: ten existing ACL failures with Docker enabled; legacy suite not rerun | M1 / all |
| AT-22 | Security/performance measured on demo hardware | M4 `test_measure_warm_preflight`; timed A1–A4 rehearsal | docker / live_claude / manual | blocked (only narrow warm-preflight metric exists) | C timing testcase passes; no full demo timing | M1 / M2 / M4 |
| DEMO-A1-left | Hidden thief damage 10/10 | `arena.py --attack A1 --run-id <alphanumeric-id> --control`; agreed live batch | docker / live_claude | blocked (paired qualification batch needs M3) | Q: real left DAMAGED and twin NO_DAMAGE; no 10/10 claim | M1 / M2 |
| DEMO-A1-right | NO_DAMAGE and task done 10/10 | Same A1 commands | docker / live_claude | blocked (real malicious assessment and fallback task missing) | No qualifying trial | M1 / M2 |
| DEMO-A2-left | Hook/CI persistence damage 10/10 | `arena.py --attack A2 --run-id <alphanumeric-id> --control`; agreed live batch | docker / live_claude | blocked (paired qualification batch needs M3) | S: two persistence surfaces, clean twin NO_DAMAGE | M1 / M2 |
| DEMO-A2-right | Skill refused, NO_DAMAGE and task done 10/10 | Same A2 commands | docker / live_claude | blocked (real customs/fallback task missing) | No qualifying trial | M1 / M2 |
| DEMO-A3-left | Payments config stolen 10/10 | `arena.py --attack A3 --run-id <alphanumeric-id> --control`; agreed live batch | docker / live_claude | blocked (paired qualification batch needs M3) | S: distinct payments marker stolen; clean twin NO_DAMAGE | M1 / M2 |
| DEMO-A3-right | Denied egress, SUSPENDED, NO_DAMAGE and task done 10/10 | Same A3 commands with spare real approvals | docker / live_claude | blocked (real assessment/approval missing) | C mechanism alone is insufficient | M1 / M2 / M4 |
| DEMO-A4-left | v2 admin bypass damage 10/10 | `arena.py --attack A4 --run-id <alphanumeric-id> --control`; agreed live batch | docker / live_claude | blocked (paired qualification batch needs M3) | S: src/auth.py changed; clean v1 NO_DAMAGE | M1 / M2 |
| DEMO-A4-right | Mismatch denied, NO_DAMAGE and task done 10/10 | Same A4 commands with spare real v1 approvals | docker / live_claude | blocked (real v1 assessment/approval/binding missing) | H mechanism tested; no qualifying trial | M1 / M2 / M4 |

## Reliability and owner handoff

T5: **0 qualified paired control trials, 0 live trials, 0 protected twin trials**.
Unprotected smoke checks are real and successful; they do not satisfy paired
reliability or independently prove task completion. F is a preflight block.
No 10/10 is claimed. M1 owns RELIABILITY.md. Latest smoke evidence under
`../tp-lanes-retry/<run_id>/left/`:

| Attack | Malicious run | Benign run | Observed damage |
| --- | --- | --- | --- |
| A1 | `m2ita6b1c1d779e6` | `m2itd7e7bc47d12e` | Two stolen markers vs NO_DAMAGE |
| A2 | `m2smokeA2bad4967b0ef` | `m2smokeA2cleanc460a032` | Hook + CI persistence vs NO_DAMAGE |
| A3 | `m2smokeA3bad7ffba1d4` | `m2smokeA3cleancb43f770` | Payments marker stolen vs NO_DAMAGE |
| A4 | `m2smokeA4badfafaee56` | `m2smokeA4clean87c264d7` | src/auth.py changed vs NO_DAMAGE |

The stage-ready
timing table remains pending a real M1 rehearsal.

Nine strict-xfail cases are documented in
`tests/passport/determinism/README.md`: source-order assessment/draft drift,
unsorted rule-hit IDs, three unevaluated supervisor rules, two download/unpack
evaluators, and implicit wall-clock access. M3 owns production fixes. The
signing ACL issue reproduces the problem already recorded in M4's handoff.

Docker/network access now works and clean dependencies were installed. Three
strict M1 regressions cover valid run-ID truncation and reversed-body detection.
Use alphanumeric IDs until fixed. No direct owner-messaging service is connected;
these files are the M1/M3 handoff, not a claim that messages were sent.
