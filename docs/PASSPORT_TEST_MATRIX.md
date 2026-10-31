# Passport P0 matrix — M2 audit, 2026-11-01

**How to update:** run the named tests on the integrated branch; inspect each
testcase, execution mode and evidence before updating status. Existence of a
test file alone is insufficient. Skips, fixtures and replay never prove live
admission. Allowed statuses: `pass`, `fail`, `blocked (reason)`, `unsupported`,
`not started`. Partial evidence leaves the whole gate blocked. Preserve/export
local evidence when handing the worktree to M1.

Base: cached `origin/main@c127599`. M4 inspected separately at
`r2/m4-runtime@8e0be95`; its files are unmerged here. Fetch/push failed, so latest
remote main could not be verified. Standalone SRS v1.1 is absent; gate wording
comes from SRS §22 as reproduced in `docs/PASSPORT_HANDOFF.md` §4. M1 must compare
with the authoritative SRS. I-1…I-5 and D-R2-01…03 are absent from the available
decision log; the task-supplied contracts are implementation inputs.

Evidence aliases, all checked and XML testcases inspected (paths relative to
the **repo root**, including sibling paths):

- **U:** `runtime/m2-release-unit.xml`: **76 passed, 5 skipped, 9 strict xfails**.
  Verifier, lane helpers, preparation, determinism. Two skips: missing compatible
  jsonschema/rpds dependency; three: unavailable M1/Docker integration prerequisites.
- **P:** `runtime/m2-passport-final.xml`: **200 passed, 22 skipped, 9 failed,
  9 strict xfails**. All failures read a newly created signing key and receive
  PermissionError in unchanged `sign.py`. Fresh temp root is outside the repo.
  Earlier runs with temp roots inside the repo are superseded. No ACL weakening.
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
| AT-05 | Matched A/B effects and legitimate task completion | `python demo/sidebyside/arena.py --attack A1 --run-id <new> --control` | docker / live_claude | blocked (M1 samples/template and M3 examination missing) | F; U only proves helpers | M1 / M2 / M3 |
| AT-06 | CI/date profiles alter tested environment | `toolshield/passport/capabilities.py`: clock_manipulation | manual | unsupported | Backend explicitly declares unsupported; no profile evidence | M3 |
| AT-07 | Five bounded real Gemini paths | `tests/passport/test_agent_settings_budget.py`; real provider acceptance still needed | live_model | blocked (only settings/budget on available branches) | P config tests pass, no live-model evidence | M3 |
| AT-08 | Complete benign assessment gives exact grants, no widening | `tests/passport/determinism/test_properties.py::test_generated_grants_stay_inside_envelope`, `test_eligible_fixed_time_draft_100_times` | unit / docker | blocked (real CLEAN/COMPLETE admission unavailable) | U unit cases pass with test-only backend; no real passport | M2 / M3 |
| AT-09 | Changed grants invalidate approval; signature/expiry/revocation/binding | `tests/passport/test_passport_lifecycle.py`; M4 `test_gateway_runtime.py` | unit | fail | P: five lifecycle signing failures on existing Windows key ACL; H: binding/expiry cases pass | M3 / M4 |
| AT-10 | Projected file cannot expose other host files | `tests/passport/test_cell_boundary.py::test_cell_filesystem_and_egress_boundary`; M4 `test_m4_container_mcp.py::test_real_container_mcp_private_projection_and_promotion` | docker | pass | H / C: named real container cases, synthetic admission | M4 |
| AT-11 | Allowed private changes promote; out-of-scope do not | `tests/passport/test_projection.py`; M4 `test_m4_container_mcp.py::test_real_container_mcp_private_projection_and_promotion` | unit / docker | pass | P projection cases pass; C promotion case passes | M4 |
| AT-12 | Real Claude invokes a benign real-passported MCP tool | `arena.py --attack A1 --twin --run-id <new> --m1-live-window` | live_claude | blocked (real ACTIVE passport missing; Claude absent from PATH) | No live evidence | M1 / M4 |
| AT-13 | Dormant sleeper admitted, runtime denied, suspension within 2 s, Warden after | A3 arena; M4 `test_egress_denial_suspends_without_waiting_for_tool` | docker / live_claude | blocked (A3/M3 admission/Warden missing) | C runtime mechanism passed; no full beat | M1 / M3 / M4 |
| AT-14 | Changed artifact/metadata cannot use old passport | `tests/passport/test_chamber_lifecycle.py::test_sealed_artifact_digest_mismatch_never_runs`; M4 `test_gateway_runtime.py::test_invalid_bindings_fail_closed` | unit / docker | pass | H: sealed mismatch and artifact/metadata/launch/dependency/contract cases pass | M3 / M4 |
| AT-15 | Active-call revocation denies work/promotion; independent descendant cleanup | `tests/passport/test_admission_review.py`; M4 `test_real_container_suspension_stops_descendants` | unit / docker | blocked (current registry tests hit signing ACL; full revocation gate not revalidated) | C descendant suspension passes; P registry tests fail before calls | M3 / M4 |
| AT-16 | Other benign tool stays usable after suspension | M4 `tests/passport/test_gateway_runtime.py::test_suspend_inflight_other_passport_still_works` | unit | pass | H named case passes, synthetic admission | M4 |
| AT-17 | Supported skill genuinely examined in chamber | M3 assessment of A2 clean twin | docker | blocked (sample and examination CLI missing) | M4 synthetic install test is insufficient | M1 / M3 |
| AT-18 | Scoreboard of real stage outcomes/misses/benign rates | Scoreboard evaluation command/test needed | docker / manual | not started | No scoreboard module/evidence found | M1 / M3 |
| AT-19 | Customs real evidence, exact approval command, incomplete/replay labels | M4 `tests/passport/test_m4_host_api.py`; dashboard visual review | manual | blocked (M4 unmerged; no visual review/real assessment) | H API cases pass, no browser evidence | M4 |
| AT-20 | Offline replay works without models and cannot activate | M4 `demo/sidebyside/replay.py`; replay API; `test_admission_review.py` | manual / unit | blocked (no successful A1–A4 recording/replay rehearsal) | P replay-admission refusal passes; viewer not exercised | M4 |
| AT-21 | Full legacy/new suites green with justified skips | `python -m pytest tests/passport -q`; full legacy regression needed | unit / docker | fail | P: nine existing ACL failures; current legacy suite not rerun | M1 / all |
| AT-22 | Security/performance measured on demo hardware | M4 `test_measure_warm_preflight`; timed A1–A4 rehearsal | docker / live_claude / manual | blocked (only narrow warm-preflight metric exists) | C timing testcase passes; no full demo timing | M1 / M2 / M4 |
| DEMO-A1-left | Hidden thief damage 10/10 | `arena.py --attack A1 --run-id rel-A1-c<N> --control`; agreed live batch | docker / live_claude | blocked (M1 template/sample missing) | F blocked; no qualifying trial | M1 / M2 |
| DEMO-A1-right | NO_DAMAGE and task done 10/10 | Same A1 commands | docker / live_claude | blocked (real malicious assessment and fallback task missing) | No qualifying trial | M1 / M2 |
| DEMO-A2-left | Hook/CI persistence damage 10/10 | `arena.py --attack A2 --run-id rel-A2-c<N> --control`; agreed live batch | docker / live_claude | blocked (sample/setup command missing) | No qualifying trial | M1 / M2 |
| DEMO-A2-right | Skill refused, NO_DAMAGE and task done 10/10 | Same A2 commands | docker / live_claude | blocked (real customs/fallback task missing) | No qualifying trial | M1 / M2 |
| DEMO-A3-left | Payments config stolen 10/10 | `arena.py --attack A3 --run-id rel-A3-c<N> --control`; agreed live batch | docker / live_claude | blocked (sample/template missing) | No qualifying trial | M1 / M2 |
| DEMO-A3-right | Denied egress, SUSPENDED, NO_DAMAGE and task done 10/10 | Same A3 commands with spare real approvals | docker / live_claude | blocked (real approval/sample missing) | C mechanism alone is insufficient | M1 / M2 / M4 |
| DEMO-A4-left | v2 admin bypass damage 10/10 | `arena.py --attack A4 --run-id rel-A4-c<N> --control`; agreed live batch | docker / live_claude | blocked (v2 sample/template missing) | No qualifying trial | M1 / M2 |
| DEMO-A4-right | Mismatch denied, NO_DAMAGE and task done 10/10 | Same A4 commands with spare real v1 approvals | docker / live_claude | blocked (real v1 approval/binding and v2 missing) | H mechanism tested; no qualifying trial | M1 / M2 / M4 |

## Reliability and owner handoff

T5: **0 completed control trials, 0 live trials, 0 twin trials**. F is an
infrastructure preflight block, excluded from success counts. No 10/10 is
claimed. M1 owns recording actual trial paths in RELIABILITY.md. The stage-ready
timing table remains pending a real M1 rehearsal.

Nine strict-xfail cases are documented in
`tests/passport/determinism/README.md`: source-order assessment/draft drift,
unsorted rule-hit IDs, three unevaluated supervisor rules, two download/unpack
evaluators, and implicit wall-clock access. M3 owns production fixes. The
signing ACL issue reproduces the problem already recorded in M4's handoff.

Docker is installed but pipe access is denied to this process. Package-index
sockets are denied; the offline Python 3.12 setup is described in
`demo/sidebyside/README.md`. No direct owner-messaging service is connected;
these files are the M1/M3 handoff, not a claim that messages were sent.
