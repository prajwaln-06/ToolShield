# ToolPassport — Requirement → Test Coverage Matrix

Status: ✅ covered by a passing test · 🟡 partial · ⬜ not yet · ⛔ blocked

Execution label per row: `offline_execution` (real isolated run, deterministic),
`live_model` (real provider call), `replay` (sealed evidence re-render),
`unit` (pure/mocked). Physical boundaries must not be satisfied by `unit`.

## Phase 1 — Execution boundary

| Req | Requirement (short) | Test / evidence | Label | Status |
| --- | --- | --- | --- | --- |
| ENV-06 | Docker, privilege drop, net restrict, cleanup verified on laptop | `test_chamber_boundary.py` + `chamber check` | offline_execution | ✅ |
| DET-02/03 | Unprivileged candidate, caps dropped, ro-root, limits | `test_candidate_is_unprivileged_with_empty_caps` | offline_execution | ✅ |
| DET-04/09/10 | Internal net; sinkhole reachable; external/host/metadata fail | `test_external_egress_and_host_are_unreachable` / `chamber check` | offline_execution | ✅ |
| DET-05 | Sinkhole answers A locally; AAAA/unknown NOTIMP; no forwarding | `test_sinkhole.py` (4 dns) | unit | ✅ |
| DET-06 | HTTP recorded; full bounded body scanned for canaries | `test_sinkhole.py` (3 scan) + `test_hidden_thief...` | unit+offline | ✅ |
| DET-11/12 | /work snapshot before teardown; label-scoped cleanup | `test_cleanup_removes_all_run_scoped_resources` | offline_execution | ✅ |
| TRC-02/03 | strace descendant tracking, FD/path decode, unfinished lines | `test_trace_parse.py` | unit (parser) + offline (real trace in AT-03) | ✅ |
| TRC-04 | open≠read; no invented language events | `test_open_is_not_a_read...` | unit | ✅ |
| TRC-05 | Trace truncation/collector-death flagged | `test_collector_death_and_truncation_flagged` | unit | ✅ |
| INT-01..03 | Intake: freeze, hash, reject traversal/symlink/over-limit | `test_intake.py` (8) | unit | ✅ |
| AT-03 | Hidden HTTP thief attributed + sink arrival; benign twin OK | `test_hidden_thief_attributed_and_benign_twin_completes` | offline_execution | ✅ |

Deferred within Phase 1 scope: INT-04..08 (dependency builder + final executable
seal) belong with Phase 3 artifact binding; TRC-07 full `events.jsonl` merge is
minimal (per-file evidence only) so far.

## Phases 2–7

Rows added as each phase begins. See `docs/PASSPORT_PROGRESS.md` for the
acceptance-gate mapping (AT-01 … AT-22) in SRS §22.
