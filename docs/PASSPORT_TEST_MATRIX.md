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

## Continuation milestones A–C (machine PRM, 2026-10-31)

Label key: `offline_execution` real container · `unit` pure/loopback ·
`injected` real Docker with one CLI call forced to fail (tests status logic,
not a boundary) · `blocked` needs the halted in-chamber supervisor.

### Milestone A — Phase-1 reliability/evidence (independent parts)

| Req | Requirement (short) | Test / evidence | Label | Status |
| --- | --- | --- | --- | --- |
| DET-06 | HTTP URL/header/body + chunked/oversized/malformed status | `test_sinkhole_v2.py`, `test_sinkhole_container.py` | unit+offline | ✅ |
| DET-05 | DNS A-only, DNS/TCP, name canary scan, no forward | `test_sinkhole_v2.py` (dns), container | unit+offline | ✅ |
| DET-07 | TLS ClientHello/SNI only, no decryption | `test_tls_*`, container `payload_inspected:false` | unit+offline | ✅ |
| TRC-05 | Sink logging failure counted + reported | `test_logging_failure_is_counted_and_reported` | unit | ✅ |
| §A1 | Lifecycle vs evidence vs workload vs cleanup separated | `test_chamber_lifecycle.py` (status + injected) | unit+injected | ✅ |
| §A1 | Zero-trace/timeout/nonzero-exit/cleanup-fail ≠ eligible | `test_completed_lifecycle_with_zero_trace…`, `test_timeout_*` | unit+offline | ✅ |
| INT-01 | Single outside hard link, link/junction ancestors rejected | `test_intake_hardening.py` | unit | ✅ |
| INT-02 | Copy-time change/replacement + post-copy verification | `test_copy_time_*`, `test_post_copy_*` | unit | ✅ |
| ENV-03 | Launch by reviewed immutable image ID; record fails closed | `test_unreviewed_image_id_fails_closed`, `test_missing_trusted_image_record…` | offline | ✅ |
| DET-01 | Collision-safe subnet allocation; concurrent isolation | `test_subnet_collision_is_skipped`, `test_concurrent_runs_are_isolated` | offline | ✅ |
| DET-12 | Ownership-verified cleanup; recovery; foreign resources safe | `test_injected_cleanup_failure_then_recovery`, `test_foreign_resources_are_never_deleted` | injected+offline | ✅ |
| INT-09 | Reviewed launcher contracts; seed/canary validation | `test_unreviewed_launch_contracts_rejected`, `test_seed_paths_cannot_traverse` | unit | ✅ |
| DET-09/10 | UDP DNS, host.docker.internal, Docker API, bridge gw, IPv6 negatives | `test_chamber_check_positive_and_negative_controls` | offline | ✅ |
| §5 | State roots outside checkout; protected-root validation | `test_protected_roots_rejected_inside_checkout` | unit | ✅ |
| TRC-02 | openat2 absent; relative-path cwd/dirfd resolution; process tree | capabilities matrix (limited/unsupported) | — | ⛔ needs supervisor |
| TRC-05 | Trace bounded *during* run; exit verification | capabilities matrix (blocked) | — | ⛔ needs supervisor |
| AT-04 | Incomplete evidence prevents issuance | `test_evidence.py` + verdict eligibility | unit+offline | ✅ |

### Milestone B — runtime effect enforcement

Not started. Depends on projection/cell/egress; independent of the supervisor.

### Milestone C — identity, assessment, passports

| Req | Requirement (short) | Test / evidence | Label | Status |
| --- | --- | --- | --- | --- |
| PPT-10 | Canonical JSON: sorted/compact, no floats/dupes/non-finite | `test_canonical_*` | unit | ✅ |
| DAT-01..06 | Pydantic contracts, extra=forbid, schema export | `test_envelope_*`, `test_schemas_export` | unit | ✅ |
| TRC-01 | Capability matrix maps rules→evidence; blocked≠supported | `test_interim_backend_cannot_produce_complete_assessment`, `test_presence_vs_absence_semantics` | unit | ✅ |
| TRC-07 | events.jsonl per-source seq; hashed manifest; tamper fails closed | `test_real_run_writes_verifiable_manifest…` | offline | ✅ |
| VER-01 | Pure deterministic verdict; same inputs→same output | `test_determinism_same_inputs_same_output` | unit | ✅ |
| VER-04 | Verdict and coverage independent; exfil stays MALICIOUS | `test_exfil_is_malicious_even_with_incomplete_coverage` | unit | ✅ |
| VER-02 | No Inspector/model input to the verdict | `test_inspector_mention_is_not_an_input` | unit | ✅ |
| SEC-03 | No sibling/wildcard widening; intersection only | `test_derivation_is_the_intersection…`, `test_three_siblings…` | unit | ✅ |
| PPT-01 | MALICIOUS/INCONCLUSIVE/INCOMPLETE cannot draft | `test_draft_refused_for_ineligible_assessment` | unit | ✅ |
| PPT-08 | Full-digest approval; change invalidates | `test_approval_requires_full_digest_and_detects_change` | unit | ✅ |
| PPT-09 | Ed25519 key outside mounts, owner-only ACL | `test_protected_roots…`, Signer ACL | unit | ✅ |
| PPT-13 | Signature/key/expiry/status fail closed | `test_tampered_signature…`, `test_expiry_denies…` | unit | ✅ |
| PPT-12 | Atomic CAS lifecycle; one winner; no restore | `test_registry_lifecycle_and_expiry`, `test_concurrent_cas_only_one_winner` | unit | ✅ |
| AT-14 | Inbox edits do not mutate frozen artifact; sealed mismatch denied | `test_sealed_snapshot_tamper…`, `test_sealed_artifact_digest_mismatch_never_runs` | unit+offline | ✅ |

### Blocked on the halted in-chamber supervisor (tracked, not worked around)

MCP stdio transport into the chamber, the five-agent Victim-Twin action loop
(V-STEER, V-CLIENT-SWITCH, V-OUTPUT-INJECT), trace bounded during the run, and
trace end/exit verification. These keep the interim backend from ever producing
a COMPLETE assessment, so no run it collects can issue an active passport.

### Milestone B — runtime effect enforcement (done, supervisor-independent)

| Req | Requirement (short) | Test / evidence | Label | Status |
| --- | --- | --- | --- | --- |
| SEC-02/RUN-02 | Only granted files projected; host workspace never mounted | `test_only_granted_files_are_materialized`, `test_cell_filesystem_and_egress_boundary` | unit+offline | ✅ |
| RUN-03/04 | Writes private until reviewed; out-of-scope held, never merged | `test_out_of_scope_write_is_held_not_merged` | unit+offline | ✅ |
| RUN-03/05 | Baseline-hash + path-identity + conflict checks on promotion | `test_host_change_since_projection_is_a_conflict` | unit | ✅ |
| RUN-06 | Real secrets excluded by construction (absent, not masked) | `test_one_writable_target_does_not_make_project_writable` | unit+offline | ✅ |
| AT-10 | One projected file cannot read other host files | `test_cell_filesystem_and_egress_boundary` (OTHER_PRESENT False) | offline | ✅ |
| AT-11 | Allowed private change promotes; out-of-scope never does | `test_cell_filesystem_and_egress_boundary` + `test_out_of_scope_write…` | unit+offline | ✅ |
| RUN-08 | Cell reaches only its gate; external IP unreachable | `test_cell_filesystem_and_egress_boundary` (EXT not OPEN) | offline | ✅ |
| RUN-09 | Exact dest; private/loopback/link-local/metadata denied | `test_resolved_special_addresses_denied`, `test_decide_exact_destination` | unit | ✅ |
| RUN-10 | HTTP validated; tripwire marker blocked before forward; CONNECT refused | `test_gate_blocks_tripwire_marker…`, `test_gate_refuses_connect_tunnel` | unit | ✅ |
| RUN-18/19 | Deterministic suspension stops the cell and denies new work | `test_suspension_stops_a_running_cell` | offline | ✅ |
| RUN-11 | TLS passthrough SNI validation, no body inspection | gate HTTPS path decision; SNI recorder in sinkhole | unit | 🟡 decision only; container TLS upstream P1 |
| RUN-14 | MCP gateway per-call validation into the cell | — | — | ⛔ needs supervisor (MCP transport) |

### X-ray static pre-pass (done, fully independent)

| Req | Requirement (short) | Test / evidence | Label | Status |
| --- | --- | --- | --- | --- |
| XRY-01 | Bounded read-only static scan; never executes candidate | `test_binary_and_oversize_files_are_skipped_not_executed` | unit | ✅ |
| XRY-02 | Pinned ruleset; baseline named "ToolPassport heuristic X-ray" | `test_ruleset_is_pinned_and_json_is_stable` | unit | ✅ |
| V-XRAY | Informational only; never sole admission authority | report note + verdict has no X-ray input | unit | ✅ |

### Integration review fixes (commit c243980)

| Req | Requirement (short) | Test / evidence | Label | Status |
| --- | --- | --- | --- | --- |
| PPT-01 | Incomplete coverage cannot become an active real passport | `test_interim_backend_can_never_produce_a_real_admission`, `test_cli_refuses_stored_draft_from_interim_backend` | unit+cli | ✅ |
| PPT-08 | No public path signs an arbitrary body; only a stored draft | `test_cli_cannot_approve_a_hand_written_body` | cli | ✅ |
| BUILD-08 | Fixture/replay execution modes cannot admit | `test_admission_check_rejects_fixture_replay_devprobe_and_mismatch` | unit | ✅ |
| SEC-10 | Fixture passports excluded from the production-use path | `test_register_without_admission_is_a_fixture_and_unusable_for_real`, `test_forged_admission_decision_rejected` | unit | ✅ |
| RUN-19 | Suspension denies new calls and in-flight effect promotion | `test_suspension_denies_new_calls_and_inflight_promotion_but_not_other_passports` | unit | ✅ |
| AT-15 | Revocation blocks concurrent new work (16 threads) | `test_many_concurrent_calls_after_revocation_all_denied` | unit | ✅ |
| AT-16 | Another passport unaffected by one suspension | same test (other_guard) | unit | ✅ |
| PPT-14 | No restore/activate path on guard or registry | `test_guard_has_no_restore_path` | unit | ✅ |

### Passport agent configuration and budget (commit b32d3f4)

| Req | Requirement (short) | Test / evidence | Label | Status |
| --- | --- | --- | --- | --- |
| AGT-01/02 | Separate passport roles/settings; legacy six-role runtime untouched | `test_unknown_role_rejected`, legacy suite unchanged | unit | ✅ |
| AGT-03 | Narrow allowlist loader; process env precedence; .env never rewritten | `test_process_env_takes_precedence_over_dotenv`, `test_loader_ignores_credential_and_unrelated_keys`, `test_loader_never_writes_to_the_env_file` | unit | ✅ |
| AGT-04 | Per-role + shared model overrides (3.8 Flash default, 4 Argon available) | `test_defaults_use_38_flash_for_implemented_roles`, `test_shared_override_then_per_role_override_wins` | unit | ✅ |
| AGT-06/BUD-01 | Shared request/token/deadline budget across roles and retries | `test_request_limit_is_shared_across_roles`, `test_token_limit_blocks_further_reservations`, `test_deadline_blocks_reservation` | unit | ✅ |
| AGT-06 | Provider-reported usage incl. thinking tokens, no hidden text logged | `test_total_tokens_include_thoughts_when_total_absent`, `test_provider_reported_total_is_preferred`, `test_budget_json_is_versioned_and_has_no_prompt_text` | unit | ✅ |
| BUD-02/03 | Reserve-before-call is concurrency safe; single versioned budget table | `test_concurrent_reservations_never_exceed_the_limit`, `test_profiles_match_the_srs_table` | unit | ✅ |
| AGT-07 | Twin/Provocateurs declared blocked, not silently absent | `test_blocked_roles_are_reported_as_blocked` | unit | ✅ |
| AT-07 | Five agent paths make real bounded Gemini requests | — | — | ⬜ live call layer unwritten; Twin/Provocateurs ⛔ |
