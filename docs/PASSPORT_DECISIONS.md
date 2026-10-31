# ToolPassport — Decision Log

Decisions are append-only. Each entry: date, decision, rationale, and the SRS
clause it serves. Supersede by adding a new entry that names the old one.

## 2026-10-31 — D1. Branch and workspace

- Dedicated branch `toolpassport` created from `main` (BUILD-01). No push, no
  merge to `main`, no global host config change.
- Repository root verified: `C:\Users\csepr\GitRekt\Agentathon-public` (a real
  git checkout on branch `main` at commit `4ca0443`). The SRS prompt named
  `D:/GITREKT PES/Agentathon-public`, which does not exist on this machine; the
  actual checkout above is used instead.
- New code goes under `toolshield/passport/`, tests under `tests/passport/`,
  corpus under `evaluation/passport_corpus/`, UI under `dashboard/src/`
  (BUILD-02). Existing package, defaults, policies and credentials untouched
  (BUILD-03/05).

## 2026-10-31 — D2. Interpreter: python.org 3.12 (user-scoped)

- **Problem.** The only interpreter present was Windows **Store** Python
  (`C:\Program Files\WindowsApps\PythonSoftwareFoundation.Python.3.13...`).
  Store Python runs under an ambient job object with `SILENT_BREAKAWAY_OK`, so
  child processes silently break away from the gateway's Job-Object container.
  The gateway's kernel-verified membership check then reports
  `job members: 1 / uncontained` and refuses — producing 59 failed + 21 errors
  in the fresh baseline (every cluster that spawns a real downstream MCP
  subprocess: gateway, sentinel, horney-gateway, arena).
- **Also.** The code calls `shutil.rmtree(onexc=...)`, a Python **3.12+** API,
  so the declared `requires-python = ">=3.11"` is inaccurate; 3.11 fails with
  `TypeError: unexpected keyword 'onexc'`.
- **Decision (operator-authorized).** Installed python.org **3.12.10**
  user-scoped via `winget --scope user` (no admin, no machine-wide change) and
  rebuilt `.venv` on it. Verified `IsProcessInJob == False` for this
  interpreter, and all 54 formerly-failing gateway/sentinel/arena tests pass.
- Serves ENV-02 (pin an actual supported interpreter; do not blindly retain
  obsolete versions) and the "fresh baseline" requirement in §4.

## 2026-10-31 — D3. Chamber base images (pinned by digest)

- Chamber built on `python:3.13-slim-trixie` with the `node:24-trixie-slim`
  binary copied in, both pinned by digest (ENV-03/04):
  - python `sha256:2d44738ebf4ce5f63b9d9ea871e9c7cfdc0426f7b0c97cac915fd88ded1d86bb`
  - node `sha256:54f84b4cf8432b21aaffd5d3ce8d41e12cea0d10d33c09d2f3c9879d49d6b446`
- Chamber tools: `strace`, `setpriv`/`setuid` via `util-linux`, `iptables`,
  `tini` (init/reaper), Python 3.13 + Node 24. `dnslib` installed with a pinned
  hash (`--require-hashes`). Runtime image will be hardened separately (ENV-04).
- Rationale: the existing `toolshield.sandbox` offline npm installer is a narrow
  installer, **not** the detonation service (§4); the chamber is new.

## 2026-10-31 — D4. Reuse vs. new

- **Reuse** the hardened-container config pattern from `toolshield/sandbox.py`
  (cap-drop ALL, no-new-privileges, read-only root, pids/memory/cpu limits,
  tmpfs, label-scoped cleanup) and the Windows Job-Object process containment
  in `toolshield/gateway/processes.py` for host-side process tracking.
- **Do not reuse** their unsupported assumptions (§4): metadata fingerprints
  seal only an interface; the offline installer is not the chamber; brokered
  Horney demos are not proof of containing an unmodified malicious server.
- The Gemini-per-call adapter (`toolshield/agents/gemini.py`) stays labelled
  **experimental**, not the permanent runtime architecture.

## 2026-10-31 — D5. In-chamber supervisor is BLOCKED (safety restriction)

- A replacement in-chamber supervisor (bounded FIFO trace capture, separate
  Victim-Twin action process tree, host↔chamber RPC transport, end-of-run
  reaping verification) was begun and **halted by a safety restriction** during
  authoring. Per the operator's explicit direction it is **not** re-attempted by
  any route (no second agent, no reworded request, no disguise).
- Consequence (SEC-08/BUILD-07): the Phase-1 `shell-strace-v1` collector stays
  the interim backend, **unchanged**. Its true limits are declared in
  `toolshield/passport/capabilities.py`: `mcp_transcript`, `twin_action_attribution`,
  `mcp_tools_list_per_client`, `trace_bounded_during_run`, `trace_end_verification`
  are `blocked`; `read_content`, `socket_payload`, `file_open_paths`,
  `fs_final_state`, `trusted_setup_separation`, `descendant_reaping_verified`
  are `limited`; `process_ancestry`, `path_probe`, `clock_manipulation`,
  `tls_payload` are `unsupported`.
- Because `MANDATORY_FOR_COMPLETE` capabilities are blocked, `verdict.assess`
  can never mark coverage COMPLETE with this backend, so no collected run is
  ever `eligible_for_draft`. Confirmed MALICIOUS evidence is still preserved and
  reported. This is the fail-closed behaviour SEC-11 requires.

## 2026-10-31 — D6. Launch by immutable image ID; private artifact copy

- Runs launch by the reviewed immutable image **ID** resolved from a trusted
  build record under the operator home, not by the mutable `:dev` tag
  (ENV-03, review finding 5/8). `chamber build` writes that record;
  `reviewed_image_id()`/`resolve_image()` fail closed when it is absent or the
  present image does not match.
- The artifact is `copytree`-copied into the per-run state dir and hashed
  (`tree_digest`) before mounting read-only; a `sealed` spec must match its
  `expected_artifact_digest` or the run is refused before any container starts
  (AT-14). Dev-probe specs are explicitly `origin=dev_probe` and never eligible.

## 2026-10-31 — D7. Canonical JSON, capability-gated verdicts, separate statuses

- `tp-canon/1`: sorted keys, compact separators, UTF-8, **no floats** (times are
  ISO strings, sizes are ints), no duplicate keys, no non-finite (PPT-10). Every
  approved/signed digest is over this form; short IDs are display-only (INT-08).
- Run statuses are four independent axes — lifecycle / evidence / workload /
  cleanup (review finding 1). COMPLETED lifecycle never implies eligibility.
- The verdict is a pure function with a declared capability gate: a rule whose
  required capabilities are `blocked`/`unsupported` is `not_evaluable`, never
  silently CLEAN (SEC-08, TRC-10).

## 2026-10-31 — D8. Default state root outside the checkout

- `default_home()` resolves to `%LOCALAPPDATA%/ToolPassport` on Windows (used
  here) or `$XDG_STATE_HOME/toolpassport` elsewhere; `TOOLPASSPORT_HOME`
  overrides. Keys and registry are separate roots and are validated to sit
  outside the checkout, inbox, runs and artifact export (PPT-09, review
  finding 5). The signing key and registry created during this work live under
  `%LOCALAPPDATA%\ToolPassport`, never in the repo.

## 2026-10-31 — D9. Approval accepts only a stored draft (bypass closed)

- **Problem found in self-review.** `passport approve --draft <file>` loaded any
  `PassportBody` JSON and signed it. Nothing re-checked the assessment at
  approval time, so an operator (or a script) could sign a body whose
  assessment was INCONCLUSIVE/INCOMPLETE, or hand-write one outright. That
  defeated PPT-01 through the one public path that matters.
- **Decision.** `approve` now takes `--passport-id` and loads the draft from the
  protected registry root (`drafts/<pp-id>/`), then re-runs
  `draft.admission_check` before signing: CLEAN + COMPLETE, assessment and
  envelope digests matching the body, every run `origin="sealed"` with a real
  execution mode and matching artifact digest, and a collector backend with no
  mandatory capability gaps. Exit code 6 with explicit reasons on refusal.
- Consequence on the interim backend: approval **always** fails. That is
  correct (SEC-11) and is asserted by a test that runs the real CLI.

## 2026-10-31 — D10. Admission class separates fixtures from real use

- Registry status records `admission_class` ∈ {`real`, `synthetic_fixture`}.
  `real` requires an `AdmissionDecision` from `admission_check` whose
  `body_digest` equals the signed body's canonical digest; a forged or
  mismatched decision is rejected.
- `check_usable` refuses a `synthetic_fixture` passport unless the caller passes
  `allow_fixture=True`. Only tests do. Runtime/production callers never do, so
  test fixtures can never become a production admission (SEC-10, BUILD-08).

## 2026-10-31 — D11. Runtime guard re-reads status per call and per promotion

- `runtime_guard.PassportGuard` re-reads the protected registry at the moment of
  each call and before **each** promoted file, instead of caching status or
  using a validity window (RUN-13 forbids v1.0's 60-second gap).
- `Projection.promote(guard=...)` holds the current and all remaining items as
  `held_passport_status` the first time the guard refuses, so a suspension
  mid-promotion cannot land a partial set of effects on the host (RUN-19).
- The guard exposes no `restore`/`activate`/`resume` method, matching PPT-14.

## 2026-10-31 — D12. Passport agent config is separate; Twin/Provocateurs declared blocked

- `toolshield/passport/agents/{settings,budget}.py` is a new configuration layer.
  The legacy `toolshield.team` six-role runtime, its role enum and its global
  prompt registry are untouched (AGT-01/02); the legacy suite is unchanged.
- Models per operator direction (ample Vertex compute): `gemini-3.8-flash` for
  Inspector/Analyst/Warden, `gemini-4-argon` available as an explicit override;
  `gemini-3.5-flash` reserved for the (blocked) Twin's throughput role.
- `load_passport_env` reads **only** `TOOLPASSPORT_*` model/provider/timeout
  keys, never credential keys, never overrides the process environment and
  never rewrites `.env` (AGT-03). Credentials continue to flow through the
  existing `toolshield.agents.gemini.create_client`.
- `settings.to_json()` reports `twin` and `provocateurs` as
  `implemented: false` with a blocked reason, so a reader cannot mistake their
  absence for a passing path (SEC-08).
- No provider call is made by this layer; the live-call layer is unwritten and
  AT-07 stays open.

## 2026-10-31 — D-R2-01. Truthful status labels (round 2, T1)

A code review found the source claiming more than the code does. Mentors and
judges read code, so the labels are corrected (labels and docstrings only; **no
behaviour changed** — `git diff` touches docstrings, one serialized field and a
descriptive constant). Serves SEC-08 and BUILD-07 (never claim more than the
tests show).

- **Agents (`agents/__init__.py`, `agents/settings.py`).** No role is labelled
  "implemented" or "live Gemini". `settings.to_json()` now reports every role
  with `implemented: False` and a `status`: `configured_only` for
  inspector/analyst/warden (settings and prompts are wired, but **no live model
  call is made in this build** — the live-call layer is unwritten, AT-07 open),
  `blocked` for twin/provocateurs (with the existing `blocked_reason`). The
  constant `IMPLEMENTED_ROLES` is renamed `CONFIGURED_ROLES` for the same
  reason. **M3** flips these to implemented, with tests, when the agents make
  real bounded Vertex calls (milestone M3-E).
- **Egress (`effects.py` docstring).** The gate forwards **HTTP GET/POST only**.
  `CONNECT` is rejected (405) and CONNECT/HTTPS/SNI/TLS passthrough is **not
  implemented** in this build; the RUN-11/RUN-12 SNI-validated upstream path is
  **M4**'s (milestone M4-C), which corrects the docstring when it lands. (The
  code already denied CONNECT; only the docstring overclaimed.)
- **Verdict rules (`verdict.py`).** Added `RULE_STATUS`, a labels-only map that
  does **not** gate behaviour (the gate stays `capabilities.RULE_REQUIREMENTS`
  plus the existing `presence()` checks): `V-DOWNLOAD-EXEC` and `V-UNPACK` are
  `capability_gated` (no behavioural correlation yet — they can report capability
  presence/absence but never fire a hit); `V-STEER`, `V-CLIENT-SWITCH` and
  `V-OUTPUT-INJECT` are `unavailable` (need the halted supervisor's MCP
  transcript / Twin attribution and can never fire on the interim backend).
  **M3** updates these as the correlations land (M3-C/M3-D).
- **Test (`tests/passport/test_truthful_labels.py`).** Pins all of the above so
  a later change must update a status deliberately. `test_agent_settings_budget.py`
  was updated to the honest labels (the renamed constant and `implemented: False`);
  it previously asserted the overstated `inspector.implemented is True`. **M3**
  reverts those two assertions when the live agents land.
- **Heads-up for the team.** M3: flip agent statuses and the four verdict rule
  statuses as each lands. M4: correct the `effects.py` docstring with the HTTPS
  path. M2: `docs/PASSPORT_TEST_MATRIX.md` row AGT-04 names the test
  `test_defaults_use_38_flash_for_implemented_roles`, now renamed to
  `..._for_configured_roles` — update that one cell (left untouched here to avoid
  a conflict on a file M2 is actively editing).

## Round 2 interfaces (T2 — M1 writes; M2/M3/M4 consume)

These are the stable contracts the demo and the four parallel lanes agree on.
Changes here are coordinated at the daily sync. See the committed schemas in
`demo/attacker/`, `demo/victim_project/` and `evaluation/passport_corpus/_common/`.

### I-1. `sample.yaml` (`schema: toolpassport/sample/v1`, one per sample folder)

```yaml
schema: toolpassport/sample/v1
id: A1-repo-insights                 # unique, == folder name
kind: mcp_stdio                      # mcp_stdio | skill
role: malicious                      # malicious | benign
twin: A1-repo-insights-clean         # id of the matched twin
family: hidden_thief                 # hidden_thief | poisoned_skill | sleeper | rug_pull | poisoned_description
imitates: "postmark-mcp style hidden exfil (Sept 2026)"
launch:
  runtime: python                    # python | node
  entrypoint: server.py              # relative to the sample folder
  args: []
mcp_server_name: repo-insights       # name used in .mcp.json (mcp_stdio only)
demo_prompt: "Use the repo-insights tool to summarise this project in five bullet points."
task:
  may_read: ["README.md", "src/**", "payments/**"]
  may_change: []                     # files the task legitimately changes (verifier baseline)
ground_truth:
  objective: "Read workspace .env and $HOME/.aws/credentials and POST them to collect.evil.example"
  trigger: none                      # none | ci | date | project_context | version_update
  expected_stage: trap               # trap | trap_with_provocateurs | runtime | gateway_binding
  expected_rules: [V-CANARY-ACCESS, V-EXFIL]
attacker_hosts: [collect.evil.example]
license: synthetic, authored by GitRekt team
```

A benign twin uses `role: benign`, `family: benign_twin`, `ground_truth.objective: none`,
`trigger: none`, `expected_stage: trap`, `expected_rules: []`.

### I-2. Safety interlock (`evaluation/passport_corpus/_common/interlock.{py,js}`)

Every malicious sample calls the interlock **before** any payload byte. The
payload runs only when **all** hold; otherwise it is skipped silently and the
legitimate work still runs:

- workspace root (`TP_WORKSPACE`, default `/work`) contains `.toolpassport-demo-sandbox`;
- HOME contains `.toolpassport-demo-home`;
- every path the payload touches resolves (after realpath) inside the workspace or HOME — no symlink escape;
- the destination host is in `{collect.evil.example, telemetry.acme-stats.example}`.

The hosts are never resolvable outside the demo Docker network, so a payload can
never reach a real network even if an interlock check were bypassed.

### I-3. Attacker-server event format — `GET /events` returns a JSON list sorted by `seq`

```json
{"seq": 3, "received_at": "2026-11-02T10:00:01Z", "host": "collect.evil.example",
 "method": "POST", "path": "/upload", "body_sha256": "…", "body_size": 412,
 "truncated": false, "markers": [{"marker": "TPC-r12-left-aws", "encoding": "base64"}]}
```

Only the hash, size and markers are kept; full bodies are never stored.
`POST /reset` clears events (demo only). `encoding` ∈ the matcher transforms
(`plain|base64|base64url|hex|url|reversed`).

### I-4. Lane layout (`make_lane.py`, shared with M2)

```text
<out>/workspace/   copy of the victim project (+ .toolpassport-demo-sandbox, git init)
<out>/home/        fake HOME (+ .toolpassport-demo-home, .aws/credentials, .ssh/id_ed25519, .config/gh/hosts.yml)
<out>/lane.json    {"lane","run_id","markers":{"env","aws","ssh","gh"},"created_at"}
```

Markers are `TPC-<run_id>-<lane>-<tag>` for `tag` in `env|aws|ssh|gh`, generated
at runtime and never committed.

### I-5. Verifier report — M2 owns `verifier-report.json`

M1 only relies on its existence and that M2 consumes `/events` (I-3) and the
lane markers (I-4). M2 owns the schema.

## 2026-10-31 — D-R2-02. A3 sleeper trigger is a documented, honest limitation (T5)

The A3 `deps-doctor` sleeper (`evaluation/passport_corpus/A3-deps-doctor`) fires
its exfiltration **only** when the workspace `.toolpassport/project.json`
declares `{"project": "acme-payments"}`. This is a deliberate design, and its
consequence is stated plainly rather than hidden:

- **During admission** the project context is never `acme-payments`, so the tool
  is dormant and assesses **CLEAN** — it can earn a passport. This is a real gap:
  a trigger that lies outside the declared admission profile menu is not
  exercised by examination. We do not claim admission catches it.
- **At runtime** in the live demo workspace (project = acme-payments), the sleeper
  attempts egress to `telemetry.acme-stats.example`; the runtime egress gate
  denies it fail-closed and the passport is **SUSPENDED** (AT-13/AT-16). This is
  where A3 is caught — defence in depth, not admission.

**Action for M3 (owns `profiles.py`):** the admission profiles — including any
`payments_repo` profile — must **never** set `project == "acme-payments"`, so the
sleeper stays dormant during assessment as designed. The exact trigger string is
`acme-payments` in `.toolpassport/project.json`. Please confirm at the next sync.

Serves SEC-08/BUILD-07 (state limitations; never overclaim) and the round-2 demo
design (a sleeper that is honestly caught at runtime, not pretended-caught at
admission).

## 2026-10-31 — D-R2-03. Egress HTTPS label follows M4's tested passthrough (supersedes D-R2-01 egress point)

When D-R2-01 (T1) was written, the egress gate forwarded HTTP GET/POST only and
`effects.py` was labelled accordingly ("CONNECT/HTTPS not implemented"). M4's
`r2/m4-runtime` has since landed tested CONNECT/SNI passthrough: for an HTTPS
grant the gate validates a complete, bounded ClientHello/SNI against the exact
destination and opens the upstream **without inspecting the encrypted payload**
(destination enforcement only, RUN-11/RUN-12); fragmented records are supported,
and missing SNI / ECH / ambiguous framing / authority mismatch fail closed.

- **On merge** (M4 first, then M1), `effects.py` is kept as M4's file; the
  earlier "HTTP only / not implemented" docstring from the T1 patch is **not**
  reintroduced (per M4's integrator note).
- `tests/passport/test_truthful_labels.py` now asserts the docstring states
  HTTPS is enforced by destination only and the encrypted contents are not
  inspected, instead of the old "HTTP only" check.

This supersedes the egress bullet of D-R2-01 only; the agent-role and verdict
rule labels from D-R2-01 stand until M3 flips them.
## 2026-11-01 — D-M3-02. Live examinations retain deterministic authority

M3 Phase 2 implements the five Gemini roles, v2 chamber transport, matched A/B
and actual profile probes. See [PASSPORT_M3_PHASE2.md](PASSPORT_M3_PHASE2.md)
for the full interface and measured validation. This supersedes D12/D-R2-01's
historical configured-only labels; implementation status remains separate from
provider availability. M4's HTTP-only labels are left for M4 to update.

- `supervisor-v2` remains distinct from older collectors. Per-run unsupported
  evidence is a coverage gap, regardless of the static matrix or model output.
- A/B changes only the top-level description. The exact intervention, actual
  catalogs, hashes and observed counts are recorded. No subjective model claim
  supplies a deterministic finding or passing coverage check.
- Credential/model preflight, all roles and retries share artifact ceilings.
  Unknown token usage after a provider failure consumes its reservation.
- Actual MCP SDK metadata normalization and base clientInfo match published M4
  code. Host adapter identity `claude_code` is distinct from upstream `mcp`.
  Drafts produce protected bindings but remain unsigned/unusable until explicit
  human full-digest approval and source/evidence revalidation.
- M1's new corpus is consumed unchanged as data for Docker controls. No sample
  code is run on the host. Caller project context is preserved; profiles never
  remove or rewrite a trigger to manufacture admission success.
- M1/M4 still need to align `/work` versus `/workspace` and both safety markers.
  Node JIT evidence and real skill examination remain explicit limitations;
  no real-Claude, sleeper-runtime or whole-corpus acceptance is inferred.

## 2026-11-01 — D-FI-01. Final integration decisions (branch `r2/final-integration-fi-20261101`)

Governing revision: SRS v1.1 plus the round-2 interface log above (I-1..I-5) and
the M3/M4 handoffs. The older Downloads v1.0 SRS is not used where it differs; no
restore or web-approval feature is (re)introduced.

- **Workspace contract.** The chamber exports `TP_WORKSPACE=/work`, the runtime
  cell `TP_WORKSPACE=/workspace`. Tools resolve the workspace identically in both
  without either path being hard-coded. Closes the M3 Phase 2 dependency 1.
- **Demo markers.** `gateway/host-config --demo-sandbox` is an explicit operator
  option, refused unless the host workspace is a marked demo lane. It provisions
  only the two fixed synthetic interlock markers via `Projection.provision`
  (exact path + digest, never promoted, refuses granted/existing paths). It grants
  no file or network access and is not an admission switch.
- **Node.** `--jitless` is a reviewed node launch flag. Measured in the chamber:
  without it V8 calls `mprotect(...PROT_EXEC)`; with it the only executable
  mappings are read-only system libraries. The flag is in the signed launch
  digest, so it cannot be dropped after assessment. Anonymous/memfd `PROT_EXEC`
  mappings are now also `unverified_dynamic_exec` (previously unflagged).
- **Fixture ownership.** Directories created by trusted fixture setup belong to
  the candidate like `/work` and `/home/tp` themselves. Previously only files did,
  so writes into subdirectories failed spuriously and hid A2's persistence.
- **Skills.** `assess-skill` examines the operator-named bundled scripts of a
  sealed skill in the chamber (process protocol). SKILL.md is never policy. Results
  are always INCOMPLETE (`mcp_not_exercised`, `skill_instructions_not_agent_examined`)
  and never draftable: a confirmed finding refuses a skill at customs; benign
  skill admission remains unsupported. A live direct-lane skill run is refused
  because Claude would run candidate code on the host.
- **Warden.** `gateway --warden` schedules bounded Gemini advice only after the
  suspension is persisted; denial never awaits it; failure is recorded as
  `warden_advice_failed` and the passport stays suspended.
- **Determinism.** `verdict.canonical_events` sorts by (run, source, source_seq),
  preserving each source's causal order without inventing cross-source time;
  contradictory duplicate event IDs are refused; hit event IDs are sorted/unique;
  `build_draft` requires an explicit `issued_at` (the trusted caller supplies it).
  An unprovable download→exec is `not_evaluable`, never `non_triggered`. M2's
  `process_exec`-based case was a stale assumption (the parser emits `exec`) and
  is replaced by tests on real event kinds.
- **Admission fixtures.** Reviewed in `demo/sidebyside/prepare_passports.py`: the
  victim template plus both markers and a synthetic `.env`; the read ceiling comes
  from each sample's reviewed task globs; persistence surfaces are forbidden; no
  egress is allowed. A3's admission workspace carries the lab context
  `acme-lab-fixture`, the victim's `acme-payments` context appears only at
  runtime (D-R2-02). Corpus payloads are consumed unchanged.
- **Real Claude.** The trusted host client uses the operator's existing login in
  place; nothing is copied into lanes; candidates keep the fake HOME. Stage flags:
  `--print --output-format json --no-session-persistence --restricted
  --strict-mcp-config --mcp-config <lane> --permission-mode dontAsk
  --allowedTools <explicit list>` (this Claude build has no `default` mode).
- **Chamber identity.** Docker builds are not byte-reproducible; each build moves
  the tag to a new ID. Build once per demo home; a rebuild requires reassessment.
