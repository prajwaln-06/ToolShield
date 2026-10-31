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
