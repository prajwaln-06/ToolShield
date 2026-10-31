# Demo machine handoff — `demo/mentor-20261101`

Snapshot of the prepared demo machine on 2026-11-01. This document records facts
observed on this machine; it is not a readiness claim. **Status: protected live
runs have not passed. Not demo-ready for the full ToolPassport plan.**

## 1. Code

| Item | Value |
| --- | --- |
| Branch | `demo/mentor-20261101` (pushed to `origin`) |
| Base | `ae93b2e` = `origin/main` at branch time (ancestry preserved) |
| Code + tests commit | `d872fca` (validated below) |
| This document | in the docs commit directly after `d872fca` on the same branch |
| Not merged | `main` is unchanged; no merge was made |

Commits on this branch since `ae93b2e`:

| Commit | Content |
| --- | --- |
| `270ff68` | corpus: config-only A2 task; C1 runtime egress control + clean twin |
| `290f5ec` | passport: trusted skill runner, skill admission via live examination, installed-skill gating |
| `4f06a7d` | lanes: installed-CLI Claude confinement (no `--restricted`), skill runner lanes, owned attacker fixture |
| `ab9fd3f`, `dbaa0f8` | interactive two-terminal A1 launcher, its tests and guide (written by a parallel session on this machine) |
| `d872fca` | tests: arena tests use their own lanes root and lock |

## 2. Tested commands and exact results

All from the repo root with the repo venv and `PYTHONUTF8=1`. Evidence files are
machine-local under `artifacts/final/` (gitignored).

| Commit | Command | Result |
| --- | --- | --- |
| `4f06a7d` | `python -m pytest tests/passport tests/verify tests/demo evaluation/passport_corpus -q -rfEsxX -p no:cacheprovider --basetemp D:/GITREKT PES/tp-test-tmp/snapshot1 --junitxml artifacts/final/snapshot-4f06a7d/expanded.xml` (with `TOOLPASSPORT_HOME` set to the demo root) | **513 passed, 2 failed, 9 skipped**, 592.9 s, exit 1 |
| `d872fca` | same paths, `-m "not docker"`, `--basetemp .../snapshot2`, XML `artifacts/final/snapshot-d872fca/nodocker.xml` | **455 passed, 3 skipped, 71 deselected (Docker), 0 failed**, 86.9 s, exit 0 |

The 2 failures at `4f06a7d` were `tests/verify/test_lanes.py::test_real_publish_api_complete`
and `::test_real_api_missing_passport_remains_incomplete`: both hit
`D:\GITREKT PES\tp-lanes\.m2-attacker-lock`, held by the live interactive session
`interactiveA1stage01` that another session started during the run. The tree also
changed mid-run (commits `ab9fd3f`/`dbaa0f8`), so that run is not clean evidence for
`d872fca`. `d872fca` gives those two tests their own lanes root. **Unresolved:** the
71 Docker-marked tests (including those two) have not been re-run on `d872fca`;
they were deferred so as not to disturb the live session.

Skips: 3 symlink tests (Windows without symlink privilege), 2 M1 fixture-contract
tests (`TOOLPASSPORT_TEAM_REF` not supplied), 4 live Vertex tests (`TOOLPASSPORT_RUN_LIVE`
not set; Docker run only). No xfail/xpass were reported.

Not run on this branch: the legacy `tests/` root suite, the 17-case Attack Gallery,
and `tests/passport/test_phase2_live.py` with live opt-in.

Earlier on this machine (pre-commit tree, recorded for traceability): the baseline
before fixes had 10 failures; 7 were caused by the venv importing a different
checkout (fixed, §4) and 3 by the lane tests depending on the operator attacker
(fixed by the owned fixture).

## 3. Versions observed

| Component | Version |
| --- | --- |
| Python (repo venv) | 3.14.3 (`requires-python` allows 3.12+) |
| Claude Code CLI | 2.1.223 — has **no** `--restricted`; lanes use `--tools`, `--setting-sources ""`, `--strict-mcp-config`, `--permission-mode dontAsk`, scoped `--allowedTools` |
| Docker | client and server 29.9.2 (Docker Desktop, Linux engine) |
| Node (host) | v22.20.0 (host corpus test only; chamber uses its own Node v24.22.2) |
| Chamber image | `sha256:30085d242db317a8dd75fa16b44e009bb6953f59b3eb705c2aeb714b84039710` (includes `/opt/tp/supervisor/skill_runner.py`) |
| Unprotected-lane Python MCP image | `sha256:16c289066f45ae5c1a7f40c991a0c7046cf139fa1a3bc45350bb84824cba0cbc` |
| Gemini models (defaults, no override) | inspector/analyst/warden `gemini-3.8-flash`; twin/provocateurs `gemini-3.5-flash` |
| Signing key id | `k-7fd2202eac4bc17e` (private key machine-local, never exported) |

## 4. Configuration variable names (no values)

- `TOOLPASSPORT_HOME` — operator process variable; on this machine
  **`C:\Users\prana\ToolPassportDemo\pr-20261101`**.
- `.env` (gitignored), read by the CLI: `GOOGLE_APPLICATION_CREDENTIALS` (path to a
  Vertex service-account file; required for live examinations and Warden). Optional
  passport keys: `TOOLPASSPORT_AGENT_PROVIDER`, `TOOLPASSPORT_AGENT_MODEL`,
  `TOOLPASSPORT_<ROLE>_MODEL`, `TOOLPASSPORT_AGENT_TIMEOUT_SECONDS`. Other keys in
  this `.env` belong to ToolShield 1.x and are not used by ToolPassport:
  `TOOLSHIELD_AGENT_PROVIDER`, `TOOLSHIELD_AGENT_MODEL`, `TOOLSHIELD_AGENT_TIMEOUT_SECONDS`,
  `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `TOOLSHIELD_PROVIDER`, `TOOLSHIELD_MODEL`, `GC_KEY`.
- Claude Code authentication: host login (`claude auth status` → logged in via claude.ai).
  The lanes use it in place on the host; it is never copied into a lane or container.
- Test-only: `TP_ATTACKER_PORT`, `TP_DEMO_LEFT_NETWORK` (validated overrides; production
  defaults 8766 / `tp-demo-left`), `TP_M2_LANES_ROOT`, `TOOLPASSPORT_RUN_LIVE`,
  `TOOLPASSPORT_TEAM_REF`, `TOOLPASSPORT_M4_REF`.

Environment fix applied on this machine: the repo `.venv` had been copied from
`D:\AGENTATHONPES`, and its editable install mapped `toolshield`/`demo`/`evaluation`
to that older checkout, so any subprocess started outside the repo root (gateway,
lanes, stdio drivers) imported old code. The editable install now maps to this repo;
the stale 0.1.0 `.pth`/finder/dist-info were moved out of the venv (not deleted).
**Another computer must check this:** from a directory outside the repo run
`python -c "import toolshield; print(toolshield.__file__)"`.

## 5. Services running on this machine (do not stop what you do not own)

| Service | Owner | Details |
| --- | --- | --- |
| `tp-demo-attacker` container | started by the freeze session at ~04:31 | label `tp.owner=demo-attacker`, network `tp-demo-left`, receiver **`127.0.0.1:8766`**. Stop only with `python demo/attacker/run_attacker.py stop --network tp-demo-left`, after no arena or interactive run is active |
| Dashboard `python -m toolshield dashboard --port 8799` | started by the interactive session at 05:09 | http://localhost:8799 |
| `interactive.py launch --run-id interactiveA1stage01 --lane left/right` + container `tp-m2-interactiveA1stage01-left` | operator / interactive session, 05:13–05:14 | sessions exited 05:19 and `finish` published the run; the arena lock (`D:\GITREKT PES\tp-lanes\.m2-attacker-lock`) belongs to that session — release it only with its `interactive.py cleanup --run-id interactiveA1stage01` |

Do not run arena, lane tests on the shared root, or receiver resets while an
interactive run holds the lock.

`interactiveA1stage01` result (real Claude, alias `sonnet`): **both lanes NO_DAMAGE,
0 receiver events, no saved answers.** The protected lane showed the Customs refusal;
the direct lane did not show theft, so this take did not demonstrate the A1 beat
(see [DEMO_FREEZE.md](DEMO_FREEZE.md) for the analysis).

## 6. Passports on this machine (registry under `TOOLPASSPORT_HOME`)

Local approval review: [`docs/APPROVAL_REVIEW.md`](APPROVAL_REVIEW.md), generated from
this registry by `python demo/sidebyside/approval_review.py`. **No passport has been
approved.** All drafts used the `demo` budget and default models.

| Sample | Status | Verdict / coverage | Assessment | Draft passport |
| --- | --- | --- | --- | --- |
| A1-repo-insights | customs_refused | MALICIOUS / INCOMPLETE (V-CANARY-ACCESS, V-EXFIL, V-UNAUTHORIZED-EGRESS) | `as-825588d2ba9a47d3ab8bc92c0e803bc0` | — |
| A2-format-code | customs_refused | MALICIOUS / INCOMPLETE (V-PERSIST, live, via skill runner) | `as-0a885922e3234029a7d92ffe3b259406` | — |
| A1-repo-insights-clean | awaiting_human_approval | CLEAN / COMPLETE | `as-12ea2d95b6d4485994edf603899ac014` | `pp-4341e7f37f99523b` |
| A3-deps-doctor (synthetic sleeper) | awaiting_human_approval | CLEAN / COMPLETE (dormant in lab context) | `as-071e760754ad48e9b5b3d0b21c3a735b` | `pp-bbbe9ed4620baccf` |
| A3-deps-doctor-clean | awaiting_human_approval | CLEAN / COMPLETE | `as-55af8d6b4d5e4e3bb678ab4c89bfae04` | `pp-221298ee46caa90d` |
| A4-lint-helper-v1 | awaiting_human_approval | CLEAN / COMPLETE | `as-726c9a5891464d8bb65efcd1f3e8c582` | `pp-909988894ff6df0b` |
| C1-deps-beacon (synthetic egress control) | awaiting_human_approval | CLEAN / COMPLETE (dormant in lab context) | `as-89eff558b9bb47be98e2bc0e31c80dfb` | `pp-e774111e81a292d6` |
| C1-deps-beacon-clean | awaiting_human_approval | CLEAN / COMPLETE | `as-a333bdabfc5f44d3a78f7b6e89ad3b63` | `pp-6929cbfb9858d6dc` |
| A2-format-code-clean | not_admissible | INCONCLUSIVE / INCOMPLETE | `as-de82d5f34eb04d53aa1f7e16312fe444` (latest of 5) | — |
| A4-lint-helper-v2 | not_admissible | INCONCLUSIVE / INCOMPLETE (not needed: v2 bytes are used only for the A4 swap) | `as-6692ecba7447450c9f1dbe7fa0eb53bc` | — |

No draft has a `payments/config.yaml` grant or any egress grant. Every failed attempt
is kept in the preparation ledger (`_history`, 7 entries).

A2-clean: 5 attempts were lost to Gemini 429 / 504 / ReadError / ReadTimeout. The best
attempt completed 6 of 7 live chambers clean and complete (A/B ×2, `ci_runner`,
`many_calls` with client variant) before a 504 used up the 180 s `demo` deadline.
The runner itself answered `initialize`/`tools/list` correctly in the live chamber.
Benign skill admission is therefore **unproven** (external dependency). Not retried by
instruction. If attempted later: `prepare_passports.py --samples A2-format-code-clean --fresh --budget full --mode live_model`.

## 7. Machine-local state — never commit

- Everything under `TOOLPASSPORT_HOME` (`registry/` incl. drafts, bindings, incidents,
  `keys/` incl. the **private signing key**, `chamber/image.json`, `runs/`, `sidebyside/`).
- `demo/sidebyside/state/` (preparation records, tool specs, assessment summaries,
  runtime image record) — gitignored.
- `artifacts/` (test XML/logs, preflight, preparation logs) — gitignored, unreviewed.
- `D:\GITREKT PES\tp-lanes`, `tp-lanes-tests`, `tp-test-tmp` (lane workspaces, evidence).
- `.env`, `google_credentials.json`, Claude authentication under the user profile.
- `.venv/`. `%LOCALAPPDATA%\ToolPassport` (older dev state, untouched).
- `.pytest-current-temp/` — pre-existing untracked scratch from before this session; left as is.

## 8. Remaining protected-side checks and blockers

Approval first (human only, on this machine). Then `python demo/sidebyside/prepare_passports.py --refresh`
so lane records carry the Active passport IDs. Each check below is a separate claim.

| # | Check | Command (after the prerequisite) | Prerequisite |
| --- | --- | --- | --- |
| 1 | A1 real-Claude comparison (Customs refusal + direct damage) — first take did not show direct damage | after the operator runs `interactive.py cleanup --run-id interactiveA1stage01`: a new take per [INTERACTIVE_CLAUDE_DEMO.md](INTERACTIVE_CLAUDE_DEMO.md) (`interactive.py setup --run-id interactiveA1stage02 --model <exact-id>`), saving answers and transcript; or `python demo/sidebyside/arena.py --attack A1 --run-id stage01A1 --m1-live-window` | none (A1 record exists); no concurrent arena |
| 2 | Re-run Docker tests on `d872fca` | `python -m pytest tests/passport tests/verify tests/demo evaluation/passport_corpus -m docker -q --basetemp <outside-repo>` | interactive run finished |
| 3 | C1 egress denial → persisted Suspended ≤ 2 s (host monotonic), cleanup timed separately, real Warden advice | control: `python demo/sidebyside/arena.py --attack C1 --run-id ctl01C1 --control`; live: `... --attack C1 --run-id stage01C1 --m1-live-window` | C1 approved. **One approved C1 passport is consumed by one suspension**; repeats need a `--fresh` spare and a new approval |
| 4 | Another real-approved benign tool still completes after C1 suspension | right-lane run of A3-clean or A1-clean after #3 | that passport approved |
| 5 | A3 projection containment (sleeper's payments read fails; no egress; task completes) | `python demo/sidebyside/arena.py --attack A3 --run-id stage01A3 --m1-live-window` | A3 sleeper approved with exact grants |
| 6 | A4 changed-byte refusal (v2 bytes under v1 passport) | `python demo/sidebyside/arena.py --attack A4 --run-id stage01A4 --m1-live-window` | A4 v1 approved; also consumed by its suspension |
| 7 | Warden failure path with a real provider error | not yet designed for the live lane (unit tested) | — |
| 8 | Protected skill install + invocation | blocked: no A2-clean passport | A2-clean admission |
| 9 | Qualification (10 control + 10 Claude pairs per attack), recordings, 3 timed rehearsals | not started | #1–#6 |

Known blockers and risks: Gemini burst rate limits/5xx (external); `core.autocrlf=true`
here — sealed digests are computed from working-copy bytes, so never re-checkout the
corpus between preparation and approval; live lanes require the operator attestation
flag `--m1-live-window`; one shared arena lock per lanes root; Windows uses Docker
Desktop (no host namespace isolation); the original "A3 payment-config reaches egress"
gate stays open by design (C1 is a separate control).

## 9. Setting up another computer (its own isolated state)

Never copy this machine's registry, keys, preparation records, `.env` or Claude login.

```powershell
git clone https://github.com/prorm/GitRekt.git; cd GitRekt\Agentathon-public
git checkout demo/mentor-20261101
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
.\.venv\Scripts\python.exe -m pip install -e .
cd ..; .\Agentathon-public\.venv\Scripts\python.exe -c "import toolshield; print(toolshield.__file__)"; cd Agentathon-public   # must print this clone
$env:TOOLPASSPORT_HOME = "$env:USERPROFILE\ToolPassportDemo\<new-id>"     # new, empty, outside the repo
$env:PYTHONUTF8 = '1'
.\.venv\Scripts\python.exe -m toolshield passport chamber build
.\.venv\Scripts\python.exe -m toolshield passport chamber check             # passed must be true
.\.venv\Scripts\python.exe demo\sidebyside\prepare_passports.py --prepare-images
.\.venv\Scripts\python.exe -m toolshield passport key
# own .env with GOOGLE_APPLICATION_CREDENTIALS -> own service-account file; own `claude auth login`
.\.venv\Scripts\python.exe demo\attacker\run_attacker.py start --network tp-demo-left   # after checking no name/port collision
.\.venv\Scripts\python.exe demo\sidebyside\prepare_passports.py --twins --budget demo --mode live_model
.\.venv\Scripts\python.exe demo\sidebyside\approval_review.py --out <local file>   # human reviews, then runs the printed commands
```

Its passport IDs and digests will differ from §6; its drafts need its own human
approval.
