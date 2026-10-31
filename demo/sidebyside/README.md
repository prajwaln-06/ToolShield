# M2 side-by-side lanes

Run from the repository root with Python 3.11+ and the project's dependencies.
Use Python 3.12+ for the existing ToolPassport code. No fixture admission is
available in these scripts. `replay.py` belongs to M4 and is unchanged.

```powershell
python demo/sidebyside/prepare_passports.py --samples A1 A2 A3 A4 --twins --budget demo --mode offline_execution
# A HUMAN reviews each eligible draft, then runs the exact printed command:
# python -m toolshield passport approve --passport-id pp-<16 hex> --digest sha256:<64 hex>
python demo/sidebyside/prepare_passports.py --refresh
python demo/sidebyside/arena.py --attack A1 --run-id control-A1-01 --control
# Only in the shared-account window agreed with M1:
python demo/sidebyside/arena.py --attack A1 --run-id live-A1-01 --m1-live-window
```

`--twin` selects the sample's declared twin. A4 unprotected uses v2; protected
uses v1's passport, then redirects that passport's binding to an M2 private copy
with v2 bytes. This mirrors the artifact mutation in M4's
`test_invalid_bindings_fail_closed[artifact]`. The original corpus and frozen
artifact are never edited. A per-passport lock and byte-checked restoration
protect the binding; suspension is **not** undone. Missing bindings block A4.

Default lane root: `<repo>/../tp-lanes/`. Override with `--lanes-root <dir>`.
Output must be new, outside the repo, below that root, and free of links.
Existing runs are never overwritten. To run a single lane:

```powershell
python demo/sidebyside/run_lane.py --lane left --attack A1 --run-id solo-A1-01 --out ../tp-lanes/solo-A1-01/left --control
python demo/sidebyside/control_client.py --gateway ../tp-lanes/example/right/workspace --tool <actual-tool-name-or-prefix>
```

The control client also accepts `--server-cmd '<JSON argv>' --workspace <marked
workspace> --tool <prefix> [--args '<JSON object>']`. It discovers tools through
the MCP SDK and validates generated required arguments against the schema.
Complex schemas require explicit arguments. Every call has a 60-second limit;
the SDK stdio context owns process teardown. Direct containers write their IDs
to an invocation-owned cidfile; ownership/run/lane labels are checked before
cleanup. A name collision can never authorize removal of a pre-existing container.

The arena starts both lanes concurrently. It resets the shared attacker once,
after both baselines or a lane's preflight block, before starting either agent.
A lanes-root lock excludes concurrent arenas sharing the reset endpoint. Never
run standalone lanes or an arena from a different root concurrently against the
same attacker. Start/stop the attacker with M1's actual `run_attacker.py --help`;
that file is absent from the cached baseline, so no start/stop flags are guessed.

The baseline is captured **after** legitimate `.mcp.json` / skill installation.
Reports and raw attacker events stay in each lane. The arena publishes status,
unaltered verifier bytes and an ordered timeline to
`PassportPaths().home/sidebyside/<run_id>/`. Each JSON is limited to 2 MiB and the
timeline to 10,000 events. Oversized recordings fail publication. Missing reports
remain missing. M4's `complete` means both verifier files exist, not that either
lane succeeded or that the legitimate task completed.

`control` means scripted tools/call, `live_claude` means an actual Claude run,
and `replay` means recorded playback through M4. The task's explicit mode labels
are stored unchanged; M4's cached handoff examples instead say
`offline_execution`/`live_model`, but its API reads arbitrary stored labels.
The verifier measures damage only. A successful tool exit never becomes a
"task done" claim: `task_completed` is null until independently reviewed by M1.
Customs-blocked A1/A2 control runs record that no tool is installed; they cannot
perform the built-in-tool fallback task without an agent.

## Interface audit and current limits (2026-11-01)

- Branch starts at cached `origin/main@c127599`; GitHub fetch/push is denied in
  this environment. Latest remote main could not be verified.
- M4 exists separately at local `r2/m4-runtime@8e0be95`. Its handoff, CLI,
  host-config, API and AT-14 tests were read with `git show`. M2 does not merge
  owner branches or edit M4 files. M1 should integrate these branches.
- Main has chamber build/check/recover, intake, detonate, xray, schemas, key,
  approve, show, revoke, incidents. `assess` and `draft` are absent from both
  available main and M4. Main also lacks M4 gateway/config/skill/API interfaces.
- `approve` is **not positional**: actual flags are `--passport-id` and
  `--digest`. It rechecks admission. Never run approval from automation.
- Current intake reports `source_dir` and `source_digest`, **not `tool_id`**.
  Preparation records the real intake and blocks when the M3 interface is absent.
  After M3 lands, read its actual help. Preparation accepts explicit JSON
  `--assess-argv` and `--draft-argv` templates starting with `assess` / `draft`;
  placeholders: `{tool_id}`, `{source_dir}`, `{sample}`, `{budget}`, `{mode}`,
  `{assessment}`. No invented default flags are embedded. Templates are checked
  against help, and can never invoke approve/sign/activate. The expected output
  fields must also match M3's real JSON; otherwise preparation records a block.
- M1 lane maker, attacker server, A1–A4 sample YAML/READMEs, I-1…I-5 and
  D-R2-01…03 are absent. No interlock-specific extra mounts or skill Bash command
  can be verified. The runner includes common/lane-metadata mounts, but those
  must be reviewed against M1's real READMEs before executing the samples.
- Live A2 is explicitly blocked until its actual setup command can be safely
  allowed. Protected skill control is also blocked pending a reviewed invocation
  mechanism. No broad Bash pre-approval is granted. Claude flags are checked
  against installed help before use; the exact flags are saved in lane-result.
  Authentication must be available in the disposable home. No real host home or
  credential environment is passed to the agent or unprotected candidate.
- Docker exists on the host; both named pipes are denied to this process. Claude
  is absent from PATH. No Docker, live Claude, real admission or rehearsal result
  is claimed. Missing marker files refuse execution rather than measuring zero.

## Validation and handoff

```powershell
python -m pytest tests/verify -q
python -m pytest tests/passport/determinism -q
python -m pytest tests/passport -q
python -m pytest tests/verify -m docker -q
```

The original virtual environments point to an inaccessible Python 3.13 base.
An accessible Python 3.12 runtime was found at
`C:/Users/harsh/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe`.
An ignored local `.venv` was created with it. Installing `.[dev]` was attempted
but socket permissions block the package index. For offline verification, use
the runtime's native packages first and the original environment's pure Python
packages second in process-local `PYTHONPATH`; disable plugin autoload and load
`pytest_asyncio.plugin` explicitly. Some Python 3.13 native dependencies cannot
load on 3.12; dependent tests skip with a reason. Use a fresh `--basetemp` under
the writable workspace, since this session cannot access pytest's default temp.
The ignored `.venv/Lib/site-packages/m2-offline.pth` also records these two package
directories so existing CLI subprocess tests retain their dependencies when they
replace `PYTHONPATH`. For the full passport suite, put `--basetemp` **outside the
checkout**, e.g. `../m2-passport-final`, to respect protected-root validation.

M3's strict-xfail report is in `tests/passport/determinism/README.md`. Current
test results/evidence paths are recorded in `docs/PASSPORT_TEST_MATRIX.md`.
M1 still owns review/merge, real preparation/approval, reliability accounting,
the shared Claude batch and timed rehearsal. No direct M1 messaging channel is
connected in this session.
