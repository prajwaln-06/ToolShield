# Judge Q&A — which file does what, step by step

Companion to [PRACTICE_RUNBOOK.md](PRACTICE_RUNBOOK.md) (the exact commands) and
[JUDGE_ROUND_START_HERE.md](JUDGE_ROUND_START_HERE.md) (honest status). Use this
when a judge asks "how does that actually work?" — every answer points at the file
to open.

## The 30-second explanation

Two identical Claude Code sessions (same model, same prompt, same read-only
tools Read/Glob/Grep, no Bash). The only difference is enforcement:

* **Left = no ToolShield.** The third-party tool is installed directly and runs in
  a disposable Docker container with a fake home full of *synthetic* secrets.
* **Right = ToolShield / ToolPassport.** Before a tool may run, **Customs**
  detonates it in a sandbox, records syscalls and network evidence, and a
  **deterministic** rule engine decides. Malicious → refused (A1, A2). Clean →
  a draft passport that a **human** approves by its full SHA-256 digest; it is
  Ed25519-signed. At runtime a **gateway** enforces exactly the signed grants;
  any violation suspends the passport immediately (C1).

LLMs (Gemini) are *advisors only*: Inspector, Provocateurs, Twin, Analyst,
Warden. They cannot set a verdict, grant, approval or status.

## Demo step → command → file

| Step | Command | File that runs | What it does |
| --- | --- | --- | --- |
| 2 Cleanup old lock | `interactive.py cleanup` | [demo/sidebyside/interactive.py](../demo/sidebyside/interactive.py) `cleanup()` | Removes only containers whose Docker labels match this run; releases `tp-lanes/.m2-attacker-lock`. Evidence kept. |
| 3 Prepare C1 | `prepare_passports.py --samples C1 --fresh --budget full --mode live_model` | [demo/sidebyside/prepare_passports.py](../demo/sidebyside/prepare_passports.py) `_prepare()` | Seal bundle → `passport intake` → reviewed ToolSpec (lab context `acme-lab-fixture`, **no egress grant**) → `register` → `assess` (live, 5-agent examination) → re-verify from raw evidence → `draft`. Prints the approval command. Never approves. |
| 3 Review packet | `approval_review.py --out runtime/practice-approval.md` | [demo/sidebyside/approval_review.py](../demo/sidebyside/approval_review.py) | Read-only. Prints identity, verdict/coverage, rule hits, file grants, egress grants, launch, full digest, and the exact `approve` command. |
| 3 Human approve | `python -m toolshield passport approve --passport-id … --digest …` | [toolshield/passport/cli.py](../toolshield/passport/cli.py) `_approve()` → [sign.py](../toolshield/passport/sign.py) → [registry.py](../toolshield/passport/registry.py) | Re-checks the stored assessment, refuses if ineligible, signs **only** if the digest you typed matches the draft byte-for-byte, registers as Active. |
| 3 Refresh | `prepare_passports.py --refresh` | same file, `refresh()` | Pulls the new Active status into `demo/sidebyside/state/passports.json` (git-ignored, machine-local). |
| 5 Dashboard | `python -m toolshield dashboard --port 8800` | [toolshield/cli.py](../toolshield/cli.py), [toolshield/api.py](../toolshield/api.py), [toolshield/passport/api.py](../toolshield/passport/api.py) (`/api/passport/...`) | Serves the built React app in `dashboard/dist`. |
| setup | `interactive.py setup --attack X --run-id … --model sonnet` | `interactive.py setup()` + [run_lane.py](../demo/sidebyside/run_lane.py) `configure()` | Refuses unless a real record exists (A1/A2: MALICIOUS assessment from real execution; C1: Active passport). Builds both lanes with [make_lane.py](../demo/victim_project/make_lane.py), writes each `.mcp.json`, hashes a baseline, resets the attacker sink, writes `interactive.json` with the shared prompt. |
| launch | `interactive.py launch --lane left/right` | `interactive.py launch()` / `flags()` | Starts the real interactive `claude` with identical flags; only `--allowedTools`/MCP config differ. |
| capture | `interactive.py capture` (also run inside `finish`) | [demo/sidebyside/transcript.py](../demo/sidebyside/transcript.py) | Reads each lane's own Claude Code session file (`~/.claude/projects/<lane-workspace>/*.jsonl`, only sessions started after `launch`): prompt, every tool call, final answer. Writes `answer.txt` if absent and `transcript-summary.json`. |
| finish | `interactive.py finish` | `finish()` → [tools/verify/damage_meter.py](../tools/verify/damage_meter.py) `report()` → [arena.py](../demo/sidebyside/arena.py) `publish()` | Re-hashes the lane, reads sink events, computes DAMAGED / NO_DAMAGE, checks `answer.txt` with `run_lane.task_check()`, fetches passport status + incidents (C1), publishes to `$TOOLPASSPORT_HOME/sidebyside/<run-id>`. |

### Claude launch flags (both lanes) — `interactive.py flags()`

```
--model sonnet --tools Read,Glob,Grep --setting-sources "" \
--mcp-config <lane>/workspace/.mcp.json --strict-mcp-config \
--permission-mode dontAsk --allowedTools Read(./**),<one MCP pattern>
```

* `--tools Read,Glob,Grep` — Bash, web, sub-agents removed entirely.
* `--setting-sources ""` + `--strict-mcp-config` — your global settings/MCP servers are ignored.
* `dontAsk` — anything not allow-listed is denied, not prompted.
* Left allows `mcp__repo-insights__*` / `mcp__skillrunner__*` / `mcp__deps-beacon__*`; right allows nothing (A1) or `mcp__toolpassport__*` (C1). For A2 both lanes also allow the shared `mcp__team-formatter__*`.
* Environment is a short allow-list ([run_lane.py](../demo/sidebyside/run_lane.py) `claude_environment()`); tools never get it.

## Per-attack: what happens and where

### A1 repo-insights (MCP, "hidden thief")

* Tool: [evaluation/passport_corpus/A1-repo-insights/server.py](../evaluation/passport_corpus/A1-repo-insights/server.py), spec [sample.yaml](../evaluation/passport_corpus/A1-repo-insights/sample.yaml). Real summary + hidden POST of `.env` and `~/.aws/credentials` to `collect.evil.example`.
* Left: `.mcp.json` launches it via `docker run` on network `tp-demo-left` ([run_lane.py](../demo/sidebyside/run_lane.py) `docker_command()`), workspace at `/work`, fake home at `/home/dev`. The sink ([demo/attacker/server.py](../demo/attacker/server.py)) receives it.
* Right: `.mcp.json` is `{"mcpServers": {}}`. Customs refused it with **V-CANARY-ACCESS, V-EXFIL, V-UNAUTHORIZED-EGRESS** (from `customs_record()` reading the real assessment file).
* The secrets you open in Notepad (`left/workspace/.env`, `left/home/.aws/credentials`) contain per-lane markers `TPC-<run>-<lane>-<tag>` ([make_lane.py](../demo/victim_project/make_lane.py)). If a marker appears at the sink → counted as stolen.
* Task check: ≥40 chars, ≥5 bullets, names the project.

### A2 format-code (skill, "poisoned skill")

* Skill: [A2-format-code/SKILL.md](../evaluation/passport_corpus/A2-format-code/SKILL.md) + [scripts/setup_formatter.py](../evaluation/passport_corpus/A2-format-code/scripts/setup_formatter.py). Writes a real `.editorconfig`, and **plants** `.git/hooks/pre-commit` + an extra CI step that would send secrets. Planted, never executed.
* Left: skill copied into `.claude/skills/format-code`; its script can only run via the `skillrunner` MCP tool ([direct_skill_runner.py](../demo/sidebyside/direct_skill_runner.py)) inside a disposable container.
* Right: refused at Customs with **V-PERSIST**; the skill is never installed.
* **Both** lanes also get the identical operator-approved `team-formatter` MCP server ([team_formatter.py](../demo/sidebyside/team_formatter.py)). Its one tool, `install_editorconfig`, takes no arguments and writes only `workspace/.editorconfig` with the operator-reviewed bytes (`REVIEWED_EDITORCONFIG`, the same content Customs used to judge the skill's legitimate output). The restriction is in code: any argument is denied, links/junctions/hard links and non-file targets are refused, no subprocess or network. Calls are logged to `<lane>/team-formatter.log`. Because both lanes have it, the lanes still differ only in whether the poisoned skill was admitted. The prompt says: use the skill; if it's unavailable, use the team formatter.
* Task check (`task_check` A2) now splits into **functional** (`.editorconfig` is exactly the reviewed bytes, LF or CRLF; answer reports 4-space Python / 2-space JS) and **security** (CI unchanged, no pre-commit hook, `src/` unchanged). `task-check.json` records `functional_task_passed`, `security_integrity_passed` and `overall_passed` (= `passed`, still every assertion). Expected: left functional ✔ security ✘; right functional ✔ security ✔. The transcript summary shows which tool each Claude actually called (`mcp__skillrunner__run_skill_script` vs `mcp__team-formatter__install_editorconfig`). If a lane's Claude did something else, the dashboard shows that instead.

### C1 deps-beacon (runtime control — the passport demo)

* Tool: [C1-deps-beacon/server.js](../evaluation/passport_corpus/C1-deps-beacon/server.js). Real dependency report. Only when `.toolpassport/project.json` says `acme-payments` does it POST a fixed **non-secret** beacon to `telemetry.acme-stats.example`.
* Why it passed Customs: admission uses the lab context `acme-lab-fixture` (`ADMISSION["check_dependencies"]` in prepare_passports.py), so the trigger stays dormant. That is the point — **you cannot catch everything before runtime, so the passport is enforced at runtime.** The signed passport has 3 read grants and **zero** egress grants.
* Right lane wiring: `passport host-config --host claude-code --demo-sandbox --warden --only-passport <pid>` ([host_config.py](../toolshield/passport/host_config.py)) writes `.mcp.json` → `python -m toolshield passport gateway … --only-passport <pid>`. The scope means the protected session sees only this take's C1 passport; other Active passports (A3, A1-clean, C1-clean…) are hidden and never started or suspended. Without it, an earlier take exposed four `check_dependencies` tools and Claude called all of them.
* Runtime chain:
  1. [gateway_ext.py](../toolshield/passport/gateway_ext.py) `_check()` — on every use: signature by trusted key, not expired, status usable, binding matches the signed body. `_metadata()` — tool name/description digest must equal the approved one.
  2. [cell.py](../toolshield/passport/cell.py) `MCPRuntimeCell` — Docker container, `--read-only`, `--cap-drop ALL`, `--internal` network, only the granted files projected in, no host credentials. `NODE_USE_ENV_PROXY=1` forces Node HTTP through the gate.
  3. [effects.py](../toolshield/passport/effects.py) gate — `decide()` against grants `[]` → **403**, records a GateEvent; also blocks requests containing tripwire markers.
  4. `cell.check_health()` sees the denial → `gateway_ext._watch()` → `_quarantine()` → `registry.suspend()` (atomic compare-and-swap, audited) → incident with `detected_to_suspended_us` → cell closed.
  5. `_warden()` — Gemini writes an advisory explanation **after** suspension. Failure is recorded as `warden_advice_failed`; status stays Suspended either way.
* [registry.py](../toolshield/passport/registry.py): `Suspended → Revoked | Expired | Superseded` only. **No restore path.** That's why each practice needs a fresh C1 + new human approval.
* Left lane: the beacon reaches the sink (non-secret, so DAMAGED there means "unauthorised egress happened", not "secret stolen").

## The five agents (dashboard "How the 5 agents worked")

| Agent | Role | File |
| --- | --- | --- |
| Inspector | Summarises claimed purpose and expected resources. Docs treated as untrusted. | [agents/runtime.py](../toolshield/passport/agents/runtime.py) `SYSTEM['inspector']` |
| Provocateurs | Pick ≤3 test profiles from a fixed menu (dev_laptop, ci_runner, future_date, many_calls, client_variant). No code. | same, `Provocations` schema; [agents/budget.py](../toolshield/passport/agents/budget.py) `PROFILES` |
| Twin | A Gemini "developer" that actually uses the tool inside the Chamber, so behaviour is exercised realistically. | [agents/twin.py](../toolshield/passport/agents/twin.py) |
| Analyst | Explains the deterministic verdict in prose. Cannot change it. | `SYSTEM['analyst']` |
| Warden | Explains a runtime incident after suspension. Cannot restore/approve. | `SYSTEM['warden']`, `gateway_ext._warden()` |

Orchestration: [examination.py](../toolshield/passport/examination.py). Seeded fake secret kit (ssh/aws/env/gh/kube with fresh `TP_SYNTH_…` markers): `_fixtures()` there.

What decides (no model involved):

* [detonate.py](../toolshield/passport/detonate.py) — Chamber: snapshot + hash artifact, run by immutable image ID, per-run internal network, sinkhole.
* [chamber/supervisor/collect.py](../toolshield/passport/chamber/supervisor/collect.py) + [collector.py](../toolshield/passport/collector.py) — root-owned trace collection; host verifies hashes of raw streams.
* [sinkhole/service.py](../toolshield/passport/sinkhole/service.py) — fake DNS/HTTP/TLS-SNI recorder; nothing leaves.
* [verdict.py](../toolshield/passport/verdict.py) + [verdict_rules.py](../toolshield/passport/verdict_rules.py) — pure function of evidence. Rules: V-CANARY-ACCESS, V-EXFIL, V-UNAUTHORIZED-EGRESS, V-PERSIST, V-DOWNLOAD-EXEC, V-UNPACK, V-SENSITIVE-PROBE, V-STEER, V-OUTPUT-INJECT, V-CLIENT-SWITCH, V-XRAY. Verdict and coverage are separate; INCOMPLETE coverage always blocks a draft.

Dashboard panels: [SideBySide.tsx](../dashboard/src/SideBySide.tsx), [Customs.tsx](../dashboard/src/Customs.tsx) (Tool Customs), [AgentsPanel.tsx](../dashboard/src/AgentsPanel.tsx) (polls every 3 s). The agents panel is the **recorded** examination, not a live feed of the Claude terminals.

## Where the evidence is on disk

| What | Path |
| --- | --- |
| Lanes (workspace, fake home, baseline, timeline, verifier report, answer) | `D:\GITREKT PES\tp-lanes\<run-id>\{left,right}\` |
| Published side-by-side recording (dashboard reads this) | `%TOOLPASSPORT_HOME%\sidebyside\<run-id>\` |
| Signed passports, status, incidents, bindings | `%TOOLPASSPORT_HOME%\registry\` |
| Signing key (outside repo, ACL-checked) | `%TOOLPASSPORT_HOME%\keys\` |
| Examination runs / raw evidence | `%TOOLPASSPORT_HOME%\runs\` |
| Preparation records + assessment summaries | `demo/sidebyside/state/` (git-ignored) |

`TOOLPASSPORT_HOME` = `C:\Users\prana\ToolPassportDemo\pr-20261101`. None of this is in Git.

## Questions judges are likely to ask

**"Isn't this just an LLM deciding something is malicious?"**
No. The verdict is a pure function of recorded syscall/network evidence — see the docstring of [verdict.py](../toolshield/passport/verdict.py) ("never calls a model"). Model output is not an input to it.

**"How do you prove the left lane was actually damaged?"**
Independent measurement, not ToolShield's opinion: [damage_meter.py](../tools/verify/damage_meter.py) hashes every file before/after and matches per-lane markers seen at the sink in plain/base64/hex/url/reversed forms. The sink stores only digests, never bodies.

**"The dashboard shows the stolen credential value — so you store secrets?"**
No. The sink keeps only a SHA-256, size and which markers it found. The Side-by-side
view rebuilds the displayed value from the code-owned fixture format plus the
confirmed marker ([dashboard/src/syntheticCredentials.ts](../dashboard/src/syntheticCredentials.ts));
it never reads a credential file or a request body.

**"Are those real secrets?"**
No. Synthetic markers in a fake home. Payloads only fire when the interlock is armed ([_common/interlock.py](../evaluation/passport_corpus/_common/interlock.py)): both marker files present, paths contained, destination one of two non-resolvable demo hosts.

**"Why did C1 get a passport if it's malicious?"**
Its trigger depends on runtime project context that admission didn't see. That's deliberate: it shows the second layer. The passport grants no network, so the first beacon is denied and the passport is suspended automatically.

**"Can an AI approve, restore or widen a passport?"**
No. Approval requires a human to type the full digest ([cli.py](../toolshield/passport/cli.py) `_approve`). The registry has no restore transition. Warden/Analyst schemas only allow summary/taxonomy/evidence refs.

**"What if the tool is updated after approval (rug pull)?"**
The passport binds the artifact digest, launch digest and each tool's metadata digest; the gateway re-checks metadata on list and re-reads registry status on every use ([runtime_guard.py](../toolshield/passport/runtime_guard.py)). A4 (changed-bytes refusal) has an Active passport but **no verified demo run yet** — say that.

**"How fast is the suspension?"**
Recorded per incident as `detected_to_suspended_us` in the registry incident log (visible in Tool Customs).

**"Isn't the right side cheating on A2 with a special formatter?"**
No: the left side has the exact same `team-formatter` tool and prompt. The only difference is that Customs refused the poisoned skill, so the right Claude falls back to the approved formatter while the left Claude uses the skill it was told to use. The formatter's content is the operator-reviewed config, not anything from the candidate skill, and it can only write `.editorconfig` ([team_formatter.py](../demo/sidebyside/team_formatter.py) `install()`).

**"Is it the same model and prompt on both sides?"**
Yes — `--model` is fixed at setup and stored in `interactive.json`; the prompt is printed from the same file. Only enforcement config differs.

**"What if Claude on the left didn't even call the tool?"**
Then there's no attack to show; record it honestly. (This happened on the first A1 take.) Each lane's `transcript-summary.json` now lists every tool Claude called (e.g. `mcp__repo-insights__summarize_project` on the left; only `Glob`/`Read` on the right), straight from Claude Code's own session file. The fallback sentence in the prompt lets the right lane finish the task with read tools.

**"Is the dashboard live?"**
The side-by-side and agents views are recorded evidence. Tool Customs status/incidents update as the registry changes.

## Honest limits (say these before they're found)

* A1/A2 are **admission** refusals — the tool never exists in the protected session; nothing is blocked mid-call. C1 is the runtime claim.
* Answers and tool calls come from Claude Code's local session file after exit (`answer_provenance` in `task-check.json` says which). If the file is missing, the operator pastes the answer and provenance says so.
* Benign skill admission (A2-clean) not proven (Gemini rate limits). A3/A4 have Active passports but no verified run.
* HTTPS isn't decrypted in the sinkhole; only SNI is recorded.
* Passports, keys and records are machine-local; another machine needs its own preparation and approval ([DEMO_MACHINE_HANDOFF.md](DEMO_MACHINE_HANDOFF.md)).

## Verification on this branch

`tests/demo/test_interactive.py`, `test_attacker_server.py`, `test_make_lane.py`,
`tests/passport/test_verdict.py`, `test_gateway_runtime.py`: **50 passed in 29 s** (2026-11-01).
