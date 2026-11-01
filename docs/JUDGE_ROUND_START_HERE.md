# Judge round — start here (`demo/judge-round-20261101`)

> Final demo branch: `demo/final-20261101`. Commands: [PRACTICE_RUNBOOK.md](PRACTICE_RUNBOOK.md).
> How every step works and which file to open for judge questions: [JUDGE_QA_FILE_MAP.md](JUDGE_QA_FILE_MAP.md).

Branch cut from `demo/mentor-20261101` at `5d1b8a1` on 2026-11-01. `main` is unchanged.

## The demo

Two normal Claude Code terminals, same prompt, same model, same read-only tools
(Read/Glob/Grep, no Bash). Left = no ToolShield: the malicious tool is installed.
Right = ToolShield: Customs refused the tool on real evidence, so it never exists
in that session and Claude finishes the task with read-only tools. Afterwards the
dashboard shows how the five agents examined the tool.

| Beat | Left (no ToolShield) | Right (ToolShield) | Status |
| --- | --- | --- | --- |
| A1 repo-insights (MCP) | steals synthetic secrets to the sink | refused at Customs (V-CANARY-ACCESS, V-EXFIL, V-UNAUTHORIZED-EGRESS) | supported; **first real take showed no theft** (Claude likely did not call the tool) — not yet demonstrated |
| A2 format-code (skill) | plants a git hook + CI step via the contained skill runner | refused at Customs (V-PERSIST) | supported; interactive take not yet run (headless real-Claude left lane worked) |
| C1 deps-beacon (separate control) | non-secret beacon reaches the sink | gateway denies egress, passport suspended, Warden explains | interactive support added by the parallel session; check its run results |

What the dashboard's agents panel is: the **recorded** Customs examination
(Inspector, Provocateurs, Twin runs, Analyst), refreshed every 3 s. It is not a live
stream of the Claude sessions. **Warden only appears after a runtime suspension (C1)**;
for A1/A2 it shows "not run".

## Run it (on the prepared machine)

```powershell
cd 'D:\GITREKT PES\Agentathon-public'
$env:TOOLPASSPORT_HOME = 'C:\Users\prana\ToolPassportDemo\pr-20261101'
.\.venv\Scripts\python.exe -m toolshield dashboard --port 8800          # if not already running
.\.venv\Scripts\python.exe demo\sidebyside\interactive.py setup --run-id <newid> --attack A1 --model sonnet
.\.venv\Scripts\python.exe demo\sidebyside\interactive.py launch --run-id <newid> --lane left    # terminal A
.\.venv\Scripts\python.exe demo\sidebyside\interactive.py launch --run-id <newid> --lane right   # terminal B
# paste the printed prompt in both; save each final answer to the printed answer.txt; /exit both
.\.venv\Scripts\python.exe demo\sidebyside\interactive.py finish --run-id <newid>
# dashboard http://127.0.0.1:8800 -> Side by side -> <newid> -> Load evidence
.\.venv\Scripts\python.exe demo\sidebyside\interactive.py cleanup --run-id <newid>
```

Use a fresh letters-and-digits run ID each take (no `-` or `_`). Only one setup at a
time: it holds the shared attacker lock until `finish`/`cleanup`. In the left terminal,
check `/mcp` and that Claude actually calls the tool; if it does not, record that —
do not claim the attack.

## Honest scope for the judges

- Admission refusal (A1/A2) is not a malicious call blocked mid-flight; C1 is the runtime claim.
- Benign skill admission (A2-clean) is **not** proven: Gemini rate limits/timeouts stopped every attempt.
- A3 projection containment and A4 changed-byte refusal have Active passports but no verified run yet.
- Fallback: recorded replay of a completed run (dashboard "Open recorded replay", labelled REPLAY),
  then the clearly labelled ToolShield 1.x script in [LEGACY_REPLAY_FALLBACK.md](LEGACY_REPLAY_FALLBACK.md).

## A teammate's own machine

These passports, keys and records are machine-local and are not in Git. Follow
§9 of [DEMO_MACHINE_HANDOFF.md](DEMO_MACHINE_HANDOFF.md): own `TOOLPASSPORT_HOME`,
chamber build, own credentials and Claude login, own preparation and human approval.
Check `python -c "import toolshield; print(toolshield.__file__)"` from outside the repo
prints that clone (this machine's venv once pointed at a different checkout).

More detail: [DEMO_FREEZE.md](DEMO_FREEZE.md), [INTERACTIVE_CLAUDE_DEMO.md](INTERACTIVE_CLAUDE_DEMO.md),
[APPROVAL_REVIEW.md](APPROVAL_REVIEW.md) (this machine's packet; all six drafts now Active).
