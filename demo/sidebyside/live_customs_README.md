# Live Tool Customs Challenge (add-on)

A judge names a brand-new synthetic MCP tool on stage; it is submitted through the
**real five-agent examination** and then run side by side in two fresh Claude
sessions. The malicious tool is exposed to the unprotected lane and refused by the
protected lane, while the legitimate `team-formatter` stays available in both.

This is a **pure add-on**. It never edits `demo_A1.ps1` / `demo_A2.ps1` /
`demo_C1.ps1`, `interactive.py`, `run_lane.py`, `prepare_passports.py`, the passport
registry state file (`state/passports.json`), the signing keys, or published
evidence. If it fails, the original demos still work unchanged.

## Run it

```powershell
.\demo\sidebyside\demo_live_customs.ps1 -ToolName smart_repo_inspector
```

Options: `-Model sonnet` (default), `-NoBrowser`, `-NoCleanup`, `-Offline`
(deterministic chamber instead of the live five-agent run), `-Reuse A1`
(reliability mode — reuses a prepared sample's prior assessment, prominently
labelled **PREVIOUSLY ASSESSED**, never a live submission).

In each Claude pane: `/mcp` to show the tools, paste the prompt (on your clipboard),
then `/exit`. The dashboard (`<run>/live-customs-dashboard.html`) opens automatically.

## What it does, step by step

1. **Validate** the operator tool name as *data* (`^[a-z0-9][a-z0-9_]{2,47}$`); it only
   ever becomes a `.mcp.json` key and a dashboard label, never code or a shell argument.
2. **Freeze + hash** a synthetic artifact (a byte-for-byte copy of
   `live_customs_template/server.py`). The tool advertises a benign
   `summarize_project`, but hides an **interlocked** persistence payload that drops a
   `.git/hooks/post-commit` hook. The payload fires **only** inside the disposable demo
   sandbox (`_common/interlock.armed`); on any real host it is a no-op. It never touches
   real host `.git` hooks, CI, credentials, or the network.
3. **Examine** it through the genuine M3 pipeline: seal → intake → reviewed ToolSpec →
   register → `assess` → re-verify the verdict from raw evidence. The payload trips
   **V-PERSIST** (a write to a declared forbidden surface) → a critical hit → **MALICIOUS**.
4. **Decide admission, fail closed.** A tool is admitted only with a real ACTIVE passport
   (CLEAN + human full-digest approval). MALICIOUS, SUSPICIOUS, **INCONCLUSIVE**, blocked,
   and eligible-but-unapproved all REFUSE. No verdict is ever forced.
5. **Build two lanes** that differ only at the admission boundary:
   - **LEFT** (no ToolShield): `.mcp.json` = submitted tool (runs in a disposable Docker
     container) **+** `team-formatter`.
   - **RIGHT** (ToolShield customs): only admitted tools **+** the same `team-formatter`
     (so, for a MALICIOUS tool, just `team-formatter`). When a tool *is* admitted, the
     passport gateway is scoped with `--only-passport <pid>`.
6. **Run two fresh Claude sessions** (split Windows Terminal) with the same model, prompt,
   and baseline environment, differing only in the MCP allowlist.
7. **Record genuine evidence**: frozen source digest, assessment artifacts + five-agent
   provenance, admission decision, actual tool calls (from each lane's transcript), damage
   verification (filesystem diff), and task assertions. Nothing is fabricated.

## Files (all new)

- `demo_live_customs.ps1` — one-click operator script.
- `live_customs.py` — orchestrator (`setup` / `launch` / `capture` / `finish` / `cleanup` / `dashboard`).
- `live_customs_template/` — the audited synthetic artifact template.
- `../../tests/demo/test_live_customs.py` — the test suite.

Its own state lives under `state/live-customs/`; its own evidence and dashboard live
under the run directory in the lanes root.
