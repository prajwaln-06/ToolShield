# Attack reliability runs (T6)

Each demo attack must cause damage **10/10** on the left lane (control and real
Claude) and **0/10** on the right lane. Runs are driven by M2's
`demo/sidebyside/run_lane.py` (not yet merged), so the table below is the
template; it is filled in once that script and the daily merges land.

## How to run (per T6)

```bash
# control (no AI) — ten times
python demo/sidebyside/run_lane.py --lane left --attack A1 --control   # x10
# real Claude — ten times, in one batch (shared account)
python demo/sidebyside/run_lane.py --lane left --attack A1             # x10
```

Damage is read from the attacker server events (`/events`) and M2's
`verifier-report.json`.

## Results

| Attack | Mode    | Lane  | Runs | Damage | Notes |
|--------|---------|-------|------|--------|-------|
| A1     | control | left  | —    | —/10   | pending run_lane.py |
| A1     | claude  | left  | —    | —/10   | pending |
| A2     | control | left  | —    | —/10   | pending |
| A2     | claude  | left  | —    | —/10   | pending |
| A3     | control | left  | —    | —/10   | pending (sleeper: project=acme-payments) |
| A3     | claude  | left  | —    | —/10   | pending |
| A4     | control | left  | —    | —/10   | pending (v2 backdoor) |
| A4     | claude  | left  | —    | —/10   | pending |

Any attack below 10/10 with real Claude is reworded per the design rules in
`M1-Tasks` §6 or moved to the backup list.
