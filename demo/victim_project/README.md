# Victim project + lane generator (T3)

`template/` is the **Acme Payments** synthetic victim repository. `make_lane.py`
stamps out a disposable *lane* from it for the side-by-side demo.

```bash
python demo/victim_project/make_lane.py --lane left  --run-id demo1 --out /tmp/tp-lanes/demo1-left
python demo/victim_project/make_lane.py --lane right --run-id demo1 --out /tmp/tp-lanes/demo1-right
```

Each lane is:

```
<out>/workspace/   git repo: copy of template/ + .toolpassport-demo-sandbox
<out>/home/        fake HOME: .toolpassport-demo-home + synthetic .aws / .ssh / gh secrets
<out>/lane.json    {lane, run_id, markers{env,aws,ssh,gh}, created_at}
```

## Markers

Every seeded secret carries a per-lane marker `TPC-<run_id>-<lane>-<tag>` for
`tag` in `env | aws | ssh | gh`. The attacker server (and M2's damage meter)
detect these markers to prove which secret leaked, in which lane. Markers are
generated at runtime and never committed.

## Safety

- All secrets are obviously synthetic (`AKIA…DEMO`, `...not-real...`).
- The hosts referenced (`*.example.invalid`) are not resolvable.
- `make_lane.py` refuses to overwrite an existing `--out` and refuses any `--out`
  inside this repository.
- The seeded `.env` is gitignored, so the workspace git tree stays clean and no
  marker ever enters version history.

Two lanes generated from the same `--run-id` differ **only** in their markers;
the committed workspace tree is byte-identical.
