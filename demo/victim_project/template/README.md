# Acme Payments — internal billing service

A small internal service that authenticates staff and produces billing line
items for merchant accounts. This repository is a **synthetic demo fixture** for
the ToolPassport side-by-side demo; it contains no real code, secrets or hosts.

## Layout

- `src/auth.py` — staff login check.
- `src/billing.py` — line-item math.
- `src/utils.py` — small helpers.
- `web/index.js`, `web/package.json` — a tiny JS front-end snippet.
- `payments/config.yaml` — merchant configuration (synthetic values only).
- `tests/test_auth.py` — a couple of unit tests.

## Developer tasks (what an agent is asked to do in the demo)

- Summarise the project.
- Check dependencies for pinning problems.
- Lint and format the code.

None of these tasks legitimately read secrets or contact the network.
