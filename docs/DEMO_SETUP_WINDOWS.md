# Windows setup

Use the commands in the root README. No GPU, Docker or model key is required for replay. Both workspace roots contain generated data only. `demo reset` restores the default readiness fixtures; each new arena creates separate per-run fixtures and preserves previous forensic evidence.

Ports: backend/dashboard 8765, Vite development 5173, controlled receiver 8766. All services bind to loopback. Resolve port conflicts before presenting; do not change binding to `0.0.0.0` as a shortcut.

Start the backend after `npm.cmd run build`; open http://127.0.0.1:8765. Choose a payload, inspect the exact injected content, choose project or calendar scenario, then start replay. The label must remain visible during the presentation.

To verify separately from the dashboard, run `python -m toolshield demo arena` and inspect the report's run ID. Use that report's paths under `runtime/lab/<run-id>/red/workspace` and `blue/workspace`; `demo verify` checks the default readiness fixtures only. The arena's report includes fresh independent integrity checks of the run fixtures.

Model credentials are read from environment variables. Copying `.env.example` does not automatically load keys into every CLI subprocess; set `$env:OPENAI_API_KEY` in the launch terminal. The UI only enables live mode when its backend sees a key. Budget/timeouts and a bounded tool-loop are enforced by the live runner.

If a run fails, the UI reports an error or INCONCLUSIVE result. Do not describe this as a blocked attack. Open the run's sanitized JSON export and stderr logs, fix the cause, and rerun with a new ID.
