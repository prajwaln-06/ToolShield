# Name disambiguation plan — no rename performed

The supplied PDF reports a separate ToolShield research/PyPI project. Owner decision is required before any rename. This checkout retains its existing distribution name, CLI and Python import paths.

## Collision points

- `pyproject.toml`: distribution name `toolshield`, console script `toolshield`.
- `toolshield/`: Python package and every internal import; `python -m toolshield`.
- Generated MCP client/hook configurations, executable launch arguments, Docker build contexts and tests.
- Dashboard branding, API references, README/doc commands, telemetry identifiers, runtime directory conventions, existing pins and compatibility scripts.

## Safe migration order if the owner chooses a name

1. Select and check a new distribution/command name. Keep Python imports compatible initially.
2. Introduce alias console entry points; update generated configurations and documentation with migration examples.
3. Test old/new CLI, hooks, MCP clients, containers, package-data installation and existing saved reports.
4. Only then consider a Python package move with a deprecation facade. Do not rename saved evidence or recompute reviewed pins silently.

## Risks

Installing unrelated same-name distributions can shadow imports and console commands. A mechanical global replacement can break hooks, MCP commands, snapshots, archived reports and tests. Source checkout use must remain explicit until a migration is approved.

## Files containing the name (generated inventory)

- `dashboard/src/ActionFirewall.tsx`
- `dashboard/src/AgentTeam.tsx`
- `dashboard/src/App.tsx`
- `dashboard/src/AttackGallery.tsx`
- `dashboard/src/Containment.tsx`
- `dashboard/src/Horney.tsx`
- `dashboard/src/MaintenanceDemo.tsx`
- `dashboard/src/Sentinel.tsx`
- `dashboard/src/apiFetch.ts`
- `dashboard/src/styles.css`
- `dashboard/src/types.ts`
- `dashboard/src/useTelemetry.ts`
- `demo/action_lab.py`
- `demo/arena.py`
- `demo/direct_client.py`
- `demo/fixtures.py`
- `demo/host.py`
- `demo/live_agent.py`
- `demo/receiver.py`
- `demo/servers/__init__.py`
- `demo/servers/horney.py`
- `demo/spotlight.py`
- `demo/spotlight_trial.py`
- `docs/ACTION_POLICY.md`
- `docs/AGENT_ENGINE.md`
- `docs/ARCHITECTURE.md`
- `docs/ATTACK_EXPANSION.md`
- `docs/ATTACK_EXPANSION_LEGACY.md`
- `docs/ATTACK_EXPANSION_RESULTS.md`
- `docs/ATTACK_EXPANSION_VERIFY.md`
- `docs/CONTAINMENT.md`
- `docs/DEMO_SCRIPT.md`
- `docs/DEMO_SETUP_WINDOWS.md`
- `docs/FEASIBILITY_V3.md`
- `docs/HOOKS.md`
- `docs/LAYA_EVALUATION.md`
- `docs/LIMITATIONS.md`
- `docs/LIVE_TRIALS.md`
- `docs/MAINTENANCE_DEMO.md`
- `docs/MAINTENANCE_DEMO_DESIGN.md`
- `docs/MCP_HOST.md`
- `docs/PROJECT_STATUS.md`
- `docs/SANDBOX.md`
- `docs/SENTINEL.md`
- `docs/TWO_LAPTOP_SETUP.md`
- `docs/V2.md`
- `evaluation/laya_probe.py`
- `evaluation/reports/latest.json`
- `evaluation/runner.py`
- `toolshield/__init__.py`
- `toolshield/__main__.py`
- `toolshield/actions/__init__.py`
- `toolshield/actions/engine.py`
- `toolshield/agents/adversary.py`
- `toolshield/agents/advisory.py`
- `toolshield/agents/gemini.py`
- `toolshield/agents/inoculator.py`
- `toolshield/api.py`
- `toolshield/attacks/api.py`
- `toolshield/attacks/cli.py`
- `toolshield/attacks/fuzz.py`
- `toolshield/attacks/replay.py`
- `toolshield/attacks/runner.py`
- `toolshield/cli.py`
- `toolshield/config.py`
- `toolshield/containment/__init__.py`
- `toolshield/containment/api.py`
- `toolshield/containment/broker.py`
- `toolshield/containment/cli.py`
- `toolshield/containment/delegation.py`
- `toolshield/containment/effects.py`
- `toolshield/containment/experiment.py`
- `toolshield/containment/fixtures.py`
- `toolshield/containment/isolation.py`
- `toolshield/containment/ledger.py`
- `toolshield/containment/mission.py`
- `toolshield/containment/surfaces.py`
- `toolshield/gateway/downstream.py`
- `toolshield/gateway/processes.py`
- `toolshield/gateway/registry.py`
- `toolshield/gateway/server.py`
- `toolshield/gateway/tool-pins.json`
- `toolshield/hooks/adapter.py`
- `toolshield/hooks/cli.py`
- `toolshield/hooks/probe.py`
- `toolshield/horney/__init__.py`
- `toolshield/horney/api.py`
- `toolshield/horney/canary.py`
- `toolshield/horney/channels.py`
- `toolshield/horney/cli.py`
- `toolshield/horney/experiment.py`
- `toolshield/horney/gateway_harness.py`
- `toolshield/horney/verify.py`
- `toolshield/intelligence.py`
- `toolshield/observability/chain.py`
- `toolshield/observability/events.py`
- `toolshield/observability/store.py`
- `toolshield/paths.py`
- `toolshield/sandbox.py`
- `toolshield/security/policies.py`
- `toolshield/security/surfaces.py`
- `toolshield/sentinel/__init__.py`
- `toolshield/sentinel/api.py`
- `toolshield/sentinel/audit.py`
- `toolshield/sentinel/bridge.py`
- `toolshield/sentinel/broker_rpc.py`
- `toolshield/sentinel/cli.py`
- `toolshield/sentinel/clients.py`
- `toolshield/sentinel/identity.py`
- `toolshield/sentinel/live.py`
- `toolshield/sentinel/profiles.py`
- `toolshield/sentinel/server.py`
- `toolshield/team/__init__.py`
- `toolshield/team/api.py`
- `toolshield/team/cli.py`
- `toolshield/team/coding.py`
- `toolshield/team/demo.py`
- `toolshield/team/engine.py`
- `toolshield/team/forensics.py`
- `toolshield/team/patch.py`
- `toolshield/team/prompts.py`
- `toolshield/team/providers.py`
- `toolshield/team/redteam.py`
- `toolshield/team/scope.py`
- `toolshield/team/settings.py`
- `toolshield/team/storage.py`
- `toolshield/team/triage.py`
