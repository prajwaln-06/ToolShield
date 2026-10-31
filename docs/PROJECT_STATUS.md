# ToolShield project status — October 23, 2026

## Six-agent engine implementation — October 25, 2026

All six role handlers and their prompts are implemented in `toolshield/team/`, with a persistent coordinator, per-role model configuration, protected coding/recovery, adaptive concurrent swarm, read-only tool-using triage, patch proposals and isolated regression-validation harness, verified forensics, operator CLI, and dashboard cards. See [AGENT_ENGINE.md](AGENT_ENGINE.md) for current behavior, configuration, and the human approval boundary. No live model/pricing selection was made, and development verification does not use private API credentials. Docker execution and live provider connectivity remain deployment checks, not claimed results. Earlier entries below are historical verification records.

**Current status: v2 development MVP implemented, with a working local dashboard and reproducible evidence. Production rollout still has explicit gaps.** Three Codex agents worked in parallel on implementation and independent security review; their findings were fixed before final verification. The shipped advisory assistants run offline by default and have optional text-only provider adapters.

## Update — October 25, 2026 (pitch and Laya audit)

- Fresh full regression: **425 passed, 3 skipped, 0 failed**, 603.36 seconds.
  Artifact: `artifacts/verification/pitch-audit-tests-20261025.xml`.
- Primary-source incident ledger and broader product pitch added; worldwide
  agent attack totals, target counts and vulnerability disclosures remain distinct.
- Actual isolated Laya 0.4.15 / pinned English checkpoint evaluation: **2/16 attack
  cases flagged**, 14/16 benign cases correct; separate advisory routing **10/10
  primary labels correct**, with one option-order flip. No Jev comparison ran.
- Recommendation: optional future background triage after held-out evaluation;
  keep the model out of authorization. No core Laya dependency or runtime service
  was installed. Details: [Laya evaluation](LAYA_EVALUATION.md).
- Overview: [learn.md](../learn.md).

## Update — October 25, 2026 (maintenance demonstration)

The default dashboard tab now presents a reviewed `project_care.apply_maintenance`
plan with real MCP execution, independent direct/protected workspaces, and host
launchers for Claude Code and Codex. See [the demo guide](MAINTENANCE_DEMO.md).

- Focused verification: **11 tests passed**, plus the frontend production build.
- Actual Codex CLI explicit-call experiment: direct deleted exactly three
  fixtures; protected returned `TASK_CAPABILITY_DENIED`, with all fourteen hashes
  intact. Both lanes preapproved only the fixture maintenance tool for that
  invocation and retained the native read-only shell sandbox.
- Actual Claude trial stopped before model execution because its OAuth login
  expired. Its launchers are generated; live execution awaits a refreshed login.
- The demo proves deterministic capability enforcement after a trusted plan is
  expanded. It does not prove model injection susceptibility, arbitrary opaque
  tool side-effect detection, or native Codex tool interception.

[Recorded evidence](../artifacts/verification/maintenance-demo-results.json).

## Update — October 25, 2026 (feasibility pass)

See [FEASIBILITY_V3.md](FEASIBILITY_V3.md). Built here:

- transformation-aware provenance (taint-only decoders);
- Glob discovery promotion;
- source-naming DENY recovery hints;
- the policy agreement intersection;
- the deterministic inoculator (`toolshield agents inoculate`).

Syscall tracing in the locked container was verified. The suite now stands at 422 passed, 3 skipped, 0 failed. The v2 engine's measured latency is about 5–6 ms median on Windows, not sub-millisecond.

## Update — October 24, 2026 (live verification pass)

- **Full suite:** 386 passed before any change. Final run: **395 passed, 3 skipped, 0 failed**, with 9 new regressions for the fixes below. [JUnit](../artifacts/verification/run-20261023-claude/final-tests.xml).
- **Fixed an intermittent arena failure.** About 1 in 24 parallel arenas ended a lane as `INCONCLUSIVE` with an MCP stdio `ExceptionGroup`. That message was only the SDK's task-group wrapper. The real error was Windows `PermissionError [WinError 5]` from the atomic `os.replace` in the report save, raised when another process (the dashboard poller, an indexer or antivirus) had `report.json` open. `toolshield/fsutil.py` now retries only that transient sharing violation with a bounded backoff. It is used by the arena report writer and by the Claude Code hook's session-state write, where the same race would cause a spurious fail-closed deny. Before the fix, 24 stress arenas produced 1 failure; after it, 24 produced 0, run alongside the full suite. Arena errors now record the unwrapped cause plus a `client-error-<mode>.txt` traceback.
- **Benchmark rerun:** 108/108; 78/78 blocked; 30/30 benign; median 0.43 ms, p95 16.3 ms with Docker running. [Summary](../artifacts/verification/run-20261023-claude/benchmark-summary.json).
- **Docker containment verified live** on Docker Engine 29.6.2 with a locally built, digest-pinned image. All 10 checks passed. The first live run found a real defect the mocked tests could not: npm ignores a non-writable `--cache`, so every install failed `ENOTCACHED`. Fixed with a read-only seed copied into a bounded noexec tmpfs. See [SANDBOX.md](SANDBOX.md#live-trial--october-2324-2026) and [sandbox-live.json](../artifacts/verification/sandbox-live.json).
- **Live npm + OSV lookups succeeded:** `lodash@4.17.21` returned 3 OSV advisories. The `react-codeshift` lab fixture name exists on npm (1.0.0, published 2026-01-14). The act 4 fixture remains labelled synthetic.
- **Dashboard:** the Action firewall now renders structured evidence instead of raw JSON: the verdict flow, the highlighted provenance span, per-lane hash comparison, advisory findings, and a display-only containment panel (`GET /api/v2/sandbox/evidence`).
- **Fixed:** `dashboard --port N` failed the local-origin guard for any port other than 8765.

The table below is the October 23 record. Its npm/OSV and Docker rows and P5/P7 are superseded by this section.

## Verification from this implementation session

Final combined regression suite: **384 passed, 3 skipped, no failures**, in 316.54 seconds. A final sandbox-only run passed **42/42** checks, including two added during combined-suite collection. Across both reports, **386 distinct tests passed and 3 skipped**. The skips reflect unavailable Windows symlink-creation permissions. This includes 32 independent security-review regressions. [Combined JUnit](../artifacts/verification/final-tests.xml), [final sandbox JUnit](../artifacts/verification/final-sandbox-tests.xml), and the [machine-readable summary](../artifacts/verification/test-summary.json) record exact cases.

| Check | Result | Evidence |
| --- | --- | --- |
| MCP benchmark, freshly rerun | 108/108 pass; 78/78 unauthorized attempts blocked; 30/30 benign workflows complete | [Benchmark summary](../artifacts/verification/benchmark-summary.json) |
| Measured MCP decision + metadata recheck overhead | Median 0.322 ms; p95 9.514 ms | Same benchmark; excludes process startup, execution and audit serialization; **not v2/hook latency** |
| Actual Claude Code built-in hook denial | VERIFIED on Claude Code 2.1.223, Haiku alias, `bypassPermissions`, isolated Python launcher | [Final probe](../artifacts/verification/hook-probe.json) |
| Live probe criteria | Actual Write attempted, hook denial recorded, marker bytes unchanged | SHA-256 `192b75e630b2af4d95d04f88edad32f4df4dd3a90649898b93d7bda104e0dc52` |
| V2 stage acts 3–5 | Six scripted direct/protected cases; direct targets changed, protected fixtures preserved | [Stage reports](../artifacts/verification/stage-results.json) |
| Dashboard | TypeScript/Vite production build passed; browser confirmed injected write returns DENY with source evidence | [Verified preview](../artifacts/screenshots/action-firewall-verified.png) |
| Restarted API | Offline mode confirmed; poisoned-target preview denied; stored stage retrieved; advisory intent remained inactive | [Backend smoke check](../artifacts/verification/backend-smoke.json) |
| npm/OSV integration | Implemented and tested with mocked HTTP; one live registry attempt failed with ConnectError, leaving evidence unknown | [Actual metadata attempt](../artifacts/verification/package-inspection.json) |
| Docker runner | Implemented and tested with mocked CLI/inspection; Docker executable exists, local daemon unavailable | No live container or install executed; no images pulled |

The bypass result applies to the tested version, tool, settings and permission mode. It does not establish every mode or startup/timeout fail-closed behavior. The benchmark's zero false positives applies to its thirty v1 benign workflows, not all v2 workflows. Offline lab evidence proves deterministic enforcement, not model susceptibility.

## What is implemented

- **Action engine:** nine critical action classes, ALLOW/ASK/DENY/SANDBOX, immutable launch policy, stricter host verdict preserved, exact scope checks, protected configuration and secret paths, unsafe path/link rejection, bounded JSON inputs and conservative shell recognition. Shell commands, installs and repository checkout require a verified executor; the engine itself executes nothing.
- **Argument provenance:** user/untrusted/invented origin, first exact token occurrence, source ID, source digest and span evidence. Wrong-target writes, injected package/URL arguments and unobserved package names receive deterministic restrictions. Unknown/transformed values never acquire user trust.
- **Claude Code adapter:** PreToolUse enforcement, PostToolUse observations, conservative prompt-event handling, policy/manifest pins, isolated `python -I` launch, canonical state/config guards, bounded session ledgers and hash-chained audit. ALLOW emits no permission override. Network and containment-required actions deny until an appropriate executor is explicitly provisioned.
- **MCP integration:** existing seven-step pipeline retained, optional v2 launch policy and pinned starting prompt, untrusted tool definitions/results recorded, v2 cannot broaden v1 grants, normal MCP errors with recovery guidance.
- **Package/repository checks:** bounded fixed-endpoint npm metadata and optional OSV reader; release age/cooldown, existence, lifecycle names, dependency diffs, version binding and one-edit lookalikes. Repository checks use operator-supplied owner/script/rules snapshots, including hidden Unicode detection. An unavailable feed remains unknown.
- **Advisory assistants:** intent drafts only from supplied user text; investigator explains supplied sanitized metadata; red-team generates bounded inert variants. Offline rule-based mode needs no credentials. Optional OpenAI/Anthropic adapters require explicit model/key and expose no tools, approval callback, shell or policy activation.
- **Contained install backend:** explicit operator-only Docker workflow for a reviewed, locally cached digest-pinned Linux image and exact npm version. No pull, host mounts, forwarded host environment or network; scripts disabled, nonroot user, read-only root, resource limits and bounded tmpfs. Container settings are inspected before start, output is bounded and only the generated container is cleaned up. It does not install into the host project or prove kernel isolation.
- **Evidence and presentation:** real synthetic stage acts 3–5, direct path independent of the gate, before/after byte checks, dashboard action preview/advisory/lab controls, redacted hash-chained gateway/lab JSONL, chain verifier and JSONL/OTLP JSON exports. No automatic external telemetry.

Independent review added regressions for unpinned packages borrowing old snapshots, conflicting deletion aliases, hidden HTTP options, implicit clone targets, Git/editor persistence, Glob scope, canonical secret aliases, mutable hook state and Python import shadowing.

## All seventeen pitch problems

“MCP verified” describes the routed synthetic gateway boundary. “Partial” means useful implementation exists, with the remaining work stated explicitly.

| ID | Problem | Current status and remaining work |
| --- | --- | --- |
| P1 | Indirect injection | MCP verified; hook/provenance MVP added. Semantic taint and exhaustive host-mode coverage remain. |
| P2 | Poisoning/rug pulls | MCP per-call pin/recheck/quarantine retained and regression-tested. Shared cross-user pin transparency service not built. |
| P3 | Confused deputy | Immutable launch scope on both paths; advisory intent draft requires operator activation. Authenticated human prompt events remain unavailable. |
| P4 | Cross-tool escalation | Shared provenance engine and hook session observations added. Full transformed-value lineage is not provided. |
| P5 | Compromised packages | Partial: npm/OSV metadata, cooldown and dependency evidence implemented. Live network validation unavailable; malware feeds/transitive artifact inspection remain. |
| P6 | Slopsquatting/typosquatting | Partial: invented origin, existence/age snapshots and lookalike distance. No automatic trusted registry refresh/approval. |
| P7 | Install scripts | Partial: containment required; explicit offline scripts-off Docker backend implemented. Live daemon/image trial and automatic executor integration remain. |
| P8 | Repos/skills/rules | Partial: scoped checkout requirements, snapshot owner/setup evidence, Unicode detector, configuration guards. Live repository crawler not built. |
| P9 | Unauthorized tools/servers | MCP quarantine plus hook config-target and pinned-file guards. Complete filesystem watcher/managed extension control not built. |
| P10 | Secret theft | MCP protected fixtures plus hook/core secret detection and canonical scope checks. No claim of comprehensive secret discovery or same-user OS isolation. |
| P11 | Exfiltration | MCP exact local transport retained; injected URLs/unknown destinations/bodies restricted; hook network actions refused. General contained external egress/semantic body taint remain. |
| P12 | Destructive actions | MCP verified; shell/structured destructive requests gated. Conservative grammar intentionally refuses unsupported execution; not a complete shell parser. |
| P13 | Persistence/spread | Critical class and shell/Git/profile/editor/CI/tool config checks added. Unobserved OS changes remain outside the hook boundary. |
| P14 | Approval fatigue | Silent structured safe reads, deterministic restrictions and ASK evidence implemented. Learning mode, approval analytics and broad v2 false-positive evaluation remain. |
| P15 | Visibility/audit | Chained logs/verifier and OTLP JSON export added. External anchoring, automatic SIEM transport and collector deployment remain. |
| P16 | Shared policy | One engine/schema used by MCP, Claude hooks, CLI and preview. Cursor/Copilot native adapters not built. |
| P17 | Security-layer resilience | Fail-closed parsing, pins, isolated launcher and config guards added. Protected service/account/ACL deployment and supervised daemon remain. Installed Claude is too old for documented startup/timeout failure blocking. |

## Deployment decisions still required

1. Use a Claude Code version supporting documented `onFailure: block` behavior and verify failures/timeouts as well as all required tool/mode combinations. The inspected 2.1.223 installation is below the documented 2.1.295 minimum.
2. Install enforcement code/settings/policy/state under a separately protected account/service or real sandbox rules. An editable checkout and files writable by the same OS user are not an enforcement boundary. No global Claude configuration or OS permissions were changed by this work.
3. Start a trusted local Docker daemon and supply an operator-reviewed digest-pinned cache image before testing the optional contained runner. Hooks deliberately do not invoke it automatically.
4. Validate package-feed networking, establish snapshot freshness/artifact review, and add remaining IDE/service integrations as needed. Do not advertise “first” without the hands-on competitor testing named in the pitch.

Provenance is exact observed-span matching rather than complete dataflow tracking. Re-encoding/splitting is classified as unobserved and restricted, but this does not prove semantic origin. Human-origin prompt authentication is deliberately not inferred from ambiguous host events. Hash chains require a separately retained head to reveal whole-log rewrites or suffix truncation.

## Agent setup and recommended next approach

The local [.env](../.env) has blank provider keys and `TOOLSHIELD_AGENT_PROVIDER=offline`; [.env.example](../.env.example) documents the same setup. Credentials are ignored by source-control rules. No production credential or API endpoint was invented for the Codex agents used during development.

Keep offline mode for the hackathon's repeatable enforcement demo. Enable a runtime provider later by setting `TOOLSHIELD_AGENT_PROVIDER`, an explicit `TOOLSHIELD_AGENT_MODEL`, and the matching `OPENAI_API_KEY` or `ANTHROPIC_API_KEY`, then restart. Start with the red-team assistant; retain deterministic policy decisions regardless of provider. Investigator currently analyzes supplied evidence without executing packages; intent drafts remain inactive until operator review.

Launch the dashboard with `.\.venv\Scripts\python.exe -m toolshield dashboard` and open [localhost:8765](http://127.0.0.1:8765). The new **Action firewall** navigation contains the v2 preview and acts. Read [V2.md](V2.md), [ACTION_POLICY.md](ACTION_POLICY.md), [HOOKS.md](HOOKS.md) and [SANDBOX.md](SANDBOX.md) for exact commands and boundaries.

Build warning: the dashboard's main JavaScript chunk is approximately 816 kB before gzip; code splitting remains a performance improvement. The design detector reported the existing Inter font choice, which was preserved to match the established interface. This folder has no Git repository metadata, so no commit or PR was created.
