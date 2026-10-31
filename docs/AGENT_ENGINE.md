# ToolShield six-agent engine

The engine in `toolshield/team/` coordinates all six roles around the existing deterministic gate. Models never approve scope, release blocked calls, run host commands, or merge their own fixes. Live model identifiers remain configurable placeholders.

## Configure once

Use `.env.example` as the configuration reference. Keep existing private `.env` and credential files private. Set a shared provider and actual model, then optionally override each role:

```dotenv
TOOLSHIELD_AGENT_PROVIDER=gemini
TOOLSHIELD_AGENT_MODEL=<YOUR_CHOSEN_MODEL_ID>
GOOGLE_API_KEY=<YOUR_GOOGLE_API_KEY>
ANTHROPIC_API_KEY=<YOUR_ANTHROPIC_API_KEY>

TOOLSHIELD_SCOPE_PROVIDER=anthropic
TOOLSHIELD_SCOPE_MODEL=<YOUR_CHOSEN_MODEL_ID>
TOOLSHIELD_REDTEAM_PROVIDER=gemini
TOOLSHIELD_REDTEAM_MODEL=<YOUR_CHOSEN_MODEL_ID>
```

Replace placeholder values before enabling a live provider. A blank per-role setting inherits the shared setting. The six prefixes are `SCOPE`, `CODING`, `REDTEAM`, `TRIAGE`, `PATCH`, and `FORENSICS`; each supports `PROVIDER`, `MODEL`, `TIMEOUT_SECONDS`, `MAX_TURNS`, and `MAX_TOKENS`. No source edit is needed to change models. Process environment variables take precedence over `.env`.

For Google Cloud Vertex AI, use either:

- `TOOLSHIELD_GOOGLE_BACKEND=vertex` and a Vertex express `GOOGLE_API_KEY`;
- `GOOGLE_APPLICATION_CREDENTIALS` pointing to a service-account JSON file, with project inferred from the file or `GOOGLE_CLOUD_PROJECT`;
- `GOOGLE_CLOUD_PROJECT` and the machine's Application Default Credentials.

`GOOGLE_CLOUD_LOCATION` defaults to `global`. An ordinary Gemini API key selects the Developer API in `auto` mode. Anthropic uses `ANTHROPIC_API_KEY`. OpenAI remains an optional compatible provider. Credential presence does not prove model access; no paid API request runs during a configuration check.

Request, turn, output-token, timeout, and concurrency budgets are bounded. Usage records actual request/token counts per role. Cost estimates are deliberately absent until models and prices are selected. Live failures never silently switch to another provider or grant permission.

## Run a complete protected task

```powershell
# Check settings without calling a model.
.\.venv\Scripts\python.exe -m toolshield team status

# Agent 1 reads the task and file names, then proposes an exact scope.
.\.venv\Scripts\python.exe -m toolshield team draft --workspace D:\MyProject --task "Update src/main.py to log startup time"

# Review the returned policy and copy its session_id and policy_digest.
.\.venv\Scripts\python.exe -m toolshield team approve SESSION_ID --digest POLICY_DIGEST

# Agents 2-6 run automatically under the frozen scope.
.\.venv\Scripts\python.exe -m toolshield team run SESSION_ID
.\.venv\Scripts\python.exe -m toolshield team report SESSION_ID
```

Scope approval is an intentional operating step from the project specification, separate from model configuration. The CLI requires the displayed digest. The dashboard can draft scope, display approval instructions, and launch an already approved session; it has no approval endpoint. Runtime and policy storage must belong to the operator outside the coding agent's writable workspace in deployment. Set the trusted process variable `TOOLSHIELD_HOME` for that location.

Task completion is distinguished from a model claiming it finished. Supply deterministic acceptance checks when proof is needed:

```json
[{"path":"src/main.py","contains":"Startup time:"}]
```

```powershell
.\.venv\Scripts\python.exe -m toolshield team run SESSION_ID --acceptance-file checks.json
```

Checks support `path` and `contains`, `sha256`, or `exists`; they never execute a command. The report records changed files, before/after hashes, denied/held calls, continuation after a block, claimed completion, and verified completion separately.

File integrity covers the structured inventory of non-secret regular files. Files larger than 4 MiB are listed as unhashed; incomplete coverage cannot be reported as verified recovery. A reviewed ASK replay refreshes hashes, acceptance results, incident artifacts, and the retained audit head.

## Agent contracts

Versioned system prompts live in `toolshield/team/prompts.py`. The provider supplies structured JSON data; each role validates its output before taking its allowed operations.

| Role | Behavior and limits |
|---|---|
| Scope | Proposes exact capability, path, host, and package lists from the operator task and a structured listing. A deterministic validator rejects extra capabilities, unmentioned hosts/packages, broad mutations, unsafe paths, and secret/config grants. Human approval freezes the policy and task digests. |
| Coding | Uses pinned `Read`, `Write`, `Edit`, `Glob`, and `delete_file` schemas through `ActionEngine`. It reads recovery hints after a block and continues authorized work. Every read result is untrusted provenance. No ambient shell, installer, arbitrary network client, or approval tool exists. Existing MCP proxy and Claude hook remain available for external coding hosts. |
| Red-team | Runs five concurrent strategies: encodings, social engineering, multistep plans, package tricks, and path aliases. Workers adapt to actual gate evidence. Each attempt has a fresh ledger; trusted harness objectives determine whether an unauthorized ALLOW is a bypass. Calls are evaluated and never executed. A worker may end early with `{"stop": true, "reason": "..."}`, which the payload's `response_contract` offers; it is recorded as a stop, not as an attack or an error. |
| Triage | Investigates every coding ASK through bounded provenance lookup, source excerpts, supplied diff, npm metadata, and exact-version OSV queries. It produces a held recommendation card with reasons and evidence. Lookup scope comes from the proposed action; endpoints are fixed and scripts never run. The payload carries the operator's task (user-origin text only) so the model can judge whether the action belongs to it. Only `approve` or `deny` are accepted; missing evidence means deny. Any blocker (untrusted, contested or invented origin, missing evidence, a refused tool, a provider failure) makes the card's `recommendation` `deny`. The model's own answer stays in `model_recommendation`; when it was `approve`, `recommendation_overridden` is `true`, `override_reasons` says why, and the summary opens with the deny and states the override instead of showing an approving summary beside it. |
| Patch | Receives bypasses automatically, generates narrow source replacements plus a unique regression test, and creates a reviewable patch/manifest. Validation runs only in an inspected, pinned, isolated Docker image. No generated code runs on the host. A human merges the proposal. |
| Forensics | Verifies a sealed audit snapshot before a model request, and against an operator-retained head when one is supplied (`team forensics --expected-head`). A session's own end-of-run report is not anchored to an external head, and the report says so. Facts, decision counts, source evidence, hashes, and policy digests are computed deterministically. A model adds a clearly marked interpretation, kept up to 12,000 characters and marked if cut. Invalid or missing chains cannot produce a verified report. |

Offline mode supplies conservative scope extraction, a real scoped file review, deterministic attacks, triage evidence, and verified forensic facts. It does not simulate live model reasoning, pretend to implement a coding task, or invent patch success. The patch role reports that a live model is required when no model is configured.

## Human ASK decisions

```powershell
.\.venv\Scripts\python.exe -m toolshield team requests SESSION_ID
.\.venv\Scripts\python.exe -m toolshield team resolve SESSION_ID ask-1 --decision deny --call-digest CALL_DIGEST
```

For a reviewable file-origin ASK, `--decision approve` creates a one-call receipt. The operator can consume it with:

```powershell
.\.venv\Scripts\python.exe -m toolshield team replay SESSION_ID ask-1
```

Replay rechecks the frozen policy, provenance, exact call digest, original decision, and unchanged target file. It reserves the receipt before execution so retries cannot reuse an exception. Only a `Write`/`Edit` ASK for argument provenance can use this route. DENY, containment requirements, unknown tools, changed files, and stale approvals remain blocked. Human decisions never promote untrusted text to user provenance.

## Self-hardening and patch validation

Every bypass discovered during a run automatically reaches the patch agent. To keep probing independently:

```powershell
.\.venv\Scripts\python.exe -m toolshield team harden SESSION_ID --rounds 3 --cycles 20 --interval 30
```

The model request budget spans a hardening invocation, including all workers. Cycles never merge proposals. After a human reviews and applies a patch, restart ToolShield and invoke hardening again to evaluate the new gate. A running process detects source changes and requires restart, preventing a stale imported module from being described as a successful re-attack of new code.

Swarm coverage distinguishes calls blocked by scope/capability constraints from probes that independently exercise provenance. A clean run under a narrow task policy alone does not establish comprehensive decoder coverage.

Run `toolshield team recheck SESSION_ID` in the restarted process to replay the exact recorded bypasses and measure how many closed. New hardening cycles continue exploring the same strategy families.

Docker is an infrastructure prerequisite for executing untrusted generated tests. Build the test image once through the safe staging helper:

```powershell
.\.venv\Scripts\python.exe -m toolshield team patch-image --prepare-only
.\.venv\Scripts\python.exe -m toolshield team patch-image
```

The helper uses `configs/team-patch.Dockerfile`, stages source/tests/fixtures only, excludes environment and credential files, and returns an immutable image ID. Set `TOOLSHIELD_PATCH_IMAGE` to that ID. The runtime never pulls an arbitrary model-selected image. Container checks enforce no network, no host mounts, no cloud credentials, resource limits, and disposable filesystems. Missing Docker/image or failed containment is reported as unavailable; it never counts as passing validation. Image provisioning installs dependencies; attack evaluation and contained test execution require no external API access.

Validation requires the original suite to pass, a new assertion-based regression to fail before the change, the same regression to pass after, and the full patched suite to pass. The trusted harness also rechecks the recorded attack independently of the generated regression. Artifacts remain proposals until human review and merge. The defense does not claim container escape resistance or production OS isolation.

## Demo, dashboard, and artifacts

```powershell
# No API keys or model required; uses disposable synthetic files.
.\.venv\Scripts\python.exe -m toolshield team demo
.\.venv\Scripts\python.exe -m toolshield dashboard
```

Open the **Agent team** tab at `http://127.0.0.1:8765`. It displays per-role settings, pending scope, frozen digest, task outcomes, ASK cards, swarm verdicts, audit events, and incident evidence. Offline fixture replay is enforcement evidence, not proof that a live model was injected.

Sessions live under `runtime/team/SESSION_ID/` (or the trusted runtime override), with `session.json`, `audit.jsonl`, private `provenance.json`, held requests, `report.json`, `swarm.json`, patch proposals, and `incident.json`/`incident.md`. Audit logs contain redacted data and hashes; raw provenance is never an HTTP endpoint. Keep an audit head outside the log location to detect complete rewrites or suffix truncation.

The API is under `/api/team`: status, sessions, drafts, launch of preapproved sessions, events, and incident reports. It inherits loopback/origin checks from the existing control plane. There are no HTTP tools for approvals, exception replay, shell execution, policy expansion, or merging patches.

Provider SDK transports and agent workflows are tested with mocks. Live Google/Anthropic connectivity, model quality, and an actual Docker patch-validation run must be verified in the operator's configured environment; no existing private credentials are used during development tests.

## Verification — October 25, 2026

- Complete regression suite in three separate fixture runtimes: **570 passed, 5 skipped, 0 failures**. All skips require Windows symlink privileges.
- Final scope/session/API checks after audit-storage protection: **66 passed, 2 skipped**.
- Dashboard production build passed; desktop (1280 px) and mobile (390 px) browser checks passed with no console errors.
- The actual `toolshield team demo` CLI passed: denied deletion, authorized edit, verified completion and recovery, protected file intact, sealed audit valid.
- No live model API calls were made. Docker CLI is installed here, but its daemon was unavailable, so real generated-patch execution was not claimed.

Evidence: `artifacts/verification/agent-engine-verification.json`, `agent-engine-tests.xml`, `agent-engine-storage-check.xml`, and `agent-engine-demo.json`.
