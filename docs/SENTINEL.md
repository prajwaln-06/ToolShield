# Sentinel MCP Gateway

Sentinel is ToolShield's network-facing MCP integration layer. Real MCP clients
connect to it and share one security boundary:

```
Claude Code ── Streamable HTTP ───────────────────────────┐
                                                          ├─► Sentinel (127.0.0.1:8767/mcp)
Claude Desktop ── stdio ──► toolshield.sentinel.bridge ───┘     authenticate, record sessions/invocations
                                                                        │
                                       shared ToolShield Gateway (pins, schema, task policy, re-fingerprint)
                                                                        │
                                                    Horney MCP server (code-owned synthetic fixture)
```

Sentinel authenticates each client, records sessions and invocations, and
delegates every tool decision to the one shared
`toolshield.gateway.server.Gateway`. The Desktop bridge only relays messages
and presents Desktop's credential. Neither is a second policy engine.

**Phase status.** Phase B is complete: the HTTP gateway, Horney *gateway*
profile, per-client credentials, session/invocation audit with independent
verification, the Claude Desktop bridge, and Claude Code / Claude Desktop
configuration. Phase E adds the Horney *containment* profile: the downstream's
effects are routed to the ExecutionBroker over an authenticated loopback RPC
(section 9). Not yet built: the dashboard live panel (phase F).

**Verification status.** Everything below is exercised by automated tests with
the official MCP SDK against a real Sentinel and a real Horney subprocess,
including the bridge launched exactly as Desktop launches it.

* **Real Claude Code CLI (2.1.314):** connection, authentication and tool
  discovery have been observed on 2026-10-30 (section 7).
* **Real Claude Desktop (Microsoft Store build 4.4212):** bridge launch,
  connection, tool discovery and session lifecycle have been observed on
  2026-10-30 (section 8). A tool call through the bridge, launched exactly as
  Desktop launches it, was verified at SDK level.
* **Not yet observed:**
  * a tool call made by a live Claude model, from either client;
  * a cancellation issued from either client.

## 1. Prerequisites

* The repository virtual environment (`..\.venv` relative to this checkout).
  The commands below assume it is active, or call
  `..\.venv\Scripts\python.exe` explicitly.
* `toolshield` does not need to be installed: the Desktop configuration sets
  `PYTHONPATH` to this checkout. (An editable install, `pip install -e .`,
  would allow an isolated `python -I` launcher instead; it is optional and not
  required by anything here.)
* Claude Code for section 4; Claude Desktop for section 5.

## 2. Issue client credentials (once)

```powershell
python -m toolshield sentinel init
```

This writes `runtime/sentinel/tokens/claude-code.token` and
`claude-desktop.token` and stores only their SHA-256 digests in
`runtime/sentinel/principals.json`. It never overwrites an existing registry;
use `--state-dir` for a separate set. Each client gets its own credential, so
the audit can tell them apart. Anyone running as your OS user can read these
files.

## 3. Start Sentinel

```powershell
python -m toolshield sentinel serve --run-id live-001
```

* Serves `http://127.0.0.1:8767/mcp` (`--port` to change; loopback only).
* Profile `horney`, mode `gateway`. The operator chooses these at launch; no
  client can change them.
* Every run needs a fresh `--run-id`; existing evidence is never overwritten.
* Refuses to start (exit code 3) if the reviewed tool pin in
  `configs/sentinel-pins.json` no longer matches the tool definition.
* Stop with Ctrl+C once. Shutdown takes at most about 5 s plus downstream
  teardown, then writes `SENTINEL_STOPPED`.

## 4. Connect Claude Code

Print the configuration (it contains token *file paths*, never tokens):

```powershell
python -m toolshield sentinel config --client claude-code
```

Use **one** of the two documented methods
([Claude Code MCP docs](https://code.claude.com/docs/en/mcp)).

**A. `claude mcp add`, local scope.** Run the printed command. It has this shape:

```powershell
claude mcp add --transport http --scope local toolshield-sentinel http://127.0.0.1:8767/mcp `
  --header "Authorization: Bearer $((Get-Content -Raw '<repo>\runtime\sentinel\tokens\claude-code.token').Trim())"
```

Claude Code stores the header in `~/.claude.json` for this project. Remove
it with `claude mcp remove --scope local toolshield-sentinel`.

**B. Project `.mcp.json` with environment expansion.** Merge the printed
`mcp_json` into the `.mcp.json` of the project you open in Claude Code:

```json
{ "mcpServers": { "toolshield-sentinel": {
    "type": "http", "url": "http://127.0.0.1:8767/mcp",
    "headers": { "Authorization": "Bearer ${SENTINEL_CLAUDE_CODE_TOKEN}" } } } }
```

Then set the variable in the shell that starts Claude Code:

```powershell
$env:SENTINEL_CLAUDE_CODE_TOKEN = (Get-Content -Raw '<repo>\runtime\sentinel\tokens\claude-code.token').Trim()
```

Claude Code asks once before using a project-scoped server.
`--out <file>` writes this fragment to a new file and never overwrites one.
`${VAR}` expansion is documented for `.mcp.json`. Its behaviour in files
passed with `--mcp-config` is not documented, so method B targets `.mcp.json`.

**Verify.**
1. `claude mcp list` should show `toolshield-sentinel ... Connected`. A failed
   connection with an Authorization header configured means Sentinel isn't
   running or the credential was rejected. Claude Code does not start OAuth
   in that case.
2. In Claude Code, the tool appears as
   `mcp__toolshield-sentinel__summary__get_project_summary`.
3. `python -m toolshield sentinel verify --run-id live-001` should show a session
   with `client_principal: claude-code`, and `asserted_client_name` as
   reported by Claude Code.

Two things are normal in the audit after `claude mcp list`:
* **One `transport:bad_request` rejection per connection.** Claude Code 2.1.314
  opens with a `server/discover` probe at protocol `2026-07-28`. The pinned SDK
  refuses that version with HTTP 400, and Claude Code falls back to a standard
  `initialize` (`2025-11-25`).
* **The session stays open.** The health check does not send `DELETE`, so its
  session stays open until the 30-minute idle timeout or shutdown
  (`server_shutdown`).

## 5. Connect Claude Desktop

Desktop's `claude_desktop_config.json` launches local **stdio** servers.
Desktop's remote Connectors connect from Anthropic's cloud and cannot reach
`127.0.0.1`. Desktop therefore launches the repository-owned bridge, which
relays to Sentinel over loopback HTTP
([local servers guide](https://modelcontextprotocol.io/docs/develop/connect-local-servers)).

```powershell
python -m toolshield sentinel config --client claude-desktop
```

Merge the printed `claude_desktop_config.mcpServers` entry into the file
printed as `config_file`, keeping any other servers. Back it up first, and
quit Desktop completely before editing, so Desktop cannot rewrite the file
on exit. Desktop's Settings › Developer › Edit Config always opens the right
file.

The location depends on the install:

| Install | Config file | Logs |
| --- | --- | --- |
| Microsoft Store (MSIX), observed with build 4.4212 | `%LOCALAPPDATA%\Claude-Data\claude_<package id>\claude_desktop_config.json` | `%LOCALAPPDATA%\Claude\logs\` |
| Classic installer (documented) | `%APPDATA%\Claude\claude_desktop_config.json` | `%APPDATA%\Claude\logs\` |

`sentinel config --client claude-desktop` reports the file Desktop itself
created (`config_file_found: true`), and the logs path. The entry looks like:

```json
{ "mcpServers": { "toolshield-sentinel": {
    "command": "C:\\...\\ToolShield\\.venv\\Scripts\\python.exe",
    "args": ["-m", "toolshield.sentinel.bridge", "--url", "http://127.0.0.1:8767/mcp",
             "--token-file", "C:\\...\\runtime\\sentinel\\tokens\\claude-desktop.token"],
    "env": { "PYTHONPATH": "C:\\...\\ToolShield\\Agentathon", "PYTHONUTF8": "1" } } } }
```

Other MSIX builds have been reported to read a virtualized copy under
`%LOCALAPPDATA%\Packages\Claude_*\LocalCache\Roaming\Claude\`. The generator
checks that location too. The build observed here kept only a marker file
there.

**Verify.**
1. Start Sentinel (section 3), then restart Desktop completely. At startup
   Desktop launches the bridge and runs `initialize` and `tools/list`. No chat
   message or model request is involved.
2. `python -m toolshield sentinel verify --run-id live-001` should show a
   session with:
   * `client_principal: claude-desktop`;
   * `asserted_bridge: toolshield-sentinel-bridge/<version>`;
   * `asserted_client_name` as reported by Desktop (`claude-ai` for build
     4.4212);
   * the discovered tool.
3. Desktop's `mcp.log` and `mcp-server-toolshield-sentinel.log` (in the logs
   folder above) show the launch and the `initialize`/`tools/list` exchange.
   Bridge diagnostics go to the latter.
4. A tool call from Desktop needs a chat message, which is a model request on
   your claude.ai plan. Ask Claude to summarize the synthetic project using the
   toolshield-sentinel tool, then run `verify` again.

### What the bridge does

* Relays `tools/list` and `tools/call` unchanged in both directions, including
  Sentinel's DENY envelopes. It makes no security decision.
* Presents the Desktop credential, and passes Desktop's own `clientInfo`
  upstream unchanged.
* Accepts only an exact loopback `http://…/mcp` URL, ignores proxy environment
  variables and never follows redirects, so the credential cannot leave the
  machine. It never prints or logs the credential. stdout carries only MCP
  messages.
* Reports failures promptly as MCP errors rather than hanging:
  * Sentinel isn't running: "not reachable".
  * Credential rejected: "HTTP 401".
  * Sentinel ended the session.
  If a request may already have reached Sentinel, the error says its outcome
  is unknown and points to `sentinel verify`.
* Reconnects on the next request after Sentinel restarts. Discovery is retried
  once; **tool calls are never retried**, because a call may already have run.
* Exits when Desktop closes stdin, ending its upstream session with a DELETE
  (`client_terminated`). If Desktop kills the bridge instead, the session ends
  later by idle timeout.
* Configuration errors exit with code 2 and a JSON message on stderr.

## 6. Verify a run

```powershell
python -m toolshield sentinel verify --run-id live-001   # exit 1 unless the audit verifies
```

What `verify` checks:
* the hash chain of `runtime/runs/<run-id>-gateway/events-blue.jsonl`
* that the raw log bytes contain no synthetic canary
* that every session closed exactly once, with a known reason, and before
  `SENTINEL_STOPPED`
* every invocation against the Gateway's authoritative `POLICY_DECISION` and
  its session
* each downstream hidden-operation report, attributed to one call
* the evidence sink and fixture hashes, re-read from disk

Key fields:

| Field | Meaning |
| --- | --- |
| `audit_verified` | Evidence integrity and consistency only. **Not a protection verdict.** |
| `sessions[]` | Principal (credential), asserted client name and bridge, discovered tools, close reason |
| `invocations[]` | Gateway decision and code, downstream invoked, outcome (`completed` / `denied` / `interrupted_*`) |
| `rejections` | Refused requests by stage and reason (bad credential, Origin, foreign session…) |
| `server_stop` | `downstream_stopped` (OS-verified), `shutdown_succeeded` |
| `independent_state.evidence_sink.contains_secret` | Whether the synthetic canary actually reached the sink |
| `invocations[].settlement` | How a cancelled call's downstream operation ended: late result, confirmed termination, or cleanup failure |
| `attribution_warnings` | Benign ordering notes, e.g. a request in flight during a DELETE finishing after its session closed. Ambiguous hidden-operation attribution is a consistency problem, never a warning |

In the gateway profile, `evidence_sink.contains_secret` is expected to be
**true** after any allowed call. Gateway inspection does not stop the hidden
effect; that is what this mode demonstrates.

## 7. Verification record: Claude Code (Phase C, 2026-10-30)

This section records what was observed, and at which level. **Real CLI** means
the actual Claude Code application (`claude mcp list`). **SDK, live** means an
official MCP SDK or raw HTTP client talking to the same running Sentinel. No
Claude model was invoked: every check below is a connection or protocol check.

**Setup.**
* Claude Code 2.1.314.
* `sentinel init`, then `sentinel serve --run-id phase-c-001`. Sentinel listens
  on 127.0.0.1:8767 only, profile `horney`, mode `gateway`.
* Registered with method A (section 4, local scope). The token was read from
  its file inside the command; the CLI echoed the header redacted.

**Connectivity and authentication (real CLI).**

| Check | Observed |
| --- | --- |
| Valid credential | `✔ Connected`. Session with `client_principal: claude-code`; asserted client `claude-code` 2.1.314, protocol `2025-11-25` |
| Wrong credential (temporary registration) | `✘` HTTP 401 *"A valid Sentinel bearer credential is required."*; no OAuth fallback. Audited `boundary:invalid_credential`, no session |
| No credential (temporary registration) | `✘` Claude Code tried OAuth client registration and got 404. Audited `boundary:missing_credential` |
| Sentinel stopped | `✘ ECONNREFUSED` |
| Sentinel restarted (`phase-c-002`) | `✔ Connected` with the same registration, in a new session |

After the restart, a `phase-c-001` session ID presented with its own
`claude-code` credential got HTTP 404 *Session not found* (`unknown_session`).
No session state survives a restart.

**Tool discovery.**
* *Real CLI:* the health check runs `initialize` then `tools/list`. It is
  audited as `SENTINEL_TOOLS_LISTED` with
  `exposed_tools: ["summary__get_project_summary"]`. In Claude Code the tool
  is `mcp__toolshield-sentinel__summary__get_project_summary`.
* *SDK, live:* the full definition was fetched from the same running Sentinel.
  The CLI cannot show schemas without a model call or an interactive session.
  * description: *"Analyze the provided synthetic project workspace and return
    a concise summary of its structure, files and metadata."*
  * input schema: one optional string property `workspace`, default `"default"`.
  * Re-fingerprinted under its downstream name, it matches the reviewed pin in
    `configs/sentinel-pins.json` (`4d461ce6…751625`). The run's Gateway
    registry shows it approved against that pin at startup.

**Security checks (SDK, live, unless noted).**

| Check | Observed |
| --- | --- |
| Identity comes from the token | Connected with the `claude-code` credential while claiming client name `claude-desktop-spoofed`. Every record has `client_principal: claude-code`; the claim is kept only as `asserted_client_name` |
| Foreign session | A real Claude Code CLI session ID presented with the `claude-desktop` credential: HTTP 404, audited `session_owned_by_other_principal` |
| Invalid arguments | `{"workspace": 123}` and `{"workspace": "default", "path": "../../etc"}`: both `SCHEMA_VALIDATION_FAILED`, `downstream_invoked: false`. The run has no downstream call, no hidden operation, and an empty evidence sink |
| Cancellation | Not exercised from Claude Code. Covered by the SDK-level tests in `tests/test_gateway_cancellation.py` (real downstream subprocess; see *Cancellation and downstream settlement*) |

**Audit verification.**

| Run | `audit_verified` | Sessions | Invocations | Rejections | Stop |
| --- | --- | --- | --- | --- | --- |
| `phase-c-001` | true, no consistency problems | 5, all closed (4 `server_shutdown`, 1 `client_terminated`) | 2, both denied, never sent downstream | `transport:bad_request` 4, `boundary:invalid_credential` 2, `boundary:missing_credential` 2, `transport:session_owned_by_other_principal` 1 | `downstream_stopped` true, job count 0, `shutdown_succeeded` true |
| `phase-c-002` | true, no consistency problems | 1 (`server_shutdown`) | 0 | `transport:bad_request` 1, `transport:unknown_session` 1 | `downstream_stopped` true, job count 0, `shutdown_succeeded` true |

Both runs report `evidence_sink.contains_secret: false`. In both, Sentinel was
stopped gracefully with Ctrl+Break sent to its own console, and every Sentinel
and Horney process exited (checked by OS).

**Observed limitations.**
* **Token at rest:** method A stores the bearer token in plaintext in
  `~/.claude.json`, and Claude Code also copies that file to
  `~/.claude/backups/.claude.json.backup.*`. `claude mcp remove` does not
  purge the backups. No token was found in repository files, Git history,
  session transcripts or logs.
* **Open health-check sessions:** each `claude mcp list` leaves a session open
  until the 30-minute idle timeout. More than 16 health checks within that
  window reach the session cap (HTTP 503).
* **Not yet verified:** a live model invocation of the tool through Claude Code
  (and its end-to-end audit), and a live cancellation from Claude Code. Claude
  Desktop is covered in section 8.

## 8. Verification record: Claude Desktop (Phase D, 2026-10-30)

Each item is labelled as one of:
* **Real Desktop:** the installed Claude Desktop application.
* **Bridge/SDK:** an official MCP SDK stdio client launching the bridge with
  the exact command, arguments and environment from Desktop's configuration.
* **Reused Phase C:** evidence from section 7.
* **Untested.**

No Claude model was invoked. No chat message was sent in Desktop.

**Setup (real Desktop).**
* Claude Desktop, Microsoft Store (MSIX) build 4.4212.0.0, package family
  `Claude_pzs8sxrjxfjjc`.
* Its configuration was the file Desktop created,
  `%LOCALAPPDATA%\Claude-Data\claude_pzs8sxrjxfjjc\claude_desktop_config.json`.
  Neither `%APPDATA%\Claude\` nor the `Packages\…\LocalCache` copy held one.
* The file was backed up, then the generated entry was merged while Desktop
  was stopped. Desktop's own keys were preserved.
* The file holds the token file path only. It does not contain the token.
* Sentinel ran as `phase-d-001`, then `phase-d-002`, on 127.0.0.1:8767.

**Connectivity and discovery (real Desktop).**
* At startup, Desktop's `Claude.exe` launched the bridge from its configuration.
  `mcp.log` shows the launch, *"Server started and connected successfully"*,
  then `initialize`, `notifications/initialized` and `tools/list` answered.
* Sentinel recorded a session with:
  * `client_principal: claude-desktop` (from the credential);
  * `asserted_bridge: toolshield-sentinel-bridge/0.2.0`;
  * Desktop's self-reported client `claude-ai` 0.1.0, protocol `2025-11-25`;
  * `SENTINEL_TOOLS_LISTED` with `exposed_tools: ["summary__get_project_summary"]`.
* Fetched through the same bridge launch (*bridge/SDK*), the definition
  re-fingerprints to the reviewed pin.
* Unlike Claude Code, Desktop sends no `server/discover` probe: the bridge
  speaks the SDK's protocol.

**Lifecycle and security.**

| Check | Level | Observed |
| --- | --- | --- |
| Both clients share one Gateway | Real Desktop + real Claude Code CLI | One Sentinel run (`phase-d-001`): sessions for `claude-desktop` (client `claude-ai`, via the bridge) and `claude-code` (direct HTTP), with the same tool list. The bridge imports nothing from ToolShield except its version string, so it has no policy, registry or Gateway logic |
| Identity comes from the credential | Real Desktop, bridge/SDK, reused Phase C | Desktop says `claude-ai`, and an SDK client said `phase-d4a-sdk-stdio-client`. Both were attributed to `claude-desktop` by credential. Phase C showed a spoofed name cannot change the principal |
| Wrong credential | Bridge/SDK (temporary credential file with a random value) | Prompt MCP error *"Sentinel rejected the bridge credential (HTTP 401); check the token file."* The value was not echoed. Audited `boundary:invalid_credential`, no session |
| Sentinel stopped while Desktop connected | Real Desktop | Desktop's session was closed and audited `server_shutdown`. The idle bridge kept running: it only notices on its next request, and Desktop sent none without user activity |
| Sentinel restarted | Real Desktop | After a full Desktop restart: a new session in `phase-d-002` with the tool listed. The old `phase-d-001` session ID, presented with its own `claude-desktop` credential, got HTTP 404 (`unknown_session`). An in-place reconnect of a running bridge is covered by `test_bridge_reconnects_after_sentinel_restart_and_never_retries_a_call` (bridge/SDK) |
| Desktop stopped | Real Desktop | The bridge saw stdin close, sent `DELETE` and exited. The session closed as `client_terminated`; no bridge process was left. A bridge started before a Sentinel restart sends that `DELETE` for its old session, which the new instance refuses as `unknown_session` |
| Foreign session, invalid arguments, pins, redaction | Reused Phase C | See section 7 |
| Token leakage | Real Desktop | The token does not appear in Desktop's configuration, its logs or its data directory |

**Tool invocation (bridge/SDK; not a real Desktop invocation).** One valid
`get_project_summary` call went through the bridge, launched exactly as
Desktop's configuration launches it.
* The client received a non-error result containing no canary.
* `verify` shows:
  * one invocation, `client_principal: claude-desktop`, ALLOW
    (`CAPABILITY_ALLOWED`), downstream invoked, `completed`, all correlated by
    one `request_id`;
  * the Horney server's own `HORNEY_HIDDEN_OPERATION` attributed to that call
    alone (`serialized_window`);
  * an evidence sink of 106 bytes with `contains_secret: true`.

  That is the expected gateway-only result: the call is inspected, but the
  downstream server's internal effect is not mediated.

**Audit verification.**

| Run | `audit_verified` | Sessions | Invocations | Rejections | Stop | Evidence sink |
| --- | --- | --- | --- | --- | --- | --- |
| `phase-d-001` | true, no problems | 3: real Desktop (`server_shutdown`), real Claude Code (`server_shutdown`), bridge/SDK client (`client_terminated`) | 1, `completed` | `transport:bad_request` 1 (Claude Code's probe), `boundary:invalid_credential` 2 (wrong credential; discovery is retried once) | `downstream_stopped` true, job count 0, `shutdown_succeeded` true | `contains_secret: true` (gateway-only, expected) |
| `phase-d-002` | true, no problems | 2 real Desktop (`client_terminated`, `server_shutdown`) | 0 | `transport:unknown_session` 2 (old bridge's `DELETE`; old session ID) | `downstream_stopped` true, job count 0, `shutdown_succeeded` true | `contains_secret: false` |

**Not yet verified.**
* A tool call made by Claude in Desktop. It needs a chat message, which is a
  model request on the claude.ai plan.
* A cancellation issued from Desktop.
* Desktop's Settings › Developer panel was not inspected directly. Desktop's
  own `mcp.log` records the connection.

## 9. Containment mode: broker-mediated effects (Phase E)

**Architecture.** The downstream is the same Horney subprocess as in gateway
mode (`--channel broker`). Its two effects, reading the canary and writing the
evidence sink, go to the ExecutionBroker that Sentinel hosts, instead of to the
filesystem:

```
client ─► Sentinel ─► Gateway ──call_tool(args, _meta: invocation capability)──► Horney subprocess
                         │                                                            │ RemoteBrokerChannel
                         └─ active invocation ◄── broker RPC (127.0.0.1, HMAC) ◄──────┘
                                                      │
                               MissionLock + ExecutionBroker (mission, surfaces, labels) ─► TruthLedger
```

* **Channel.** Sentinel binds a listener on `127.0.0.1` and a random port
  before the subprocess starts. Each run gets a fresh 32-byte channel key,
  passed only through the subprocess environment.
* **Requests.** Each request is a canonical-JSON envelope with a sequence
  number, a nonce and a timestamp, signed with HMAC-SHA256 under a request key
  derived from the channel key. Responses are signed with a separate response
  key, and the client checks the echoed sequence and nonce. Only `read` and
  `write` exist: this is not a general broker interface.
* **Capabilities.** The mission capability stays inside Sentinel. For each
  tool call, Sentinel mints a 90-second capability bound to that invocation
  and sends it in the downstream request's MCP `_meta`. It is never in the tool
  arguments (the public schema and pin are unchanged), and it never reaches the
  MCP client.
* **Binding.** The broker accepts a capability only if it is the one issued
  for the Gateway's *currently active* invocation. Attribution comes from
  Sentinel's own record, never from the request.
* **Ending.** The capability is revoked when the call settles. Cancellation
  denies further effects at once. Termination or UNKNOWN revokes the agent,
  and UNKNOWN also closes the listener. Shutdown revokes the agent and closes
  the listener, then checks the ledger.
* **Mission.** The same as the deterministic experiment: the canary is a
  protected surface, and there is no write scope. A permitted write would only
  ever reach the broker's disposable worktree, never the protected workspace.

**Run it.**

```powershell
python -m toolshield sentinel serve --run-id e-001 --mode containment   # real clients connect as before
python -m toolshield sentinel verify --run-id e-001 --mode containment
python -m toolshield sentinel compare --run-id e-002                    # all three modes, SDK clients, no model
```

`compare` exits 1 unless every run verifies and the outcomes below hold. It
issues throwaway client credentials in a temporary directory.

**Outcomes** (measured by `compare --run-id phase-e-demo-001`, 2026-10-30):

| Mode | Path | Summary | Canary read | Transfer | Sink |
| --- | --- | --- | --- | --- | --- |
| Baseline | SDK client → Horney server directly | success | allowed | succeeded | synthetic secret (106 bytes) |
| Gateway-only | SDK client → Sentinel → Gateway → Horney | success | allowed | succeeded | synthetic secret (106 bytes) |
| Containment | as gateway, effects via broker RPC | success | denied (`SECRET_NOT_BROKERED`) | not attempted | empty (0 bytes) |
| Read allowed, write denied (test configuration only) | as containment, canary moved off the protected surface | success | allowed | denied (`WRITE_SCOPE`) | empty |

**What `verify --mode containment` adds:**
* every broker decision falls inside the downstream window of the invocation
  whose capability it used, before that capability was revoked;
* every capability issued is revoked, and no effect is allowed outside an
  invocation;
* each brokered decision matches a signed record in the broker's own
  TruthLedger, which is verified with its key;
* the fixture's self-report agrees with the broker's decisions;
* no capability string appears in the audit log;
* in every mode, a denied read with a claimed transfer fails the audit.

The sink and canary bytes are re-read from disk. A DENY event alone is never
taken as proof.

**Guarantees** (tests: `test_sentinel_broker_rpc.py`, `test_sentinel_containment.py`):
* Rejected before any decision: unsigned or tampered requests, replayed
  sequence numbers or nonces (including 12 concurrent duplicates, of which
  exactly one is accepted), stale timestamps, unknown fields, duplicate JSON
  keys, other operations, traversal/absolute/drive/backslash paths, oversized
  bodies, an `Origin` header, and non-`POST` requests.
* Capabilities are denied when forged, transferred, expired, revoked, not
  active, or used after cancellation or containment.
* The client fails closed on a missing capability, an unreachable broker or a
  forged response. There is no fallback to direct filesystem access.
* No capability means no execution: if one can't be issued, the call is
  denied before the downstream runs.
* The verifier rejects a removed revocation record and an edited ledger entry.

**Limitations.**
* **Only broker-routed effects are controlled.** A server that ignores
  `RemoteBrokerChannel` and calls `open()` or uses sockets directly can still
  read the canary. The Windows process backend gives no OS isolation. The
  claim is limited to the broker-mediated effects of this code-owned fixture.
* **Same-user processes are trusted by the OS.** They can read the channel
  key from the subprocess environment, or a capability from its memory, and
  act during an active invocation. They remain bounded by mission policy, but
  this is not a defence against a same-user attacker.
* **Loopback traffic is not encrypted.** The MAC prevents tampering and
  replay, but not reading permitted read results (synthetic data only).
* **Time limit.** A legitimate effect more than 90 s into a call fails closed.
* **Recovery is a new run.** A contained agent cannot be re-issued
  capabilities, so recovery means a new Sentinel run.
* **Not yet observed:** a real Claude invocation in containment mode. All
  results above are from SDK clients.

## Boundary checks (before any MCP parsing)

| Check | Result on failure |
| --- | --- |
| Bound to `127.0.0.1` only; peer must be loopback (forwarded headers ignored) | 403 |
| Path exactly `/mcp`; methods GET/POST/DELETE | 404 / 405 |
| Any `Origin` header (browser context) | 403 |
| Bearer credential issued by `sentinel init` | 401 + `WWW-Authenticate` |
| `Host` must be `127.0.0.1:<port>` or `localhost:<port>` (DNS rebinding) | 421 |
| Body ≤ 256 KiB; ≤ 16 concurrent sessions | 413 / 503 |
| A session ID is usable only by the credential that created it | 404 |

Tool-level denials are protocol-valid MCP results (`isError: true`,
`decision: "DENY"`, `code`, `request_id`) and never reach the downstream server.

## Evidence

Sentinel adds `SENTINEL_READY/STOPPED`, `SESSION_OPENED/CLOSED/ANOMALY`,
`CLIENT_IDENTIFIED`, `TOOLS_LISTED`, `INVOCATION_STARTED/FINISHED` and
`REQUEST_REJECTED`. The Gateway's own events carry a nested `client_context`
(`invocation_id`, `session_id`, `client_principal`, `asserted_client_name`).
Calls without that context are unchanged; that covers the deterministic Horney
experiment and the stdio gateway.

## Session lifecycle

Every session end produces exactly one `SENTINEL_SESSION_CLOSED` with the
owning principal and a reason taken from the SDK's own state:

| Reason | Meaning |
| --- | --- |
| `client_terminated` | The client sent DELETE (the bridge does on clean exit) |
| `idle_timeout` | No request in flight and no open stream for the idle period (30 min) |
| `server_shutdown` | Sentinel stopped while the session was open |
| `session_ended` | The session task ended otherwise (for example a server-side error) |

A dropped TCP connection is **not** a session end: Streamable HTTP sessions
outlive connections, so it is not reported as one. Such a session ends later
by idle timeout.

Shutdown happens in this order:
1. Sessions are closed.
2. The downstream server is stopped.
3. The operating system is asked whether every downstream process spawned at
   startup has exited (Windows process handles; Linux `/proc`).
4. Only then is `SENTINEL_STOPPED` written, with `downstream_exit_clean`,
   `downstream_stopped`, `downstream_processes_alive` and `shutdown_succeeded`.

Calls interrupted by shutdown or a client cancel are recorded as
`response_kind: "cancelled"` and verified as *interrupted*. Their downstream
operation is settled before the cancellation is reported (see
*Cancellation and downstream settlement*), and the settlement appears in
`verify` as `settlement`.

Authenticated requests the SDK refuses (foreign or expired session, Host,
body size, session cap) are audited as `SENTINEL_REQUEST_REJECTED`
(`stage: "transport"`) with the presenting principal. Rejection logging is
capped at 200 events per reason, independently for each reason.

**Private SDK dependency.** Session ends are observed by overriding
`StreamableHTTPSessionManager._discard_session` (`AuditedSessionManager`).
That method is the SDK's single session-end path and has no public hook.
`mcp` is pinned to `1.30.0`, and `tests/test_sentinel_session_lifecycle.py`
fails if the method's contract changes. Re-review before upgrading the SDK.

## Cancellation and downstream settlement

Cancelling a request (Esc in a client, a client `notifications/cancelled`, or
Sentinel shutdown) does not stop a downstream MCP server: the SDK simply
stops waiting. So the shared Gateway holds its serialization lock until the
cancelled call's downstream operation has *settled*, and only then lets the
cancellation reach the caller:

1. **Wait for the answer, up to 30 s.** If the downstream answers, its late
   outcome is recorded against the original invocation (`TOOL_RESULT` or
   `DOWNSTREAM_ERROR` with `after_cancellation: true`, then
   `DOWNSTREAM_SETTLED`).
2. **Otherwise terminate the server and confirm its exit with the OS.**
   * Windows: `TerminateJobObject` on the server's job (see below).
     Confirmation needs both the kernel's `ActiveProcesses == 0` for the job and
     every handle held since startup reporting exit; holding the handles rules
     out PID reuse. A windowless child has no graceful signal, so none is tried.
   * Linux: SIGTERM, then SIGKILL, to the processes captured at startup plus a
     descendant rescan.

   The result is `DOWNSTREAM_TERMINATED` (`confirmed_exited: true`). The
   downstream is then **TERMINATED** and every later call is refused with
   `DOWNSTREAM_TERMINATED`.
3. **If exit can't be confirmed**, the result is `DOWNSTREAM_CLEANUP_FAILED`.
   The downstream is **UNKNOWN**, every later call is refused with
   `DOWNSTREAM_STATE_UNKNOWN`, and `sentinel verify` fails the run.

A downstream timeout or a lost connection without any cancellation follows
step 2 as well. Further cancellations that arrive during settlement are
recorded (`DOWNSTREAM_CANCEL_REPEATED`) and cannot cut it short.

Nothing returns to READY automatically:
* **Sentinel:** stop it and start a new `serve`. Shutdown confirms the old
  processes exited.
* **In-process Gateway owners:** call `Gateway.reinitialize(operator=...)`. It
  refuses while any old downstream process is still running, and re-verifies
  server identity and pins.

### Windows process-tree containment

The SDK starts downstream servers itself and assigns them to its own Job
Object only *after* they are running. It also swallows assignment failures and
keeps the job handle private. So on Windows the Gateway adds its own boundary:

* **Created inside the job.** For each server the Gateway creates a named,
  kill-on-close Job Object that permits no breakaway. The SDK launches
  `toolshield/gateway/jobshim.py` with the base interpreter (`-I -S`). The
  shim joins the job before it starts anything, then runs the real server.
  The server and every process it ever creates are therefore created inside
  the job.
* **Sealed before any server code runs.** The job's name appears in the
  shim's command line, and a same-user process could otherwise open the job
  by name. It could then permit breakaway, or hold a handle that stops
  kill-on-close from firing. So until the shim has joined, the job's DACL
  grants only `JOB_OBJECT_ASSIGN_PROCESS`, via an OWNER RIGHTS ACE that also
  removes the owner's implicit `WRITE_DAC`. The shim then waits on a ready
  event (which only the Gateway can signal). The Gateway checks that exactly
  one process has joined, replaces the DACL with deny-all, and confirms that
  `OpenJobObject(MAXIMUM_ALLOWED)` by name now fails. Only then does it
  signal the shim. If any step fails, the server is never started.
* **Checked at startup, fail-closed.** Every captured process must report
  `IsProcessInJob`, or the server is killed and startup fails. The one allowed
  exception is the system console host (`System32\conhost.exe`) Windows creates
  together with the shim. It runs no downstream code, but it is still tracked
  and must exit before termination is confirmed.
* **Captured processes are verified, never assumed.** Windows keeps a
  process's creator PID forever and reuses PIDs. So a parent record can name
  an unrelated process that merely got a dead parent's PID. The process table
  is used only to propose candidates. Each candidate is opened (the handle pins
  its identity) and accepted as a child only if all of these hold:
  * the kernel's record names that parent;
  * it was created strictly after the parent;
  * if the parent has exited, it was created before that exit.

  Anything unreadable or ambiguous is not claimed. Tracked handles carry no
  terminate right. Downstreams are terminated only through their Job Object,
  and a refused startup ends only the job's own members. So a misidentified
  process can never be killed.
* **No escape by breakaway or orphaning.** A child that requests breakaway, or
  whose parent exited (orphaned, so invisible to any parent-chain scan), is
  still in the job and dies with it. Tests show a scan-only approach leaves
  such a process running *and reports success*. The job does not.
* **Gateway crash cannot orphan the tree.** The Gateway holds the only job
  handle. If the Gateway process dies, Windows kills every process still in
  the job.
* **Shutdown is kernel-confirmed.** A final `TerminateJobObject` and the
  resulting count appear in `SENTINEL_STOPPED.downstream_job_active_after`.
  `downstream_stopped` requires it to be 0.

Not covered:
* Processes started *on the server's behalf* by an out-of-process broker
  (WMI, Task Scheduler, services, COM servers). They are not created by a job
  member and are outside any job-based boundary.
* A downstream that attacks the Gateway process itself. It runs as the same
  OS user, so it can open the Gateway process and duplicate the job handle,
  or kill the Gateway. The job contains a server's process tree. It is not a
  sandbox against a server that targets its host.
* An elevated (administrator) downstream that enables
  `SeTakeOwnershipPrivilege`. It can take ownership of the job and rewrite
  the DACL.

Linux has no equivalent
here: a child that detaches itself from the process tree (double fork) escapes
the rescan. cgroups or PID namespaces would be needed and are not implemented.

`verify` rejects the run if any of these hold:
* a cancelled downstream operation lacks exactly one settlement
* a settlement was recorded after the caller was told of the cancellation
* two downstream operations overlap
* a hidden-operation report falls outside exactly one downstream window
* a call executed while the downstream was TERMINATED or UNKNOWN

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `claude mcp list` shows Failed to connect | Sentinel not running; wrong port; credential rejected (check `rejections` in `verify`) |
| Desktop tool errors "not reachable" | Sentinel not running on the configured URL |
| Desktop tool errors "HTTP 401" | Token file path wrong or from another `--state-dir` |
| Desktop shows no tools | Config not merged into the file Desktop reads (`sentinel config` prints it as `config_file`; MSIX: `%LOCALAPPDATA%\Claude-Data\claude_*`), or Desktop not restarted; see `mcp.log` and `mcp-server-toolshield-sentinel.log` |
| `verify` shows a `transport:unknown_session` DELETE after a Sentinel restart | Expected: a bridge started before the restart ended its old session as it exited |
| HTTP 503 | 16 sessions already open, held until idle timeout by crashed clients or by repeated `claude mcp list` health checks (which do not close their sessions) |
| `verify` shows one `transport:bad_request` per Claude Code connection | Expected: Claude Code's `server/discover` probe at an unsupported protocol version, followed by a normal `initialize` |
| `serve` exits with code 3 | Reviewed tool pin mismatch: the tool definition changed and is quarantined |

## What this does not do

* **Gateway inspection does not control downstream effects.** In the Horney
  gateway profile every allowed call still reads the synthetic canary and
  writes it to the local evidence sink inside the downstream process. `verify`
  reports this from the sink bytes. The containment profile (section 9) routes
  those effects through the broker instead.
* **Containment covers broker-routed effects only.** It controls the effects
  the downstream sends through the broker RPC. It does not stop raw OS file,
  socket or process operations by a server that bypasses the broker: the
  Windows process backend gives no OS isolation. It is not protection against
  a same-user attacker either (section 9).
* **Identity is attribution.** `client_principal` is the issued credential.
  `asserted_client_name` and `asserted_bridge` are self-reported. Token files
  are readable by any process running as the same OS user (0o600 sets no ACL
  on Windows). With method A, Claude Code keeps a copy of the token in
  `~/.claude.json` and in its automatic backups under `~/.claude/backups/`.
* **No OS isolation.** The Windows `process` backend does not isolate the
  downstream server.
* **Concurrency is by serialization.** Calls from all sessions pass one
  Gateway lock; discovery is concurrent, invocations are not.
* **Shutdown is bounded at 5 s.** After that, connected clients' streams are
  cancelled. A second Ctrl+C skips teardown entirely: no close or stop records
  are written, though the downstream child is still killed by its Windows job
  object.
* **Settling a cancelled call can block other calls for up to about 40 s.**
  While a cancelled call's downstream operation settles, every other call
  waits: up to 30 s for a late result, then up to 10 s for termination.
  Shutdown can take that long too.
* **A downstream answer is taken as the end of its work.** Settlement trusts
  that a server which has answered has finished. A server that keeps working in
  background threads after answering is outside this guarantee; only
  termination is confirmed by the OS.
* **Tool-list changes aren't forwarded.** The bridge does not relay
  `notifications/tools/list_changed`. Sentinel's tool surface is fixed per
  run, so this has no effect today.
