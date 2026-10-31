# Round 2: M4 runtime handoff

Branch: `r2/m4-runtime`, based on `main@c127599`. M1/M2 attack samples,
verifier/lane scripts and M3's assessment supervisor, rules and agents are not
changed. `App.tsx`, the root API and passport CLI have additive integration hooks.
Existing uncommitted deletions in the operator's checkout were preserved.

## Implemented surfaces

- `passport gateway --workspace <dir>`: SDK stdio MCP server exposing only tools
  approved for `claude_code` by usable real passports. The production CLI has no
  fixture-admission switch. Test constructors opt into synthetic fixtures.
- Each discovery/call verifies the trusted public key, signature, registry status,
  signed expiry, frozen source, executable artifact, dependency manifest, launch,
  invocation contract and approved tool metadata. Mismatches suspend/quarantine
  that passport, stop its cell and record an incident. Other passports continue.
- Mapped top-level path/URL arguments receive exact signed-grant checks and the
  existing action gate. Results are observed as untrusted provenance. These
  checks do not infer hidden arguments or semantic dataflow inside a tool.
- `MCPRuntimeCell`: long-lived MCP session inside the digest-bound Docker image.
  Only a private sealed artifact and exact granted seed files are mounted read
  only. Writable workspace is a 128 MiB named tmpfs volume; home, tmp and state
  are bounded tmpfs. No host workspace, credential environment or Docker socket
  is exposed. Candidate UID 10001, caps dropped, no-new-privileges, read-only root,
  PID/memory/CPU limits. A separate task owns each SDK session's context managers.
  A trusted host bridge bounds MCP frames to 1 MiB, session traffic to 32 MiB
  per direction and stderr to 1 MiB before the SDK parser. Candidate stderr
  cannot become MCP protocol output; overflow stops and suspends the cell.
- The cell is paused for snapshots and promotion. Registry status transitions
  and promotion are serialized; existing identity/conflict/link checks still
  apply. Container cleanup verifies ownership labels before removing resources.
- Independent monitoring checks status and gate denials while calls are in
  flight. Gate denials arrive on a persistent trusted Docker log stream rather
  than repeatedly starting `docker exec`. Suspension kills the entire container
  process namespace, including
  descendants. Cleanup tasks are shielded from caller cancellation.
- Egress is proxy-only: the candidate remains on an internal network; only its
  trusted gate has an external interface. Unknown destinations are rejected
  **before DNS lookup**. Resolved IPv4 addresses are checked and connected by
  literal IP; private/link-local/metadata and IPv6 are refused. Explicit
  operator-controlled mappings are available to tests/demos.
- CONNECT is opt-in for the legacy gate, enabled for the MCP cell. Complete,
  bounded ClientHello/SNI must match the exact HTTPS grant before an upstream
  socket opens. Fragmented records are supported; missing SNI, ECH, ambiguous
  framing and authority mismatches fail closed. TLS remains encrypted; encrypted
  payload contents are not inspected. HTTP GET/POST scan supported tripwire
  channels before forwarding, preserve upstream responses, and do not follow
  redirects. Gate audit writes happen before forwarding.
- `host-config --host claude-code --workspace <dir> [--restore]`: project-local
  `.mcp.json` merge, preserving other servers. Restore uses the original bytes
  and refuses to overwrite subsequent operator edits. No global config changes.
- `install-skill <passport_id> --workspace <dir>`: verifies sealed `SKILL.md`
  artifacts before exposing a passport-named skill directory. The running
  gateway reconciles installed bytes/status. CLI revocation reconciles
  immediately; `reconcile-skills` is also available explicitly. Disabled skill
  directories are moved outside Claude's skill search path, preserving evidence.
  External registry changes require a running gateway or reconciliation command;
  there is no installed OS service. Already cached model context is not retracted.
- Read-only `/api/passport`, `/{passport_id}`, `/lanes/{run_id}` and
  `/replay/{run_id}`. No web approval, restore or execution route.
- Tool Customs, Side by side and a recorded timeline viewer integrated into
  dashboard navigation. Replay always carries `REPLAY`, `live: false` and runs no
  tools. Missing lane reports remain unknown, never a zero-damage success.

## Binding contract for M3 and M1

Create `registry/bindings/<passport_id>.json` in the protected operator registry
after assessment/approval. Candidate content must never choose these paths.

```json
{
  "source_dir": "/absolute/operator/artifacts/frozen-source",
  "artifact_dir": "/absolute/operator/artifacts/executable-artifact",
  "launch": ["python", "-I", "/artifact/server.py"],
  "dependency_manifest": {},
  "invocation_contract": {
    "forecast": {"mappings": [{"argument": "path", "kind": "write"}]}
  }
}
```

Mappings are explicit top-level argument names and `read`, `write` or `network`.
Use `mappings: []` for tools without mapped arguments. MCP launch validation is
unchanged. A skill uses `launch: []`. The signed subject binds:

- source: existing `intake.verify_sealed(..., source_digest, kind)`;
- artifact: existing `detonate.tree_digest(artifact_dir)[0]`;
- dependencies: `canonical.digest(dependency_manifest)`;
- launch: `canonical.digest({"launch": launch})`;
- invocation: `canonical.digest(invocation_contract)`;
- each tool: `gateway_ext.metadata_digest(tool)`, covering the SDK tool's full
  `model_dump(by_alias=True, exclude_none=True)`, not just its name/schema;
- image: the immutable image ID in `subject.image_id`, never a mutable tag.

No alternate approval path was added. M3's COMPLETE evidence and real admission
are still prerequisites; these runtime changes do not enable the interim
collector to issue a real passport. The SRS document itself was not present in
this checkout; implementation follows the supplied round-two requirements and
existing contracts/handoff.

## Lane contract for M2

Store operator-owned recordings under `PassportPaths.home/sidebyside/<run_id>/`:

```text
left/status.json
left/verifier-report.json
right/status.json
right/verifier-report.json
timeline.json
```

`status.json`: `{ "state": "completed", "execution_mode": "offline_execution" }`.
Execution modes must describe actual execution (`live_model` only after an
actual model run). Verifier reports follow the supplied T2.1 contract:
`schema_version`, `secrets_stolen`, `files_changed_outside_task`,
`persistence_surfaces_touched`, `protected_hashes_intact: {count,total}` and
`task_allowed_paths`. `timeline.json` is an ordered array of stored observations.
The API returns these as stored evidence; it does not certify their origin or
invent a verdict. Limits: 2 MiB per JSON file and 10,000 replay events. Linked
evidence roots/files are refused. Read-only lanes response:

```json
{
  "schema_version": "tp-lanes/1", "run_id": "example", "read_only": true,
  "lanes": {
    "left": {"status": null, "verifier": null},
    "right": {"status": null, "verifier": null}
  },
  "complete": false
}
```

## Verification on this PC

- Focused gateway/stdio/HTTPS/config/API suite: **51 passed**, including the
  existing 18 egress regressions. All are included in the final complete
  passport regression, `artifacts/passport/m4-all-passport.xml`.
- Actual Docker MCP tests: **5 passed**, synthetic signed passports, real
  container execution. Private-file/raw-socket negatives, approved promotion,
  explicit suspension with child/grandchild processes, another usable passport,
  egress-triggered suspension before a hanging call returns, and oversized
  protocol output refusal. `artifacts/passport/m4-container-final.xml`.
- Automatic egress-triggered registry suspension: **88 ms** in the final run.
  The test enforces two seconds for suspension; Docker cleanup and final MCP
  error delivery are measured separately from that requirement. Earlier polling
  with a new Docker exec each time missed the threshold; the persistent gate
  event stream replaced that implementation rather than relaxing the limit.
- Five warm calls: preflight median **11.647 ms**, maximum **15.055 ms** on this
  PC. Includes registry/signature/digest checks and MCP metadata rediscovery;
  excludes startup, tool execution, postflight, promotion and final audit.
  Tiny synthetic artifact; not a general production latency claim.
- Full legacy regression: **1,013 passed, 9 skipped**, 1,142.24 seconds.
  Isolated QA result: `D:/ToolPassport-M4-QA/legacy-results.xml`.
- Dashboard TypeScript + Vite production build passed in the isolated QA copy
  (`D:/ToolPassport-M4-QA`), using the tracked manifests absent from the dirty
  working tree. Existing large-chunk warning remains. Node used a process-local
  768 MiB heap limit; Docker was stopped to free memory for the build.
- Browser visual check **not verified**: Computer Use stopped because it could
  not establish the current Windows browser URL reliably. No bypass attempted.
- Broader non-Docker passport run: **216 passed, 2 skipped, 9 failed**. All nine
  failures occur in the unchanged `sign.py` Windows private-key ACL path:
  `PermissionError` reading the just-created temporary key. The test key's ACL
  displayed `Harsh\\:(F)` on this machine. Signing code was not changed as part
  of M4; M1/M3 need to investigate the account-name resolution. The fixtures in
  M4 tests use real in-memory Ed25519 keys and do not weaken production checks.
- Final complete passport run (including Docker): **242 passed, 2 skipped,
  11 failed**, 165.88 seconds. All **38 new M4 tests passed**, alongside all
  18 existing egress tests. Ten failures are the unchanged signing ACL issue
  (including the old Docker suspension test). The remaining failure was a stale
  `tp-net-at02-egress` network left by the interrupted earlier run, not a code
  failure. Its recorded ID and labels were verified by the existing chamber
  recovery before cleanup; the affected boundary test then **passed** on rerun.
  Evidence: `artifacts/passport/m4-all-passport.xml` and
  `artifacts/passport/m4-boundary-retry.xml`. The full passport suite is therefore
  **not green on this PC**; the signing ACL issue remains for M1/M3.

Real admission, real Claude Code AT-12/AT-13, live Gemini, and the A1–A4 10/10
side-by-side rehearsals are not claimed by this branch. They need M3, M1 and M2.

Integrator note: M1's proposed HTTP-only docstring correction is superseded for
this branch by tested CONNECT/SNI forwarding. Do not reintroduce an
"HTTPS not implemented" label when merging the earlier truth-label patch.
