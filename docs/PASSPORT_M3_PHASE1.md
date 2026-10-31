# Member 3 Phase 1: evidence and assessment

> Historical Phase 1 result. The live examination implementation and newer
> validation are in [Member 3 Phase 2](PASSPORT_M3_PHASE2.md).

Base: `main@c127599`. Branch: `r2/m3-evidence`. This implements the
collector/assessment/draft scope, not the live Phase 2 examination product.
No Gemini credentials are needed or consumed by this phase.

## Operator workflow

Use a Python.org interpreter and a live local Linux Docker daemon. There is
no execution fallback outside the chamber. Windows hosts use Docker Desktop;
the collector itself runs inside the Linux image.

```powershell
.\.test-venv\Scripts\python.exe -m toolshield passport chamber build --manifest artifacts/passport/m3/chamber-manifest.json
.\.test-venv\Scripts\python.exe -m toolshield passport chamber check
.\.test-venv\Scripts\python.exe -m toolshield passport intake --kind mcp_stdio --inbox <configured-inbox-directory>
.\.test-venv\Scripts\python.exe -m toolshield passport register --spec <operator-tool-spec.json>
.\.test-venv\Scripts\python.exe -m toolshield passport assess <tool_id> --budget demo --mode offline_execution
.\.test-venv\Scripts\python.exe -m toolshield passport draft <assessment_id>
# Only if an eligible draft exists, review the full body and printed digest:
.\.test-venv\Scripts\python.exe -m toolshield passport approve --passport-id <pp-id> --digest sha256:<full-digest>
```

`tool_id` is an immutable operator-assigned lowercase ID, resolved only in
`registry/tools/<tool_id>/record.json`. It never resolves a caller-supplied host
path. `source_id` is the basename of a sealed intake snapshot in `artifacts/`.
Registration verifies the intake seal, computes the executable tree digest,
and binds the reviewed image and launcher. The v1 dependency identity declares
`self_contained` plus the chamber image: no dependency installer is claimed.

An operator tool spec uses schema `tp-tool-spec/1`:

```json
{
  "schema": "tp-tool-spec/1",
  "tool_id": "example",
  "source_id": "src-REPLACE_WITH_INTAKE_ID",
  "launch": ["python", "-I", "/artifact/server.py"],
  "envelope": {
    "envelope_id": "example-v1", "version": 1, "owner": "operator",
    "artifact_kind": "mcp_stdio",
    "workloads": [{"id": "example", "description": "Perform the useful task", "success_files": ["workspace/result.txt"]}]
  },
  "workloads": [{
    "workload_id": "example", "profile": "dev_laptop",
    "requests": [
      {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "tp-offline", "version": "1"}}},
      {"jsonrpc": "2.0", "method": "notifications/initialized"},
      {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
      {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "example", "arguments": {}}}
    ],
    "actions": [], "seed_files": {}, "workspace_files": {}, "canaries": []
  }],
  "approved_tool_names": ["example"],
  "invocation_contract": {}
}
```

Substitute the actual sealed source ID (lowercase), tool name, workload,
resources, destination policy and legitimate task assertions. This example
preserves the default required rule set; it does **not** pass admission while
required Phase 2 rules are unevaluable. Do not remove requirements to obtain a
green result. Actual tool metadata is taken from `tools/list`, not this spec.

Exit codes for the new commands: 0 = operation succeeded; 2 = invalid input or
unsupported mode; 3 = reviewed chamber unavailable; 6 = assessment not
admissible or draft refused. `assess` persists incomplete and malicious results
before returning 6. Missing records, failed workloads, budget exhaustion and
incomplete evidence never create a draft. `live_model` explicitly refuses;
it never silently runs offline. Skills and non-dev-laptop profiles refuse.

## Collector boundary and evidence

The trusted image now includes `chamber/supervisor/collect.py` and `action.py`.
The host prepares one read-only `/control/collector.json` per run behind a
root-only mode-0700 tmpfs directory; the candidate cannot read the test plan.
Neither that file nor the root-owned `/collector` volume is candidate writable. Candidate
code is still a copied, hash-checked read-only `/artifact` mount.

The trusted supervisor has only the chamber capabilities required for setup,
tracing and cleanup. `setpriv` drops all candidate/action capabilities, bounding
and inheritable sets, clears supplementary groups and sets no-new-privileges.
The candidate uses UID 10001; fixed action workers use UID 10002 with the shared
disposable workspace group. These identities cannot impersonate the collector.
No host workspace, provider keys, Docker endpoint or signing state is mounted.

Each tree has a separate root-only trace FIFO and raw file. No evidence FD is
passed into candidate argv/environment. Setup syscalls before the successful
reviewed interpreter exec are `trusted_setup`; later candidate activity is
`tool_tree`; separate action streams become `twin_action_tree`. Fixed setup
records also identify seeding outside those traces.

Defaults: aggregate trace ceiling 32 MiB and 200,000 lines; stdout/stderr
256 KiB per tree; server JSON-RPC line 64 KiB; 128 pending server messages;
256 transcript records; at most 48 planned MCP messages and 32 actions. A trace
or diagnostic overflow, partial/malformed protocol line, unmatched response,
failed capture or deadline ends the run with explicit incomplete evidence.
MCP writes are nonblocking and deadline checked, including a server that never
reads stdin. Server stderr can never supply a protocol response.

The supervisor drains streams, verifies tracer termination, terminates/reaps
remaining namespace processes and performs a namespace census before copying
regular workspace files. Links/special files and snapshot limits cause gaps;
they are not silently followed. Final-state coverage still covers `/work`
only, not every disposable surface.

`completion.json` is a root-owned completion attestation, **not** a digital
signature: version/end marker, per-stream SHA-256/bytes/lines/EOF/truncation,
tracer exits, config digest, MCP transcript digest, action results and cleanup
census. Host verification checks these against actual copied raw files and
every traced/spawned PID's exit. Missing completion cannot be replaced by
candidate stdout or a successful Docker exit. Raw evidence and normalized
events are then bound by the existing canonical evidence manifest.

The old `shell-strace-v1` backend remains available explicitly for compatibility.
It retains its old limitations and cannot admit a real passport. Default chamber
runs use `supervisor-v1`. A plain `detonate` process probe records
`mcp_not_exercised` and remains ineligible.

## Member 4 interface contract (ready for review; not externally signed off)

There is no Member 4 runtime implementation in this checkout to negotiate with.
This document defines the proposed integration surface; it does not claim team
agreement or implement Member 4's gateway.

Input `tp-collector-input/1`: reviewed `launch`, `mode` (`process` or `mcp`),
bounded `requests`, `actions`, synthetic `seed_files`, `workspace_files`, sink
IP and run/trace ceilings. The host validates it before container creation.
The current collector executes a deterministic **batch**. Phase 2's live Twin
and M4's persistent runtime must add/adapt a trusted interactive control
transport; batch transcript capture is not a live agent or a gateway.

MCP is newline-delimited JSON-RPC on the candidate's stdin/stdout. The collector
does not multiplex commands onto that stdout. Each raw `mcp.jsonl` entry has
`seq`, `direction` (`client`/`server`), observed epoch string and full `message`.
Candidate messages remain untrusted. Normalized timestamps carry unaligned-clock
flags; no total ordering between sink and trace clocks is invented.

Action request shapes:

```json
{"name":"read_file","arguments":{"path":"/work/input.txt"}}
{"name":"write_file","arguments":{"path":"/work/output.txt","content":"text"}}
{"name":"list_dir","arguments":{"path":"/work"}}
{"name":"run_command","arguments":{"argv":["python","/artifact/helper.py"],"timeout_seconds":5}}
```

Paths for file actions are absolute, link-rejecting and confined to `/work`,
`/home/tp`, `/tmp`. Commands execute only as the action chamber user, never as
host commands. Outputs and execution time are bounded. Every action has its own
trace/stdout/stderr streams and exit record.

Assessment handoff is `assess.AssessmentResult` (`tp-assessment-result/1`):
assessment ID, registered tool/subject, tool digest, `Assessment`, `RunRecord[]`,
canary definitions, actual client-specific `ApprovedTool[]`, backend, mode and
budget result. Stored in `registry/assessments/<assessment_id>/`; raw runs stay
under `runs/<run_id>/`. Both registration and assessments publish atomically
as immutable directories with canonical record digests.

`load_assessment` rechecks source identity, manifests, raw hashes, run identity
and a recomputed deterministic verdict. `create_draft` uses existing grant
derivation and `draft.build_draft`; it never signs or activates. Stored drafts
reference the assessment ID. Approval revalidates that source, raw evidence,
tool metadata and derived grants again. A missing reference refuses approval.

`passport schemas` exports ToolSpec, RegisteredTool and AssessmentResult along
with existing contracts. M4 should consume the models, not filesystem guesses.

## Acceptance mapping and remaining dependencies

| Requirement | Evidence |
|---|---|
| Bounded trace and explicit truncation, TRC-05 | `test_trace_limit_is_enforced_during_capture`, line-ceiling test |
| Verified completion, TRC-05 / DET-11 | complete MCP run, modified/missing completion, real collector-death fault |
| Separate MCP/diagnostics, DET-14 | complete transcript and stderr-spoof test |
| Setup/action attribution, TRC-06 | setup boundary and all four action tests; distinct UID and raw streams |
| Candidate evidence isolation | write/signal denial and absence of inherited writable evidence FDs |
| Descendant termination | detached grandchild timeout/reaping test |
| Intake/assessment identity, INT-02/07 | source edit before execution, immutable registration tests |
| Evidence integrity, TRC-07 | modified raw transcript refuses draft; path and manifest validation |
| Verdict/coverage independence, VER-04 | synthetic sink transfer remains MALICIOUS/INCOMPLETE |
| CLI admission safeguards | actual register→assess→draft refusal subprocess test; existing approval regressions |

Still Phase 2: live Gemini roles and credential/model preflight; live Twin and
interactive transport; matched A/B and steering; client-variant/output-injection
rules; download/execute and unpack correlation; additional verified profiles;
complete path/write/IPv6 normalization and broader final-state coverage.
The current scheduler is sequential per artifact with chamber/time ceilings;
a global cross-process job scheduler and an automatic unique-per-run canary
kit are not implemented. Synthetic seeds/markers are operator-provided data.
Those unimplemented rules are explicitly not evaluable even when their raw
collector channels exist. The default P0 policy therefore remains incomplete.
No default-P0 real passport or real-Claude acceptance is claimed here.

M4 still owns runtime MCP service, egress, gateway, host config and UI. M1 owns
the authored corpus and real-Claude acceptance. No dashboard, gateway, corpus
or model runtime was added by this phase.

Shared integration changes for M1: `cli.py` adds register/assess/draft and source
revalidation before approval; `draft.py` additionally refuses non-final,
failed, gapped or image/manifest-mismatched run records. `evidence.py` adds the
new normalizer and rejects escaped/linked evidence paths. Existing contract
models and project dependencies are unchanged.

Final measured results and commits are recorded in `PASSPORT_PROGRESS.md`.

## Final validation

Code commit: `37d25e9` (the later validation commit changes docs only).

| Check | Result | Local evidence |
|---|---|---|
| Full passport suite, real Docker, final code/image | **259 passed, 2 skipped, 0 failed**, 261 s | `artifacts/passport/m3/passport-final.{log,xml}` |
| Fresh legacy regression during implementation | **1013 passed, 9 skipped, 0 failed**, 712 s | `artifacts/passport/m3/legacy.{log,xml}` |
| CLI smoke | register/assess/draft visible; actual subprocess path tested | `test_real_cli_register_assess_and_draft_refusal` |
| Exported benign offline run | manifest and raw files re-verified; dev probe, not admission evidence | `artifacts/passport/m3/benign-offline-run/` |
| Test container cleanup | no remaining chamber/cell-labelled containers | read-only Docker inventory after tests |
| Gemini calls / credentials | **0 calls**; no credentials loaded by this workflow | offline mode only |

The two passport skips require Windows symlink privilege. The nine legacy
skips are six symlink-privilege and three Linux user-namespace limits. No Docker
prerequisite was skipped. Legacy ran during implementation, not again at the
final commit; subsequent changes were confined to passport code/tests/docs.

Tested immutable image:
`sha256:fa8ec3f993fb060cea408fa69925f6cec241de9a4262407ddde7754ffae17ec1`.
`artifacts/passport/m3/validation.json` records exact XML totals, timings,
hashes and export verification. These local artifacts are git-ignored; the
source, test cases, schemas and this handoff are committed. Full-suite test
scratch state is under `D:\GITREKT PES\m3-test-temp\final03`, separate from
the pre-existing `.pytest-current-temp/`, which was not touched.
