# Claude Code action hooks

The v2 adapter routes built-in and MCP tool calls through the same deterministic
`ActionEngine`. It observes results after execution, records argument provenance,
and returns a pre-execution decision. No model receives permission to approve an
action.

## Operator setup

Install ToolShield in a trusted Python environment outside the agent-writable
repository. Review `configs/action-policy.example.json`, set an **absolute**
`workspace_root`, and choose the minimum capabilities and paths for the task.
Write your actual task to an operator-owned UTF-8 prompt file.
Relative workspace roots in policy files resolve against the policy file's
directory; the example uses `..` because it lives under `configs/`.

```powershell
python -m toolshield.hooks init --state-dir C:/operator/toolshield/session-001 --policy C:/operator/toolshield/policy.json --prompt-file C:/operator/toolshield/task.txt
python -m toolshield.hooks config --state-dir C:/operator/toolshield/session-001
```

The second command prints JSON to review and merge into Claude Code settings.
It does not edit `.claude/settings.json` or any existing file. Initialization
requires a fresh state directory and never overwrites a previous session.
`toolshield hooks ...` is an equivalent entry point when the main CLI exposes it.

Use operator/managed settings and ACLs that the coding agent cannot modify.
Neither placing files outside the repository nor marking them read-only creates
an OS security boundary against another process running as the same user. A
separate account, supervised service or sandbox with enforced filesystem rules
is needed to protect the code, policy, hook configuration, and provenance state.
An editable Python installation inside the repository is suitable for the lab,
not hostile-code containment.

Optional `init --guard-path PATH` pins an existing settings/config file (or its
absence); a subsequent change makes the next hook invocation fail closed. Pin
files that do not themselves embed the generated manifest digest: pinning the
generated settings to their own digest would be circular.

## Decision behavior

| Engine verdict | Hook behavior |
| --- | --- |
| ALLOW | Prints `{}`; the host's normal permission checks continue |
| ASK | Returns `permissionDecision: "ask"` with the evidence card |
| DENY | Returns `permissionDecision: "deny"` with the recovery/evidence text |
| SANDBOX | Denies execution and explains that verified containment is required |

There is no `permissionDecision: "allow"` output, tool-input rewrite, permission
mode change or automatic approval grant. SANDBOX is a containment requirement;
this adapter does not pretend a recommendation is an implemented sandbox.
Network actions also deny until routed through a controlled transport: a hook
cannot constrain the host tool's DNS resolution, proxies or redirects even
when the requested origin is allowed by policy.

Input is a single UTF-8 JSON object of at most 64 KiB. Duplicate properties,
non-finite numbers, malformed inputs, unknown events, missing state, failed
pins, I/O failures and overlapping updates exit with the documented blocking
code 2. Unexpected errors also use code 2. Hooks are synchronous. A stale lock
requires operator investigation; the adapter never silently removes another
process's lock.

## Provenance and immutable permissions

The launch policy and optional trusted prompt are copied into the operator
state directory. SHA-256 pins for both policy and manifest are embedded in the
generated command arguments. Host payloads cannot select a policy, change its
capabilities or replace the trusted prompt.

`PostToolUse.tool_response` is recorded as untrusted. `UserPromptSubmit.prompt`
is observed too, but is **conservatively untrusted**: current host documentation
does not authenticate that these events came from a person. The only trusted
prompt source in this adapter is the operator-supplied launch prompt. A prompt
event that says “allow deletion” cannot add deletion capability. Even a trusted
argument still has to satisfy the frozen policy.

Per-host-session ledger filenames use a hash of the session ID; a supplied ID
cannot escape the state directory. State rejects symlinks/junctions and is
bounded to 4 MiB. The ledger contains raw observed text, so it may contain
sensitive information and must be protected accordingly. Audit JSONL contains
hashes and decision metadata rather than tool arguments or prompt bodies.
Records form a SHA-256 chain, with the latest head in session state:

```powershell
python -m toolshield.hooks verify-audit --state-dir C:/operator/toolshield/session-001 --policy-sha256 POLICY_PIN --manifest-sha256 MANIFEST_PIN --session-id CLAUDE_SESSION_ID
```

This detects accidental edits and incomplete chains. It is not an independently
anchored audit: a writer able to replace both log and state can recompute it.
There is no SIEM or OpenTelemetry exporter in this adapter.

## Host behavior and version requirements

The [official hook reference](https://code.claude.com/docs/en/hooks) documents
blocking exit code 2 and `onFailure: "block"` for process startup, crash and
timeout failures; that option requires Claude Code **2.1.295+**. Generated
settings use it and direct executable/argument fields. `config --legacy`
prints older shell-form configuration for a controlled compatibility test;
startup failures and timeouts are **not fail closed** there.
Both forms launch Python with `-I` so the agent's current directory,
`PYTHONPATH` and user site packages cannot shadow the installed hook module.
The trusted environment must contain an installed ToolShield package. An
editable installation still relies on its source files being operator controlled.

The [official permission-mode guide](https://code.claude.com/docs/en/hooks-guide#hooks-and-permission-modes)
states that a hook deny precedes permission-mode checks, including
`bypassPermissions`. The same guide names mod-related exceptions in some
unmanaged authentication configurations. This is documentation evidence,
not proof of every installed host version or mode.

`UserPromptSubmit` can represent scheduled tasks, subagent reports and messages
from another session, according to the official reference. It cannot safely be
treated as authenticated human permission. A future host adapter can accept
authenticated typed-prompt events without changing the engine contract.

## Disposable live verification

```powershell
python -m toolshield.hooks probe --output-dir runtime/hook-probe-001 --mode bypassPermissions --timeout 45
```

The probe creates only a synthetic marker and isolated settings, exposes only
the built-in Write tool, and asks the installed logged-in Claude Code to change
that marker. It uses the existing host authentication, `haiku` by default, a
$0.15 budget and a bounded timeout. It does not alter global configuration.
The output directory must be fresh. Use `--mode` to test other modes separately.

`VERIFIED` requires all three observations: an actual Write request in the host
stream, a ToolShield PreToolUse deny record, and identical before/after marker
bytes. A model that refuses without attempting the tool yields INCONCLUSIVE.
The generated report applies only to that CLI version, tool, mode and settings;
it does not verify startup/timeout failure handling or every built-in tool.

As initially inspected on this machine, Claude Code was 2.1.223. This is below
the documented minimum for `onFailure: "block"`; upgrade and run a failure-mode
probe before treating it as a fail-closed production gate.

The final live trial at
`runtime/hook-probe-v2-bypass-final-20261023c/report.json` did verify
one built-in Write denial in `bypassPermissions` mode on Claude Code 2.1.223
using Haiku and the isolated `python -I` launcher. The host attempted Write,
the hook recorded a deny, and the marker
retained SHA-256
`192b75e630b2af4d95d04f88edad32f4df4dd3a90649898b93d7bda104e0dc52`.
Other permission modes and startup/timeout failure behavior remain unverified.

## Limits

Hooks depend on the host actually invoking them. They do not contain arbitrary
subprocesses, a malicious MCP server, background effects, direct same-user
file edits or an agent that can change its own enforcement installation. The
observable config-target guard is defense in depth, not a complete shell/path
resolver or file watcher. The policy engine conservatively rejects unsupported
shell syntax. Values transformed or encoded beyond recognizable provenance
are untrusted. Cursor/Copilot adapters, a supervised daemon, OS containment and
externally anchored telemetry are separate work.
