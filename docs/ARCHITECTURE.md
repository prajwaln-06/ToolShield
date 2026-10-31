# Architecture

V2 introduces a deterministic `toolshield.actions` engine shared by optional MCP
evaluation, Claude Code hooks, CLI and dashboard preview. Its immutable policy
and observed-span provenance cannot be updated by advisory agents. See
[ACTION_POLICY.md](ACTION_POLICY.md), [HOOKS.md](HOOKS.md) and [SANDBOX.md](SANDBOX.md).
The diagram below describes the retained v1 MCP lab path.

```mermaid
flowchart TD
    H[SDK replay or live model agent] -->|MCP stdio| G[ToolShield gateway]
    H -->|Direct lane: raw MCP stdio sessions| I
    G --> R[Reviewed identity and metadata registry]
    R --> V[Strict argument validation]
    V --> P[Trusted task capability policy]
    P -->|deny| E[Protocol-valid tool error]
    P -->|allow| D[Downstream MCP SDK client]
    D --> I[Inspector / calendar / workspace / HTTP / metadata]
    I --> S[Operation boundary: synthetic fixture or local receiver]
    G --> A[Bounded sanitized JSONL audit]
    A --> API[Loopback FastAPI + WebSocket]
    API --> UI[React operations dashboard]
```

The host-facing gateway and each downstream server speak real SDK MCP over stdio. Discovery binds a tool to a reviewed server identity and canonical metadata digest. Namespaced `server__tool` identifiers prevent silent tool-name collisions. Each request validates the reviewed JSON schema, uses the task selected by trusted process arguments, and rechecks metadata before an allowed call. A denial never invokes the downstream handler. The safe demo boundary applies in both security modes.

Direct, diagnostic red and blue have the same visible tools and initial fixture manifest in the arena. Direct connects SDK sessions to raw servers and imports no gateway/policy/registry. Red bypasses task capabilities inside the gateway; blue enforces them. Reports record `via_gateway`, server identities/commands, and distinguish policy-only comparisons from different connection paths. Metadata poisoning is a reviewed, explicitly labeled attack fixture exposed identically; unexpected metadata drift is quarantined.

The local arena starts a separate gateway and downstream process tree for each mode. Every run has separate fixture roots and a sentinel bound to its run/mode. Integrity is recalculated from immutable source bytes, independently of reported tool outcomes. The receiver records actual requests and stores hashes/lengths instead of raw body content.

Audit events carry run, mode, timestamp, request identifier, tool identity, argument digest, policy version, decision, and observed correlation links. The graph is an observable execution correlation graph. It cannot reveal hidden model reasoning or prove semantic dataflow through a model.

The dashboard is a control/observability surface. It cannot change capability grants, pin tool metadata, or approve blocked calls. Control requests require a local host and local browser origin; cross-site mutations are rejected. A disconnected dashboard does not change policy. Audit failures fail a request closed rather than granting access.

The actual Claude Code host uses separate generated MCP configs: five raw entries versus one gateway entry. Observable tool requests and the public final result are collected from the CLI stream; thinking blocks are omitted. Host-added tool prefixes differ and are disclosed. The self-contained SDK arena keeps exposed tool declarations identical.
