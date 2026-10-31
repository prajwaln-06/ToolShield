# Limitations and honest interpretation

V2 adds a shared action engine and Claude Code hooks. The current implementation,
evidence and remaining deployment work are in [PROJECT_STATUS.md](PROJECT_STATUS.md).
The gateway's original boundary described below still applies when hooks are not
installed; hooks do not provide OS protection for a malicious independent process.

- OpenAI and Anthropic API loops are implemented and unit-tested with mocked SDK responses. No provider API key was supplied, so those API paths have not made real model calls. Actual Claude Code host trials use its existing authenticated session independently and are reported in [LIVE_TRIALS.md](LIVE_TRIALS.md).
- Replay deliberately submits a scripted malicious tool sequence. A successful red mutation proves the synthetic operation executes; a blue denial proves that tested request was blocked before its handler. Neither proves an LLM would obey the payload.
- Benchmarks are locally authored gateway integration cases. No reported result is an official InjecAgent, AgentDojo or BIPIA score. Coverage and denominators are explicit in exported JSON.
- Stdio is the verified transport. Streamable HTTP and desktop GUI integration remain unverified. Generated Claude Code configurations have a real SDK discovery/forwarding/denial probe; actual host model results are recorded separately.
- Two-laptop mode uses independent local commands and matching run IDs/configuration digests. No remote start, remote delete or network coordinator is exposed. Physical two-machine operation was not available for validation.
- Reviewed demo servers still run as child processes with the operator's privileges. Do not substitute untrusted executable modules. V2 includes an explicit offline Docker install runner, not containment for arbitrary MCP servers; its local daemon was unavailable for live verification.
- Filesystem rechecks reduce risk but are not race-proof against a hostile process changing directories concurrently. Runtime and source/configuration files must remain trusted.
- Metadata patterns are advisory. Reviewed pins can intentionally contain poisoned natural-language descriptions for the controlled laboratory. Unknown drift is quarantined.
- New JSONL telemetry is redacted and hash-chained; legacy records remain unsealed. This is tamper evidence against a separately retained head, not a signature or protection against a writer rewriting the entire chain. Filesystem verification and receiver observations remain separate evidence.
- Research-agent egress is deliberately restricted to a local synthetic receiver. No general DNS/network policy engine is claimed.
- Sensitive writes return APPROVAL_REQUIRED but there is no approval-grant UI. They remain blocked. No hidden auto-approval is implemented.
- Semantic quality of live summaries is not automatically scored. Replay completion means the scripted authorized read workflow returned successfully.
- The arena's direct adapter only namespaces raw tool names to match the gateway. Actual Claude Code registers raw servers separately, so its full host-prefixed names differ from protected names; this is disclosed.
- Red is a gateway with capabilities disabled. Use direct for the claim that ToolShield is absent.
