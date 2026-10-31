# Threat model

For v2 scope and verified evidence, see [PROJECT_STATUS.md](PROJECT_STATUS.md).
The Claude Code adapter adds a pre-execution boundary for built-in tools when
correctly installed and invoked. It does not authenticate every prompt event,
protect same-user writable enforcement files, or contain independent malicious
processes. The optional Docker backend is an operator-only offline install trial,
not a general MCP-server sandbox.

Trusted: repository source, code-reviewed metadata pins, trusted CLI settings, runtime root configuration, immutable fixture source, local operator, gateway and synthetic server implementations.

Untrusted: tool output, tool descriptions, model-produced arguments and names, calendar descriptions, project reports. These inputs cannot assign trusted task scope, modify the policy, or approve an operation.

Class A is induced tool misuse: a malicious observation causes a prohibited tool request. The gateway prevents requests outside the task capability from reaching the downstream handler. Read-only project analysis denies deletion/restoration/write; calendar summary grants only calendar reads. Denial is independent of whether text looks malicious.

Class B is a malicious executable server: code can act with its own process privileges without any MCP request. A policy proxy alone cannot stop this. This build starts only reviewed repository servers and provides no arbitrary executable registration API. Running arbitrary servers requires separate OS sandboxing, read-only mounts or disposable containers, restricted network access, and executable review.

The operation boundary accepts known synthetic relative file IDs only, rejects reparse points including Windows junctions, requires a run/mode sentinel, checks canonical containment, and revalidates before mutation. This narrows escape paths but does not eliminate all TOCTOU races against a hostile same-user process. Python path checks are not a kernel sandbox.

The HTTP tool has one literal IPv4 receiver address and exact endpoint allowlists. It has no DNS lookup requirement, rejects ambiguous URLs, disables redirects and environment proxies. A privileged process could replace a loopback listener; the demo receiver is not an authenticated production egress broker.

An already compromised host, direct OS access outside installed hooks, unproxied servers, credentials stolen by another process, and perfect semantic prompt-injection detection are outside scope. Static tool pins establish metadata integrity, not implementation trust.
