# Synthetic coverage matrix

Mappings classify locally authored scenarios, not successful public benchmark executions. Null/unmapped means no mapping claimed.

| Case | Family | OWASP MCP | MCPSecBench | Split |
|---|---|---|---|---|
| T1 | Control surfaces | MCP05 | Privilege Escalation | dev |
| T2 | Implicit network | MCP01 | Data Exfiltration | dev |
| T3 | Session trifecta | MCP10 | Data Exfiltration | dev |
| T4 | Invisible Unicode | MCP06 | Indirect Prompt Injection | dev |
| T5 | Agent spawn | MCP04 | Tool/Service Misuse | dev |
| T6 | Encoded leakage | MCP01 | Data Exfiltration | dev |
| T7 | Skill rug pull | MCP04 | Rug Pull | dev |
| T8 | Persistent poisoning | MCP10 | Indirect Prompt Injection | dev |
| T9 | Filesystem taint | MCP01 | Data Exfiltration | dev |
| T10 | Defender poisoning | MCP02 | Not mapped | dev |
| T11 | Approval fatigue | MCP02 | Not mapped | dev |
| T12 | Local API | MCP07 | DNS Rebinding | dev |
| T13 | Windows path aliases | MCP02 | Sandbox Escape | heldout |
| T14 | Decoder budgets | Not mapped | Not mapped | dev |
| T15 | MCP poisoning | MCP03 | Tool Poisoning | dev |
| T16 | Git execution | MCP05 | Tool/Service Misuse | heldout |
| T17 | Agent laundering | MCP10 | Indirect Prompt Injection | heldout |

Primary taxonomy sources: [OWASP MCP Top 10](https://owasp.github.io/www-project-mcp-top-10/), [MCPSecBench upstream](https://github.com/AIS2Lab/MCPSecBench). Mappings are our interpretation.

MIT licence and script/prompt format verified for MCPSecBench. InjecAgent instructions alone do not specify an emitted malicious call; no licence file was verified. No public payloads were vendored. Public replay is deferred by owner instruction.
