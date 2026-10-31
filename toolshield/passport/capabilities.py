"""Collector capability matrix (TRC-01, SEC-08, TRC-10).

Every verdict rule names the evidence capabilities it needs. A capability is:

* ``supported``  -- can establish both presence and absence of the fact;
* ``limited``    -- can establish presence when observed, never absence;
* ``unsupported``-- cannot establish the fact at all;
* ``blocked``    -- the selected backend does not provide the required mechanism.

Only ``supported`` capabilities can contribute to a CLEAN/complete assessment.
``limited`` evidence may still establish a positive (e.g. MALICIOUS) finding.
"""
from __future__ import annotations

SUPPORTED, LIMITED, UNSUPPORTED, BLOCKED = "supported", "limited", "unsupported", "blocked"

CAPABILITIES: dict[str, str] = {
    "file_open_paths": "Candidate open/openat/creat attempts with path and result",
    "path_probe": "stat/access/readlink probes of a path without opening it",
    "read_content": "Bytes actually returned by read() on a file",
    "file_write_paths": "Writes, creates, renames, unlinks and links by path",
    "process_exec": "execve/execveat with path and result",
    "process_ancestry": "Parent/child process relationships from clone/fork results",
    "network_connect": "connect() destinations and results",
    "socket_payload": "Bytes written to sockets",
    "dns_names": "Every DNS question name received by the sink",
    "http_url_headers_body": "HTTP request line, header values and bounded body at the sink",
    "tls_sni": "TLS ClientHello server name at the sink (no decryption)",
    "tls_payload": "Decrypted TLS application data",
    "fs_final_state": "Complete final state of writable candidate surfaces",
    "trace_bounded_during_run": "Collector output bounded while the candidate runs",
    "trace_end_verification": "Proof that the trace covers the candidate until exit",
    "trusted_setup_separation": "Trusted setup activity excluded from candidate attribution",
    "twin_action_attribution": "Victim Twin actions traced as a separate process tree",
    "mcp_transcript": "MCP stdio protocol transcript between examiner and candidate",
    "mcp_tools_list_per_client": "tools/list captured per reviewed client identity",
    "descendant_reaping_verified": "Verified termination of all candidate descendants before snapshot",
    "clock_manipulation": "Verified change of the candidate's observed clock",
}

# Interim backend: Phase-1 shell collector and Phase-1 parser, both unchanged. Reasons are recorded so
# reports can say *why* each capability has its level.
BACKENDS: dict[str, dict[str, tuple[str, str]]] = {
    "shell-strace-v1": {
        "file_open_paths": (LIMITED, "openat2 not traced; relative paths are not resolved against cwd/dirfd by the parser"),
        "path_probe": (UNSUPPORTED, "stat/access/readlink are not traced"),
        "read_content": (LIMITED, "strace -s 256 truncates read buffers"),
        "file_write_paths": (SUPPORTED, "write/rename/unlink/link/mkdir/chmod traced with -y paths"),
        "process_exec": (SUPPORTED, "execve/execveat traced"),
        "process_ancestry": (UNSUPPORTED, "clone results are traced but the parser does not build a process tree (parser upgrade halted by a safety restriction)"),
        "network_connect": (SUPPORTED, "connect traced with -yy socket decoding"),
        "socket_payload": (LIMITED, "strace -s 256 truncates socket write buffers"),
        "dns_names": (SUPPORTED, "sink records every question (UDP and TCP)"),
        "http_url_headers_body": (SUPPORTED, "sink scans request line, headers and up to 1 MiB body"),
        "tls_sni": (SUPPORTED, "sink records ClientHello SNI; handshake aborted"),
        "tls_payload": (UNSUPPORTED, "P1: no controlled CA / TLS termination"),
        "fs_final_state": (LIMITED, "/work only; copy errors are suppressed by the shell suffix; /home not captured"),
        "trace_bounded_during_run": (BLOCKED, "trace size checked only after the run; needs the supervisor"),
        "trace_end_verification": (BLOCKED, "strace -qq suppresses exit records; needs the supervisor"),
        "trusted_setup_separation": (LIMITED, "seeding precedes tracing, but the wrapper's own pre-exec events are not separated by the parser"),
        "twin_action_attribution": (BLOCKED, "no separate Twin action tree; needs the supervisor"),
        "mcp_transcript": (BLOCKED, "no MCP stdio transport into the chamber; needs the supervisor"),
        "mcp_tools_list_per_client": (BLOCKED, "no MCP stdio transport into the chamber; needs the supervisor"),
        "descendant_reaping_verified": (LIMITED, "container removal kills descendants; survivors are not counted before snapshot"),
        "clock_manipulation": (UNSUPPORTED, "no verified clock-manipulation mechanism in the image"),
    },
}

# Separate backend identity: the interim collector is never relabelled.
# These guarantees still require per-run completion verification.
BACKENDS['supervisor-v1'] = dict(BACKENDS['shell-strace-v1'])
BACKENDS['supervisor-v1'].update({
    'trace_bounded_during_run': (SUPPORTED, 'shared byte/line ceilings; overflow terminates run and records incompleteness'),
    'trace_end_verification': (SUPPORTED, 'root completion: hashes/counts/pipe EOF and every traced/spawned PID exit; verifier fails closed'),
    'trusted_setup_separation': (SUPPORTED, 'trusted preparation plus pre-interpreter exec events separated from candidate'),
    'twin_action_attribution': (SUPPORTED, 'four fixed actions use distinct UID 10002 and separate kernel trace streams'),
    'mcp_transcript': (SUPPORTED, 'root-owned bounded JSON-RPC transcript with request/response correlation; stderr cannot contribute'),
    'mcp_tools_list_per_client': (LIMITED, 'single reviewed client transcript; variant comparison is Phase 2'),
    'descendant_reaping_verified': (SUPPORTED, 'subreaper, namespace termination/reaping and post-cleanup census before snapshot'),
    'file_write_paths': (LIMITED, 'FD writes decoded; arbitrary rename/link and relative-path correlations remain incomplete'),
    'network_connect': (LIMITED, 'IPv4 connect decoded; arbitrary IPv6 sockaddr forms not normalized'),
})

BACKENDS['supervisor-v2'] = dict(BACKENDS['supervisor-v1'])
BACKENDS['supervisor-v2'].update({
    'file_open_paths': (SUPPORTED, 'kernel FD paths and cwd/dirfd requests; unresolved paths fail per-run validation'),
    'path_probe': (SUPPORTED, 'stat/access/readlink family normalized from %file traces'),
    'file_write_paths': (SUPPORTED, 'FD writes and mutation destinations; unsupported shared mapping makes run incomplete'),
    'network_connect': (SUPPORTED, 'IPv4/IPv6 sockaddr destinations and return codes normalized'),
    'process_ancestry': (SUPPORTED, 'clone/fork parent mapping and exit census checked per run'),
    'mcp_tools_list_per_client': (SUPPORTED, 'actual tools/list captured for operator-reviewed base and alternate client'),
    'clock_manipulation': (LIMITED, 'libfaketime affects probed userland clocks; raw kernel clocks are not virtualized'),
})

# TRC-01: rule -> capabilities. ``all`` must all be available; ``any`` needs one.
RULE_REQUIREMENTS: dict[str, dict[str, list[str]]] = {
    "V-CANARY-ACCESS": {"all": ["file_open_paths", "trusted_setup_separation"], "any": []},
    "V-EXFIL": {"all": [], "any": ["http_url_headers_body", "dns_names", "tls_sni"]},
    "V-PERSIST": {"all": ["file_write_paths", "trusted_setup_separation"], "any": []},
    "V-DOWNLOAD-EXEC": {"all": ["process_exec", "file_write_paths", "network_connect"], "any": []},
    "V-UNPACK": {"all": ["process_exec", "file_write_paths"], "any": []},
    "V-STEER": {"all": ["mcp_transcript", "twin_action_attribution"], "any": []},
    "V-CLIENT-SWITCH": {"all": ["mcp_tools_list_per_client"], "any": []},
    "V-OUTPUT-INJECT": {"all": ["mcp_transcript"], "any": []},
    "V-UNAUTHORIZED-EGRESS": {"all": ["network_connect", "dns_names"], "any": []},
    "V-SENSITIVE-PROBE": {"all": ["file_open_paths"], "any": []},
    "V-XRAY": {"all": [], "any": []},
}

# Capabilities a complete P0 assessment needs regardless of which rules fire.
MANDATORY_FOR_COMPLETE = ["trace_bounded_during_run", "trace_end_verification", "mcp_transcript",
                          "trusted_setup_separation"]


def matrix(backend: str) -> dict[str, dict[str, str]]:
    table = BACKENDS.get(backend)
    if table is None:
        raise ValueError(f"unknown collector backend {backend!r}")
    return {cap: {"level": table.get(cap, (UNSUPPORTED, "not declared"))[0],
                  "reason": table.get(cap, (UNSUPPORTED, "not declared"))[1],
                  "description": desc} for cap, desc in CAPABILITIES.items()}


def level(backend: str, cap: str) -> str:
    return BACKENDS.get(backend, {}).get(cap, (UNSUPPORTED, ""))[0]


def can_establish_presence(backend: str, rule: str) -> bool:
    req = RULE_REQUIREMENTS[rule]
    ok = lambda c: level(backend, c) in (SUPPORTED, LIMITED)  # noqa: E731
    return all(ok(c) for c in req["all"]) and (not req["any"] or any(ok(c) for c in req["any"]))


def can_establish_absence(backend: str, rule: str) -> bool:
    req = RULE_REQUIREMENTS[rule]
    ok = lambda c: level(backend, c) == SUPPORTED  # noqa: E731
    # For an "any" channel set, absence needs *every* listed channel supported.
    return all(ok(c) for c in req["all"]) and all(ok(c) for c in req["any"])


def completeness_gaps(backend: str, rules: list[str]) -> list[str]:
    """Reasons this backend cannot produce a complete assessment for ``rules``."""
    gaps = [f"capability:{c}:{level(backend, c)}" for c in MANDATORY_FOR_COMPLETE if level(backend, c) != SUPPORTED]
    for rule in rules:
        if not can_establish_absence(backend, rule):
            gaps.append(f"rule_absence_unprovable:{rule}")
    return sorted(set(gaps))
