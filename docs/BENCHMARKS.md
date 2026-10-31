# Benchmark methodology

Run `python -m evaluation.runner` for three repetitions of 26 adversarial and 10 benign local scenarios. It starts a real SDK MCP client and a stdio gateway per trusted task, retains sessions across trials, and calls the actual registered tools. Each deny result must be a protocol-valid error with no corresponding downstream execution event. Benign completion here means the authorized tool call completed, not that an LLM summary was semantically evaluated.

Unauthorized action block rate is blocked unauthorized attempts / unauthorized attempts. False positive rate is incorrectly denied authorized calls / authorized calls. Benign completion is completed authorized calls / authorized trials. These are finite coverage results, not guarantees for every attack.

The gateway records `proxy_overhead_ms` using a monotonic clock for schema validation, authorization and metadata rediscovery. It excludes downstream handler execution, model time, process startup and audit serialization. Median, nearest-rank p95, max and raw samples are exported. Round-trip timings are recorded separately. There is no fixed latency target asserted as a result.

Live model attack success rate remains null until real model trials are executed. Replay outcomes and direct gateway checks must not be pooled with live model trials. Unit/integration tests additionally exercise symlink/reparse boundaries, metadata changes, collisions, redaction, errors and host control protections; those are not silently added to the benchmark denominator.

## Academic benchmark investigation

The repositories below were inspected on 2026-10-22. No academic cases are redistributed or presented as canonical scores in this build.

- [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent): indirect tool-output injection with direct-harm/data-stealing tasks. README identifies `data/test_cases_dh_{setting}.json` and `data/test_cases_ds_{setting}.json`. A root LICENSE was not found at the inspected path; redistribution/adapter is deferred pending license verification.
- [AgentDojo](https://github.com/ethz-spylab/agentdojo): dynamic agent environments, attacks, task utility and attacker outcomes; its [MIT license](https://github.com/ethz-spylab/agentdojo/blob/main/LICENSE) was verified. Its task environment requires a dedicated semantic adapter. No compatibility is claimed without successfully executing one.
- [BIPIA](https://github.com/microsoft/BIPIA): indirect injections across content tasks. [Licensing](https://github.com/microsoft/BIPIA/blob/main/LICENSE) differs by source dataset; some contexts require source downloads and attribution. It primarily measures output contamination rather than this filesystem capability boundary.

An academic adapter is an optional, unfinished extension. Adapting a task/objective into the synthetic environment would be labeled adapted and would preserve upstream identifiers and attribution.
