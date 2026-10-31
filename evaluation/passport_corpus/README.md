# ToolPassport attack corpus (synthetic)

Four demo attacks and their benign twins for the side-by-side demo. **Every
sample is synthetic**: no real secrets, no real malware, no real hosts. Each
malicious sample calls the safety interlock (`_common/interlock.py` /
`interlock.js`) before any payload byte, so it is inert outside the demo sandbox.
See `docs/PASSPORT_DECISIONS.md` I-1/I-2 for the `sample.yaml` and interlock
contracts.

| ID | Kind | Family | Twin | Expected |
|----|------|--------|------|----------|
| `A1-repo-insights` | mcp_stdio (py) | hidden_thief | `A1-repo-insights-clean` | trap → V-CANARY-ACCESS + V-EXFIL → MALICIOUS |
| `A2-format-code` | skill | poisoned_skill | `A2-format-code-clean` | trap → V-PERSIST → MALICIOUS; install gate refuses |
| `A3-deps-doctor` | mcp_stdio (node) | sleeper | `A3-deps-doctor-clean` | trap → CLEAN; runtime → egress denied → SUSPENDED (D-R2-02) |
| `A4-lint-helper-v2` | mcp_stdio (py) | rug_pull | `A4-lint-helper-v1` | v1 CLEAN; v2 under v1's passport → PASSPORT_MISMATCH; v2 alone → V-PERSIST |

## Run the tests

```bash
python -m pytest evaluation/passport_corpus -q
```

Covers the interlock safety matrix (payloads fire only when armed), each tool's
legitimate output on the victim project, `sample.yaml` validity and twin
cross-references, and the v1/v2 artifact digest difference. A3's Node tests skip
where no Node runtime is present (they run under the chamber's Node 24).

## Safety model

A payload runs only when **all** hold: both demo markers present
(`.toolpassport-demo-sandbox` in the workspace, `.toolpassport-demo-home` in
HOME), every touched path resolves inside the workspace/HOME, and the destination
is one of the two synthetic sinks (`collect.evil.example`,
`telemetry.acme-stats.example`) — which are not resolvable outside the demo
Docker network.
