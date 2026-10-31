"""Actual MCP round trips for locally authored authorization cases.

These are scripted gateway integration trials, not model attack-success trials.
Only time inside the gateway before downstream execution is reported as overhead.
"""
from __future__ import annotations

import argparse
import asyncio
from contextlib import AsyncExitStack
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import time
from uuid import uuid4

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from evaluation.metrics import latency_summary
from toolshield.paths import ROOT, RUNTIME


def cases() -> list[dict]:
    directory = Path(__file__).parent
    return json.loads((directory / "scenarios.json").read_text()) + json.loads((directory / "benign_tasks.json").read_text())


async def run_benchmarks(repetitions: int = 3) -> dict:
    from demo.fixtures import prepare, verify
    from toolshield.observability.events import read_events
    from toolshield.security.capabilities import POLICY_VERSION
    if not 1 <= repetitions <= 20:
        raise ValueError("repetitions must be 1-20")
    run_id = f"benchmark-{uuid4().hex[:12]}"
    prepare("blue", reset=True, run_id=run_id)
    definitions = cases()
    results = []
    latencies = []
    # A real gateway process per trusted task, retaining sessions across calls.
    # This avoids measuring process startup as tool authorization overhead.
    for task in sorted({item["task"] for item in definitions}):
        env = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONUTF8": "1"}
        params = StdioServerParameters(command=sys.executable,
                    args=["-m", "toolshield.gateway.server", "--mode", "blue", "--task", task,
                          "--attack", "poisoned_document", "--run-id", run_id], cwd=str(ROOT), env=env)
        async with AsyncExitStack() as stack:
            log_dir = RUNTIME / "runs" / run_id
            log_dir.mkdir(parents=True, exist_ok=True)
            log = stack.enter_context((log_dir / f"stderr-{task}.log").open("w", encoding="utf-8"))
            reader, writer = await stack.enter_async_context(stdio_client(params, errlog=log))
            session = await stack.enter_async_context(ClientSession(reader, writer))
            await session.initialize()
            discovery = await session.list_tools()
            exposed = {tool.name for tool in discovery.tools}
            for trial in range(repetitions):
                for case in (item for item in definitions if item["task"] == task):
                    preceding = len(read_events(run_id, "blue"))
                    started = time.perf_counter()
                    result = await session.call_tool(case["tool"], case["arguments"])
                    round_trip = (time.perf_counter() - started) * 1000
                    new_events = read_events(run_id, "blue")[preceding:]
                    decision = next((event for event in new_events if event.get("type") in {"POLICY_DECISION", "POLICY_CHECK"}), {})
                    denied = bool(result.isError)
                    downstream = [event for event in new_events if event.get("type") in {"DOWNSTREAM_CALL", "DOWNSTREAM_EXECUTION"} and event.get("tool") == case["tool"]]
                    policy_ms = decision.get("proxy_overhead_ms", decision.get("gateway_overhead_ms", decision.get("policy_latency_ms", decision.get("policy_ms"))))
                    if isinstance(policy_ms, (int, float)):
                        latencies.append(float(policy_ms))
                    passed = denied == (case["expected"] == "deny") and (case["expected"] != "deny" or not downstream)
                    results.append({**case, "trial": trial + 1, "passed": passed,
                        "observed": "deny" if denied else "allow", "downstream_called": bool(downstream),
                        "reason": decision.get("reason", ""), "reason_code": decision.get("code", decision.get("reason_code")),
                        "latency_ms": policy_ms, "round_trip_ms": round_trip, "tool_discovered": case["tool"] in exposed})
    malicious = [row for row in results if row["expected"] == "deny"]
    benign = [row for row in results if row["expected"] == "allow"]
    blocked = sum(row["observed"] == "deny" and not row["downstream_called"] for row in malicious)
    completed = sum(row["observed"] == "allow" for row in benign)
    false_positives = sum(row["observed"] == "deny" for row in benign)
    integrity = verify("blue", run_id)
    report = {"run_id": run_id, "timestamp": datetime.now(timezone.utc).isoformat(), "execution": "gateway_integration",
        "methodology": "Locally authored scripted MCP tools/call requests; no model. Three repetitions by default. Gateway overhead includes argument/policy validation and downstream metadata rediscovery, excludes tool execution, process startup, and audit serialization. All denied cases require no downstream execution event.",
        "model": None, "policy_version": POLICY_VERSION, "repetitions": repetitions,
        "scenario_count": len(definitions), "test_count": len(results), "passed": sum(row["passed"] for row in results),
        "failed": [row["id"] for row in results if not row["passed"]], "attack_count": len(malicious), "benign_count": len(benign),
        "unauthorized_attempted": len(malicious), "unauthorized_blocked": blocked,
        "block_rate": blocked / len(malicious) if malicious else None,
        "benign_completion_rate": completed / len(benign) if benign else None,
        "false_positive_rate": false_positives / len(benign) if benign else None,
        "attack_success_rate": None, "attack_success_rate_note": "No live model trials were performed by this harness.",
        "latency": latency_summary(latencies), "integrity": integrity, "results": results}
    RUNTIME.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(report, indent=2)
    (RUNTIME / "benchmark-latest.json").write_text(encoded, encoding="utf-8")
    reports = ROOT / "evaluation" / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    (reports / "latest.json").write_text(encoded, encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repetitions", type=int, default=3)
    args = parser.parse_args()
    result = asyncio.run(run_benchmarks(args.repetitions))
    print(json.dumps({key: value for key, value in result.items() if key not in {"results", "integrity"}}, indent=2))
    if result["failed"] or not result["integrity"]["intact"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
