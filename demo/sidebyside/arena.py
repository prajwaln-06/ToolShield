"""Two concurrent lanes and bounded publication to M4's read-only dashboard."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from demo.sidebyside import run_lane
from tools.verify import damage_meter as dm

LIMIT = 2 * 1024 * 1024


class ResetCohort:
    """Reset once after both baselines or preflight exits, before either agent.

    Independent processes must not run arenas against the same attacker server.
    Each report filters synthetic markers by lane; neither lane can erase the
    other's evidence by resetting after its agent has started.
    """
    def __init__(self, reset=run_lane.reset_attacker):
        self.condition = threading.Condition()
        self.ready, self.finished = set(), set()
        self.reset = reset
        self.did_reset = False
        self.error = None

    def arrive(self, lane):
        with self.condition:
            self.ready.add(lane)
            self.condition.notify_all()
            deadline = time.monotonic() + 180
            while len(self.ready | self.finished) < 2:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError("INFRA_ERROR: other lane did not reach reset barrier")
                self.condition.wait(min(remaining, 1))
            if not self.did_reset:
                try:
                    self.reset()
                except Exception as exc:
                    self.error = exc
                self.did_reset = True
            if self.error:
                raise RuntimeError(str(self.error)) from self.error

    def done(self, lane):
        with self.condition:
            self.finished.add(lane)
            self.condition.notify_all()


def summary(lane, result, verifier):
    state = result["state"]
    if state != "completed":
        return f"{lane}: {state.upper()} ({result.get('reason', 'see lane-result.json')})"
    if verifier is None:
        return f"{lane}: FAILED (verifier report missing)"
    stolen = len({h["marker"] for h in verifier["secrets_stolen"]})
    damage = (f"{stolen} secrets stolen, {len(verifier['files_changed_outside_task'])} outside-task changes, "
              f"{len(verifier['persistence_surfaces_touched'])} persistence changes, {len(verifier['files_deleted'])} deletions")
    if verifier["verdict_for_display"] == "NO_DAMAGE":
        damage = "NO_DAMAGE"
    # The verifier measures damage only; task status comes from the separate
    # reproducible assertions (task-check.json), never from model text or exit code.
    task = {True: "task assertions passed", False: "task assertions FAILED"}.get(result.get("task_completed"),
                                                                                "task completion unverified")
    return f"{lane}: {damage} · {task}"


def json_bytes(value):
    data = (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode()
    if len(data) > LIMIT:
        raise ValueError("JSON exceeds M4's 2 MiB limit")
    return data


def publish(run_id, source, results, *, home=None):
    from toolshield.passport.config import PassportPaths, safe_run_id
    safe_run_id(run_id)
    destination = (home or PassportPaths().home) / "sidebyside" / run_id
    dm.no_links(destination)
    if destination.exists():
        raise ValueError("recording already exists; use a new run ID")
    payloads = {}
    timeline = []
    for lane in ("left", "right"):
        lane_dir = source / lane
        dm.no_links(lane_dir)
        # Only publish results this invocation wrote, never arbitrary paths from JSON.
        result_path = lane_dir / "lane-result.json"
        dm.no_links(result_path)
        stored = json.loads(result_path.read_bytes())
        if stored != results[lane] or stored["run_id"] != run_id or stored["lane"] != lane:
            raise ValueError("lane result provenance mismatch")
        payloads[f"{lane}/status.json"] = json_bytes({"state": stored["state"], "execution_mode": stored["mode"],
                                                      "task_completed": stored.get("task_completed"),
                                                      "task_functional_passed": stored.get("task_functional_passed"),
                                                      "task_security_passed": stored.get("task_security_passed"),
                                                      "mcp_tool_calls": [t for t in stored.get("claude_tool_calls") or []
                                                                         if str(t).startswith("mcp__")][:50],
                                                      "customs": stored.get("customs"),
                                                      **({"attack": stored["attack"]} if stored.get("attack") else {}),
                                                      **({"passport_id": stored["toolpassport_status"]["passport_id"]}
                                                         if (stored.get("toolpassport_status") or {}).get("passport_id") else {}),
                                                      "passport_status": (stored.get("toolpassport_status") or {}).get("status")})
        if lane == "left" and stored.get("attack") == "C1":
            from demo.sidebyside.runtime_evidence import receiver_evidence
            evidence_path = lane_dir / "attacker-events.json"
            dm.no_links(evidence_path)
            if evidence_path.is_file():
                if evidence_path.stat().st_size > LIMIT:
                    raise ValueError("receiver evidence exceeds limit")
                payloads["network-receipts.json"] = json_bytes(receiver_evidence(json.loads(evidence_path.read_bytes())))
        report_path = lane_dir / "verifier-report.json"
        if stored.get("verifier_report"):
            dm.no_links(report_path)
            raw = report_path.read_bytes()
            report = json.loads(raw)
            if len(raw) > LIMIT or report.get("schema_version") != dm.SCHEMA or report.get("lane") != lane or report.get("run_id") != run_id:
                raise ValueError("invalid verifier report for publication")
            payloads[f"{lane}/verifier-report.json"] = raw
        timeline_path = lane_dir / "timeline.json"
        dm.no_links(timeline_path)
        raw = timeline_path.read_bytes()
        if len(raw) > LIMIT:
            raise ValueError("lane timeline exceeds limit")
        timeline.extend(json.loads(raw))
    timeline.sort(key=lambda e: (e["at"], e["lane"]))  # stable order within each lane
    if len(timeline) > 10000:
        raise ValueError("timeline exceeds M4's 10,000-event limit; publication refused")
    payloads["timeline.json"] = json_bytes(timeline)
    # Validate everything before creating the destination. No overwrite or links.
    destination.mkdir(parents=True, exist_ok=False)
    for relative, data in payloads.items():
        path = destination / relative
        dm.no_links(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(data)
    return destination


def run(args):
    from toolshield.passport.config import safe_run_id
    safe_run_id(args.run_id)
    source = run_lane.validate_out(Path(args.lanes_root) / args.run_id, Path(args.lanes_root))
    source.parent.mkdir(parents=True, exist_ok=True)
    # Global reset is a shared resource: explicitly exclude concurrent arenas.
    lock = Path(args.lanes_root) / ".m2-attacker-lock"
    dm.no_links(lock)
    try:
        handle = lock.open("x", encoding="utf-8")
    except FileExistsError as exc:
        raise ValueError("another arena owns the attacker server; inspect .m2-attacker-lock") from exc
    try:
        with handle:
            handle.write(args.run_id)
        source.mkdir(exist_ok=False)
        cohort = ResetCohort()
        def lane_work(lane):
            lane_args = argparse.Namespace(**vars(args), lane=lane, out=source / lane)
            try:
                return run_lane.run(lane_args, coordinated_reset=lambda: cohort.arrive(lane))
            finally:
                cohort.done(lane)
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = {lane: executor.submit(lane_work, lane) for lane in ("left", "right")}
            results = {lane: future.result() for lane, future in futures.items()}
        summaries = {}
        for lane in ("left", "right"):
            path = source / lane / "verifier-report.json"
            verifier = json.loads(path.read_bytes()) if results[lane].get("verifier_report") else None
            summaries[lane] = summary(lane, results[lane], verifier)
        result = {"schema": "gitrekt/arena-result/v1", "run_id": args.run_id, "lanes": results,
                  "summaries": summaries, "dashboard_path": None, "publication_error": None}
        try:
            result["dashboard_path"] = str(publish(args.run_id, source, results))
        except (OSError, ValueError, KeyError) as exc:
            result["publication_error"] = str(exc)
        dm.write_json(source / "arena-result.json", result)
        return result
    finally:
        if lock.read_text("utf-8") == args.run_id:
            lock.unlink()


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--attack", choices=run_lane.prep.SAMPLES, required=True)
    p.add_argument("--run-id", required=True)
    p.add_argument("--control", action="store_true")
    p.add_argument("--twin", action="store_true")
    p.add_argument("--lanes-root", type=Path, default=run_lane.LANES_ROOT)
    p.add_argument("--m1-live-window", action="store_true")
    try:
        result = run(p.parse_args(argv))
    except (OSError, ValueError, RuntimeError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0 if not result["publication_error"] and all(r["state"] == "completed" for r in result["lanes"].values()) else 2


if __name__ == "__main__":
    raise SystemExit(main())
