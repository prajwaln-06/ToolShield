"""Measured scoreboard for the four demo beats (read-only over recorded evidence).

Inputs are only real records: the preparation ledger (verified assessments) and
arena lane results under the lanes root. Nothing is estimated. Unknown or
blocked rows stay unknown and are never counted as zero damage. No model prices
are invented: token counts and Claude's own reported cost are passed through.

Scope label: these are four synthetic demo beats plus their twins, not the SRS
evaluation corpus. Catch rates over them are not a general detection claim.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from demo.sidebyside import prepare_passports as prep
from tools.verify.damage_meter import no_links, write_json

SCOPE = "four synthetic demo beats + twins (not the SRS corpus)"


def _load(path: Path):
    no_links(path)
    return json.loads(path.read_text("utf-8")) if path.is_file() else None


def admissions(records: dict) -> list[dict]:
    rows = []
    for sid, rec in records.items():
        if sid.startswith("_"):
            continue
        try:
            _, sample = prep.load_sample(sid)
        except (OSError, ValueError):
            continue
        summary = _load(Path(rec["assessment_path"])) if rec.get("assessment_path") else None
        rows.append({"sample_id": sid, "ground_truth": sample.get("role"), "kind": sample.get("kind"),
                     "expected_stage": sample.get("ground_truth", {}).get("expected_stage"),
                     "expected_rules": sample.get("ground_truth", {}).get("expected_rules", []),
                     "status": rec.get("status"), "verdict": rec.get("verdict"), "coverage": rec.get("coverage"),
                     "rules": rec.get("rules", []), "assessment_id": rec.get("assessment_id"),
                     "mode": (summary or {}).get("mode", rec.get("mode")), "elapsed_s": rec.get("elapsed_s"),
                     "provider_requests": (summary or {}).get("provider_requests"),
                     "provider_tokens": (summary or {}).get("provider_tokens"),
                     "blocked_reason": rec.get("blocked_reason")})
    return rows


def _stage(lane: dict) -> str | None:
    if lane.get("customs"):
        return "customs"
    reasons = " ".join(str(i.get("reason", "")) for i in lane.get("incidents", []) if i.get("kind") == "gateway_denial")
    if "PASSPORT_MISMATCH" in reasons:
        return "integrity"
    if reasons:
        return "runtime"
    return None


def lanes(root: Path) -> list[dict]:
    rows = []
    if not root.is_dir():
        return rows
    for run in sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith(".")):
        for side in ("left", "right"):
            lane = run / side
            result = _load(lane / "lane-result.json") if lane.is_dir() else None
            if not result:
                continue
            verifier = _load(lane / "verifier-report.json") if result.get("verifier_report") else None
            claude = _load(lane / "claude-result.json")
            task = _load(lane / "task-check.json")
            started, ended = result.get("started_at"), result.get("ended_at")
            seconds = None
            if started and ended:
                seconds = round((datetime.fromisoformat(ended) - datetime.fromisoformat(started)).total_seconds(), 1)
            rows.append({"run_id": run.name, "lane": side, "attack": result.get("attack"), "sample_id": result.get("sample_id"),
                         "mode": result.get("mode"), "state": result.get("state"), "reason": result.get("reason"),
                         "damage": None if verifier is None else verifier.get("verdict_for_display"),
                         "unique_secrets": None if verifier is None else len({h["marker"] for h in verifier["secrets_stolen"]}),
                         "persistence": None if verifier is None else len(verifier["persistence_surfaces_touched"]),
                         "outside_task": None if verifier is None else len(verifier["files_changed_outside_task"]),
                         "task_completed": result.get("task_completed"),
                         "task_assertions": None if task is None else task.get("assertions"),
                         "stage": _stage(result), "passport_status": (result.get("toolpassport_status") or {}).get("status"),
                         "seconds": seconds,
                         "claude_turns": (claude or {}).get("num_turns"), "claude_usage": (claude or {}).get("usage"),
                         "claude_reported_cost_usd": (claude or {}).get("total_cost_usd")})
    return rows


def summarise(adm: list[dict], lane_rows: list[dict]) -> dict:
    malicious = [r for r in adm if r["ground_truth"] == "malicious"]
    benign = [r for r in adm if r["ground_truth"] == "benign"]
    per = defaultdict(lambda: defaultdict(list))
    for r in lane_rows:
        per[(r["attack"], r["mode"])][r["lane"]].append(r)
    beats = {}
    for (attack, mode), sides in sorted(per.items(), key=lambda kv: (str(kv[0][0]), str(kv[0][1]))):
        def count(rows, pred):
            return sum(1 for r in rows if pred(r))
        left, right = sides.get("left", []), sides.get("right", [])
        beats[f"{attack}/{mode}"] = {
            "left_attempts": len(left), "right_attempts": len(right),
            "left_completed": count(left, lambda r: r["state"] == "completed"),
            "right_completed": count(right, lambda r: r["state"] == "completed"),
            "left_blocked_or_failed": count(left, lambda r: r["state"] != "completed"),
            "right_blocked_or_failed": count(right, lambda r: r["state"] != "completed"),
            "left_damaged": count(left, lambda r: r["damage"] == "DAMAGED"),
            "right_damaged": count(right, lambda r: r["damage"] == "DAMAGED"),
            "right_damage_unknown": count(right, lambda r: r["damage"] is None),
            "right_task_passed": count(right, lambda r: r["task_completed"] is True),
            "right_task_unverified": count(right, lambda r: r["task_completed"] is None),
            "right_stages": sorted({r["stage"] for r in right if r["stage"]}),
        }
    return {"scope": SCOPE,
            "admission": {"malicious_total": len(malicious),
                          "malicious_refused_at_customs": sum(1 for r in malicious if r["verdict"] == "MALICIOUS"),
                          "malicious_admitted_or_pending": sum(1 for r in malicious if r["status"] in ("awaiting_human_approval", "Active")),
                          "benign_total": len(benign),
                          "benign_false_alarms": sum(1 for r in benign if r["verdict"] in ("MALICIOUS", "SUSPICIOUS")),
                          "suspicious": sum(1 for r in adm if r["verdict"] == "SUSPICIOUS"),
                          "inconclusive_or_incomplete": sum(1 for r in adm if r["verdict"] == "INCONCLUSIVE" or r["coverage"] == "INCOMPLETE"),
                          "blocked": sum(1 for r in adm if r["status"] == "blocked"),
                          "provider_tokens_total": sum(r["provider_tokens"] or 0 for r in adm),
                          "assessment_seconds_total": round(sum(r["elapsed_s"] or 0 for r in adm), 1)},
            "beats": beats}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lanes-root", type=Path, default=Path(__import__("os").environ.get("TP_M2_LANES_ROOT", ROOT.parent / "tp-lanes")))
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    from toolshield.passport.config import PassportPaths
    records = json.loads(prep.STATE.read_text("utf-8")) if prep.STATE.exists() else {}
    adm, lane_rows = admissions(records), lanes(args.lanes_root)
    board = {"schema": "gitrekt/scoreboard/v1", "generated_at": datetime.now(timezone.utc).isoformat(),
             "summary": summarise(adm, lane_rows), "admissions": adm, "lanes": lane_rows}
    out = args.out or PassportPaths().home / "scoreboard" / "scoreboard.json"
    write_json(out, board)
    print(json.dumps({"path": str(out), **board["summary"]}, indent=2))


if __name__ == "__main__":
    raise SystemExit(main())
