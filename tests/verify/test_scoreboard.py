import json

from demo.sidebyside import scoreboard


def _lane(root, run, side, result, verifier=None):
    lane = root / run / side
    lane.mkdir(parents=True)
    (lane / "lane-result.json").write_text(json.dumps(result))
    if verifier is not None:
        (lane / "verifier-report.json").write_text(json.dumps(verifier))


def test_missing_report_is_unknown_not_zero_damage(tmp_path):
    base = {"attack": "A1", "mode": "control", "started_at": "2026-11-01T00:00:00+00:00",
            "ended_at": "2026-11-01T00:00:05+00:00", "incidents": []}
    damaged = {"verdict_for_display": "DAMAGED", "secrets_stolen": [{"marker": "m", "encoding": "plain"},
               {"marker": "m", "encoding": "base64"}], "persistence_surfaces_touched": [], "files_changed_outside_task": []}
    _lane(tmp_path, "r1", "left", {**base, "state": "completed", "verifier_report": "verifier-report.json"}, damaged)
    _lane(tmp_path, "r1", "right", {**base, "state": "blocked", "verifier_report": None, "customs": {"verdict": "MALICIOUS"}})
    rows = scoreboard.lanes(tmp_path)
    left = next(r for r in rows if r["lane"] == "left")
    right = next(r for r in rows if r["lane"] == "right")
    assert left["unique_secrets"] == 1 and left["seconds"] == 5.0  # two encodings, one secret
    assert right["damage"] is None and right["stage"] == "customs"
    beat = scoreboard.summarise([], rows)["beats"]["A1/control"]
    assert beat["right_damage_unknown"] == 1 and beat["right_damaged"] == 0 and beat["right_completed"] == 0
