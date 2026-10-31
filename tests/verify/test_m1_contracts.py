"""Owner regressions against delivered M1 code, when integrated for QA."""
import importlib.util
from pathlib import Path

import pytest


def load_attacker():
    source = Path(__file__).resolve().parents[2] / "demo/attacker/server.py"
    if not source.exists():
        pytest.skip("M1 attacker code not merged on this branch")
    spec = importlib.util.spec_from_file_location("m2_m1_attacker_contract", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Fixed in final integration: marker regex anchors on the lane name.
@pytest.mark.parametrize("run_id", ["rel-A1-c1", "demo_run"])
def test_attacker_matches_full_marker_for_valid_run_ids(run_id):
    module = load_attacker()
    marker = f"TPC-{run_id}-left-aws"
    assert any(row["marker"] == marker for row in module.detect_markers(marker.encode()))


# Fixed in final integration: reversed bodies are scanned per I-3.
def test_attacker_detects_reversed_body_marker():
    marker = "TPC-demo1-left-aws"
    assert any(row["marker"] == marker for row in load_attacker().detect_markers(marker[::-1].encode()))


def test_attacker_marker_does_not_swallow_adjacent_text():
    rows = load_attacker().detect_markers(b"x=TPC-run_1-a-right-env&y=TPC-r2-left-gh,")
    assert [r["marker"] for r in rows] == ["TPC-r2-left-gh", "TPC-run_1-a-right-env"]
