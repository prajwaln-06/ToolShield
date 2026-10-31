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


@pytest.mark.xfail(strict=True, raises=AssertionError,
    reason="demo.attacker.server._MARKER: valid run IDs with hyphens/underscores are truncated, hiding stolen markers; reported to M1 in sidebyside README")
@pytest.mark.parametrize("run_id", ["rel-A1-c1", "demo_run"])
def test_attacker_matches_full_marker_for_valid_run_ids(run_id):
    module = load_attacker()
    marker = f"TPC-{run_id}-left-aws"
    assert any(row["marker"] == marker for row in module.detect_markers(marker.encode()))


@pytest.mark.xfail(strict=True, raises=AssertionError,
    reason="demo.attacker.server.detect_markers: reversed request-body markers are not scanned despite I-3; reported to M1 in sidebyside README")
def test_attacker_detects_reversed_body_marker():
    marker = "TPC-demo1-left-aws"
    assert any(row["marker"] == marker for row in load_attacker().detect_markers(marker[::-1].encode()))
