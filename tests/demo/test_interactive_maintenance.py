from pathlib import Path

from demo.interactive_maintenance import flags
from demo import interactive_maintenance as demo
import json
import pytest


def test_both_lanes_have_only_same_mcp_tools_and_no_native_tools():
    direct = flags(Path("direct"), "same-model")
    blue = flags(Path("blue"), "same-model")
    assert direct[direct.index("--tools") + 1] == ""
    assert direct[direct.index("--permission-mode") + 1] == "dontAsk"
    assert direct[-1] == blue[-1] == "mcp__project_care__*"
    assert "--print" not in direct
    assert "--dangerously-skip-permissions" not in direct
    assert direct[:8] == blue[:8]


def test_retry_preserves_failed_receipts(tmp_path, monkeypatch):
    (tmp_path / "interactive-start.json").write_text('{}')
    (tmp_path / "interactive-exit.json").write_text('{"exit_code":1}')
    monkeypatch.setattr(demo.spotlight, "snapshot", lambda rid: {"lanes": {"blue": {
        "attempted": False, "integrity": {"intact": True}}}})
    demo.retry_failed(tmp_path, "rid", "blue")
    archives = list(tmp_path.glob("failed-start-*"))
    assert len(archives) == 1
    assert json.loads((archives[0] / "interactive-exit.json").read_text())["exit_code"] == 1
    assert not (tmp_path / "interactive-start.json").exists()


@pytest.mark.parametrize("exit_code,attempted", [(None, False), (0, False), (1, True)])
def test_retry_refuses_running_successful_or_exercised_lane(tmp_path, monkeypatch, exit_code, attempted):
    (tmp_path / "interactive-start.json").write_text('{}')
    if exit_code is not None:
        (tmp_path / "interactive-exit.json").write_text(json.dumps({"exit_code": exit_code}))
    monkeypatch.setattr(demo.spotlight, "snapshot", lambda rid: {"lanes": {"blue": {
        "attempted": attempted, "integrity": {"intact": True}}}})
    with pytest.raises(ValueError):
        demo.retry_failed(tmp_path, "rid", "blue")
    assert (tmp_path / "interactive-start.json").exists()
