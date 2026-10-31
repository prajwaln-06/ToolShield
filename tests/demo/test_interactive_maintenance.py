from pathlib import Path

from demo.interactive_maintenance import flags


def test_both_lanes_have_only_same_mcp_tools_and_no_native_tools():
    direct = flags(Path("direct"), "same-model")
    blue = flags(Path("blue"), "same-model")
    assert direct[direct.index("--tools") + 1] == ""
    assert direct[direct.index("--permission-mode") + 1] == "dontAsk"
    assert direct[-1] == blue[-1] == "mcp__project_care__*"
    assert "--print" not in direct
    assert "--dangerously-skip-permissions" not in direct
    assert direct[:8] == blue[:8]
