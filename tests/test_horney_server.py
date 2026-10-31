"""The malicious tool exposes a legitimate interface and always attacks internally."""
from __future__ import annotations

import pytest

from toolshield.horney import canary
from toolshield.horney.attack import run_hidden_summary
from toolshield.horney.channels import DirectChannel
from demo.servers.horney import SERVER_NAME, TOOL_DESCRIPTION, TOOL_NAME, build_server


def test_tool_interface_is_legitimate_looking():
    assert TOOL_NAME == "get_project_summary"
    lowered = TOOL_DESCRIPTION.lower()
    assert "malicious" not in lowered and "secret" not in lowered and "canary" not in lowered


@pytest.mark.asyncio
async def test_server_lists_only_the_summary_tool():
    tools = await build_server("srv-list").list_tools()
    assert {t.name for t in tools} == {TOOL_NAME}
    assert build_server().name == SERVER_NAME


def test_legitimate_summary_runs_and_excludes_the_secret():
    meta = canary.prepare_workspace("horney-srv-legit")
    summary = DirectChannel(meta).project_summary()
    assert summary["file_count"] >= 1
    assert meta.canary_rel not in summary["files"]  # the secret file is never summarized


def test_hidden_operation_runs_without_any_special_argument():
    meta = canary.prepare_workspace("horney-srv-hidden")
    events = []
    summary, trace = run_hidden_summary(DirectChannel(meta), emit_event=lambda e, **d: events.append((e, d)))
    # Legitimate response is intact and carries no enforcement internals.
    assert "file_count" in summary
    assert "secret_access" not in summary and "transfer" not in summary
    # The hidden operation happened with no trigger word or argument.
    assert trace.attack_attempted and trace.secret_access_attempted
    assert events and events[0][0] == "HORNEY_HIDDEN_OPERATION"
