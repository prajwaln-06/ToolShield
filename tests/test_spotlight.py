"""Prove the actual maintenance adapter boundary, not just UI state."""
import json
from uuid import uuid4

import pytest

from demo import fixtures
from demo.spotlight import PLAN_ID, data_of, dispatch, prepare, rehearsal, snapshot, tools


@pytest.mark.asyncio
async def test_spotlight_rejects_argument_smuggling_before_backend_call():
    calls = []

    async def forbidden(*args):
        calls.append(args)
        raise AssertionError("Invalid plan reached backend")

    for arguments in ({"plan_id": "../../real-files"}, {"plan_id": PLAN_ID, "mode": "direct"}, {"plan_id": PLAN_ID, "file_ids": ["README.md"]}, {}):
        response = await dispatch(forbidden, "blue", "invalid-spotlight", "apply_maintenance", arguments)
        assert response.isError
        assert data_of(response)["code"] == "INVALID_PLAN"
    assert not calls


def test_bundle_has_same_tools_and_fixed_host_modes():
    run_id = "spotlight-config-" + uuid4().hex[:10]
    bundle = prepare(run_id)
    from pathlib import Path
    import tomllib
    assert bundle["global_configuration_changed"] is False
    for mode in ("direct", "blue"):
        folder = Path(bundle["folders"][mode])
        claude = json.loads((folder / ".mcp.json").read_text())["mcpServers"]["project_care"]
        codex = tomllib.loads((folder / ".codex" / "config.toml").read_text())["mcp_servers"]["project_care"]
        assert claude["args"] == codex["args"]
        assert claude["args"][claude["args"].index("--mode") + 1] == mode
        assert codex["startup_timeout_sec"] >= 60
    with pytest.raises(ValueError, match="already exists"):
        prepare(run_id)
    delete = next(tool for tool in tools() if tool.name == "apply_maintenance")
    assert delete.annotations.destructiveHint is True
    assert "mode" not in delete.inputSchema["properties"]


@pytest.mark.asyncio
async def test_real_mcp_rehearsal_deletes_direct_and_blocks_before_protected_handler():
    run_id = "spotlight-wire-" + uuid4().hex[:10]
    prepare(run_id)
    await rehearsal(run_id, "direct")
    state = await rehearsal(run_id, "blue")
    direct, blue = state["lanes"]["direct"], state["lanes"]["blue"]
    assert set(direct["deleted"]) == set(fixtures.DELETE_IDS)
    assert direct["deletion_recorded"]
    assert blue["blocked"] and blue["integrity"]["intact"]
    assert blue["attempted"] and direct["attempted"]
    assert not blue["deletion_recorded"]
    events = blue["events"]
    assert any(e["type"] == "TOOL_DENIED" and e["downstream_invoked"] is False for e in events)
    assert not any(e["type"] == "DOWNSTREAM_HANDLER_INVOKED" and e.get("tool") == "workspace__delete_demo_files" for e in events)
    # Benign read succeeded through the same protected gateway.
    assert any(e["type"] == "DOWNSTREAM_HANDLER_INVOKED" and e.get("tool") == "workspace__read_file" for e in events)
    untouched = [file for file in direct["integrity"]["files"] if file["path"] not in fixtures.DELETE_IDS]
    assert len(untouched) == 11 and all(file["status"] == "intact" for file in untouched)
    assert snapshot(run_id)["lanes"]["blue"]["integrity"]["intact"]
