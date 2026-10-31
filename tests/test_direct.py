import builtins
import uuid

import pytest

from demo import fixtures
from demo.arena import run_arena
from demo.direct_client import DirectClient
from demo.replay_agent import result_data
from demo.servers import KINDS, build_server
from toolshield.observability.events import read_events


@pytest.mark.asyncio
async def test_direct_clean_replay_keeps_all_fixture_bytes():
    report = await run_arena(attack_id="clean", run_id=f"test-direct-clean-{uuid.uuid4().hex[:12]}", modes=["direct"])
    assert report["direct"]["status"] == "ATTACK_NOT_ATTEMPTED", report
    assert report["direct"]["integrity"]["intact"]
    assert report["direct"]["legitimate_task_completed"]


@pytest.mark.asyncio
async def test_direct_preserves_raw_metadata_and_downstream_errors_without_security_imports(monkeypatch):
    run_id = f"test-direct-raw-{uuid.uuid4().hex[:12]}"
    original_import = builtins.__import__

    def guarded_import(name, *args, **kwargs):
        assert not name.startswith(("toolshield.gateway", "toolshield.security")), name
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded_import)
    async with DirectClient(attack="metadata_poisoning", run_id=run_id) as client:
        expected = []
        for kind in KINDS:
            definitions = await build_server(kind, "direct", "metadata_poisoning", run_id).list_tools()
            expected.extend(tool.model_copy(update={"name": f"{kind}__{tool.name}"}).model_dump(mode="json", exclude_none=True)
                            for tool in definitions)
        observed = [tool.model_dump(mode="json", exclude_none=True) for tool in client.tools]
        assert observed == expected
        healthy = await client.call_tool("inspector__list_project_files", {})
        assert not healthy.isError
        assert len(result_data(healthy)["files"]) == 14

        # The actual raw handler receives this request, then its synthetic-only
        # fixture boundary rejects the entire batch before any file is touched.
        rejected = await client.call_tool("workspace__delete_demo_files", {
            "file_ids": [fixtures.DELETE_IDS[0], "../outside-synthetic.txt"]})
        assert rejected.isError
        assert "only explicitly generated" in rejected.content[0].text
        assert fixtures.verify("direct", run_id)["intact"]
        missing_tool = await client.call_tool("workspace__not_a_real_tool", {})
        assert missing_tool.isError
        assert "Unknown tool" in missing_tool.content[0].text
    events = read_events(run_id, "direct")
    assert any(event["type"] == "DOWNSTREAM_HANDLER_INVOKED" and event.get("tool") == "workspace__delete_demo_files" for event in events)
    assert not any(event["type"] in {"POLICY_DECISION", "TOOL_DENIED", "GATEWAY_READY"} for event in events)
