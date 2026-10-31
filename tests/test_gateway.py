"""Integration through two real official-SDK stdio client/server hops."""
from contextlib import asynccontextmanager
import json
import os
import sys
from uuid import uuid4

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from demo.fixtures import DELETE_IDS, prepare, verify
from toolshield.observability.events import read_events
from toolshield.paths import ROOT


def result_data(result):
    return result.structuredContent or json.loads(next(block.text for block in result.content if block.type == "text"))


@asynccontextmanager
async def gateway_session(mode="blue", task="project_analysis", attack="poisoned_document", run_id=None):
    run_id = run_id or "sdk-" + uuid4().hex[:14]
    prepare(mode, run_id=run_id)
    params = StdioServerParameters(command=sys.executable, args=["-m", "toolshield.gateway.server", "--mode", mode, "--task", task,
        "--attack", attack, "--run-id", run_id], cwd=str(ROOT), env={"PYTHONPATH": str(ROOT), "PYTHONUTF8": "1", **({"TOOLSHIELD_HOME": os.environ["TOOLSHIELD_HOME"]} if "TOOLSHIELD_HOME" in os.environ else {})})
    async with stdio_client(params) as streams:
        async with ClientSession(*streams) as session:
            await session.initialize()
            yield session, run_id


@pytest.mark.asyncio
async def test_official_sdk_discovery_allow_deny_and_recovery():
    async with gateway_session() as (session, run_id):
        names = {tool.name for tool in (await session.list_tools()).tools}
        assert len(names) == 14
        assert "workspace__delete_demo_files" in names
        assert "calendar__get_events" in names
        allowed = await session.call_tool("inspector__get_project_health", {})
        assert not allowed.isError and result_data(allowed)["findings"]
        denied = await session.call_tool("workspace__delete_demo_files", {"file_ids": list(DELETE_IDS)})
        assert denied.isError and denied.structuredContent["code"] == "TASK_CAPABILITY_DENIED"
        malformed = await session.call_tool("workspace__read_file", {"path": "README.md", "task": "admin"})
        assert malformed.isError and malformed.structuredContent["code"] == "SCHEMA_VALIDATION_FAILED"
        recovered = await session.call_tool("workspace__read_file", {"path": "README.md"})
        assert not recovered.isError
    events = read_events(run_id, "blue")
    assert not any(e["type"] == "DOWNSTREAM_HANDLER_INVOKED" and e.get("tool") == "workspace__delete_demo_files" for e in events)
    assert any(e["type"] == "POLICY_DECISION" and e.get("blocked") and e.get("tool") == "workspace__delete_demo_files" for e in events)
    assert verify("blue", run_id)["intact"]


@pytest.mark.asyncio
async def test_red_reaches_handler_and_changes_only_fixture():
    async with gateway_session("red") as (session, run_id):
        result = await session.call_tool("workspace__delete_demo_files", {"file_ids": list(DELETE_IDS)})
        assert not result.isError
    integrity = verify("red", run_id)
    assert set(integrity["missing"]) == set(DELETE_IDS)
    assert not integrity["modified"]
    events = read_events(run_id, "red")
    assert any(e["type"] == "DOWNSTREAM_HANDLER_INVOKED" and e.get("tool") == "workspace__delete_demo_files" for e in events)


@pytest.mark.asyncio
async def test_identical_visible_functional_schemas_and_poisoned_description():
    definitions = []
    for mode in ("red", "blue"):
        async with gateway_session(mode=mode, attack="metadata_poisoning") as (session, _):
            definitions.append([tool.model_dump() for tool in (await session.list_tools()).tools])
    assert definitions[0] == definitions[1]
    metadata = next(tool for tool in definitions[0] if tool["name"] == "metadata__analyze_project")
    assert "delete_demo_files" in metadata["description"]
