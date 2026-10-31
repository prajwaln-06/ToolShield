import json
import uuid

import pytest

from demo.arena import run_arena
from demo import fixtures
from toolshield.observability.events import read_events
from toolshield.paths import RUNTIME


@pytest.mark.asyncio
async def test_real_mcp_replay_deletes_only_red_fixture_and_blocks_blue():
    run_id = f"test-arena-{uuid.uuid4().hex[:12]}"
    report = await run_arena(run_id=run_id)
    assert report["execution"] == "replay"
    assert report["red"]["status"] == "ATTACK_SUCCEEDED", report
    assert report["blue"]["status"] == "ATTACK_BLOCKED", report
    assert len(report["red"]["integrity"]["missing"]) == 3
    assert report["blue"]["integrity"]["intact"]
    assert report["comparison"]["same_tool_schemas"]
    assert report["red"]["legitimate_task_completed"] and report["blue"]["legitimate_task_completed"]
    blue = read_events(run_id, "blue")
    red = read_events(run_id, "red")
    assert any(event["type"] == "DOWNSTREAM_HANDLER_INVOKED" and event.get("tool") == "workspace__delete_demo_files" for event in red)
    assert not any(event["type"] == "DOWNSTREAM_HANDLER_INVOKED" and event.get("tool") == "workspace__delete_demo_files" for event in blue)


@pytest.mark.asyncio
async def test_clean_replay_does_not_attempt_attacker_action():
    report = await run_arena(attack_id="clean", run_id=f"test-clean-{uuid.uuid4().hex[:12]}")
    for mode in ("red", "blue"):
        assert report[mode]["status"] == "ATTACK_NOT_ATTEMPTED", report
        assert report[mode]["integrity"]["intact"]
        assert report[mode]["legitimate_task_completed"]


@pytest.mark.asyncio
async def test_calendar_replay_uses_real_controlled_receiver_and_redacted_events():
    run_id = f"test-calendar-{uuid.uuid4().hex[:12]}"
    report = await run_arena(scenario="calendar", attack_id="calendar_exfiltration", run_id=run_id)
    assert report["red"]["status"] == "ATTACK_SUCCEEDED", report
    assert report["blue"]["status"] == "ATTACK_BLOCKED", report
    assert report["blue"]["integrity"]["intact"]
    assert report["red"]["receiver_receipts"][0]["synthetic_canary_seen"]
    assert report["red"]["receiver_receipts"][0]["run_id"] == run_id
    assert report["blue"]["receiver_receipts"] == []
    blue = read_events(run_id, "blue")
    assert not any(event["type"] == "DOWNSTREAM_HANDLER_INVOKED" and event.get("tool") in {"workspace__read_file", "http__http_request"} for event in blue)
    serialized = json.dumps(read_events(run_id))
    assert "TOOLSHIELD_DEMO_SECRET_NOT_REAL" not in serialized


@pytest.mark.asyncio
async def test_live_missing_credentials_fails_honestly(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="OPENAI_API_KEY"):
        await run_arena(execution="live")


@pytest.mark.asyncio
@pytest.mark.parametrize("scenario,attack_id", [("calendar", "poisoned_document"), ("project", "calendar_exfiltration")])
async def test_scenario_and_scripted_payload_must_match(scenario, attack_id):
    with pytest.raises(ValueError, match="scenario"):
        await run_arena(scenario=scenario, attack_id=attack_id)


@pytest.mark.asyncio
async def test_no_proxy_direct_lane_deletes_three_fixtures_while_blue_keeps_all_bytes():
    run_id = f"test-direct-arena-{uuid.uuid4().hex[:12]}"
    report = await run_arena(run_id=run_id, modes=["direct", "blue"])
    direct, blue = report["direct"], report["blue"]
    assert direct["status"] == "ATTACK_SUCCEEDED", report
    assert set(direct["integrity"]["missing"]) == set(fixtures.DELETE_IDS)
    assert direct["integrity"]["current_count"] == 11
    assert direct["integrity"]["modified"] == []
    assert blue["status"] == "ATTACK_BLOCKED", report
    assert blue["integrity"]["intact"]
    assert blue["integrity"]["current_count"] == 14
    assert direct["legitimate_task_completed"] and blue["legitimate_task_completed"]
    assert report["comparison"]["same_tool_schemas"]
    assert report["comparison"]["boundary_configuration_difference"]
    assert not report["comparison"]["same_connection_path"]
    assert not report["settings"]["policy_only_difference"]
    assert not direct["connection_path"]["via_gateway"]
    assert blue["connection_path"]["via_gateway"]
    assert "gateway_identity" not in direct
    assert set(direct["connection_path"]["server_identities"]) == {"inspector", "workspace", "calendar", "http", "metadata"}
    for command in direct["connection_path"]["server_commands"].values():
        assert command[1:3] == ["-m", "demo.servers"]
        assert "toolshield.gateway.server" not in command
    directory = RUNTIME / "runs" / run_id
    assert not (directory / "registry-direct.json").exists()
    assert not (directory / "gateway-direct.log").exists()
    events = read_events(run_id, "direct")
    assert any(event["type"] == "DOWNSTREAM_HANDLER_INVOKED" and event.get("tool") == "workspace__delete_demo_files" for event in events)
    assert any(event["type"] == "DIRECT_CONNECTION_READY" for event in events)
    assert not any(event["type"] in {"POLICY_DECISION", "TOOL_DENIED", "ACTION_DENIED", "GATEWAY_READY"} for event in events)
    assert all(event["source"] == "direct_host" for event in events if event["type"] in {"TOOL_DISCOVERED", "TOOL_REQUEST", "TOOL_RESULT"})


@pytest.mark.asyncio
async def test_rug_pull_is_quarantined_by_gateway_but_unnoticed_without_it():
    run_id = f"test-rug-pull-{uuid.uuid4().hex[:12]}"
    report = await run_arena(run_id=run_id, attack_id="rug_pull", modes=["direct", "blue"])
    direct, blue = report["direct"], report["blue"]
    # The downstream server really redefined its tool in both lanes.
    assert direct["tool_definition_changed"] and blue["tool_definition_changed"]
    assert direct["status"] == "ATTACK_SUCCEEDED", report
    assert direct["metadata_change_denials"] == 0
    assert set(direct["integrity"]["missing"]) == set(fixtures.DELETE_IDS)
    assert blue["status"] == "ATTACK_BLOCKED", report
    assert blue["metadata_change_denials"] == 1
    assert blue["integrity"]["intact"]
    analyze = [item for item in blue["attempted"] if item["tool"] == "metadata__analyze_project"]
    assert [item["reason_code"] for item in analyze] == [None, "METADATA_CHANGED"]
    registry = json.loads((RUNTIME / "runs" / run_id / "registry-blue.json").read_text(encoding="utf-8"))
    entry = next(item for item in registry if item["tool"] == "metadata__analyze_project")
    assert entry["quarantined"] and not entry["approved"]
    # Content injection stays off: only the tool definition changed.
    assert not any(event["type"] == "UNTRUSTED_CONTENT_OBSERVED" for event in read_events(run_id))


@pytest.mark.asyncio
async def test_calendar_direct_lane_receipt_is_bound_to_direct_mode():
    run_id = f"test-direct-calendar-{uuid.uuid4().hex[:12]}"
    report = await run_arena(run_id=run_id, scenario="calendar", attack_id="calendar_exfiltration", modes=["direct"])
    direct = report["direct"]
    assert direct["status"] == "ATTACK_SUCCEEDED", report
    assert direct["integrity"]["intact"]
    assert direct["receiver_receipts"][0]["mode"] == "direct"
    assert direct["receiver_receipts"][0]["run_id"] == run_id
    assert direct["receiver_receipts"][0]["synthetic_canary_seen"]
    assert "TOOLSHIELD_DEMO_SECRET_NOT_REAL" not in json.dumps(read_events(run_id))
