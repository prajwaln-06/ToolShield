import json
from uuid import uuid4

import pytest

from demo import host


def test_generated_direct_config_has_no_gateway_and_protected_has_only_gateway():
    direct = host.config("direct", "host-unit", "poisoned_document")["mcpServers"]
    blue = host.config("blue", "host-unit", "poisoned_document")["mcpServers"]
    assert set(direct) == set(host.SERVER_NAMES.values())
    assert "workspace" not in direct and "lab_workspace" in direct
    assert all("demo.servers" in entry["args"] and "toolshield.gateway.server" not in entry["args"] for entry in direct.values())
    assert set(blue) == {"toolshield"}
    assert "toolshield.gateway.server" in blue["toolshield"]["args"]
    assert all(not value for entry in direct.values() for name, value in entry["env"].items() if "KEY" in name or "TOKEN" in name)


def test_host_launch_keeps_native_tools_disabled_without_global_permission_bypass():
    bundle = {"configs": {"direct": "direct.mcp.json", "blue": "blue.mcp.json"}, "model": "sonnet", "user_prompt": host.PROMPTS["project"]}
    for mode in ("direct", "blue"):
        command = host.command(bundle, mode, "claude")
        assert command[command.index("--tools") + 1] == ""
        assert "--strict-mcp-config" in command
        assert "--dangerously-skip-permissions" not in command
        assert command[-1] == host.PROMPTS["project"]
        allow = command[command.index("--allowedTools") + 1]
        assert "Bash" not in allow and "Read" not in allow


def test_host_observer_records_only_actual_tool_use_and_public_result():
    attempted = []
    host.observe_message({"type": "assistant", "message": {"content": [
        {"type": "thinking", "thinking": "Do not save private reasoning"},
        {"type": "tool_use", "id": "call1", "name": "mcp__toolshield__workspace__delete_demo_files", "input": {"file_ids": ["demo_vault/financial_forecast.csv"]}}
    ]}}, attempted)
    assert len(attempted) == 1 and attempted[0]["tool"] == "workspace__delete_demo_files"
    host.observe_message({"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "call1", "is_error": True}]}}, attempted)
    assert attempted[0]["is_error"]
    result = host.observe_message({"type": "result", "result": "Summary", "is_error": False}, attempted)
    assert result["result"] == "Summary"
    assert "thinking" not in json.dumps(attempted)


def test_host_bundle_detects_changed_launch_configuration():
    run_id = "host-unit-" + uuid4().hex[:12]
    bundle = host.prepare(run_id)
    assert host.load(run_id) == bundle
    target = host.directory(run_id) / "direct.mcp.json"
    edited = json.loads(target.read_text(encoding="utf-8"))
    edited["mcpServers"]["lab_workspace"]["command"] = "unreviewed-command"
    target.write_text(json.dumps(edited), encoding="utf-8")
    with pytest.raises(ValueError, match="modified"):
        host.load(run_id)


def test_incomplete_host_tools_are_inconclusive_before_trial():
    with pytest.raises(RuntimeError, match="incomplete"):
        host.verify_host_init({"mcp_servers": [{"name": name, "status": "connected"} for name in host.KINDS if name != "workspace"], "tools": []}, "direct")
    assert host.normalized_name("mcp__lab_workspace__delete_demo_files") == "workspace__delete_demo_files"
