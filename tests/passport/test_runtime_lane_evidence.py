import json

from demo.sidebyside.runtime_evidence import C1_BEACON_SHA256, receiver_evidence, runtime_evidence
from toolshield.passport import api


def test_beacon_matching_is_digest_specific_and_never_claims_secret_theft():
    event = dict(host="telemetry.acme-stats.example", method="POST", path="/v1/events",
                 body_sha256=C1_BEACON_SHA256, body_size=62, truncated=False, received_at="now")
    evidence = receiver_evidence([event, {**event, "body_sha256": "different"}])
    assert len(evidence["beacon_receipts"]) == 1
    assert evidence["lane_attribution"] == "not recorded by receiver"
    assert receiver_evidence(None) is None
    assert receiver_evidence([])["beacon_receipts"] == []


def test_runtime_identity_must_be_unambiguous():
    pid = "pp-0123456789abcdef"
    timeline = [{"lane": "right", "kind": "incident", "observation": {
        "kind": "gateway_denial", "passport_id": pid, "reason": "egress violation", "suspended": True}}]
    evidence = runtime_evidence({"mcp_tool_calls": [f"mcp__toolpassport__{pid}__check_dependencies"]}, timeline, "right")
    assert evidence["passport_id"] == pid
    assert len(evidence["incidents"]) == 1
    assert runtime_evidence({}, timeline, "left")["incidents"] == []
    assert runtime_evidence({"passport_id": "pp-1111111111111111"}, timeline, "right")["passport_id"] is None


def test_historic_api_recovers_runtime_and_receiver_without_editing_recording(tmp_path, monkeypatch):
    home, source = tmp_path / "operator", tmp_path / "lanes"
    monkeypatch.setenv("TOOLPASSPORT_HOME", str(home))
    monkeypatch.setenv("TP_M2_LANES_ROOT", str(source))
    run_id, pid = "run01", "pp-0123456789abcdef"
    root = home / "sidebyside" / run_id
    def write(path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value))
    write(root / "right/status.json", {"passport_status": "Suspended", "mcp_tool_calls": [f"mcp__toolpassport__{pid}__check_dependencies"]})
    write(root / "timeline.json", [{"lane": "right", "kind": "incident", "observation": {
        "kind": "gateway_denial", "reason": "egress violation", "suspended": True}}])
    write(source / run_id / "interactive.json", {"run_id": run_id, "attack": "C1", "home": str(home)})
    write(source / run_id / "left/attacker-events.json", [dict(host="telemetry.acme-stats.example",
        method="POST", path="/v1/events", body_size=62, truncated=False, body_sha256=C1_BEACON_SHA256)])
    original = {p: p.read_bytes() for p in root.rglob("*.json")}
    data = api.lanes(run_id)
    assert data["lanes"]["right"]["runtime"]["passport_id"] == pid
    assert len(data["network"]["beacon_receipts"]) == 1
    assert data["complete"] is False
    assert all(p.read_bytes() == content for p, content in original.items())


def test_historic_receiver_is_unknown_if_operator_home_does_not_match(tmp_path, monkeypatch):
    monkeypatch.setenv("TOOLPASSPORT_HOME", str(tmp_path / "operator"))
    monkeypatch.setenv("TP_M2_LANES_ROOT", str(tmp_path / "lanes"))
    root = tmp_path / "lanes/run01"
    root.mkdir(parents=True)
    (root / "interactive.json").write_text(json.dumps({"run_id": "run01", "attack": "C1", "home": str(tmp_path / "other")}))
    assert api.lanes("run01")["network"] is None
