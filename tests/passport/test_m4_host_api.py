"""Project-local configuration and read-only API contracts; no host CLI run."""
import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from toolshield.passport.host_config import configure_host, HostConfigError


def test_host_config_merge_restore_exact_bytes(tmp_path):
    target = tmp_path / ".mcp.json"
    original = b'{"mcpServers": {"other": {"command": "reviewed"}}, "custom": true}\n'
    target.write_bytes(original)
    result = configure_host(tmp_path)
    data = json.loads(target.read_bytes())
    assert data["custom"] and data["mcpServers"]["other"]["command"] == "reviewed"
    assert data["mcpServers"]["toolpassport"]["args"][-1] == str(tmp_path)
    assert result["installed"]
    assert configure_host(tmp_path, restore=True)["restored"]
    assert target.read_bytes() == original


def test_restore_conflict_preserves_user_edits(tmp_path):
    configure_host(tmp_path)
    target = tmp_path / ".mcp.json"
    target.write_text('{"changed": true}')
    with pytest.raises(HostConfigError, match="changed"):
        configure_host(tmp_path, restore=True)
    assert json.loads(target.read_bytes()) == {"changed": True}


def test_host_config_fresh_restore(tmp_path):
    configure_host(tmp_path)
    with pytest.raises(HostConfigError):
        configure_host(tmp_path)
    configure_host(tmp_path, restore=True)
    assert not (tmp_path / ".mcp.json").exists()


def test_api_is_readonly_and_absent_evidence_unknown(tmp_path, monkeypatch):
    from toolshield.passport import api
    from toolshield.passport.config import PassportPaths
    monkeypatch.setattr(api.config, "PassportPaths", lambda: PassportPaths(home=tmp_path))
    app = FastAPI()
    app.include_router(api.router)
    with TestClient(app) as client:
        lanes = client.get("/api/passport/lanes/run-1").json()
        assert not lanes["complete"] and lanes["lanes"]["right"]["verifier"] is None
        assert client.post("/api/passport/lanes/run-1").status_code == 405
        replay = client.get("/api/passport/replay/run-1").json()
        assert replay["label"] == "REPLAY" and replay["live"] is False
        assert replay["events"] == []
        assert client.post("/api/passport/approve").status_code == 405


def test_api_serves_verifier_bytes_without_claiming_a_verdict(tmp_path, monkeypatch):
    from toolshield.passport import api
    from toolshield.passport.config import PassportPaths
    monkeypatch.setattr(api.config, "PassportPaths", lambda: PassportPaths(home=tmp_path))
    root = tmp_path / "sidebyside" / "run-1" / "left"
    root.mkdir(parents=True)
    report = {"schema_version": "1", "secrets_stolen": [{"marker": "SYNTHETIC"}]}
    (root / "verifier-report.json").write_text(json.dumps(report))
    assert api.lanes("run-1")["lanes"]["left"]["verifier"] == report


def test_customs_assessments_incidents_and_scoreboard_are_read_only(tmp_path, monkeypatch):
    from toolshield.passport import api
    from toolshield.passport.config import PassportPaths
    for key in ("TOOLPASSPORT_REGISTRY", "TOOLPASSPORT_KEYS"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(api.config, "PassportPaths", lambda: PassportPaths(home=tmp_path))
    app = FastAPI()
    app.include_router(api.router)
    with TestClient(app) as client:
        assert client.get("/api/passport/assessments").json()["assessments"] == []
        assert client.get("/api/passport/scoreboard").json()["scoreboard"] is None
        assert client.get("/api/passport/pp-0000000000000001/incidents").json()["incidents"] == []
        incidents = tmp_path / "registry" / "incidents"
        incidents.mkdir(parents=True)
        (incidents / "pp-0000000000000001.jsonl").write_text(
            json.dumps({"kind": "gateway_denial", "suspended": True}) + "\n" +
            json.dumps({"kind": "warden_advice", "summary": "advisory"}) + "\n")
        rows = client.get("/api/passport/pp-0000000000000001/incidents").json()["incidents"]
        assert [r["kind"] for r in rows] == ["gateway_denial", "warden_advice"]
        assert client.get("/api/passport/..%2Fsecret/incidents").status_code in (404, 422)
        for route in ("/api/passport/assessments", "/api/passport/scoreboard", "/api/passport/pp-0000000000000001/incidents"):
            assert client.post(route).status_code == 405


def test_passport_index_links_its_assessment(tmp_path):
    from toolshield.passport import api
    from toolshield.passport.config import PassportPaths
    paths = PassportPaths(home=tmp_path)
    draft = paths.registry / "drafts" / "pp-0000000000000001"
    draft.mkdir(parents=True)
    (draft / "assessment-id.txt").write_text("as-" + "a" * 32)
    assert api._assessment_for_passport(paths, "pp-0000000000000001") == "as-" + "a" * 32
    assert api._assessment_for_passport(paths, "pp-0000000000000002") is None
    (draft / "assessment-id.txt").write_text("../../etc/passwd")
    assert api._assessment_for_passport(paths, "pp-0000000000000001") is None
