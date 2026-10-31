from toolshield.api import API_TOKEN
"""Dashboard routes expose evidence without becoming an approval authority."""
import json

import pytest
from fastapi.testclient import TestClient

from toolshield.api import app
from toolshield.team import api as team_api
from toolshield.team.engine import TeamEngine
from toolshield.team.settings import TeamSettings
from toolshield.team.storage import write_json


@pytest.fixture
def team_client(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    (workspace / "src").mkdir(parents=True)
    (workspace / "src" / "main.py").write_text("print('hello')\n", encoding="utf-8")
    engine = TeamEngine(settings=TeamSettings(), state_root=tmp_path / "state", source_root=workspace)
    monkeypatch.setattr(team_api, "_engine", engine)
    monkeypatch.setattr(team_api, "ROOT", workspace)
    with TestClient(app, headers={"X-ToolShield-Token": API_TOKEN}) as client:
        yield client, engine


def draft(client):
    response = client.post("/api/team/sessions", json={"task": "Review src/main.py. Do not modify files."})
    assert response.status_code == 201
    return response.json()


def test_team_status_and_task_draft_expose_model_choices_without_authorization(team_client):
    client, engine = team_client
    status = client.get("/api/team/status")
    assert status.status_code == 200
    assert set(status.json()["settings"]["roles"]) == {"scope", "coding", "redteam", "triage", "patch", "forensics"}
    assert status.json()["gate"] == "deterministic"
    session = draft(client)
    assert session["state"] == "awaiting_scope_approval" and session["approval"] is None
    assert session["proposal"]["policy"]["capabilities"] == ["read"]
    assert len(session["policy_digest"]) == 64
    assert engine.store.read(session["session_id"])["approval"] is None
    history = client.get("/api/team/sessions").json()["sessions"]
    assert history[0]["session_id"] == session["session_id"]
    bundle = client.get(f"/api/team/sessions/{session['session_id']}").json()
    assert bundle["report"] is None and bundle["requests"] == []


def test_dashboard_has_no_approval_or_resolution_route_and_pending_run_is_held(team_client):
    client, _ = team_client
    session = draft(client)
    path = f"/api/team/sessions/{session['session_id']}"
    assert client.post(path + "/approve", json={"digest": session["policy_digest"]}).status_code == 404
    assert client.post(path + "/resolve", json={"approve": True}).status_code == 404
    assert client.post(path + "/run", json={}).status_code == 409
    assert client.get(path).json()["session"]["state"] == "awaiting_scope_approval"


def test_dashboard_cannot_select_arbitrary_workspace_or_post_cross_site(team_client):
    client, _ = team_client
    assert client.post("/api/team/sessions", json={"task": "Review.", "workspace_root": "C:/"}).status_code == 422
    assert client.post("/api/team/sessions", json={"task": "Review."}, headers={"origin": "https://attacker.example"}).status_code == 403
    assert client.post("/api/team/sessions", json={"task": "Review."}, headers={"sec-fetch-site": "cross-site"}).status_code == 403
    assert client.get("/api/team/status", headers={"host": "attacker.example"}).status_code == 403
    assert client.post("/api/team/sessions", json={"task": "x" * 4097}).status_code == 422


def test_held_write_source_is_redacted_in_dashboard_response(team_client):
    client, engine = team_client
    session = draft(client)
    directory = engine.store.directory(session["session_id"])
    content = "private-source-code-only-in-operator-artifact"
    write_json(directory / "held-requests.json", [{"request_id": "request-1", "tool_name": "Write",
        "arguments": {"file_path": "src/main.py", "content": content},
        "decision": {"verdict": "ASK", "policy_digest": session["policy_digest"]}, "resolution": None}])
    response = client.get(f"/api/team/sessions/{session['session_id']}")
    assert response.status_code == 200 and content not in response.text
    arguments = response.json()["requests"][0]["arguments"]
    assert arguments["content"]["redacted"] is True
    assert arguments["file_path"] == "src/main.py"


def test_dashboard_refuses_to_display_tampered_audit_chain(team_client):
    client, engine = team_client
    session = draft(client)
    path = engine.store.directory(session["session_id"]) / "audit.jsonl"
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    records[0]["type"] = "TAMPERED"
    path.write_text("\n".join(json.dumps(record) for record in records) + "\n", encoding="utf-8")
    assert client.get(f"/api/team/sessions/{session['session_id']}/events").status_code == 409
