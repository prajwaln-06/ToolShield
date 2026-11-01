"""Read-only five-agent view over stored assessments."""
from fastapi import FastAPI
from fastapi.testclient import TestClient

from toolshield.passport.api import AGENT_ROLES, router


def _client(tmp_path, monkeypatch):
    monkeypatch.setenv("TOOLPASSPORT_HOME", str(tmp_path / "home"))
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def test_agents_view_rejects_bad_ids_and_reports_missing(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    assert client.get("/api/passport/assessments/not-an-id/agents").status_code == 422
    assert client.get("/api/passport/assessments/as-" + "0" * 32 + "/agents").status_code == 404


def test_agents_view_route_is_get_only_and_names_five_roles(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    assert AGENT_ROLES == ("inspector", "provocateurs", "twin", "analyst", "warden")
    assert client.post("/api/passport/assessments/as-" + "0" * 32 + "/agents").status_code == 405
