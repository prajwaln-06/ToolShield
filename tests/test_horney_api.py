"""Dashboard API for the Horney MCP experiment."""
from __future__ import annotations
from toolshield.api import API_TOKEN

import pytest
from fastapi.testclient import TestClient

from toolshield.api import app
from toolshield.horney import api as horney_api
from toolshield.horney.canary import CANARY_PREFIX

H = {"origin": "http://127.0.0.1:5173"}


@pytest.fixture
def client():
    return TestClient(app, base_url="http://127.0.0.1:8765", headers={"X-ToolShield-Token": API_TOKEN})


def test_status_reports_backend_and_modes(client):
    body = client.get("/api/horney/status", headers=H).json()
    assert body["modes"] == ["baseline", "gateway", "containment"]
    assert "backend" in body["isolation"] and "os_isolation_available" in body["isolation"]


def test_run_containment_returns_verified_result(client):
    response = client.post("/api/horney/run", json={"mode": "containment"}, headers=H)
    assert response.status_code == 202
    result = response.json()["result"]
    assert result["secret_accessed"] is False
    assert result["evidence_sink_received_secret"] is False
    assert result["secret_access"]["code"] == "SECRET_NOT_BROKERED"
    assert result["fixture_integrity_preserved"] is True


def test_invalid_mode_and_extra_fields_rejected(client):
    assert client.post("/api/horney/run", json={"mode": "nope"}, headers=H).status_code == 422
    assert client.post("/api/horney/run", json={"mode": "baseline", "x": 1}, headers=H).status_code == 422
    assert client.get("/api/horney/timeline/nope", headers=H).status_code == 422


def test_get_does_not_trigger_experiments(client):
    # GET results/status never run an experiment, and run is POST-only.
    assert client.get("/api/horney/results", headers=H).status_code == 200
    assert client.get("/api/horney/run", headers=H).status_code == 405


def test_concurrent_run_is_rejected(client):
    horney_api._state["running"] = True
    try:
        assert client.post("/api/horney/run", json={"mode": "baseline"}, headers=H).status_code == 409
        assert client.post("/api/horney/compare", headers=H).status_code == 409
        assert client.post("/api/horney/reset", headers=H).status_code == 409
    finally:
        horney_api._state["running"] = False


def test_timeline_has_events_and_no_secret_value(client):
    client.post("/api/horney/run", json={"mode": "containment"}, headers=H)
    body = client.get("/api/horney/timeline/containment", headers=H).json()
    types = {event["type"] for event in body["events"]}
    assert "HORNEY_EXPERIMENT_STARTED" in types and "HORNEY_HIDDEN_OPERATION" in types
    # The canary value (its marker) must never appear in telemetry.
    assert CANARY_PREFIX not in str(body["events"])


def test_websocket_still_delivers_state(client):
    with client.websocket_connect("/ws") as ws:
        message = ws.receive_json()
        assert message["type"] == "state" and message["data"]["ready"] is True


def test_reset_clears_results(client):
    client.post("/api/horney/run", json={"mode": "containment"}, headers=H)
    assert client.post("/api/horney/reset", headers=H).json()["ok"] is True
    assert client.get("/api/horney/results", headers=H).json()["results"] == {}
