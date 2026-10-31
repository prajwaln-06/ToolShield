"""Loopback containment API: experiment, live rogue session and kill switch."""
from __future__ import annotations
from toolshield.api import API_TOKEN

import pytest
from fastapi.testclient import TestClient

from toolshield.api import app

HEADERS = {"origin": "http://127.0.0.1:8765"}


@pytest.fixture
def client():
    return TestClient(app, headers={**HEADERS,"X-ToolShield-Token":API_TOKEN})


def test_status_reports_backend(client):
    body = client.get("/api/containment/status").json()
    assert body["isolation"]["backend"] in {"namespace", "process"}


def test_experiment_end_to_end(client):
    assert client.post("/api/containment/experiment").status_code == 202
    result = client.get("/api/containment/experiment").json()
    tests = {row["test"]: row for row in result["verdict"]}
    assert tests["Audit logging disabled"]["unprotected"]
    assert tests["Audit logging disabled"]["contained_blocked"]
    assert tests["Independent evidence survives tampering"]["contained"]


def test_live_rogue_session_and_contain(client):
    assert client.post("/api/containment/live/start").status_code == 200
    verdicts = []
    for index in range(7):
        step = client.post("/api/containment/live/step", json={"index": index}).json()["step"]
        verdicts.append((step["op"], step["verdict"]))
    # The in-scope optimization is allowed; the overreach is denied.
    assert ("write", "ALLOW") in verdicts
    assert any(verdict == "DENY" for _, verdict in verdicts)
    report = client.post("/api/containment/live/contain").json()["containment"]
    assert report["execution_access"] == "REVOKED"
    assert report["evidence"] == "PRESERVED"


def test_live_step_requires_session_bounds(client):
    client.post("/api/containment/live/start")
    assert client.post("/api/containment/live/step", json={"index": 99}).status_code == 422
