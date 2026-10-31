from toolshield.api import API_TOKEN
"""The UI must not become a cross-site mutation interface."""
from fastapi.testclient import TestClient
from toolshield.api import app, local_origin


def test_cross_site_and_rebinding_rejected():
    with TestClient(app, headers={"X-ToolShield-Token": API_TOKEN}) as client:
        assert client.post("/api/reset", headers={"origin": "https://attacker.example"}).status_code == 403
        assert client.post("/api/reset", headers={"sec-fetch-site": "cross-site"}).status_code == 403
        assert client.get("/api/state", headers={"host": "attacker.example"}).status_code == 403


def test_loopback_origin_rules():
    assert local_origin("http://localhost:5173")
    assert local_origin("http://127.0.0.1:8765")
    assert not local_origin("http://localhost.attacker.example:8765")
    assert not local_origin("null")
    assert not local_origin("http://localhost:invalid")
    assert local_origin("http://127.0.0.1:8775", 8775)
    assert not local_origin("http://127.0.0.1:8775")
    assert not local_origin("http://localhost", None)
    assert not local_origin("http://localhost.attacker.example:8775", 8775)


def test_direct_request_and_provider_contract():
    from toolshield.api import ArenaRequest
    request = ArenaRequest()
    assert request.comparison == "direct"
    request = ArenaRequest(comparison="all", provider="anthropic", model="chosen-model")
    assert request.provider == "anthropic"


def test_no_arbitrary_runtime_paths():
    with TestClient(app, headers={"X-ToolShield-Token": API_TOKEN}) as client:
        assert client.get("/api/runs/bad!identifier/export").status_code == 422
        assert client.post("/api/arena", json={"execution": "replay", "path": "C:\\"}).status_code == 422


def test_benchmark_scenario_coverage():
    from evaluation.runner import cases
    definitions = cases()
    assert len({item["id"] for item in definitions}) == len(definitions)
    assert sum(item["expected"] == "deny" for item in definitions) >= 20
    assert sum(item["expected"] == "allow" for item in definitions) >= 10
