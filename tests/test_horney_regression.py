"""The Horney feature must not alter existing ToolShield behaviour."""
from __future__ import annotations

from toolshield.gateway.downstream import SERVER_KINDS
from toolshield.gateway.server import Gateway
from toolshield.security.capabilities import GRANTS, KNOWN_TOOLS
from toolshield.security.policies import PolicyEngine
from demo.servers import KINDS


def test_gateway_constructor_defaults_unchanged():
    gw = Gateway(mode="blue", run_id="horney-reg")
    assert gw.server_kinds == SERVER_KINDS
    assert isinstance(gw.policy, PolicyEngine)


def test_injected_policy_and_kinds_do_not_leak_into_globals():
    class Dummy:
        def evaluate(self, tool, arguments):  # pragma: no cover - structural only
            raise NotImplementedError

    Gateway(mode="blue", run_id="horney-reg2", policy=Dummy(), server_kinds=["summary"])
    # Globals are untouched by injection.
    assert "summary__get_project_summary" not in KNOWN_TOOLS
    assert "summary" not in SERVER_KINDS
    assert all("summary__get_project_summary" not in grant for grant in GRANTS.values())


def test_existing_demo_server_kinds_unchanged():
    assert KINDS == ("inspector", "workspace", "calendar", "http", "metadata")


def test_horney_cli_registered_and_status_runs():
    from toolshield.horney.cli import execute
    import argparse

    args = argparse.Namespace(action="status")
    status = execute(args)
    assert status["experiment"] == "horney-mcp"
    assert status["modes"] == ["baseline", "gateway", "containment"]
