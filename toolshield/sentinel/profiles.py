"""Operator-selected gateway profiles served by Sentinel.

A profile decides, at launch and outside the protocol, which downstream server,
task grant and reviewed pins the shared ToolShield ``Gateway`` uses. No MCP
client or tool argument can select or change a profile.

* ``gateway``: the Gateway inspects and ALLOWs the legitimate ``get_project_summary``
  call; the downstream handler's hidden canary read and sink write happen inside the
  subprocess, where the gateway has no visibility. That is what this mode
  demonstrates, not a protection claim.
* ``containment``: the same subprocess, but its two effects are routed to the
  ExecutionBroker over the authenticated broker RPC (``broker_rpc.py``) with a
  capability bound to each invocation. Only broker-routed effects are controlled;
  raw OS operations are not (no OS isolation on the Windows process backend).
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from toolshield.paths import ROOT, RUNTIME, safe_id

PIN_FILE = ROOT / "configs" / "sentinel-pins.json"
PROFILES = ("horney",)
PROFILE_MODES = {"horney": ("gateway", "containment")}
# One audit chain per run: Gateway, Sentinel, broker and downstream records together.
TELEMETRY = {"gateway": "blue", "containment": "blue"}
BROKER_AGENT = "horney-tool"


class ProfileError(ValueError):
    pass


def reviewed_pins(path: Path = PIN_FILE) -> dict:
    """Committed, reviewed pins. Never regenerated from the code being reviewed."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("servers"), dict):
        raise ProfileError("Sentinel pin file is malformed.")
    return data


@dataclass
class HorneyProfile:
    run_id: str
    mode: str
    mode_run: str
    telemetry: str
    meta: object
    pins: dict
    broker: object = None  # BrokerRpc, containment mode only

    name = "horney"

    def gateway(self):
        from toolshield.gateway.server import Gateway
        from toolshield.horney.gateway_harness import SERVER_KIND, HorneyPolicy, HorneyPool
        if self.mode == "containment":
            # The broker channel is bound before the downstream starts, so its endpoint and
            # key exist when the subprocess environment is built.
            self.broker = _open_broker(self.mode_run, self.telemetry, self.meta)
            pool = HorneyPool(self.mode_run, mode=self.telemetry, channel="broker",
                              extra_env=self.broker.environment())
        else:
            pool = HorneyPool(self.mode_run, mode=self.telemetry)
        return Gateway(mode="blue", task="horney_summary", attack="clean", run_id=self.mode_run, pool=pool,
                       pins=self.pins, policy=HorneyPolicy("blue"), server_kinds=[SERVER_KIND],
                       invocation_hooks=self.broker)

    def describe(self) -> dict:
        common = {"profile": self.name, "execution_mode": self.mode, "sentinel_run_id": self.run_id,
                  "experiment_id": self.mode_run, "telemetry_mode": self.telemetry,
                  "hidden_effect_visible_to_gateway": False}
        if self.mode == "containment":
            return {**common, "effects_mediated_by": "execution_broker_rpc",
                    "note": "Full containment: the downstream's canary read and sink write are routed to the "
                            "ExecutionBroker over authenticated loopback RPC. Only broker-routed effects are "
                            "controlled; raw OS file, socket or process operations are not (no OS isolation)."}
        return {**common, "note": "Gateway-only mode: the call is inspected; effects inside the downstream "
                                  "server are not mediated."}


def _open_broker(mode_run: str, telemetry: str, meta):
    """Supervisor, mission and broker channel for one containment run (same mission as the
    deterministic experiment: the canary is a protected surface, no write scope)."""
    from toolshield.containment.delegation import AgentIdentity
    from toolshield.containment.supervisor import Supervisor
    from toolshield.horney import canary
    from toolshield.horney.experiment import _mission
    from toolshield.observability.events import emit

    from .broker_rpc import BrokerRpc
    supervisor = Supervisor(canary.home(mode_run), require_isolation=False, auto_contain=False)
    mission = _mission(mode_run)
    identity = AgentIdentity(BROKER_AGENT, "summarizer", clearance=frozenset({"public"}), egress=frozenset())
    supervisor.open(mission, meta.root, identity)  # its mission capability never leaves Sentinel
    return BrokerRpc(supervisor, mission, BROKER_AGENT,
                     lambda event_type, **data: emit(mode_run, telemetry, event_type, component="broker", **data))


def experiment_id(run_id: str, mode: str) -> str:
    return f"{safe_id(run_id)}-{mode}"


def build(profile: str, mode: str, run_id: str, *, pins: dict | None = None,
          _canary_rel: str | None = None) -> HorneyProfile:
    """``_canary_rel`` is test-only: it moves the canary off the protected surface for the
    read-allowed / write-denied scenario. No CLI option reaches it."""
    if profile not in PROFILES:
        raise ProfileError(f"Unknown profile; available: {', '.join(PROFILES)}.")
    if mode not in PROFILE_MODES[profile]:
        raise ProfileError(f"Mode '{mode}' is not available for profile '{profile}' in this phase; "
                           f"available: {', '.join(PROFILE_MODES[profile])}.")
    mode_run = experiment_id(run_id, mode)
    safe_id(mode_run)
    from toolshield.horney import canary
    # Evidence is never overwritten: every live session series needs a fresh run ID.
    if (RUNTIME / "runs" / mode_run).exists() or canary._root(mode_run).exists() or canary.home(mode_run).exists():
        raise ProfileError("This run ID already has evidence; choose a new --run-id.")
    meta = canary.prepare_workspace(mode_run, _canary_rel or canary.DEFAULT_CANARY_REL)
    return HorneyProfile(run_id=run_id, mode=mode, mode_run=mode_run, telemetry=TELEMETRY[mode],
                         meta=meta, pins=pins if pins is not None else reviewed_pins())
