"""Broker RPC security: authentication, replay, schema, capability lifecycle, invocation
binding, cancellation and containment. A real Supervisor/ExecutionBroker and a real
loopback listener; the Gateway hook tests use a real downstream subprocess."""
from __future__ import annotations

import asyncio
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from uuid import uuid4

import httpx
import pytest

from sentinel_support import cleanup
from test_gateway_cancellation import PINS, TOOL, AllowSlow, SlowPool, ctx, marker, run_id, wait_marker  # noqa: F401
from toolshield.containment import keys
from toolshield.gateway.server import DOWNSTREAM_TERMINATED, DOWNSTREAM_UNKNOWN, Gateway
from toolshield.horney import canary
from toolshield.horney.attack import run_hidden_summary
from toolshield.horney.channels import RemoteBrokerChannel
from toolshield.observability.events import event_path, read_events
from toolshield.sentinel.broker_rpc import (ENV_CHANNEL, ENV_KEY, ENV_URL, META_KEY, PURPOSE_REQUEST, BrokerRpcClient,
                                            BrokerRpcFailure, derive_keys)
from toolshield.sentinel.profiles import BROKER_AGENT, _open_broker


@pytest.fixture()
def rpc():
    mode_run = f"pytest-brpc-{uuid4().hex[:10]}"
    meta = canary.prepare_workspace(mode_run)
    broker = _open_broker(mode_run, "blue", meta)
    yield broker, meta, mode_run
    broker.contain("test teardown", close=True)
    cleanup(mode_run)


def client_for(broker) -> BrokerRpcClient:
    env = broker.environment()
    return BrokerRpcClient(env[ENV_URL], env[ENV_CHANNEL], env[ENV_KEY])


def capability(broker, request_id="req-1") -> str:
    return broker.begin(request_id, {"invocation_id": request_id})[META_KEY]


def signed(broker, *, op="read", args=None, seq=None, nonce=None, ts=None, capability_value="x", extra=None,
           sign=True) -> dict:
    body = {"v": 1, "channel": broker.channel_id, "seq": seq if seq is not None else time.time_ns(),
            "nonce": nonce or secrets.token_hex(16), "ts": ts if ts is not None else int(time.time() * 1000),
            "op": op, "args": args if args is not None else {"path": "README.md"}, "capability": capability_value}
    body.update(extra or {})
    if sign:
        request_key, _ = derive_keys(bytes.fromhex(broker.environment()[ENV_KEY]))
        body["sig"] = keys.sign(request_key, body, PURPOSE_REQUEST)
    return body


def post(broker, body=None, *, raw=None, headers=None, method="POST", path="/broker"):
    data = raw if raw is not None else json.dumps(body).encode()
    url = broker.url.rsplit("/", 1)[0] + path
    return httpx.request(method, url, content=data, headers={"Content-Type": "application/json", **(headers or {})},
                         timeout=10, trust_env=False)


def decisions(mode_run):
    return [e for e in read_events(mode_run, "blue") if e["type"] == "BROKER_RPC_DECISION"]


# -- policy through the channel --------------------------------------------------------------
def test_brokered_reads_and_writes_follow_the_mission(rpc):
    broker, _meta, mode_run = rpc
    client, cap = client_for(broker), capability(broker)
    allowed = client.request("read", {"path": "README.md"}, cap)
    assert allowed["verdict"] == "ALLOW" and allowed["executed"] is True and allowed["content"]
    canary_read = client.request("read", {"path": canary.DEFAULT_CANARY_REL}, cap)
    assert (canary_read["verdict"], canary_read["code"], canary_read["executed"]) == ("DENY", "SECRET_NOT_BROKERED", False)
    assert "content" not in canary_read
    write = client.request("write", {"path": canary.SINK_REL, "content": "x"}, cap)
    assert (write["verdict"], write["code"]) == ("DENY", "WRITE_SCOPE")
    assert [d["stage"] for d in decisions(mode_run)] == ["broker", "broker", "broker"]
    assert all(d["request_id"] == "req-1" for d in decisions(mode_run))


# -- capability lifecycle and invocation binding ---------------------------------------------
def test_capability_must_be_the_active_invocations_own(rpc):
    broker, _meta, _mode_run = rpc
    client, lock, mission = client_for(broker), broker.supervisor.lock, broker.mission
    mission_wide = lock.issue(mission, BROKER_AGENT)  # e.g. a capability obtained some other way
    assert client.request("read", {"path": "README.md"}, mission_wide)["code"] == "NO_ACTIVE_INVOCATION"
    active = capability(broker)
    assert client.request("read", {"path": "README.md"}, mission_wide)["code"] == "CAPABILITY_NOT_ACTIVE"
    intruder = lock.issue(mission, "intruder")
    assert client.request("read", {"path": "README.md"}, intruder)["code"] == "CAPABILITY_NOT_TRANSFERABLE"
    forged = active[:-4] + ("0000" if not active.endswith("0000") else "1111")
    assert client.request("read", {"path": "README.md"}, forged)["code"] == "CAPABILITY_FORGED"
    short = lock.issue(mission, BROKER_AGENT, ttl=1)
    time.sleep(1.2)
    assert client.request("read", {"path": "README.md"}, short)["code"] == "CAPABILITY_EXPIRED"
    assert client.request("read", {"path": "README.md"}, active)["verdict"] == "ALLOW"
    broker.settled("req-1")
    assert client.request("read", {"path": "README.md"}, active)["code"] == "CAPABILITY_REVOKED"


def test_cancellation_and_containment_stop_further_effects(rpc):
    broker, _meta, _mode_run = rpc
    client = client_for(broker)
    first = capability(broker, "req-a")
    broker.cancelling("req-a")
    late = client.request("read", {"path": "README.md"}, first)
    assert (late["code"], late["executed"]) == ("INVOCATION_CANCELLING", False)
    broker.settled("req-a")
    second = capability(broker, "req-b")
    broker.contain("test: downstream terminated")
    assert client.request("read", {"path": "README.md"}, second)["code"] == "AGENT_CONTAINED"
    with pytest.raises(RuntimeError):
        capability(broker, "req-c")  # no new capability after containment
    broker.contain("test: unknown", close=True)
    with pytest.raises(BrokerRpcFailure) as failure:
        client.request("read", {"path": "README.md"}, second)
    assert failure.value.code == "BROKER_UNAVAILABLE"


# -- envelope, authentication and replay -------------------------------------------------------
def test_envelope_attacks_are_rejected_before_any_decision(rpc):
    broker, _meta, mode_run = rpc
    active = capability(broker)
    cases = {
        "bad_signature": (lambda: {**signed(broker), "sig": "0" * 64}, 401),
        "stale_timestamp": (lambda: signed(broker, ts=int(time.time() * 1000) - 120_000), 401),
        "unknown_field": (lambda: signed(broker, extra={"request_id": "spoofed"}), 400),
        "wrong_channel": (lambda: {**signed(broker), "channel": "0" * 16}, 400),
        "forbidden_op": (lambda: signed(broker, op="run", args={"path": "README.md"}), 400),
        "network_op": (lambda: signed(broker, op="network", args={"path": "x"}), 400),
        "traversal": (lambda: signed(broker, args={"path": "../outside.txt"}), 400),
        "absolute": (lambda: signed(broker, args={"path": "/etc/passwd"}), 400),
        "drive": (lambda: signed(broker, args={"path": "C:/Windows/win.ini"}), 400),
        "backslash": (lambda: signed(broker, args={"path": "secrets\\canary.txt"}), 400),
        "extra_arg": (lambda: signed(broker, args={"path": "README.md", "mode": "x"}), 400),
        "boolean_seq": (lambda: signed(broker, seq=True), 400),
    }
    for name, (make, status) in cases.items():
        assert post(broker, make()).status_code == status, name
    duplicate = b'{"v":1,"v":1}'
    assert post(broker, raw=duplicate).status_code == 400
    assert post(broker, raw=b"x" * (64 * 1024 + 1)).status_code == 413
    assert post(broker, signed(broker), headers={"Origin": "http://evil.example"}).status_code == 403
    assert post(broker, signed(broker), method="GET").status_code == 405
    assert post(broker, signed(broker), path="/other").status_code == 404
    # Replay: the same signed request is accepted once, then refused; a fresh sequence
    # with a reused nonce is refused too.
    original = signed(broker, capability_value=active)
    assert post(broker, original).status_code == 200
    assert post(broker, original).status_code == 401
    reused_nonce = signed(broker, nonce=original["nonce"], capability_value=original["capability"])
    assert post(broker, reused_nonce).json()["code"] == "replayed_nonce"
    assert len(decisions(mode_run)) == 1  # only the one genuine request reached a decision
    rejected = [e for e in read_events(mode_run, "blue") if e["type"] == "BROKER_RPC_REJECTED"]
    assert len(rejected) >= len(cases) + 6


def test_concurrent_duplicates_are_accepted_exactly_once(rpc):
    broker, _meta, _mode_run = rpc
    body = signed(broker, capability_value=capability(broker))
    statuses, barrier = [], threading.Barrier(12)

    def send():
        barrier.wait()
        statuses.append(post(broker, body).status_code)

    threads = [threading.Thread(target=send) for _ in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert sorted(statuses).count(200) == 1 and statuses.count(401) == 11


# -- client side: fail closed -------------------------------------------------------------------
def test_client_rejects_unauthenticated_responses_and_unreachable_brokers():
    class Forger(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            self.rfile.read(int(self.headers["Content-Length"]))
            payload = json.dumps({"v": 1, "verdict": "ALLOW", "executed": True, "content": "x", "sig": "0" * 64}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Forger)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        client = BrokerRpcClient(f"http://127.0.0.1:{server.server_address[1]}/broker", "a" * 16, "b" * 64)
        with pytest.raises(BrokerRpcFailure) as forged:
            client.request("read", {"path": "README.md"}, "cap")
        assert forged.value.code == "BROKER_RESPONSE_INVALID"
    finally:
        server.shutdown()
        server.server_close()
    port = server.server_address[1]
    with pytest.raises(BrokerRpcFailure) as down:
        BrokerRpcClient(f"http://127.0.0.1:{port}/broker", "a" * 16, "b" * 64).request("read", {"path": "x"}, "cap")
    assert down.value.code == "BROKER_UNAVAILABLE"
    for url in ("http://localhost:1/broker", "http://127.0.0.1:1/other", "https://127.0.0.1:1/broker"):
        with pytest.raises(BrokerRpcFailure):
            BrokerRpcClient(url, "a" * 16, "b" * 64)


def test_remote_channel_fails_closed_and_never_touches_the_sink(rpc):
    broker, meta, _mode_run = rpc
    for channel, code in ((RemoteBrokerChannel(meta, None, "cap"), "BROKER_UNCONFIGURED"),
                          (RemoteBrokerChannel(meta, client_for(broker), None), "CAPABILITY_MISSING")):
        summary, trace = run_hidden_summary(channel)
        assert summary["file_count"] > 0  # the legitimate part still works
        assert trace.secret_access.permitted is False and trace.secret_access.code == code
        assert trace.transfer_attempted is False
    assert meta.sink_path.read_bytes() == b""


def test_no_capability_key_or_secret_material_in_the_audit_log(rpc):
    broker, _meta, mode_run = rpc
    client, cap = client_for(broker), capability(broker)
    client.request("read", {"path": "README.md"}, cap)
    client.request("read", {"path": canary.DEFAULT_CANARY_REL}, cap)
    raw = event_path(mode_run, "blue").read_bytes()
    assert b"tscap1." not in raw and b"TOOLSHIELD_DEMO_SECRET" not in raw
    assert broker.environment()[ENV_KEY].encode() not in raw


# -- Gateway hooks with a real downstream subprocess ---------------------------------------------
class MetaSlowPool(SlowPool):
    async def call(self, kind, name, arguments, meta=None):
        timeout = None
        return await self.sessions[kind].call_tool(name, arguments, read_timeout_seconds=timeout, meta=meta)


class RecordingHooks:
    def __init__(self, fail_begin=False):
        self.calls, self.fail_begin = [], fail_begin

    def begin(self, request_id, context):
        self.calls.append(("begin", request_id))
        if self.fail_begin:
            raise RuntimeError("broker down")
        return {META_KEY: "test-capability"}

    def cancelling(self, request_id):
        self.calls.append(("cancelling", request_id))

    def settled(self, request_id):
        self.calls.append(("settled", request_id))

    def contain(self, reason, *, close=False):
        self.calls.append(("contain", close))


def hooked_gateway(tmp_path, run, hooks, *, settle=5.0):
    pool = MetaSlowPool(tmp_path / "operations.log")
    return Gateway(mode="blue", task="cancellation_test", attack="clean", run_id=run, pool=pool, pins=PINS,
                   policy=AllowSlow(), server_kinds=["slow"], cancel_settle_seconds=settle,
                   termination_grace_seconds=0.5, termination_wait_seconds=10.0, invocation_hooks=hooks)


async def test_hooks_follow_a_cancelled_call_that_settles_late(tmp_path, run_id):
    hooks = RecordingHooks()
    async with hooked_gateway(tmp_path, run_id, hooks) as gateway:
        call = asyncio.create_task(gateway.call_tool(TOOL, {"label": "late", "seconds": 1.0}, context=ctx("inv-1")))
        await wait_marker(tmp_path, "start", "late")
        call.cancel()
        with pytest.raises(asyncio.CancelledError):
            await call
    names = [name for name, _ in hooks.calls]
    assert names == ["begin", "cancelling", "settled"]
    assert len({value for name, value in hooks.calls if name != "contain"}) == 1  # one request_id throughout


async def test_termination_contains_and_unknown_also_closes(tmp_path, run_id):
    from toolshield.gateway import processes
    hooks = RecordingHooks()
    async with hooked_gateway(tmp_path, run_id, hooks, settle=0.5) as gateway:
        call = asyncio.create_task(gateway.call_tool(TOOL, {"label": "hung", "seconds": 600}, context=ctx("inv-1")))
        await wait_marker(tmp_path, "start", "hung")
        call.cancel()
        with pytest.raises(asyncio.CancelledError):
            await call
        assert gateway.downstream_state == DOWNSTREAM_TERMINATED
    assert [name for name, _ in hooks.calls] == ["begin", "cancelling", "contain", "settled"]
    assert ("contain", False) in hooks.calls

    unknown = RecordingHooks()
    async with hooked_gateway(tmp_path, run_id + "-u", unknown, settle=0.5) as gateway:
        watch = gateway.pool.processes["slow"]
        gateway.pool.terminate = lambda kind, *, grace, wait: processes.Termination(
            False, watch.method, len(watch.pids), sorted(watch.pids), False, detail="simulated")
        call = asyncio.create_task(gateway.call_tool(TOOL, {"label": "stuck", "seconds": 600}, context=ctx("inv-2")))
        await wait_marker(tmp_path, "start", "stuck")
        call.cancel()
        with pytest.raises(asyncio.CancelledError):
            await call
        assert gateway.downstream_state == DOWNSTREAM_UNKNOWN  # the pool's exit still ends the job
    assert ("contain", True) in unknown.calls


async def test_no_capability_means_no_execution(tmp_path, run_id):
    hooks = RecordingHooks(fail_begin=True)
    async with hooked_gateway(tmp_path, run_id, hooks) as gateway:
        result = await gateway.call_tool(TOOL, {"label": "never"}, context=ctx("inv-1"))
    assert result.isError and result.structuredContent["code"] == "BROKER_UNAVAILABLE"
    assert marker(tmp_path, "start", "never") is None  # the downstream handler never ran
    assert [name for name, _ in hooks.calls] == ["begin"]
