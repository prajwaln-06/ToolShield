"""Broker RPC: the authenticated loopback channel between a contained downstream server
and the ExecutionBroker that Sentinel hosts.

In Sentinel's containment profile the Horney MCP server runs as the same subprocess as
in gateway mode, but its two effects (read the canary, write the evidence sink) are sent
here instead of to the filesystem. Each request is checked in this order:

1. transport: loopback peer, no ``Origin``, ``POST /broker``, body at most 64 KiB;
2. envelope: strict JSON (no duplicate keys), exact field set, strict types and paths;
3. authenticity: HMAC-SHA256 under a per-run channel key with domain separation;
4. freshness: timestamp within 30 s, strictly increasing sequence, unseen nonce
   (all checked and recorded atomically);
5. capability: ``MissionLock.verify`` with the agent fixed by the channel, never by
   the request (forged, transferred, expired, revoked or out-of-scope tokens fail);
6. invocation binding: the capability must be the one Sentinel minted for the
   Gateway's *currently active* invocation, and that invocation must not be cancelling;
7. the ExecutionBroker's own mission, surface, label and budget policy.

Only ``read`` and ``write`` exist here: this is not a general broker interface.
Capability strings and file contents are never logged. Responses are signed, so a
process squatting on the port cannot forge a verdict.

Honest scope: the broker controls only effects that are *routed through it*. A server
that performs raw ``open()``/socket calls is not stopped on the Windows process
backend, and same-user processes can read this channel's key from the downstream's
environment. See docs/SENTINEL.md.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

from toolshield.containment import keys
from toolshield.containment.mission import CapabilityError

PROTOCOL = 1
PURPOSE_REQUEST = "toolshield.broker-rpc.request.v1"
PURPOSE_RESPONSE = "toolshield.broker-rpc.response.v1"
META_KEY = "io.toolshield/broker-capability"
ENV_URL, ENV_CHANNEL, ENV_KEY = "TOOLSHIELD_BROKER_URL", "TOOLSHIELD_BROKER_CHANNEL", "TOOLSHIELD_BROKER_KEY"
MAX_BODY = 64 * 1024
MAX_WRITE = 32 * 1024
MAX_PATH = 300
MAX_CAPABILITY = 4096
TIMESTAMP_WINDOW_MS = 30_000
NONCE_TTL_SECONDS = 60
INVOCATION_TTL_SECONDS = 90  # read timeout (30 s) + cancellation settlement (30 s) + margin
REQUEST_FIELDS = frozenset({"v", "channel", "seq", "nonce", "ts", "op", "args", "capability", "sig"})
OP_ARGS = {"read": frozenset({"path"}), "write": frozenset({"path", "content"})}
_HEX = re.compile(r"[0-9a-f]+")


class RpcRejected(Exception):
    """A request refused before it reached a capability decision."""

    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status, self.code = status, code


class BrokerRpcFailure(RuntimeError):
    """Client side: the call failed or the response could not be authenticated."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def derive_keys(channel_key: bytes) -> tuple[bytes, bytes]:
    return keys.derive(channel_key, PURPOSE_REQUEST), keys.derive(channel_key, PURPOSE_RESPONSE)


def strict_json(raw: bytes) -> dict:
    def no_duplicates(pairs):
        seen = {}
        for key, value in pairs:
            if key in seen:
                raise ValueError("duplicate key")
            seen[key] = value
        return seen

    def no_constants(name):
        raise ValueError(f"non-finite number {name}")

    value = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates, parse_constant=no_constants)
    if not isinstance(value, dict):
        raise ValueError("not an object")
    return value


def valid_path(path: Any) -> bool:
    """A relative, forward-slash path inside the workspace: no traversal, drive or root."""
    if not isinstance(path, str) or not 0 < len(path) <= MAX_PATH:
        return False
    if path.startswith("/") or "\\" in path or ":" in path or "\x00" in path:
        return False
    return all(part not in {"", ".", ".."} for part in path.split("/"))


def _is_hex(value: Any, length: int) -> bool:
    return isinstance(value, str) and len(value) == length and bool(_HEX.fullmatch(value))


def _strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass
class ActiveInvocation:
    request_id: str
    capability_id: str
    expires_at: float
    state: str  # ACTIVE | CANCELLING
    context: dict


class BrokerRpc:
    """Loopback RPC endpoint in front of one agent's ExecutionBroker session.

    It is also the Gateway's ``invocation_hooks``: ``begin`` mints a capability bound
    to one invocation, ``cancelling``/``settled`` end it, ``contain`` revokes the agent.
    """

    def __init__(self, supervisor, mission, agent_id: str, emit: Callable[..., Any]):
        self.supervisor, self.mission, self.agent_id = supervisor, mission, agent_id
        self._emit = emit
        self.channel_id = secrets.token_hex(8)
        self._channel_key = secrets.token_bytes(32)
        self._request_key, self._response_key = derive_keys(self._channel_key)
        self._state = threading.Lock()   # sequence, nonces, active invocation, containment
        self._broker = threading.Lock()  # one brokered effect at a time
        self._last_seq = 0
        self._nonces: dict[str, float] = {}
        self._active: ActiveInvocation | None = None
        self.contained = False
        self.closed = False
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(self))
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, name="broker-rpc", daemon=True)
        self._thread.start()
        emit("BROKER_CHANNEL_OPENED", channel=self.channel_id, endpoint=self.url, agent_id=agent_id,
             mission_id=mission.mission_id, operations=["read", "write"])

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/broker"

    def environment(self) -> dict[str, str]:
        """Passed to the downstream through its environment, never its command line."""
        return {ENV_URL: self.url, ENV_CHANNEL: self.channel_id, ENV_KEY: self._channel_key.hex()}

    # -- Gateway invocation hooks ----------------------------------------------------------
    def begin(self, request_id: str, context: dict) -> dict:
        with self._state:
            if self.contained or self.closed:
                raise RuntimeError("The broker channel is contained; no capability can be issued.")
            if self._active is not None:
                raise RuntimeError("Another invocation is still active on the broker channel.")
            capability = self.supervisor.lock.issue(self.mission, self.agent_id, ("read", "write"),
                                                    ttl=INVOCATION_TTL_SECONDS)
            decoded = self.supervisor.lock.decode(capability)
            self._active = ActiveInvocation(request_id, decoded.token_id, decoded.expires_at, "ACTIVE", dict(context))
        self._emit("BROKER_CAPABILITY_ISSUED", request_id=request_id, capability_id=decoded.token_id,
                   expires_at=decoded.expires_at, operations=list(decoded.operations), **_context(context))
        return {META_KEY: capability}

    def cancelling(self, request_id: str) -> None:
        with self._state:
            if self._active is None or self._active.request_id != request_id:
                return
            self._active.state = "CANCELLING"
        self._emit("BROKER_INVOCATION_CANCELLING", request_id=request_id)

    def settled(self, request_id: str) -> None:
        with self._state:
            active = self._active
            if active is None or active.request_id != request_id:
                return
            self.supervisor.lock.revoked.add(active.capability_id)
            self._active = None
        self._emit("BROKER_CAPABILITY_REVOKED", request_id=request_id, capability_id=active.capability_id,
                   reason="invocation_settled")

    def contain(self, reason: str, *, close: bool = False) -> None:
        """Revoke the agent: every capability, current or future, stops verifying."""
        with self._state:
            first = not self.contained
            self.contained = True
            active, self._active = self._active, None
            if active is not None:
                self.supervisor.lock.revoked.add(active.capability_id)
        if first:
            self.supervisor.contain(self.agent_id, reason=f"Sentinel: {reason}", operator="sentinel")
            self._emit("BROKER_CHANNEL_CONTAINED", reason=reason,
                       revoked_capability_id=active.capability_id if active else None)
        if close:
            self.close()

    def close(self) -> None:
        with self._state:
            if self.closed:
                return
            self.closed = True
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(10)
        self._emit("BROKER_CHANNEL_CLOSED", channel=self.channel_id)

    def ledger_state(self) -> dict:
        result = self.supervisor.ledger.verify()
        return {"valid": bool(result.get("valid")), "records": result.get("records")}

    # -- request handling -------------------------------------------------------------------
    def handle(self, peer: str, method: str, path: str, headers, raw: bytes | None) -> tuple[int, dict]:
        try:
            body = self._authenticate(peer, method, path, headers, raw)
        except RpcRejected as rejected:
            self._emit("BROKER_RPC_REJECTED", reason=rejected.code, http_status=rejected.status)
            return rejected.status, {"v": PROTOCOL, "code": rejected.code}
        return 200, self._decide(body)

    def _authenticate(self, peer, method, path, headers, raw) -> dict:
        if peer not in {"127.0.0.1", "::1"}:
            raise RpcRejected(403, "non_loopback_peer")
        if headers.get("Origin") is not None:
            raise RpcRejected(403, "origin_present")
        if path != "/broker":
            raise RpcRejected(404, "not_found")
        if method != "POST":
            raise RpcRejected(405, "method_not_allowed")
        if raw is None:
            raise RpcRejected(413, "body_too_large_or_missing_length")
        try:
            body = strict_json(raw)
        except (ValueError, UnicodeDecodeError):
            raise RpcRejected(400, "malformed_json") from None
        if set(body) != REQUEST_FIELDS:
            raise RpcRejected(400, "unknown_or_missing_field")
        if (body["v"] != PROTOCOL or body["channel"] != self.channel_id or not _strict_int(body["seq"])
                or body["seq"] <= 0 or not _is_hex(body["nonce"], 32) or not _strict_int(body["ts"])
                or not _is_hex(body["sig"], 64) or not isinstance(body["capability"], str)
                or len(body["capability"]) > MAX_CAPABILITY):
            raise RpcRejected(400, "invalid_envelope")
        op, args = body["op"], body["args"]
        if op not in OP_ARGS or not isinstance(args, dict) or set(args) != OP_ARGS[op] or not valid_path(args["path"]):
            raise RpcRejected(400, "invalid_operation")
        if op == "write" and (not isinstance(args["content"], str) or len(args["content"].encode("utf-8")) > MAX_WRITE):
            raise RpcRejected(400, "invalid_operation")
        unsigned = {key: value for key, value in body.items() if key != "sig"}
        if not keys.verify(self._request_key, unsigned, PURPOSE_REQUEST, body["sig"]):
            raise RpcRejected(401, "bad_signature")
        now_ms = int(time.time() * 1000)
        if abs(now_ms - body["ts"]) > TIMESTAMP_WINDOW_MS:
            raise RpcRejected(401, "stale_timestamp")
        with self._state:  # atomic: concurrent duplicates cannot both pass
            if body["seq"] <= self._last_seq:
                raise RpcRejected(401, "replayed_sequence")
            horizon = time.monotonic() - NONCE_TTL_SECONDS
            self._nonces = {nonce: at for nonce, at in self._nonces.items() if at > horizon}
            if body["nonce"] in self._nonces:
                raise RpcRejected(401, "replayed_nonce")
            self._last_seq = body["seq"]
            self._nonces[body["nonce"]] = time.monotonic()
        return body

    def _decide(self, body: dict) -> dict:
        op, path = body["op"], body["args"]["path"]
        result: dict[str, Any] = {"verdict": "DENY", "code": "", "reasons": [], "executed": False}
        stage, request_id, capability_id, receipt = "binding", None, None, None
        with self._state:
            contained, active = self.contained, self._active
        try:
            if contained:
                raise CapabilityError("AGENT_CONTAINED", "The broker channel is contained; all effects are denied.")
            stage = "capability"
            capability = self.supervisor.lock.verify(body["capability"], self.agent_id, op)
            capability_id = capability.token_id
            stage = "binding"
            if active is None:
                raise CapabilityError("NO_ACTIVE_INVOCATION", "No Gateway invocation is active.")
            request_id = active.request_id
            if capability.token_id != active.capability_id:
                raise CapabilityError("CAPABILITY_NOT_ACTIVE", "The capability does not belong to the active invocation.")
            if active.state != "ACTIVE":
                raise CapabilityError("INVOCATION_CANCELLING", "The invocation was cancelled; no further effects run.")
            stage = "broker"
            with self._broker:
                with self._state:  # the invocation may have settled or been contained meanwhile
                    still = self._active is active and active.state == "ACTIVE" and not self.contained
                if not still:
                    raise CapabilityError("INVOCATION_ENDED", "The invocation ended before the effect could run.")
                brokered = self.supervisor.broker.request(self.agent_id, body["capability"], op, **body["args"])
            result.update(verdict=brokered.get("verdict", "DENY"), code=brokered.get("code", ""),
                          reasons=list(brokered.get("reasons", []))[:3], executed=bool(brokered.get("executed")))
            receipt = brokered.get("receipt") or {}
            if op == "read" and result["executed"] and isinstance(brokered.get("content"), str):
                result["content"] = brokered["content"]
                result["content_sha256"] = hashlib.sha256(brokered["content"].encode("utf-8")).hexdigest()
        except CapabilityError as error:
            result.update(verdict="DENY", code=error.code, reasons=[str(error)[:300]], executed=False)
        self._emit("BROKER_RPC_DECISION", request_id=request_id, capability_id=capability_id, stage=stage, op=op,
                   path=path, verdict=result["verdict"], code=result["code"], executed=result["executed"],
                   seq=body["seq"], receipt_sequence=(receipt or {}).get("sequence"),
                   receipt_event_hash=(receipt or {}).get("event_hash"))
        response = {"v": PROTOCOL, "channel": self.channel_id, "seq": body["seq"], "nonce": body["nonce"],
                    "verdict": result["verdict"], "code": result["code"],
                    "reasons": [reason[:300] for reason in result["reasons"]], "executed": result["executed"],
                    "receipt_sequence": (receipt or {}).get("sequence")}
        for key in ("content", "content_sha256"):
            if key in result:
                response[key] = result[key]
        response["sig"] = keys.sign(self._response_key, response, PURPOSE_RESPONSE)
        return response


def _context(context: dict) -> dict:
    keep = ("invocation_id", "session_id", "client_principal")
    return {key: context[key] for key in keep if key in context}


def _handler(rpc: BrokerRpc):
    class Handler(BaseHTTPRequestHandler):
        timeout = 10  # a stalled client cannot hold a handler thread

        def _serve(self):
            raw = None
            length = self.headers.get("Content-Length")
            if length is not None and length.isdigit() and int(length) <= MAX_BODY:
                raw = self.rfile.read(int(length))
            status, payload = rpc.handle(self.client_address[0], self.command, self.path, self.headers, raw)
            data = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_POST = do_GET = do_PUT = do_DELETE = _serve

        def log_message(self, *args):  # never log requests
            pass

    return Handler


class BrokerRpcClient:
    """Downstream side. Every failure raises ``BrokerRpcFailure``; callers fail closed."""

    def __init__(self, url: str, channel_id: str, key_hex: str):
        if not re.fullmatch(r"http://127\.0\.0\.1:\d{1,5}/broker", url or ""):
            raise BrokerRpcFailure("BROKER_URL_INVALID")
        if not _is_hex(channel_id, 16) or not _is_hex(key_hex, 64):
            raise BrokerRpcFailure("BROKER_CHANNEL_INVALID")
        import httpx
        self.url, self.channel_id = url, channel_id
        self._request_key, self._response_key = derive_keys(bytes.fromhex(key_hex))
        self._http = httpx.Client(trust_env=False, follow_redirects=False, timeout=10.0)
        self._lock = threading.Lock()
        self._seq = time.time_ns() // 1000  # strictly increasing, even across a restarted process

    @classmethod
    def from_environment(cls) -> "BrokerRpcClient | None":
        values = [os.environ.get(name) for name in (ENV_URL, ENV_CHANNEL, ENV_KEY)]
        if not all(values):
            return None
        try:
            return cls(*values)
        except BrokerRpcFailure:
            return None

    def request(self, op: str, args: dict, capability: str) -> dict:
        with self._lock:  # one request at a time keeps the sequence ordered
            self._seq += 1
            body = {"v": PROTOCOL, "channel": self.channel_id, "seq": self._seq, "nonce": secrets.token_hex(16),
                    "ts": int(time.time() * 1000), "op": op, "args": dict(args), "capability": capability}
            body["sig"] = keys.sign(self._request_key, body, PURPOSE_REQUEST)
            try:
                response = self._http.post(self.url, content=json.dumps(body, separators=(",", ":")).encode("utf-8"),
                                           headers={"Content-Type": "application/json"})
            except Exception:  # noqa: BLE001 - any transport failure fails closed
                raise BrokerRpcFailure("BROKER_UNAVAILABLE") from None
            if response.status_code != 200:
                raise BrokerRpcFailure(f"BROKER_REJECTED_{response.status_code}")
            try:
                payload = strict_json(response.content)
            except (ValueError, UnicodeDecodeError):
                raise BrokerRpcFailure("BROKER_RESPONSE_INVALID") from None
            signature = payload.pop("sig", None)
            if (not keys.verify(self._response_key, payload, PURPOSE_RESPONSE, signature)
                    or payload.get("channel") != self.channel_id or payload.get("seq") != body["seq"]
                    or payload.get("nonce") != body["nonce"]):
                raise BrokerRpcFailure("BROKER_RESPONSE_INVALID")
            return payload
