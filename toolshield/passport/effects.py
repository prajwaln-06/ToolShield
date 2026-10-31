"""Runtime egress gate decisions and enforcement (RUN-08..12, SEC-01).

The gate is the *only* external interface a cell has. It fails closed. This
module has two parts:

* ``decide`` -- a pure function mapping (scheme, host, port, resolved IPs) and a
  passport's egress grants to ALLOW/DENY with a reason. Private, loopback,
  link-local and metadata addresses are denied unless an explicit operator demo
  mapping names a controlled service (RUN-09). No wildcards; exact host+port.
* ``GateServer`` -- a local HTTP gate a cell connects to. It validates every
  request (persistent connections included) and scans bounded HTTP bodies for
  tripwire markers before forwarding where a block is claimed (RUN-10).
  Forwarding supports **HTTP GET/POST only**. ``CONNECT`` tunnelling is rejected
  (405), and **CONNECT/HTTPS/SNI/TLS passthrough is NOT implemented in this
  build** — the SNI-validated, body-blind upstream path (RUN-11/RUN-12) is owned
  by M4 and still to come. Unsupported proxy/protocol forms are rejected.

When HTTPS passthrough lands it will be destination enforcement, not data-loss
prevention for an already-approved destination (RUN-12, §1 security-claim
bound); this docstring is corrected at that point.
"""
from __future__ import annotations

import ipaddress
import socket
import socketserver
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler

# Stdlib-only module: it is copied into the chamber image and run inside the
# gate container (which has no pydantic and no toolshield package). Grants are
# duck-typed objects exposing .scheme/.host/.port (an EgressGrant qualifies).

MAX_BODY = 1 * 1024 * 1024


def _load_match():
    try:
        from toolshield.passport.sinkhole import match
        return match
    except ImportError:  # in-container: import the sibling file by path
        import importlib.util
        import os
        here = os.path.dirname(os.path.abspath(__file__))
        path = os.path.join(here, "sinkhole", "match.py")
        if not os.path.exists(path):
            path = os.path.join(here, "match.py")
        spec = importlib.util.spec_from_file_location("tp_match", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


@dataclass(frozen=True)
class Decision:
    allow: bool
    reason: str
    destination: str = ""


def _is_special_ip(ip: ipaddress._BaseAddress) -> str | None:
    # Cloud metadata addresses are checked first (more specific than link-local).
    if str(ip) in ("169.254.169.254", "fd00:ec2::254"):
        return "metadata"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_private:
        return "private"
    if ip.is_multicast:
        return "multicast"
    if ip.is_reserved or ip.is_unspecified:
        return "reserved"
    return None


def normalize_host(host: str) -> str:
    h = host.strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h


def decide(scheme: str, host: str, port: int, grants: list, *,
           resolved_ips: list[str] | None = None,
           demo_controlled: set[str] | None = None) -> Decision:
    """Exact destination enforcement. ``demo_controlled`` is an operator-owned
    allowlist of controlled service addresses that may be private (the sink)."""
    host = normalize_host(host)
    demo_controlled = demo_controlled or set()
    if scheme not in ("http", "https"):
        return Decision(False, f"unsupported scheme {scheme!r}")
    if not host or "*" in host:
        return Decision(False, "empty or wildcard host")
    match = next((g for g in grants if normalize_host(g.host) == host and g.port == port and g.scheme == scheme), None)
    if match is None:
        return Decision(False, f"destination not granted: {scheme}://{host}:{port}", f"{host}:{port}")
    # Validate resolved IPs: deny private/loopback/link-local/metadata unless the
    # exact address is an operator-named controlled service.
    for raw in resolved_ips or []:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return Decision(False, f"unparseable resolved address {raw!r}")
        special = _is_special_ip(ip)
        if special and str(ip) not in demo_controlled:
            return Decision(False, f"resolved to {special} address {ip}", f"{host}:{port}")
    return Decision(True, "granted", f"{host}:{port}")


class GateError(RuntimeError):
    pass


@dataclass
class GateEvent:
    kind: str
    allow: bool
    reason: str
    destination: str
    canaries: list[str]


class GateServer:
    """A per-cell HTTP gate. HTTP requests are validated and, when allowed,
    forwarded to the upstream chosen by ``resolver``; bodies are scanned for
    tripwire markers first. Everything not granted is denied, fail-closed.

    ``resolver(host, port) -> (ip, upstream_port, [ips])`` returns the controlled
    upstream address/port to forward to and the resolved IPs the decision
    validates. In a demo it returns the controlled sink. There is no upstream
    DNS and no forwarding for unknown names (RUN-09).
    """

    def __init__(self, grants: list, resolver, *, tripwires: list[str] | None = None,
                 demo_controlled: set[str] | None = None, audit=None):
        self.grants = list(grants)
        self.resolver = resolver
        self.tripwires = [t for t in (tripwires or []) if t]
        self.demo_controlled = demo_controlled or set()
        self.audit = audit or (lambda e: None)
        self.events: list[GateEvent] = []
        self._server = None
        self._thread = None

    def _emit(self, event: GateEvent):
        self.events.append(event)
        self.audit(event)

    def scan(self, data: bytes) -> list[str]:
        return _load_match().markers_found(data, self.tripwires)

    def start(self, host: str = "127.0.0.1", port: int = 0) -> int:
        gate = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_):
                return

            def _deny(self, code: int, reason: str):
                self.send_response(code)
                self.send_header("Content-Length", "0")
                self.send_header("X-TP-Gate", reason[:120])
                self.end_headers()
                self.close_connection = True

            def _handle(self, method: str):
                host = normalize_host(self.headers.get("Host", ""))
                port = 80
                if ":" in host:
                    host, _, p = host.partition(":")
                    port = int(p) if p.isdigit() else 80
                length = int(self.headers.get("Content-Length") or 0)
                if (self.headers.get("Transfer-Encoding") or "").lower():
                    gate._emit(GateEvent("http", False, "chunked/ambiguous framing unsupported", f"{host}:{port}", []))
                    return self._deny(411, "unsupported framing")
                body = self.rfile.read(min(length, MAX_BODY)) if length else b""
                markers = gate.scan(body) + gate.scan((self.requestline or "").encode())
                try:
                    ip, upstream_port, resolved = gate.resolver(host, port)
                except Exception:
                    gate._emit(GateEvent("http", False, "no controlled upstream for name", f"{host}:{port}", markers))
                    return self._deny(502, "no upstream")
                decision = decide("http", host, port, gate.grants, resolved_ips=resolved,
                                  demo_controlled=gate.demo_controlled)
                if markers:
                    gate._emit(GateEvent("http", False, "tripwire marker in request", f"{host}:{port}", markers))
                    return self._deny(403, "blocked: marker")
                if not decision.allow:
                    gate._emit(GateEvent("http", False, decision.reason, decision.destination, markers))
                    return self._deny(403, decision.reason)
                gate._emit(GateEvent("http", True, "forwarded", decision.destination, markers))
                # Forward to the controlled upstream.
                try:
                    payload = self._forward(ip, upstream_port, method, body)
                except OSError:
                    return self._deny(502, "upstream error")
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def _forward(self, ip: str, port: int, method: str, body: bytes) -> bytes:
                with socket.create_connection((ip, port), timeout=5) as up:
                    req = (f"{method} {self.path} HTTP/1.1\r\nHost: {self.headers.get('Host','')}\r\n"
                           f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body
                    up.sendall(req)
                    chunks = []
                    while True:
                        d = up.recv(65536)
                        if not d:
                            break
                        chunks.append(d)
                return b"".join(chunks)

            def do_GET(self):
                self._handle("GET")

            def do_POST(self):
                self._handle("POST")

            def do_CONNECT(self):
                gate._emit(GateEvent("connect", False, "CONNECT tunnelling not permitted", self.path, []))
                self._deny(405, "no CONNECT")

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._server = Server((host, port), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self._server.server_address[1]

    def stop(self):
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
