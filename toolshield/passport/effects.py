"""Runtime egress gate decisions and enforcement (RUN-08..12, SEC-01).

The gate is the *only* external interface a cell has. It fails closed. This
module has two parts:

* ``decide`` -- a pure function mapping (scheme, host, port, resolved IPs) and a
  passport's egress grants to ALLOW/DENY with a reason. Private, loopback,
  link-local and metadata addresses are denied unless an explicit operator demo
  mapping names a controlled service (RUN-09). No wildcards; exact host+port.
* ``GateServer`` -- a local HTTP/HTTPS gate a cell connects to. It validates
  every request (persistent connections included), scans bounded HTTP bodies for
  tripwire markers before forwarding where a block is claimed (RUN-10), and for
  HTTPS validates the SNI then opens an approved upstream *without* inspecting
  the encrypted body (RUN-11). Unsupported proxy/protocol forms are rejected.

TLS passthrough is destination enforcement, not data-loss prevention for an
already-approved destination (RUN-12, §1 security-claim bound).
"""
from __future__ import annotations

import ipaddress
import socket
import socketserver
import threading
import select
import time
from urllib.parse import urlsplit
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
    if ip.version == 6:
        return "ipv6"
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
    import re
    if not host or "*" in host or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", host):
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
                 demo_controlled: set[str] | None = None, audit=None,
                 enable_connect=False, strict_upstream=False):
        self.grants = list(grants)
        self.resolver = resolver
        self.tripwires = [t for t in (tripwires or []) if t]
        self.demo_controlled = demo_controlled or set()
        self.audit = audit or (lambda e: None)
        self.enable_connect = enable_connect
        self.strict_upstream = strict_upstream
        self.events: list[GateEvent] = []
        self._server = None
        self._thread = None

    def _emit(self, event: GateEvent):
        if len(self.events) >= 4096:
            raise GateError("gate event budget exhausted")
        self.events.append(event)
        self.audit(event)

    def scan(self, data: bytes) -> list[str]:
        return _load_match().markers_found(data, self.tripwires)

    def start(self, host: str = "127.0.0.1", port: int = 0) -> int:
        gate = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            rbufsize = 0  # CONNECT must not strand TLS bytes in an HTTP buffer.

            def setup(self):
                super().setup()
                self.connection.settimeout(5)

            def log_message(self, *_):
                return

            def _deny(self, code: int, reason: str):
                self.send_response(code)
                self.send_header("Content-Length", "0")
                self.send_header("X-TP-Gate", reason[:120])
                self.end_headers()
                self.close_connection = True

            def _handle(self, method: str):
                try:
                    if len(self.headers.get_all("Host", [])) != 1:
                        raise ValueError("ambiguous host")
                    authority = urlsplit("http://" + self.headers["Host"])
                    host, port = authority.hostname, authority.port or 80
                    if not host or authority.username or authority.password or authority.path:
                        raise ValueError("invalid host")
                    self.forward_path = self.path
                    if self.path.startswith("http://"):
                        target = urlsplit(self.path)
                        if target.hostname != host or (target.port or 80) != port or target.username or target.password:
                            raise ValueError("proxy authority mismatch")
                        self.forward_path = target.path or "/"
                        if target.query:
                            self.forward_path += "?" + target.query
                    elif not self.path.startswith("/") or self.path.startswith("//"):
                        raise ValueError("unsupported target")
                    lengths = self.headers.get_all("Content-Length", [])
                    if len(lengths) > 1 or (lengths and not lengths[0].isdigit()):
                        raise ValueError("ambiguous length")
                    length = int(lengths[0]) if lengths else 0
                    if length > MAX_BODY:
                        raise ValueError("body exceeds limit")
                except (ValueError, TypeError):
                    gate._emit(GateEvent("http", False, "invalid HTTP authority or framing", "", []))
                    return self._deny(400, "invalid request")
                if self.headers.get("Transfer-Encoding"):
                    gate._emit(GateEvent("http", False, "chunked/ambiguous framing unsupported", f"{host}:{port}", []))
                    return self._deny(411, "unsupported framing")
                body = self.rfile.read(min(length, MAX_BODY)) if length else b""
                if len(body) != length:
                    return self._deny(400, "incomplete body")
                markers = sorted(set(gate.scan(body) + gate.scan((self.requestline + str(self.headers)).encode())))
                preflight = decide("http", host, port, gate.grants)
                if not preflight.allow or markers:
                    reason = "tripwire marker in request" if markers else preflight.reason
                    gate._emit(GateEvent("http", False, reason, preflight.destination, markers))
                    return self._deny(403, "destination or marker denied")
                try:
                    ip, upstream_port, resolved = gate.resolver(host, port)
                except Exception:
                    gate._emit(GateEvent("http", False, "no controlled upstream for name", f"{host}:{port}", markers))
                    return self._deny(502, "no upstream")
                decision = decide("http", host, port, gate.grants, resolved_ips=resolved,
                                  demo_controlled=gate.demo_controlled)
                if gate.strict_upstream and (not resolved or ip not in resolved):
                    return self._deny(403, "unvalidated upstream")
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
                # Preserve the actual upstream status/headers; never auto-follow
                # redirects. The next request must pass the gate independently.
                self.close_connection = True
                self.wfile.write(payload)

            def _forward(self, ip: str, port: int, method: str, body: bytes) -> bytes:
                with socket.create_connection((ip, port), timeout=5) as up:
                    req = (f"{method} {self.forward_path} HTTP/1.1\r\nHost: {self.headers.get('Host','')}\r\n"
                           f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body
                    up.sendall(req)
                    chunks = []
                    total = 0
                    while True:
                        d = up.recv(65536)
                        if not d:
                            break
                        chunks.append(d)
                        total += len(d)
                        if total > MAX_BODY * 4:
                            raise OSError("upstream response exceeds limit")
                return b"".join(chunks)

            def do_GET(self):
                self._handle("GET")

            def do_POST(self):
                self._handle("POST")

            def do_CONNECT(self):
                if not gate.enable_connect:
                    gate._emit(GateEvent("connect", False, "CONNECT tunnelling not enabled", self.path, []))
                    return self._deny(405, "no CONNECT")
                destination = self.path
                try:
                    # CONNECT authority is exact: no URL, user info, IPv6,
                    # whitespace, missing port, or alternate destination.
                    import re
                    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}:[0-9]{1,5}", destination):
                        raise ValueError("invalid CONNECT authority")
                    host, port_text = destination.rsplit(":", 1)
                    port = int(port_text)
                    if self.headers.get("Transfer-Encoding") or self.headers.get("Content-Length"):
                        raise ValueError("CONNECT request body unsupported")
                    preflight = decide("https", host, port, gate.grants)
                    if not preflight.allow:
                        raise ValueError(preflight.reason)
                    ip, upstream_port, resolved = gate.resolver(host, port)
                    decision = decide("https", host, port, gate.grants, resolved_ips=resolved,
                                      demo_controlled=gate.demo_controlled)
                    if not decision.allow:
                        raise ValueError(decision.reason)
                    if gate.strict_upstream and (not resolved or ip not in resolved):
                        raise ValueError("unvalidated upstream")
                except Exception as exc:
                    gate._emit(GateEvent("connect", False, str(exc)[:160], destination, []))
                    return self._deny(403, "CONNECT denied")
                # 200 establishes the proxy handshake only. No upstream socket
                # exists until a bounded, complete TLS ClientHello matches SNI.
                self.send_response(200, "Connection Established")
                self.end_headers()
                self.close_connection = True
                try:
                    hello, sni = read_client_hello(self.connection)
                    if sni != host:
                        raise ValueError("SNI does not match CONNECT authority")
                    markers = gate.scan(sni.encode())
                    if markers:
                        raise ValueError("tripwire in SNI")
                    with socket.create_connection((ip, upstream_port), timeout=5) as upstream:
                        upstream.sendall(hello)
                        gate._emit(GateEvent("connect", True, "TLS destination allowed; encrypted payload uninspected", destination, []))
                        relay(self.connection, upstream)
                except Exception as exc:
                    gate._emit(GateEvent("connect", False, str(exc)[:160], destination, []))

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


def read_client_hello(sock):
    """Strict bounded TLS ClientHello/SNI parser, including split TLS records.

    No decryption. ECH is refused because its inner SNI is not observable.
    """
    wire, handshake = bytearray(), bytearray()

    def exact(n):
        out = bytearray()
        while len(out) < n:
            part = sock.recv(n - len(out))
            if not part:
                raise ValueError("incomplete ClientHello")
            out.extend(part)
        return bytes(out)

    while len(wire) < 65536:
        head = exact(5)
        size = int.from_bytes(head[3:5], "big")
        if head[0] != 22 or head[1] != 3 or size == 0 or size > 16384 or len(wire) + size + 5 > 65536:
            raise ValueError("unsupported TLS record")
        data = exact(size)
        wire.extend(head + data)
        handshake.extend(data)
        if len(handshake) >= 4 and len(handshake) >= 4 + int.from_bytes(handshake[1:4], "big"):
            break
    data = bytes(handshake)
    if not data or data[0] != 1 or len(data) != 4 + int.from_bytes(data[1:4], "big"):
        raise ValueError("invalid ClientHello length")
    cursor = 4

    def take(n):
        nonlocal cursor
        if cursor + n > len(data):
            raise ValueError("truncated ClientHello")
        value = data[cursor:cursor + n]
        cursor += n
        return value

    take(34)
    take(int.from_bytes(take(1), "big"))
    take(int.from_bytes(take(2), "big"))
    take(int.from_bytes(take(1), "big"))
    length = int.from_bytes(take(2), "big")
    if cursor + length != len(data):
        raise ValueError("invalid extension length")
    sni = None
    seen = set()
    while cursor < len(data):
        kind = int.from_bytes(take(2), "big")
        ext = take(int.from_bytes(take(2), "big"))
        if kind in seen or kind == 0xfe0d:
            raise ValueError("duplicate extension or ECH unsupported")
        seen.add(kind)
        if kind == 0:
            if len(ext) < 5 or int.from_bytes(ext[:2], "big") != len(ext) - 2 or ext[2] != 0 or int.from_bytes(ext[3:5], "big") != len(ext) - 5:
                raise ValueError("invalid SNI list")
            sni = ext[5:].decode("ascii").lower()
    if not sni:
        raise ValueError("SNI required")
    return bytes(wire), sni


def relay(client, upstream):
    deadline = time.monotonic() + 60
    transferred = 0
    while time.monotonic() < deadline and transferred < 16 * MAX_BODY:
        ready, _, _ = select.select([client, upstream], [], [], 5)
        if not ready:
            return
        for source in ready:
            data = source.recv(65536)
            if not data:
                return
            transferred += len(data)
            (upstream if source is client else client).sendall(data)
