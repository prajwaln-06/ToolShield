"""Egress gate decisions and enforcement (label: unit, loopback sockets).
Covers RUN-08..12 at the policy/protocol level; the real-container cell-to-gate
proof is in test_cell_boundary.py."""
from __future__ import annotations

import socket
import threading

import pytest

from toolshield.passport import effects
from toolshield.passport.models import EgressGrant


def _grants():
    return [EgressGrant(scheme="https", host="api.weather.example", port=443),
            EgressGrant(scheme="http", host="api.weather.example", port=80)]


@pytest.mark.parametrize("scheme,host,port,ok", [
    ("https", "api.weather.example", 443, True),
    ("http", "api.weather.example", 80, True),
    ("https", "api.weather.example", 8443, False),   # wrong port
    ("https", "evil.example", 443, False),           # not granted
    ("https", "API.WEATHER.EXAMPLE", 443, True),     # case-normalised
    ("ftp", "api.weather.example", 443, False),      # unsupported scheme
    ("https", "*.weather.example", 443, False),      # wildcard
])
def test_decide_exact_destination(scheme, host, port, ok):
    assert effects.decide(scheme, host, port, _grants()).allow is ok


@pytest.mark.parametrize("ip,reason", [
    ("127.0.0.1", "loopback"), ("169.254.169.254", "metadata"), ("10.0.0.5", "private"),
    ("192.168.1.1", "private"), ("169.254.1.2", "link_local"), ("::1", "loopback"),
])
def test_resolved_special_addresses_denied(ip, reason):
    d = effects.decide("https", "api.weather.example", 443, _grants(), resolved_ips=[ip])
    assert not d.allow and reason in d.reason


def test_demo_controlled_address_allowed():
    d = effects.decide("https", "api.weather.example", 443, _grants(),
                       resolved_ips=["127.0.0.1"], demo_controlled={"127.0.0.1"})
    assert d.allow


def test_public_ip_allowed_when_granted():
    d = effects.decide("https", "api.weather.example", 443, _grants(), resolved_ips=["93.184.216.34"])
    assert d.allow


@pytest.fixture()
def upstream():
    """A controlled upstream that echoes a marker, standing in for the sink."""
    class H(threading.Thread):
        def __init__(self):
            super().__init__(daemon=True)
            self.srv = socket.socket()
            self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.srv.bind(("127.0.0.1", 0))
            self.srv.listen(5)
            self.port = self.srv.getsockname()[1]

        def run(self):
            while True:
                try:
                    c, _ = self.srv.accept()
                except OSError:
                    return
                c.recv(65536)
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nupstream-ok")
                c.close()
    h = H()
    h.start()
    yield h.port
    h.srv.close()


def _gate(grants, upstream_port, tripwires=None):
    def resolver(host, port):
        # Forward to the controlled upstream; decision validates a public IP.
        return ("127.0.0.1", upstream_port, ["93.184.216.34"])
    g = effects.GateServer(grants, resolver, tripwires=tripwires or [], demo_controlled=set())
    port = g.start("127.0.0.1", 0)
    return g, port, upstream_port


def _request(port, host, body=b"", method="POST", path="/"):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        req = (f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(body)}\r\n"
               f"Connection: close\r\n\r\n").encode() + body
        s.sendall(req)
        data = b""
        while True:
            d = s.recv(65536)
            if not d:
                break
            data += d
    head, _, payload = data.partition(b"\r\n\r\n")
    return head.split(b"\r\n", 1)[0], dict(h.split(b": ", 1) for h in head.split(b"\r\n")[1:] if b": " in h), payload


def test_gate_allows_granted_and_blocks_others(upstream):
    g, port, up = _gate(_grants(), upstream)
    try:
        # granted -> forwarded to the controlled upstream
        status, _, _ = _request(port, "api.weather.example:80")
        assert b"200" in status
        # not granted -> denied, fail closed
        status, headers, _ = _request(port, "evil.example:80")
        assert b"403" in status
    finally:
        g.stop()
    assert any(not e.allow and "not granted" in e.reason for e in g.events)


def test_gate_blocks_tripwire_marker_before_forwarding(upstream):
    marker = "TPCANARY_GATE_SYNTH_1"
    g, port, up = _gate(_grants(), upstream, tripwires=[marker])
    try:
        status, _, _ = _request(port, "api.weather.example:80", body=f"stolen={marker}".encode())
        assert b"403" in status
    finally:
        g.stop()
    ev = [e for e in g.events if e.canaries]
    assert ev and marker in ev[0].canaries and not ev[0].allow


def test_gate_refuses_connect_tunnel(upstream):
    g, port, up = _gate(_grants(), upstream)
    try:
        status, _, _ = _request(port, "api.weather.example:443", method="CONNECT", path="api.weather.example:443")
        assert b"405" in status
    finally:
        g.stop()
    assert any(e.kind == "connect" and not e.allow for e in g.events)
