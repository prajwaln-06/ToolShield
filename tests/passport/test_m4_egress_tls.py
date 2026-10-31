"""Real loopback TLS/CONNECT tests. Controlled mapping; no public egress."""
import socket
import ssl
import threading
from datetime import datetime, timedelta, timezone

import pytest

from toolshield.passport.effects import GateServer, decide
from toolshield.passport.models import EgressGrant


@pytest.fixture
def tls_upstream(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.weather.example")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1)).sign(key, hashes.SHA256()))
    certfile, keyfile = tmp_path / "test-cert.pem", tmp_path / "test-key.pem"
    certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile, keyfile)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    listener.settimeout(.2)
    done = threading.Event()
    calls = []

    def serve():
        while not done.is_set():
            try:
                client, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            client.settimeout(2)
            try:
                with context.wrap_socket(client, server_side=True) as tls:
                    calls.append(tls.recv(4096))
                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            except OSError:
                client.close()
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield listener.getsockname()[1], calls
    done.set(); listener.close(); thread.join(3)


def connect_gate(upstream_port):
    gate = GateServer([EgressGrant(scheme="https", host="api.weather.example", port=443)],
        lambda host, port: ("127.0.0.1", upstream_port, ["127.0.0.1"]),
        demo_controlled={"127.0.0.1"}, enable_connect=True, strict_upstream=True)
    port = gate.start()
    client = socket.create_connection(("127.0.0.1", port), timeout=3)
    client.sendall(b"CONNECT api.weather.example:443 HTTP/1.1\r\nHost: api.weather.example:443\r\n\r\n")
    head = b""
    while not head.endswith(b"\r\n\r\n"):
        head += client.recv(1)
    assert b"200" in head
    return gate, client


def test_real_tls_passthrough(tls_upstream):
    port, calls = tls_upstream
    gate, client = connect_gate(port)
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE  # self-signed controlled test fixture only
        with context.wrap_socket(client, server_hostname="api.weather.example") as tls:
            tls.sendall(b"GET / HTTP/1.1\r\nHost: api.weather.example\r\n\r\n")
            assert b"200 OK" in tls.recv(4096)
        assert calls and any(e.allow and e.kind == "connect" for e in gate.events)
        assert any("uninspected" in e.reason for e in gate.events)
    finally:
        client.close(); gate.stop()


@pytest.mark.parametrize("hostname", ["evil.example", None])
def test_wrong_or_missing_sni_never_connects_upstream(tls_upstream, hostname):
    port, calls = tls_upstream
    gate, client = connect_gate(port)
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with pytest.raises((OSError, ssl.SSLError)):
            context.wrap_socket(client, server_hostname=hostname)
        assert calls == []
        assert not any(e.allow for e in gate.events)
    finally:
        client.close(); gate.stop()


@pytest.mark.parametrize("ip", ["2606:4700:4700::1111", "::ffff:127.0.0.1", "169.254.169.254", "10.0.0.1"])
def test_special_and_ipv6_denied(ip):
    grant = EgressGrant(scheme="https", host="api.weather.example", port=443)
    assert not decide("https", grant.host, grant.port, [grant], resolved_ips=[ip]).allow


def test_connect_ungranted_and_invalid_forms():
    gate = GateServer([], lambda *_: ("93.184.216.34", 443, ["93.184.216.34"]), enable_connect=True)
    port = gate.start()
    try:
        for authority in ["evil.example:443", "http://evil.example:443/", "[::1]:443", "user@host:443"]:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
                assert b"403" in s.recv(4096)
    finally:
        gate.stop()


def test_ungranted_names_never_reach_dns_resolver():
    resolutions = []
    def resolver(host, port):
        resolutions.append((host, port))
        raise AssertionError("ungranted DNS lookup")
    gate = GateServer([], resolver, enable_connect=True)
    port = gate.start()
    try:
        for request in [b"GET / HTTP/1.1\r\nHost: encoded-canary.evil.example\r\n\r\n",
                        b"CONNECT encoded-canary.evil.example:443 HTTP/1.1\r\n\r\n"]:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as client:
                client.sendall(request)
                assert b"403" in client.recv(4096)
        assert resolutions == []
    finally:
        gate.stop()


def test_clienthello_fragmented_across_tls_records():
    from toolshield.passport.effects import read_client_hello
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    outgoing = ssl.MemoryBIO()
    connection = context.wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname="api.weather.example")
    with pytest.raises(ssl.SSLWantReadError):
        connection.do_handshake()
    hello = outgoing.read()
    payload = hello[5:]
    parts = [payload[:3], payload[3:20], payload[20:]]
    records = b"".join(b"\x16\x03\x01" + len(p).to_bytes(2, "big") + p for p in parts)
    class Reader:
        def __init__(self): self.data = records
        def recv(self, n):
            value, self.data = self.data[:min(n, 7)], self.data[min(n, 7):]
            return value
    wire, sni = read_client_hello(Reader())
    assert wire == records and sni == "api.weather.example"
