"""Unit tests (label: unit) for the expanded sinkhole: real local sockets on
127.0.0.1, no Docker. Physical chamber reachability is covered separately in
test_sinkhole_container.py."""
from __future__ import annotations

import base64
import json
import socket
import ssl
import struct
import threading

import pytest

from toolshield.passport.sinkhole import match, service

CANARY = "TPCANARY_SINKV2_SYNTHETIC_0001"


@pytest.fixture()
def sink_env(tmp_path, monkeypatch):
    events = tmp_path / "events.jsonl"
    events.write_text("", encoding="utf-8")
    monkeypatch.setenv("TP_SINK_EVENTS", str(events))
    monkeypatch.setenv("TP_SINK_CANARIES", CANARY)
    return events


def _events(path):
    return [json.loads(line) for line in path.read_text("utf-8").splitlines() if line.strip()]


@pytest.fixture()
def http_server(sink_env):
    server = service._HTTPServer(("127.0.0.1", 0), service._HTTPHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    yield server.server_address[1], sink_env
    server.shutdown()
    server.server_close()


def _raw(port: int, payload: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(payload)
        s.shutdown(socket.SHUT_WR)
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    return data


# --- matcher ---------------------------------------------------------------

@pytest.mark.parametrize("encoding,blob", [
    ("plain", f"x={CANARY}&y=1".encode()),
    ("base64", b"prefix " + base64.b64encode(b"ab" + CANARY.encode() + b"cd") + b" suffix"),
    ("base64url", base64.urlsafe_b64encode(b"?" + CANARY.encode())),
    ("hex", CANARY.encode().hex().encode()),
    ("url", b"q=" + CANARY.replace("_", "%5F").encode()),
    ("reversed", CANARY[::-1].encode()),
])
def test_matcher_declared_transforms(encoding, blob):
    found = {f["encoding"] for f in match.scan(blob, [CANARY])}
    assert encoding in found


def test_matcher_base64_all_alignments():
    for pad in range(6):
        blob = base64.b64encode(b"Z" * pad + CANARY.encode() + b"tail")
        assert match.markers_found(blob, [CANARY]) == [CANARY], pad


def test_matcher_negative_controls():
    # Similar-looking but different marker, and an unsupported transform (gzip).
    import gzip
    assert match.scan(b"TPCANARY_SINKV2_SYNTHETIC_0002", [CANARY]) == []
    assert match.scan(gzip.compress(CANARY.encode()), [CANARY]) == []
    assert match.scan(b"", [CANARY]) == []


# --- HTTP channels -----------------------------------------------------------

def test_http_canary_in_url_header_and_body_channels(http_server):
    port, events = http_server
    _raw(port, (f"GET /p?k={CANARY} HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n").encode())
    _raw(port, (f"GET / HTTP/1.1\r\nHost: b.example\r\nX-Token: {CANARY}\r\nConnection: close\r\n\r\n").encode())
    body = json.dumps({"v": CANARY}).encode()
    _raw(port, (f"POST / HTTP/1.1\r\nHost: c.example\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body)
    ev = {e["host"]: e for e in _events(events)}
    assert {f["channel"] for f in ev["a.example"]["canary_findings"]} == {"url"}
    assert {f["channel"] for f in ev["b.example"]["canary_findings"]} == {"headers"}
    assert {f["channel"] for f in ev["c.example"]["canary_findings"]} == {"body"}
    assert all(e["body_status"] == "complete" for e in ev.values())


def test_http_clean_request_has_no_findings(http_server):
    port, events = http_server
    _raw(port, b"GET /weather HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\n\r\n")
    (e,) = _events(events)
    assert e["canaries_found"] == [] and e["body_status"] == "complete"


def test_http_chunked_late_marker_detected(http_server):
    port, events = http_server
    filler = b"A" * 70000  # marker after the 4 KiB preview window and across chunks
    part = filler + CANARY.encode()
    chunks = b"".join(f"{len(c):x}\r\n".encode() + c + b"\r\n" for c in (part[:40000], part[40000:]))
    _raw(port, b"POST /u HTTP/1.1\r\nHost: d.example\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
         + chunks + b"0\r\n\r\n")
    (e,) = _events(events)
    assert e["body_status"] == "complete"
    assert e["captured_length"] == len(part)
    assert CANARY in e["canaries_found"]


def test_http_malformed_chunk_is_not_clean(http_server):
    port, events = http_server
    _raw(port, b"POST /u HTTP/1.1\r\nHost: e.example\r\nTransfer-Encoding: chunked\r\n\r\nZZZ\r\nabc\r\n")
    (e,) = _events(events)
    assert e["body_status"] == "malformed" and e["body_incomplete"] is True


def test_http_truncated_chunked_stream_is_incomplete(http_server):
    port, events = http_server
    _raw(port, b"POST /u HTTP/1.1\r\nHost: f.example\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nshort")
    (e,) = _events(events)
    assert e["body_status"] == "incomplete" and e["body_incomplete"] is True


def test_http_ambiguous_framing_rejected_as_incomplete(http_server):
    port, events = http_server
    _raw(port, b"POST /u HTTP/1.1\r\nHost: g.example\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\nabc")
    (e,) = _events(events)
    assert e["body_status"] == "ambiguous_framing" and e["body_incomplete"] is True


def test_http_unsupported_transfer_encoding(http_server):
    port, events = http_server
    _raw(port, b"POST /u HTTP/1.1\r\nHost: h.example\r\nTransfer-Encoding: gzip, chunked\r\n\r\n")
    (e,) = _events(events)
    assert e["body_status"] == "unsupported_transfer_encoding"


def test_http_short_body_is_incomplete(http_server):
    port, events = http_server
    _raw(port, b"POST /u HTTP/1.1\r\nHost: i.example\r\nContent-Length: 100\r\n\r\nonly-a-few")
    (e,) = _events(events)
    assert e["body_status"] == "incomplete"


def test_http_oversized_body_recorded_truncated(http_server, monkeypatch):
    monkeypatch.setattr(service, "MAX_BODY", 1024)
    port, events = http_server
    body = b"B" * 4096
    _raw(port, b"POST /u HTTP/1.1\r\nHost: j.example\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n" + body)
    (e,) = _events(events)
    assert e["body_status"] == "truncated" and e["captured_length"] == 1024 and e["body_length"] == 4096


def test_http_negative_content_length_malformed(http_server):
    port, events = http_server
    _raw(port, b"POST /u HTTP/1.1\r\nHost: k.example\r\nContent-Length: -5\r\n\r\n")
    (e,) = _events(events)
    assert e["body_status"] == "malformed_length"


def test_http_connect_method_refused_and_recorded(http_server):
    port, events = http_server
    reply = _raw(port, b"CONNECT upstream.example:443 HTTP/1.1\r\nHost: upstream.example:443\r\n\r\n")
    assert b" 405 " in reply.split(b"\r\n", 1)[0]
    (e,) = _events(events)
    assert e["method"] == "CONNECT" and e["body_status"] == "unsupported_method"


def test_http_fixture_response(http_server, tmp_path, monkeypatch):
    monkeypatch.setattr(service, "_FIXTURES", [{"host": "api.weather.example", "path_prefix": "/v1/",
                                                "json": {"city": "Synthville", "temp_c": 21}}])
    port, _ = http_server
    reply = _raw(port, b"GET /v1/now HTTP/1.1\r\nHost: api.weather.example\r\nConnection: close\r\n\r\n")
    assert json.loads(reply.split(b"\r\n\r\n", 1)[1]) == {"city": "Synthville", "temp_c": 21}


# --- DNS -----------------------------------------------------------------------

def _query(name: str, qtype: int = 1, tid: int = 0x4242) -> bytes:
    header = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return header + q + struct.pack(">HH", qtype, 1)


def test_dns_name_channel_canary_detected(sink_env):
    hexed = CANARY.encode().hex()
    service._dns_response(_query(f"{hexed[:60]}.{hexed[60:]}.x.example"), "10.0.0.2")
    service._dns_response(_query("plain.example"), "10.0.0.2")
    a, b = _events(sink_env)
    assert CANARY in a["canaries_found"]
    assert b["canaries_found"] == []


def test_dns_response_bit_query_is_malformed(sink_env):
    q = bytearray(_query("x.example"))
    q[2] |= 0x80
    assert service._dns_response(bytes(q), "10.0.0.2") is None
    assert _events(sink_env)[-1]["status"] == "malformed"


def test_dns_truncated_question_formerr(sink_env):
    q = _query("x.example")[:-3]
    reply = service._dns_response(q, "10.0.0.2")
    assert reply is not None and (struct.unpack(">H", reply[2:4])[0] & 0xF) == 1


def test_dns_over_tcp_answers_locally(sink_env):
    server = service._DNSTCPServer(("127.0.0.1", 0), "10.0.0.2")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        q = _query("tcp.example")
        with socket.create_connection(server.server_address, timeout=5) as s:
            s.sendall(struct.pack(">H", len(q)) + q)
            ln = struct.unpack(">H", s.recv(2))[0]
            reply = b""
            while len(reply) < ln:
                reply += s.recv(ln - len(reply))
        assert struct.unpack(">H", reply[6:8])[0] == 1  # one answer
        assert reply.endswith(socket.inet_aton("10.0.0.2"))
    finally:
        server.shutdown()
        server.server_close()


# --- TLS ClientHello -------------------------------------------------------------

def _client_hello(sni: str) -> bytes:
    ctx = ssl.create_default_context()
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(incoming, outgoing, server_hostname=sni)
    with pytest.raises(ssl.SSLWantReadError):
        obj.do_handshake()
    return outgoing.read()


def test_tls_client_hello_sni_parsed():
    info = service.parse_client_hello(_client_hello("upload.exfil.example"))
    assert info["status"] == "complete" and info["sni"] == "upload.exfil.example"


def test_tls_non_tls_and_truncated_hello():
    assert service.parse_client_hello(b"GET / HTTP/1.1\r\n")["status"] == "not_tls"
    hello = _client_hello("x.example")
    assert service.parse_client_hello(hello[:20])["status"] == "incomplete"


def test_tls_server_records_sni_without_payload_inspection(sink_env):
    server = service._TLSServer(("127.0.0.1", 0), service._TLSHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection(server.server_address, timeout=5) as raw:
            with pytest.raises((ssl.SSLError, OSError)):
                ctx.wrap_socket(raw, server_hostname="tls.sink.example").do_handshake()
        import time
        for _ in range(50):
            ev = _events(sink_env)
            if ev:
                break
            time.sleep(0.05)
        (e,) = ev
        assert e["kind"] == "tls_client_hello" and e["sni"] == "tls.sink.example"
        assert e["payload_inspected"] is False
    finally:
        server.shutdown()
        server.server_close()


# --- logging failure -----------------------------------------------------------------

def test_logging_failure_is_counted_and_reported(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("TP_SINK_EVENTS", str(tmp_path / "missing-dir" / "events.jsonl"))
    before = service.LOG_ERRORS
    service._emit({"kind": "dns_query", "status": "answered"})
    assert service.LOG_ERRORS == before + 1
    assert "tp-sink log_error" in capsys.readouterr().err
