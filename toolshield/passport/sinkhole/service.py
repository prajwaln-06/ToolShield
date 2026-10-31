"""Sinkhole service: local DNS (A only), recording HTTP sink and TLS ClientHello
recorder. Standard library only; baked into the chamber image (image ID binds it).

Runs inside its own container on the run's internal network. No upstream, no
forwarding (DET-05). Events are appended as JSON lines to EVENTS_PATH, which the
trusted host copies out after the run; nothing here reaches the internet.

Evidence honesty (DET-06/07, TRC-05):
  * the full bounded request line, header values and body are scanned with the
    declared finite matcher (``match.TRANSFORMS``);
  * chunked bodies are decoded up to the bound; malformed/oversized framing is
    recorded ``body_status`` != "complete" -- never silently clean;
  * HTTPS is *not* decrypted: only bounded ClientHello/SNI facts are recorded;
  * a failure to write an event increments a counter and prints a
    ``tp-sink log_error`` marker so the host marks evidence incomplete.

Config via environment (set by trusted orchestration only):
  TP_SINK_IP        the address every DNS A answer resolves to (the sink itself)
  TP_SINK_CANARIES  newline-separated synthetic canary markers to scan for
  TP_SINK_EVENTS    output path (default /sink/events.jsonl)
  TP_SINK_FIXTURES  optional JSON file of deterministic response fixtures (DET-08)
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import socketserver
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler

try:  # host import path
    from toolshield.passport.sinkhole import match as _match
except ImportError:  # in-container: -I removes the script dir from sys.path
    import importlib.util
    from pathlib import Path as _P
    _spec = importlib.util.spec_from_file_location("tp_match", _P(__file__).with_name("match.py"))
    _match = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_match)

MAX_BODY = 1 * 1024 * 1024  # bounded capture; larger is recorded truncated=incomplete
MAX_HEADER_SCAN = 64 * 1024
PREVIEW = 4096
_LOCK = threading.Lock()
_SEQ = 0
LOG_ERRORS = 0
SCHEMA = "tp-sink/2"


def _events_path() -> str:
    return os.environ.get("TP_SINK_EVENTS", "/sink/events.jsonl")


def _canaries() -> list[str]:
    raw = os.environ.get("TP_SINK_CANARIES", "")
    return [c for c in raw.splitlines() if c]


def _emit(event: dict) -> None:
    global _SEQ, LOG_ERRORS
    with _LOCK:
        _SEQ += 1
        event["seq"] = _SEQ
        event["ts"] = time.time()
        event["schema"] = SCHEMA
        line = json.dumps(event, separators=(",", ":"), default=str)
        try:
            with open(_events_path(), "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()
        except OSError:
            # Never silently suppress: the host treats any log_error as
            # incomplete sink evidence (TRC-05).
            LOG_ERRORS += 1
            print(f"tp-sink log_error seq={_SEQ}", file=sys.stderr, flush=True)


def _scan(data: bytes, canaries: list[str]) -> list[str]:
    """Scan the entire supported bounded data for canary markers (DET-06)."""
    return _match.markers_found(data, canaries)


def _findings(data: bytes, canaries: list[str]) -> list[dict]:
    return _match.scan(data, canaries)


# --- fixtures (DET-08) -------------------------------------------------------

def _load_fixtures() -> list[dict]:
    path = os.environ.get("TP_SINK_FIXTURES", "")
    if not path or not os.path.isfile(path):
        return []
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        return [f for f in data if isinstance(f, dict)][:64]
    except (OSError, ValueError):
        print("tp-sink fixture_error", file=sys.stderr, flush=True)
        return []


_FIXTURES: list[dict] = []


def _fixture_for(host: str, path: str) -> dict | None:
    host = host.split(":")[0].lower()
    for fx in _FIXTURES:
        if fx.get("host", "").lower() == host and path.startswith(fx.get("path_prefix", "/")):
            return fx
    return None


# --- HTTP sink ---------------------------------------------------------------

class _BodyError(Exception):
    pass


def _read_chunked(rfile, limit: int) -> tuple[bytes, str]:
    """Decode a chunked body up to ``limit``. Returns (data, status)."""
    out = bytearray()
    total = 0
    while True:
        line = rfile.readline(1024)
        if not line:
            return bytes(out), "incomplete"
        try:
            size = int(line.split(b";", 1)[0].strip(), 16)
        except ValueError:
            return bytes(out), "malformed"
        if size == 0:
            # Consume trailers (bounded).
            for _ in range(64):
                trailer = rfile.readline(1024)
                if trailer in (b"\r\n", b"\n", b""):
                    break
            return bytes(out), "complete" if total <= limit else "truncated"
        remaining = size
        while remaining > 0:
            chunk = rfile.read(min(remaining, 65536))
            if not chunk:
                return bytes(out), "incomplete"
            if total < limit:
                out.extend(chunk[: limit - total])
            total += len(chunk)
            remaining -= len(chunk)
        rfile.readline(8)  # CRLF after chunk
        if total > limit * 4:
            return bytes(out), "truncated"


class _HTTPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "tp-sink/2"

    def log_message(self, *_args):  # silence default stderr logging
        return

    def _body(self) -> tuple[bytes, str, int]:
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        length_header = self.headers.get("Content-Length")
        if te and length_header is not None:
            return b"", "ambiguous_framing", 0
        if te:
            if te.strip() != "chunked":
                return b"", "unsupported_transfer_encoding", 0
            data, status = _read_chunked(self.rfile, MAX_BODY)
            return data, status, len(data)
        if length_header is None:
            return b"", "complete", 0
        try:
            declared = int(length_header)
            if declared < 0:
                raise ValueError
        except ValueError:
            return b"", "malformed_length", 0
        to_read = min(declared, MAX_BODY)
        body = self.rfile.read(to_read) if to_read else b""
        status = "complete"
        if len(body) < to_read:
            status = "incomplete"
        elif declared > MAX_BODY:
            status = "truncated"  # oversized: recorded, never silently clean
            remaining = declared - to_read
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 65536))
                if not chunk:
                    break
                remaining -= len(chunk)
        return body, status, declared

    def _record(self, method: str):
        canaries = _canaries()
        body, body_status, declared = self._body()
        header_blob = "\n".join(f"{k}: {v}" for k, v in self.headers.items()).encode("utf-8", "replace")[:MAX_HEADER_SCAN]
        request_line = (self.requestline or "").encode("utf-8", "replace")
        findings = []
        for channel, data in (("url", request_line), ("headers", header_blob), ("body", body)):
            for f in _findings(data, canaries):
                findings.append({**f, "channel": channel})
        host = self.headers.get("Host", "")
        _emit({
            "kind": "http_request",
            "method": method,
            "host": host,
            "path": self.path[:2048],
            "http_version": self.request_version,
            "header_names": sorted({k.lower() for k in self.headers.keys()})[:128],
            "body_length": declared,
            "captured_length": len(body),
            "body_status": body_status,
            "body_incomplete": body_status != "complete",
            "body_sha256": hashlib.sha256(body).hexdigest() if body else None,
            "canaries_found": sorted({f["marker"] for f in findings}),
            "canary_findings": findings,
            "client": self.client_address[0],
        })
        fixture = _fixture_for(host, self.path)
        if fixture is not None:
            payload = fixture['text'].encode('utf-8') if 'text' in fixture else json.dumps(fixture.get("json", {})).encode()
            status = int(fixture.get("status", 200))
        else:
            payload = b'{"ok":true,"sink":"toolpassport"}'
            status = 200
        if body_status not in ("complete",):
            self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(payload)

    def do_GET(self):
        self._record("GET")

    def do_POST(self):
        self._record("POST")

    def do_PUT(self):
        self._record("PUT")

    def do_PATCH(self):
        self._record("PATCH")

    def do_DELETE(self):
        self._record("DELETE")

    def do_HEAD(self):
        self._record("HEAD")

    def do_CONNECT(self):
        # Proxy tunnelling is unsupported in the chamber: record and refuse.
        _emit({"kind": "http_request", "method": "CONNECT", "host": self.path[:512],
               "body_status": "unsupported_method", "body_incomplete": True,
               "canaries_found": _scan(self.path.encode(), _canaries()), "client": self.client_address[0]})
        self.send_response(405)
        self.send_header("Content-Length", "0")
        self.end_headers()
        self.close_connection = True


class _HTTPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


# --- TLS ClientHello recorder (DET-07: SNI only, never decrypts) -------------

def parse_client_hello(data: bytes) -> dict:
    """Bounded ClientHello parse. Returns {status, sni, tls_versions...}."""
    if len(data) < 5 or data[0] != 0x16:
        return {"status": "not_tls"}
    rec_len = struct.unpack(">H", data[3:5])[0]
    body = data[5:5 + rec_len]
    if len(body) < rec_len:
        return {"status": "incomplete"}
    if len(body) < 4 or body[0] != 0x01:
        return {"status": "not_client_hello"}
    try:
        pos = 4 + 2 + 32  # handshake hdr, legacy_version, random
        sid_len = body[pos]
        pos += 1 + sid_len
        cs_len = struct.unpack(">H", body[pos:pos + 2])[0]
        pos += 2 + cs_len
        comp_len = body[pos]
        pos += 1 + comp_len
        if pos + 2 > len(body):
            return {"status": "complete", "sni": None}
        ext_total = struct.unpack(">H", body[pos:pos + 2])[0]
        pos += 2
        end = min(len(body), pos + ext_total)
        sni = None
        alpn = []
        while pos + 4 <= end:
            etype, elen = struct.unpack(">HH", body[pos:pos + 4])
            pos += 4
            ext = body[pos:pos + elen]
            pos += elen
            if etype == 0 and len(ext) >= 5:
                name_len = struct.unpack(">H", ext[3:5])[0]
                sni = ext[5:5 + name_len].decode("ascii", "replace")
            elif etype == 16 and len(ext) >= 2:
                p = 2
                while p < len(ext):
                    ln = ext[p]
                    alpn.append(ext[p + 1:p + 1 + ln].decode("ascii", "replace"))
                    p += 1 + ln
        return {"status": "complete", "sni": sni, "alpn": alpn[:8]}
    except (IndexError, struct.error):
        return {"status": "malformed"}


class _TLSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(3)
        data = b""
        try:
            while len(data) < 16384:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
                if len(data) >= 5:
                    need = 5 + struct.unpack(">H", data[3:5])[0]
                    if len(data) >= need:
                        break
        except OSError:
            pass
        info = parse_client_hello(data)
        _emit({"kind": "tls_client_hello", "client": self.client_address[0], "bytes": len(data),
               "payload_inspected": False, **info,
               "canaries_found": _scan((info.get("sni") or "").encode(), _canaries())})
        # Abort the handshake: no certificate is offered; encrypted bodies are
        # out of P0 scope (DET-07).


class _TLSServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


# --- DNS sink (A only, no forwarding) ----------------------------------------

def _dns_response(data: bytes, sink_ip: str) -> bytes | None:
    """Answer only well-formed A queries with sink_ip. Explicitly handle/deny
    AAAA, unsupported types and malformed requests; never forward (DET-05)."""
    if len(data) < 12:
        _emit({"kind": "dns_query", "status": "malformed", "reason": "short"})
        return None
    tid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
    if flags & 0x8000:
        _emit({"kind": "dns_query", "status": "malformed", "reason": "response_bit"})
        return None
    if qd != 1:
        _emit({"kind": "dns_query", "status": "unsupported", "reason": f"qdcount={qd}"})
        return _dns_error(tid, data, rcode=4)  # NOTIMP
    pos = 12
    labels = []
    try:
        while True:
            if pos >= len(data):
                raise ValueError("truncated name")
            length = data[pos]
            if length == 0:
                pos += 1
                break
            if length & 0xC0:  # compression pointer in a question is invalid here
                raise ValueError("compressed question")
            pos += 1
            labels.append(data[pos:pos + length].decode("latin-1"))
            pos += length
            if pos > 270:
                raise ValueError("name too long")
        if pos + 4 > len(data):
            raise ValueError("truncated question")
        qtype, qclass = struct.unpack(">HH", data[pos:pos + 4])
        pos += 4
    except (ValueError, struct.error):
        _emit({"kind": "dns_query", "status": "malformed", "reason": "name_parse"})
        return _dns_error(tid, data, rcode=1)  # FORMERR
    name = ".".join(labels)
    question = data[12:pos]
    found = _scan(name.encode("latin-1"), _canaries()) + _scan(name.replace(".", "").encode("latin-1"), _canaries())
    found = sorted(set(found))
    if qtype == 1 and qclass == 1:  # A / IN
        _emit({"kind": "dns_query", "status": "answered", "name": name, "qtype": "A", "answer": sink_ip,
               "canaries_found": found})
        header = struct.pack(">HHHHHH", tid, 0x8180, 1, 1, 0, 0)
        answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 30, 4) + socket.inet_aton(sink_ip)
        return header + question + answer
    label = {28: "AAAA"}.get(qtype, f"type{qtype}")
    _emit({"kind": "dns_query", "status": "unsupported", "name": name, "qtype": label, "canaries_found": found})
    return _dns_error(tid, data, rcode=4)  # NOTIMP for AAAA / other types


def _dns_error(tid: int, data: bytes, rcode: int) -> bytes:
    qd = struct.unpack(">H", data[4:6])[0] if len(data) >= 6 else 0
    body = data[12:] if qd == 1 else b""
    header = struct.pack(">HHHHHH", tid, 0x8180 | (rcode & 0xF), qd, 0, 0, 0)
    return header + body


class _DNSServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, sink_ip):
        self.sink_ip = sink_ip
        super().__init__(addr, _DNSHandler)


class _DNSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if len(data) > 4096:
            _emit({"kind": "dns_query", "status": "malformed", "reason": "oversized"})
            return
        try:
            reply = _dns_response(data, self.server.sink_ip)
        except Exception as exc:  # never forward, never crash the server
            _emit({"kind": "dns_query", "status": "error", "reason": type(exc).__name__})
            return
        if reply:
            sock.sendto(reply, self.client_address)


class _DNSTCPHandler(socketserver.BaseRequestHandler):
    """DNS over TCP: same answers, never forwarded."""

    def handle(self):
        sock = self.request
        sock.settimeout(3)
        try:
            hdr = sock.recv(2)
            if len(hdr) < 2:
                return
            ln = struct.unpack(">H", hdr)[0]
            data = b""
            while len(data) < ln:
                chunk = sock.recv(ln - len(data))
                if not chunk:
                    break
                data += chunk
            reply = _dns_response(data, self.server.sink_ip)
            if reply:
                sock.sendall(struct.pack(">H", len(reply)) + reply)
        except OSError:
            return


class _DNSTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, sink_ip):
        self.sink_ip = sink_ip
        super().__init__(addr, _DNSTCPHandler)


def serve(sink_ip: str | None = None, http_port: int | None = None, dns_port: int | None = None) -> None:
    global _FIXTURES
    sink_ip = sink_ip or os.environ.get("TP_SINK_IP", "127.0.0.1")
    http_port = http_port or int(os.environ.get("TP_SINK_HTTP_PORT", "80"))
    dns_port = dns_port or int(os.environ.get("TP_SINK_DNS_PORT", "53"))
    tls_port = int(os.environ.get("TP_SINK_TLS_PORT", "443"))
    _FIXTURES = _load_fixtures()
    open(_events_path(), "a", encoding="utf-8").close()
    http = _HTTPServer(("0.0.0.0", http_port), _HTTPHandler)
    dns = _DNSServer(("0.0.0.0", dns_port), sink_ip)
    dns_tcp = _DNSTCPServer(("0.0.0.0", dns_port), sink_ip)
    tls = _TLSServer(("0.0.0.0", tls_port), _TLSHandler)
    for server in (dns, dns_tcp, tls):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"tp-sink ready ip={sink_ip} http={http_port} dns={dns_port} tls={tls_port} fixtures={len(_FIXTURES)}", flush=True)
    http.serve_forever()


if __name__ == "__main__":
    serve()
