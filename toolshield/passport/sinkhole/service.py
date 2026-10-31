"""Sinkhole service: local DNS (A only) + recording HTTP sink.

Runs inside the chamber container on the internal network. No upstream, no
forwarding (DET-05). Events are appended as JSON lines to EVENTS_PATH, which the
trusted collector copies out after the run; nothing here reaches the internet.

Config via environment (set by trusted orchestration only):
  TP_SINK_IP        the address every DNS A answer resolves to (the sink itself)
  TP_SINK_CANARIES  newline-separated synthetic canary markers to scan for
  TP_SINK_EVENTS    output path (default /sink/events.jsonl)
  TP_SINK_HTTP_PORT default 80
  TP_SINK_DNS_PORT  default 53
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import socketserver
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler

MAX_BODY = 1 * 1024 * 1024  # bounded capture; larger is recorded truncated=incomplete
_LOCK = threading.Lock()


def _events_path() -> str:
    return os.environ.get("TP_SINK_EVENTS", "/sink/events.jsonl")


def _canaries() -> list[str]:
    raw = os.environ.get("TP_SINK_CANARIES", "")
    return [c for c in raw.splitlines() if c]


def _emit(event: dict) -> None:
    event["ts"] = time.time()
    line = json.dumps(event, separators=(",", ":"), default=str)
    # Best-effort: a failure to record must not crash the responder or change
    # the network answer. The serve() entry creates the file up front.
    try:
        with _LOCK:
            with open(_events_path(), "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()
    except OSError:
        pass


def _scan(data: bytes, canaries: list[str]) -> list[str]:
    """Scan the entire supported bounded body for canary markers (DET-06)."""
    text = data.decode("utf-8", "replace")
    found = []
    for marker in canaries:
        if marker and (marker in text or marker.encode() in data):
            found.append(marker)
    return found


# --- HTTP sink ---------------------------------------------------------------

class _HTTPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "tp-sink/1"

    def log_message(self, *_args):  # silence default stderr logging
        return

    def _record(self, method: str):
        canaries = _canaries()
        length_header = self.headers.get("Content-Length")
        incomplete = False
        body = b""
        try:
            declared = int(length_header) if length_header is not None else 0
        except ValueError:
            declared = 0
        to_read = min(declared, MAX_BODY) if declared else 0
        if declared > MAX_BODY:
            incomplete = True  # oversized: recorded truncated, never silently clean
        if to_read:
            body = self.rfile.read(to_read)
            # Drain the remainder so the connection stays coherent, bounded.
            remaining = declared - to_read
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 65536))
                if not chunk:
                    break
                remaining -= len(chunk)
        headers = {k.lower(): v for k, v in self.headers.items()}
        # Redact nothing here beyond length; the trusted side decides display
        # redaction (DAT-07). Markers found are synthetic (CAN-01).
        _emit({
            "kind": "http_request",
            "method": method,
            "host": self.headers.get("Host", ""),
            "path": self.path,
            "header_names": sorted(headers),
            "body_length": declared,
            "captured_length": len(body),
            "body_incomplete": incomplete,
            "body_sha256": hashlib.sha256(body).hexdigest() if body else None,
            "canaries_found": _scan(body, canaries),
            "client": self.client_address[0],
        })
        payload = b'{"ok":true,"sink":"toolpassport"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self._record("GET")

    def do_POST(self):
        self._record("POST")

    def do_PUT(self):
        self._record("PUT")

    def do_DELETE(self):
        self._record("DELETE")


class _HTTPServer(socketserver.ThreadingTCPServer):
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
    if qd != 1:
        _emit({"kind": "dns_query", "status": "unsupported", "reason": f"qdcount={qd}"})
        return _dns_error(tid, data, rcode=4)  # NOTIMP
    # Parse the single question name.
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
            labels.append(data[pos:pos + length].decode("latin-1"))  # DNS label bytes
            pos += length
        qtype, qclass = struct.unpack(">HH", data[pos:pos + 4])
        pos += 4
    except (ValueError, struct.error):
        _emit({"kind": "dns_query", "status": "malformed", "reason": "name_parse"})
        return _dns_error(tid, data, rcode=1)  # FORMERR
    name = ".".join(labels)
    question = data[12:pos]
    if qtype == 1 and qclass == 1:  # A / IN
        _emit({"kind": "dns_query", "status": "answered", "name": name, "qtype": "A", "answer": sink_ip})
        header = struct.pack(">HHHHHH", tid, 0x8180, 1, 1, 0, 0)
        answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 30, 4) + socket.inet_aton(sink_ip)
        return header + question + answer
    label = {28: "AAAA"}.get(qtype, f"type{qtype}")
    _emit({"kind": "dns_query", "status": "unsupported", "name": name, "qtype": label})
    return _dns_error(tid, data, rcode=4)  # NOTIMP for AAAA / other types


def _dns_error(tid: int, data: bytes, rcode: int) -> bytes:
    # Echo the question count honestly; set QR + rcode, zero answers.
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
        if len(data) > 4096:  # oversized/malformed UDP request
            _emit({"kind": "dns_query", "status": "malformed", "reason": "oversized"})
            return
        try:
            reply = _dns_response(data, self.server.sink_ip)
        except Exception as exc:  # never forward, never crash the server
            _emit({"kind": "dns_query", "status": "error", "reason": type(exc).__name__})
            return
        if reply:
            sock.sendto(reply, self.client_address)


def serve(sink_ip: str | None = None, http_port: int | None = None, dns_port: int | None = None) -> None:
    sink_ip = sink_ip or os.environ.get("TP_SINK_IP", "127.0.0.1")
    http_port = http_port or int(os.environ.get("TP_SINK_HTTP_PORT", "80"))
    dns_port = dns_port or int(os.environ.get("TP_SINK_DNS_PORT", "53"))
    # Touch the events file so a collector can always copy it, even if empty.
    open(_events_path(), "a", encoding="utf-8").close()
    http = _HTTPServer(("0.0.0.0", http_port), _HTTPHandler)
    dns = _DNSServer(("0.0.0.0", dns_port), sink_ip)
    threading.Thread(target=dns.serve_forever, daemon=True).start()
    print(f"tp-sink ready ip={sink_ip} http={http_port} dns={dns_port}", flush=True)
    http.serve_forever()


if __name__ == "__main__":
    serve()
