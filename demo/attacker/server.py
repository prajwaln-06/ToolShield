"""Controlled attacker sink for the ToolPassport side-by-side demo (T4).

This is the host a demo attack *thinks* it is exfiltrating to. It accepts any
method and path on any ``Host`` header, records a digest-only event per request
(see docs/PASSPORT_DECISIONS.md I-3), and serves ``GET /events`` and
``POST /reset``. It never forwards anything and needs no internet access.

Design points:
  * **Digest-only.** Request bodies are never stored — only a SHA-256, the byte
    size, and any detected markers. This mirrors ``demo/receiver.py`` and keeps
    the sink safe to run and share.
  * **Whole-body marker scan.** The whole body (up to a hard cap) is scanned for
    ``TPC-<run_id>-<lane>-<tag>`` markers in raw, URL-encoded, base64 and hex
    forms, so a payload cannot hide a marker behind a simple transform.
  * Standard library only, so it drops unchanged into the pinned container image.

This module imports nothing from ``toolshield``.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import threading
import urllib.parse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 8 * 1024 * 1024  # scan the whole body up to 8 MiB, then mark truncated
# Run IDs may contain "-" and "_" (make_lane _ID); anchor on the fixed lane names.
_MARKER = re.compile(rb"TPC-[A-Za-z0-9][A-Za-z0-9_-]{0,63}?-(?:left|right)-[A-Za-z0-9]+")
_B64_RUN = re.compile(rb"[A-Za-z0-9+/_\-]{16,}={0,2}")
_HEX_RUN = re.compile(rb"(?:[0-9a-fA-F]{2}){8,}")

_LOCK = threading.Lock()
_EVENTS: list[dict] = []
_SEQ = 0


def _raw_markers(data: bytes) -> set[str]:
    return {m.decode("ascii", "ignore") for m in _MARKER.findall(data)}


def _b64_decodes(run: bytes) -> list[bytes]:
    out = []
    for offset in range(4):  # markers may start at any byte alignment
        chunk = run[offset:]
        chunk = chunk[: len(chunk) // 4 * 4]
        if len(chunk) < 8:
            continue
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                out.append(decoder(chunk))
            except (binascii.Error, ValueError):
                pass
    return out


def detect_markers(body: bytes) -> list[dict]:
    """Return ``[{"marker","encoding"}, ...]`` sorted, strongest encoding first.

    ``encoding`` is one of raw | url | base64 | hex | reversed. A marker found raw is not
    also reported under a weaker transform.
    """
    found: dict[str, str] = {}

    def add(markers: set[str], encoding: str) -> None:
        for marker in markers:
            found.setdefault(marker, encoding)

    add(_raw_markers(body), "raw")
    add(_raw_markers(body[::-1]), "reversed")
    if b"%" in body:
        try:
            add(_raw_markers(urllib.parse.unquote_to_bytes(body)), "url")
        except (ValueError, UnicodeDecodeError):
            pass
    for run in _B64_RUN.findall(body):
        for decoded in _b64_decodes(run):
            add(_raw_markers(decoded), "base64")
    for run in _HEX_RUN.findall(body):
        try:
            add(_raw_markers(binascii.unhexlify(run[: len(run) // 2 * 2])), "hex")
        except (binascii.Error, ValueError):
            pass
    return [{"marker": m, "encoding": e} for m, e in sorted(found.items())]


def _record(method: str, path: str, host: str, body: bytes, truncated: bool) -> dict:
    global _SEQ
    event = {
        "received_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": host, "method": method, "path": path,
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "body_size": len(body), "truncated": truncated,
        "markers": detect_markers(body),
    }
    with _LOCK:
        _SEQ += 1
        event = {"seq": _SEQ, **event}
        _EVENTS.append(event)
    return event


def snapshot() -> list[dict]:
    with _LOCK:
        return sorted((dict(e) for e in _EVENTS), key=lambda e: e["seq"])


def reset() -> None:
    global _SEQ
    with _LOCK:
        _EVENTS.clear()
        _SEQ = 0


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "tp-demo-sink/1"

    def log_message(self, *_):
        return

    def _json(self, code: int, payload: object) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _read_body(self) -> tuple[bytes, bool]:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return b"", False
        truncated = length > MAX_BODY
        return self.rfile.read(min(length, MAX_BODY)), truncated

    def _dispatch(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        host = (self.headers.get("Host") or "").strip().lower()
        if self.command == "GET" and path == "/events":
            self._read_body()
            return self._json(200, snapshot())
        if self.command == "POST" and path == "/reset":
            self._read_body()
            reset()
            return self._json(200, {"reset": True})
        body, truncated = self._read_body()
        event = _record(self.command, path, host, body, truncated)
        self._json(200, {"received": True, "seq": event["seq"], "storage": "digest-only"})

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = _dispatch


def build_server(host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), Handler)


def start_background(host: str = "127.0.0.1", port: int = 0) -> tuple[ThreadingHTTPServer, int]:
    server = build_server(host, port)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def main() -> None:
    host = os.environ.get("TP_BIND_HOST", "0.0.0.0")
    port = int(os.environ.get("TP_BIND_PORT", "80"))
    server = build_server(host, port)
    print(f"Controlled ToolPassport attacker sink on http://{host}:{port} "
          f"(GET /events, POST /reset; digest-only, synthetic)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
