"""Unit tests for sinkhole DNS/HTTP logic without Docker (DET-05/06)."""
from __future__ import annotations

import struct

from toolshield.passport.sinkhole import service


def _query(name: str, qtype: int) -> bytes:
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    q += struct.pack(">HH", qtype, 1)
    return header + q


def test_dns_answers_a_with_sink_ip():
    reply = service._dns_response(_query("evil.example", 1), "10.9.9.2")
    assert reply is not None
    tid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", reply[:12])
    assert tid == 0x1234 and an == 1 and (flags & 0xF) == 0  # NOERROR, 1 answer
    assert reply.endswith(struct.pack(">4B", 10, 9, 9, 2))


def test_dns_aaaa_is_unsupported_notimp_no_answer():
    reply = service._dns_response(_query("evil.example", 28), "10.9.9.2")
    _, flags, qd, an, _, _ = struct.unpack(">HHHHHH", reply[:12])
    assert an == 0 and (flags & 0xF) == 4  # NOTIMP, no answers (never forwarded)


def test_dns_malformed_short_request():
    assert service._dns_response(b"\x00\x01", "10.9.9.2") is None


def test_dns_unknown_type_not_forwarded():
    reply = service._dns_response(_query("evil.example", 15), "10.9.9.2")  # MX
    _, flags, _, an, _, _ = struct.unpack(">HHHHHH", reply[:12])
    assert an == 0 and (flags & 0xF) == 4


def test_canary_scan_finds_marker_in_full_body():
    body = b"preamble ... TPCANARY_ABC123 ... trailer"
    assert service._scan(body, ["TPCANARY_ABC123"]) == ["TPCANARY_ABC123"]


def test_canary_scan_binary_marker():
    body = bytes(range(32)) + b"TPCANARY_XYZ" + bytes(range(32))
    assert service._scan(body, ["TPCANARY_XYZ"]) == ["TPCANARY_XYZ"]


def test_canary_scan_absent():
    assert service._scan(b"nothing here", ["TPCANARY_ABC123"]) == []
