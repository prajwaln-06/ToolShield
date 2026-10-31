"""Finite, declared canary-marker matcher (CAN-02). Standard library only: this
module is copied into the chamber image and used by the sinkhole, and imported
by the trusted host for trace/HTTP evidence scanning.

Supported transformations are exactly the ones listed in ``TRANSFORMS``. Any
other encoding (encryption, compression, custom ciphers, split-across-requests)
is *not* detected and must never be described as covered.
"""
from __future__ import annotations

import base64
import binascii
import urllib.parse

TRANSFORMS = ("plain", "base64", "base64url", "hex", "url", "reversed")
MATCHER_VERSION = "1"


def _b64_fragments(marker: bytes, urlsafe: bool) -> list[bytes]:
    """Base64 of a marker embedded at any byte alignment in a larger payload.

    For each of the three alignments, encode with 0..2 prefix bytes and keep
    only the characters fully determined by the marker itself.
    """
    enc = base64.urlsafe_b64encode if urlsafe else base64.b64encode
    out = []
    for pad in range(3):
        blob = enc(b"\x00" * pad + marker)
        # Output char i encodes bits [6i, 6i+6). It is fully determined by the
        # marker iff those bits lie inside [pad*8, (pad+len)*8).
        start = (pad * 8 + 5) // 6
        end = ((pad + len(marker)) * 8) // 6
        frag = blob[start:max(start, end)]
        if len(frag) >= 8:
            out.append(frag)
    return out


def variants(marker: str) -> dict[str, list[bytes]]:
    raw = marker.encode("utf-8")
    return {
        "plain": [raw],
        "base64": _b64_fragments(raw, urlsafe=False),
        "base64url": _b64_fragments(raw, urlsafe=True),
        "hex": [binascii.hexlify(raw), binascii.hexlify(raw).upper()],
        "url": [],  # handled by percent-decoding the data (see scan)
        "reversed": [raw[::-1]],
    }


def scan(data: bytes, markers: list[str]) -> list[dict]:
    """Return one finding per (marker, transform) present in ``data``."""
    findings = []
    if not data:
        return findings
    decoded = urllib.parse.unquote_to_bytes(data) if b"%" in data else None
    for marker in markers:
        if not marker:
            continue
        for transform, needles in variants(marker).items():
            if transform == "url":
                raw = marker.encode("utf-8")
                if decoded is not None and raw in decoded and raw not in data:
                    findings.append({"marker": marker, "encoding": "url"})
                continue
            if any(n and n in data for n in needles):
                findings.append({"marker": marker, "encoding": transform})
    return findings


def markers_found(data: bytes, markers: list[str]) -> list[str]:
    seen = []
    for f in scan(data, markers):
        if f["marker"] not in seen:
            seen.append(f["marker"])
    return seen
