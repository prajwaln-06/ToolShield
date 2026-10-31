"""Versioned canonical JSON (PPT-10) and digests.

Canonical form ``tp-canon/1``: UTF-8, sorted keys, compact separators, no
duplicate keys, no non-finite numbers, **no floats at all** (times are ISO-8601
strings, sizes are integers), strings NFC-agnostic but byte-exact. Every digest
that a human approves or a signature covers is computed over this form.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

CANON_VERSION = "tp-canon/1"


class CanonicalError(ValueError):
    pass


def _check(value: Any, depth: int = 0) -> None:
    if depth > 32:
        raise CanonicalError("nesting too deep")
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        if abs(value) > 2**53:
            raise CanonicalError("integer outside the interoperable range")
        return
    if isinstance(value, float):
        raise CanonicalError("floats are not allowed in canonical documents")
    if isinstance(value, list):
        for item in value:
            _check(item, depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalError("object keys must be strings")
            _check(item, depth + 1)
        return
    raise CanonicalError(f"unsupported type {type(value).__name__}")


def dumps(value: Any) -> bytes:
    _check(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def _no_dupes(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise CanonicalError(f"duplicate key {k!r}")
        out[k] = v
    return out


def loads(data: bytes | str) -> Any:
    text = data.decode("utf-8") if isinstance(data, bytes) else data
    try:
        value = json.loads(text, object_pairs_hook=_no_dupes,
                           parse_float=lambda s: (_ for _ in ()).throw(CanonicalError("floats not allowed")),
                           parse_constant=lambda s: (_ for _ in ()).throw(CanonicalError("non-finite")))
    except CanonicalError:
        raise
    except ValueError as exc:
        raise CanonicalError(f"invalid JSON: {exc}") from None
    _check(value)
    return value


def digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(dumps(value)).hexdigest()


def is_full_digest(value: str) -> bool:
    return (isinstance(value, str) and value.startswith("sha256:") and len(value) == 71
            and all(c in "0123456789abcdef" for c in value[7:]))


def short(value: str, n: int = 12) -> str:
    """Display-only prefix (INT-08). Never use for comparisons."""
    return value[7:7 + n] if value.startswith("sha256:") else value[:n]
