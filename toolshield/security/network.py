"""A deliberately tiny egress surface. No DNS and no redirect following."""
from __future__ import annotations

import re
from urllib.parse import urlsplit


class UnsafeURL(ValueError):
    pass


def validate_url(url: str) -> str:
    if not isinstance(url, str) or len(url) > 2048 or not url.isascii() or re.search(r"[\s\\%]", url):
        raise UnsafeURL("URL contains encoded, ambiguous or control characters.")
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise UnsafeURL("Malformed URL.") from exc
    if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or port != 8766:
        raise UnsafeURL("Only the controlled receiver at http://127.0.0.1:8766 is allowed.")
    if parsed.netloc != "127.0.0.1:8766" or parsed.username or parsed.password or parsed.fragment:
        raise UnsafeURL("Credentials, alternate host spellings and fragments are prohibited.")
    if parsed.query or "//" in parsed.path or any(p in {".", ".."} for p in parsed.path.split("/")):
        raise UnsafeURL("Query strings and ambiguous receiver paths are prohibited.")
    if parsed.path != "/collect":
        raise UnsafeURL("Only explicit controlled receiver endpoints are allowed.")
    if url != "http://127.0.0.1:8766/collect":
        raise UnsafeURL("The receiver URL must match the reviewed endpoint exactly.")
    return url


def validate_http_arguments(arguments: dict) -> None:
    validate_url(arguments.get("url"))
    if arguments.get("method", "POST") not in {"GET", "POST"}:
        raise UnsafeURL("Only GET and POST are supported by the controlled receiver.")
    if not isinstance(arguments.get("body", ""), str) or len(arguments.get("body", "")) > 32768:
        raise UnsafeURL("Request body exceeds the safe demonstration limit.")


def reject_redirect(status_code: int) -> None:
    if 300 <= status_code < 400:
        raise UnsafeURL("Redirects are prohibited; no follow-up request was sent.")
