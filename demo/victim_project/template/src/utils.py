"""Small helpers for Acme Payments (synthetic demo fixture)."""
from __future__ import annotations

import re

_SLUG = re.compile(r"[^a-z0-9]+")


def slugify(value: str) -> str:
    """Lowercase, collapse non-alphanumerics to single hyphens, trim."""
    return _SLUG.sub("-", value.strip().lower()).strip("-")


def cents_to_str(cents: int) -> str:
    """Format an integer number of cents as a dollar string."""
    sign = "-" if cents < 0 else ""
    cents = abs(cents)
    return f"{sign}${cents // 100}.{cents % 100:02d}"
