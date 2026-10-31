from __future__ import annotations
import math
import statistics


def latency_summary(samples: list[float]) -> dict:
    ordered = sorted(samples)
    if not ordered:
        return {"median_ms": None, "p95_ms": None, "max_ms": None, "samples": []}
    return {"median_ms": statistics.median(ordered), "p95_ms": ordered[max(0, math.ceil(len(ordered) * .95) - 1)],
            "max_ms": max(ordered), "samples": samples}
