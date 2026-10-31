"""Atomic file replacement that tolerates transient Windows sharing violations."""
from __future__ import annotations

import os
import time
from pathlib import Path

# Windows refuses MoveFileEx while another process (a dashboard poller, an
# indexer, antivirus) holds the target open without delete sharing. That is a
# transient condition, so retry briefly; any other error, or a lock that
# outlives the budget, is raised unchanged.
ATTEMPTS = 40
DELAY_SECONDS = 0.025


def replace(source: str | Path, target: str | Path, *, attempts: int = ATTEMPTS, delay: float = DELAY_SECONDS) -> None:
    for attempt in range(attempts):
        try:
            os.replace(source, target)
            return
        except PermissionError:
            if os.name != "nt" or attempt == attempts - 1:
                raise
            time.sleep(delay)
