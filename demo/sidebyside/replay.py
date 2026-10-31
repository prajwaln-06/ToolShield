"""Display recorded evidence only. Replay never invokes a tool or changes status."""
from __future__ import annotations

import json
from pathlib import Path


def load_replay(root: Path):
    from toolshield.passport.api import _read
    events = _read(root, "timeline.json") or []
    if not isinstance(events, list) or len(events) > 10000:
        raise ValueError("invalid replay timeline")
    return {"schema_version": "tp-replay/1", "label": "REPLAY", "live": False,
        "events": events, "lanes": {lane: _read(root, f"{lane}/verifier-report.json")
                                     for lane in ("left", "right")}}


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("recording", type=Path)
    print(json.dumps(load_replay(parser.parse_args().recording), indent=2))
