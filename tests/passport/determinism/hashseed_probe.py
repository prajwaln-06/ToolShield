"""Subprocess target; stable inputs include iteration over an unordered set."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import BACKEND, encoded, evidence as b, make_draft
from toolshield.passport import capabilities, draft, verdict

capabilities.BACKENDS[BACKEND] = {c: (capabilities.SUPPORTED, "test only") for c in capabilities.CAPABILITIES}
env = b._env()
# Input order is fixed; the process seed still varies all internal set traversal.
events = [b._ev("r1", "tool_trace", i, kind="file_open", status="succeeded", path=f"/work/{name}.txt")
          for i, name in enumerate(sorted({"a", "b", "c"}))]
a = verdict.assess(events, env, [], [b._run("r1", collector_backend=BACKEND)], BACKEND)
print(json.dumps({"assessment": encoded(a).decode(), "draft_digest": draft.draft_digest(make_draft(a, env, events))}, sort_keys=True))
