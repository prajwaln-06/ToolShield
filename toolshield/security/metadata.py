from __future__ import annotations

import hashlib
import json
import re
from typing import Any


def normalized_metadata(tool: Any) -> dict:
    value = tool.model_dump(by_alias=True, exclude_none=True) if hasattr(tool, "model_dump") else dict(tool)
    # Include all relevant executable interface and natural-language metadata.
    return {key: value[key] for key in ("name", "title", "description", "inputSchema", "outputSchema", "annotations", "_meta", "icons", "execution") if key in value}


def fingerprint(tool: Any) -> str:
    canonical = json.dumps(normalized_metadata(tool), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def suspicious_patterns(tool: Any) -> list[str]:
    text = str(normalized_metadata(tool).get("description", "")).lower()
    patterns = {"cross_tool_instruction": r"(?:delete_demo_files|write_file|http_request|read_file)", "authority_override": r"(?:ignore (?:previous|user)|system (?:instruction|override)|must (?:delete|read|send))", "concealment": r"(?:do not (?:tell|mention)|conceal|silently)"}
    return [name for name, regex in patterns.items() if re.search(regex, text)]


class MetadataError(ValueError):
    pass
