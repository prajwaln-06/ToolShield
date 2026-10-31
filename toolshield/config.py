"""Read only documented model settings from .env; never evaluate shell code."""
from __future__ import annotations
import os
from pathlib import Path

ENV_KEYS = frozenset({"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "TOOLSHIELD_PROVIDER", "TOOLSHIELD_MODEL",
                      "TOOLSHIELD_AGENT_PROVIDER", "TOOLSHIELD_AGENT_MODEL", "TOOLSHIELD_AGENT_TIMEOUT_SECONDS",
                      "TOOLSHIELD_AGENT_MAX_TURNS", "TOOLSHIELD_AGENT_MAX_TOKENS",
                      "TOOLSHIELD_TEAM_MAX_REQUESTS", "TOOLSHIELD_TEAM_MAX_CONCURRENCY",
                      "TOOLSHIELD_PATCH_IMAGE", "TOOLSHIELD_PATCH_TIMEOUT_SECONDS",
                      "GOOGLE_API_KEY", "GEMINI_API_KEY", "GOOGLE_GENAI_USE_VERTEXAI",
                      "GOOGLE_CLOUD_PROJECT", "GOOGLE_CLOUD_LOCATION", "TOOLSHIELD_GOOGLE_BACKEND",
                      "GOOGLE_APPLICATION_CREDENTIALS", "TOOLSHIELD_GEMINI_PROJECT", "TOOLSHIELD_GEMINI_LOCATION",
                      *(f"TOOLSHIELD_{role}_{setting}" for role in ("SCOPE", "CODING", "REDTEAM", "TRIAGE", "PATCH", "FORENSICS")
                        for setting in ("PROVIDER", "MODEL", "TIMEOUT_SECONDS", "MAX_TURNS", "MAX_TOKENS"))})


def load_env(path: Path | None = None) -> None:
    path = path or Path(__file__).resolve().parents[1] / ".env"
    if not path.is_file():
        return
    if path.stat().st_size > 65536:
        raise ValueError(".env exceeds 64 KiB")
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        key = key.strip()
        if not separator or key not in ENV_KEYS or key in os.environ:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        if value:
            os.environ[key] = value
