"""Google Gen AI client for API keys, Vertex service accounts, and Vertex ADC.

Only provider execution reads credentials. Configuration/status checks do not.
"""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from toolshield.paths import ROOT


def configured() -> bool:
    """Configuration presence only; does not read files, resolve ADC, or connect."""
    backend = os.environ.get("TOOLSHIELD_GOOGLE_BACKEND", "auto").strip().lower()
    key = bool((os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY", "")).strip())
    if backend == "developer":
        return key
    if backend not in {"auto", "vertex"}:
        return False
    return key or bool((os.environ.get("GOOGLE_APPLICATION_CREDENTIALS") or
                       os.environ.get("TOOLSHIELD_GEMINI_PROJECT") or os.environ.get("GOOGLE_CLOUD_PROJECT", "")).strip())


def _credentials() -> Path:
    raw = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
    if not raw:
        raise RuntimeError("GOOGLE_APPLICATION_CREDENTIALS is required for the gemini provider")
    path = Path(raw)
    path = path if path.is_absolute() else ROOT / path
    if not path.is_file():
        raise RuntimeError("Gemini credential file was not found")
    return path


def create_client():
    """Create an owned client for API keys, Vertex service accounts, or ADC.

    Auto mode selects Vertex when a project or service account is configured.
    Set TOOLSHIELD_GOOGLE_BACKEND=vertex for a Vertex express API key.
    """
    from google import genai
    backend = os.environ.get("TOOLSHIELD_GOOGLE_BACKEND", "auto").strip().lower()
    if backend not in {"auto", "vertex", "developer"}:
        raise ValueError("TOOLSHIELD_GOOGLE_BACKEND must be auto, vertex, or developer")
    project = os.environ.get("TOOLSHIELD_GEMINI_PROJECT") or os.environ.get("GOOGLE_CLOUD_PROJECT")
    location = os.environ.get("TOOLSHIELD_GEMINI_LOCATION") or os.environ.get("GOOGLE_CLOUD_LOCATION", "global")
    key = os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY")
    credential_path = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
    vertex = backend == "vertex" or (backend == "auto" and
        (bool(project or credential_path) or os.environ.get("GOOGLE_GENAI_USE_VERTEXAI", "").lower() in {"true", "1"}))
    if not vertex:
        if not key:
            raise RuntimeError("GOOGLE_API_KEY or GEMINI_API_KEY is required; alternatively configure Vertex credentials")
        return genai.Client(vertexai=False, api_key=key)
    if credential_path:
        from google.auth import load_credentials_from_file
        credentials, inferred_project = load_credentials_from_file(str(_credentials()),
            scopes=["https://www.googleapis.com/auth/cloud-platform"])
        project = project or inferred_project
        if not project:
            raise RuntimeError("GOOGLE_CLOUD_PROJECT is required for Vertex credentials without a project")
        return genai.Client(vertexai=True, project=project, location=location, credentials=credentials)
    if project:
        return genai.Client(vertexai=True, project=project, location=location)
    if key:
        return genai.Client(vertexai=True, api_key=key)
    raise RuntimeError("Vertex requires GOOGLE_CLOUD_PROJECT with ADC, a service-account file, or an API key")


@lru_cache(maxsize=1)
def client():
    """Compatibility client for existing prototype loops, cached per process."""
    return create_client()


async def complete_text(model: str, system: str, content: str, timeout_seconds: int = 30) -> str:
    from google.genai import types

    config = types.GenerateContentConfig(system_instruction=system, max_output_tokens=1200,
                                         http_options=types.HttpOptions(timeout=timeout_seconds * 1000))
    response = await client().aio.models.generate_content(model=model, contents=content, config=config)
    return response.text or ""
