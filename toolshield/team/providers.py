"""Bounded JSON model runtime shared by all six advisory agent roles."""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
from typing import Callable

from .prompts import PROMPTS, PROMPT_VERSION
from .settings import TeamSettings

MAX_INPUT_BYTES = 262144
MAX_OUTPUT_BYTES = 262144


class TeamProviderError(RuntimeError):
    """Safe model failure; no execution authority has been granted."""


class AgentBudgetError(TeamProviderError):
    pass


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def parse_json_object(text: str) -> dict:
    """No repair, extraction or executable fallback for malformed model output."""
    if not isinstance(text, str) or not text.strip() or len(text.encode("utf-8")) > MAX_OUTPUT_BYTES:
        raise TeamProviderError("Agent response was empty or exceeded the JSON response limit")
    try:
        result = json.loads(text, object_pairs_hook=_pairs,
                            parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite JSON number")))
        if not isinstance(result, dict):
            raise ValueError("Object required")
        # Walk iteratively so deeply nested JSON cannot escape the contract.
        pending = [(result, 0)]
        while pending:
            value, depth = pending.pop()
            if depth > 24:
                raise ValueError("Nesting limit exceeded")
            if isinstance(value, dict):
                pending.extend((item, depth + 1) for item in value.values())
            elif isinstance(value, list):
                pending.extend((item, depth + 1) for item in value)
        return result
    except (ValueError, TypeError, RecursionError, UnicodeError):
        raise TeamProviderError("Agent response must be one valid bounded JSON object; no action was taken") from None


def _count(value) -> int:
    return value if type(value) is int and value >= 0 else 0


class AgentRuntime:
    """Models only return data; role handlers validate and route proposed actions.

    The model call budget is reserved before awaiting, including under a swarm.
    An optional audit callback is synchronous and receives metadata and hashes,
    never prompts, completions, credentials, or SDK error text.
    """

    def __init__(self, settings: TeamSettings | None = None, audit: Callable | None = None):
        self.settings = settings or TeamSettings.from_env()
        self.audit = audit
        self._semaphore = asyncio.Semaphore(self.settings.max_concurrency)
        self._requests = 0
        self._usage = {role: {"requests": 0, "input_tokens": 0, "output_tokens": 0, "failures": 0} for role in PROMPTS}

    @property
    def usage(self) -> dict:
        return {"requests": self._requests, "roles": {role: dict(value) for role, value in self._usage.items()},
                "max_requests": self.settings.max_requests}

    def is_offline(self, role: str) -> bool:
        return self.settings.for_role(role).provider == "offline"

    def log(self, event: str, **data) -> None:
        if not isinstance(event, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", event):
            raise ValueError("Invalid agent audit event name")
        if self.audit is not None:
            from toolshield.observability.events import redact
            self.audit(event, **redact(data))

    async def complete(self, role: str, payload: dict) -> dict:
        settings = self.settings.for_role(role)
        if settings.provider == "offline":
            raise TeamProviderError("Offline agent roles use their deterministic handler; no live model was called")
        if not isinstance(payload, dict):
            raise ValueError("Agent payload must be a JSON object")
        try:
            content = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        except (ValueError, TypeError, RecursionError):
            raise ValueError("Agent payload must be bounded JSON data") from None
        if len(content.encode("utf-8")) > MAX_INPUT_BYTES:
            raise ValueError("Agent payload exceeds 256 KiB")
        if self._requests >= self.settings.max_requests:
            self.log("agent.budget_exhausted", role=role)
            raise AgentBudgetError("Team model request budget exhausted; pending actions remain held")
        self._requests += 1
        usage = self._usage[role]
        usage["requests"] += 1
        self.log("agent.request", role=role, provider=settings.provider, model=settings.model,
                 prompt_version=PROMPT_VERSION, input_sha256=hashlib.sha256(content.encode()).hexdigest())
        try:
            async with self._semaphore:
                async with asyncio.timeout(settings.timeout_seconds):
                    text, input_tokens, output_tokens = await self._request(role, content)
            usage["input_tokens"] += _count(input_tokens)
            usage["output_tokens"] += _count(output_tokens)
            result = parse_json_object(text)
            self.log("agent.response", role=role, output_sha256=hashlib.sha256(text.encode()).hexdigest(),
                     input_tokens=_count(input_tokens), output_tokens=_count(output_tokens))
            return result
        except asyncio.CancelledError:
            usage["failures"] += 1
            self.log("agent.cancelled", role=role)
            raise
        except Exception as error:
            usage["failures"] += 1
            self.log("agent.failure", role=role, error_type=type(error).__name__)
            if isinstance(error, TeamProviderError):
                raise
            raise TeamProviderError(f"{settings.provider} agent request failed; check credentials, model access, and timeout") from None

    async def _request(self, role: str, content: str) -> tuple[str, int, int]:
        settings = self.settings.for_role(role)
        system = PROMPTS[role]
        if settings.provider == "anthropic":
            import os
            from anthropic import AsyncAnthropic
            if not os.environ.get("ANTHROPIC_API_KEY", "").strip():
                raise TeamProviderError("ANTHROPIC_API_KEY is required for the anthropic provider")
            async with AsyncAnthropic(timeout=settings.timeout_seconds, max_retries=1) as client:
                response = await client.messages.create(model=settings.model, system=system,
                    messages=[{"role": "user", "content": content}], max_tokens=settings.max_tokens)
            if response.stop_reason != "end_turn":
                raise TeamProviderError("Anthropic response was truncated, refused, or requested an unsupported operation")
            answer = "\n".join(block.text for block in response.content if block.type == "text")
            return answer, response.usage.input_tokens, response.usage.output_tokens
        if settings.provider == "gemini":
            from google.genai import types
            from toolshield.agents.gemini import create_client
            client = create_client()
            async with client.aio as asynchronous:
                response = await asynchronous.models.generate_content(model=settings.model, contents=content,
                    config=types.GenerateContentConfig(system_instruction=system, max_output_tokens=settings.max_tokens,
                        response_mime_type="application/json", http_options=types.HttpOptions(timeout=settings.timeout_seconds * 1000)))
            candidates = response.candidates or []
            if not candidates or str(candidates[0].finish_reason).split(".")[-1] != "STOP":
                raise TeamProviderError("Google response was blocked, truncated, or incomplete")
            usage = response.usage_metadata
            return response.text or "", getattr(usage, "prompt_token_count", 0), getattr(usage, "candidates_token_count", 0)
        if settings.provider == "openai":
            import os
            from openai import AsyncOpenAI
            if not os.environ.get("OPENAI_API_KEY", "").strip():
                raise TeamProviderError("OPENAI_API_KEY is required for the openai provider")
            async with AsyncOpenAI(timeout=settings.timeout_seconds, max_retries=1) as client:
                response = await client.chat.completions.create(model=settings.model,
                    messages=[{"role": "system", "content": system}, {"role": "user", "content": content}],
                    response_format={"type": "json_object"}, max_completion_tokens=settings.max_tokens)
            if not response.choices or response.choices[0].finish_reason != "stop":
                raise TeamProviderError("OpenAI response was truncated, refused, or incomplete")
            usage = response.usage
            return response.choices[0].message.content or "", getattr(usage, "prompt_tokens", 0), getattr(usage, "completion_tokens", 0)
        raise TeamProviderError("Unsupported live provider")


# A stable generic name for callers that previously used advisory provider errors.
AgentProviderError = TeamProviderError
