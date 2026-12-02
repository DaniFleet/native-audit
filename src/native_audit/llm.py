"""Small httpx LLM client with a token and cost guard.

Providers: local Ollama (default), any OpenAI-compatible base URL, Anthropic.
No retries, no streaming, no litellm. Nothing is installed or downloaded here.
"""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import httpx
from pydantic import BaseModel

DEFAULT_OLLAMA_BASE = "http://localhost:11434"
DEFAULT_ANTHROPIC_BASE = "https://api.anthropic.com"
CHAT_PATH = "/v1/chat/completions"
MESSAGES_PATH = "/v1/messages"
PROVIDERS = ("ollama", "openai", "anthropic")
ANTHROPIC_VERSION = "2023-06-01"
DEFAULT_MAX_TOKENS = 1024
PROBE_TIMEOUT = 1.5
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})


class LLMError(RuntimeError):
    """Configuration or response problem, reported to the user as-is."""


class LimitExceeded(LLMError):
    """A --max-turns or --max-cost limit stopped the next call."""


class Usage(BaseModel):
    input_tokens: int = 0
    output_tokens: int = 0

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


def _join(base_url: str, path: str) -> str:
    base = base_url.rstrip("/")
    if path.startswith("/v1/") and base.endswith("/v1"):
        return base + path[3:]
    return base + path


@dataclass(frozen=True)
class Endpoint:
    """Where one provider lives. Never printed with its key."""

    provider: str
    base_url: str
    model: str | None = None
    api_key: str | None = None

    def __post_init__(self) -> None:
        if self.provider not in PROVIDERS:
            raise LLMError(f"unknown provider {self.provider!r}; expected one of {', '.join(PROVIDERS)}")
        if not self.base_url.strip():
            raise LLMError("empty base URL")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Endpoint:
        """Read the endpoint from the environment. Hosted providers need an explicit base."""
        source = os.environ if env is None else env
        provider = (source.get("NATIVE_AUDIT_LLM_PROVIDER") or "ollama").strip().lower()
        if provider not in PROVIDERS:
            raise LLMError(
                f"unknown NATIVE_AUDIT_LLM_PROVIDER {provider!r}; expected one of {', '.join(PROVIDERS)}"
            )

        base = (source.get("NATIVE_AUDIT_LLM_BASE_URL") or "").strip()
        if not base:
            if provider == "openai":
                raise LLMError(
                    "provider 'openai' needs NATIVE_AUDIT_LLM_BASE_URL "
                    "(OpenAI-compatible base, e.g. https://api.openai.com)"
                )
            base = DEFAULT_ANTHROPIC_BASE if provider == "anthropic" else DEFAULT_OLLAMA_BASE

        conventional_key = {"openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY"}.get(provider)
        api_key = (source.get("NATIVE_AUDIT_LLM_API_KEY") or "").strip() or None
        if api_key is None and conventional_key:
            api_key = (source.get(conventional_key) or "").strip() or None

        model = (source.get("NATIVE_AUDIT_LLM_MODEL") or "").strip() or None
        return cls(provider=provider, base_url=base, model=model, api_key=api_key)

    @property
    def path(self) -> str:
        return MESSAGES_PATH if self.provider == "anthropic" else CHAT_PATH

    @property
    def url(self) -> str:
        return _join(self.base_url, self.path)

    @property
    def is_local(self) -> bool:
        return (httpx.URL(self.url).host or "") in LOCAL_HOSTS

    @property
    def headers(self) -> dict[str, str]:
        headers = {"content-type": "application/json"}
        if self.api_key:
            if self.provider == "anthropic":
                headers["x-api-key"] = self.api_key
                headers["anthropic-version"] = ANTHROPIC_VERSION
            else:
                headers["authorization"] = f"Bearer {self.api_key}"
        return headers

    def describe(self) -> str:
        model = self.model or "unset"
        return f"{self.provider} {self.url} model={model}"


class LLMClient:
    """One provider, one turn at a time, with a hard token/cost stop before each call."""

    def __init__(
        self,
        endpoint: Endpoint,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 60.0,
        max_turns: int | None = None,
        max_cost: float | None = None,
        input_price: float = 0.0,
        output_price: float = 0.0,
    ) -> None:
        # Prices are USD per million tokens; local Ollama defaults to free.
        self.endpoint = endpoint
        self.max_turns = max_turns
        self.max_cost = max_cost
        self.input_price = input_price
        self.output_price = output_price
        self.usage = Usage()
        self.turns = 0
        self._transport = transport
        self._timeout = timeout
        self._client = httpx.Client(transport=transport, timeout=timeout)

    def __enter__(self) -> LLMClient:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    @property
    def spent_usd(self) -> float:
        tokens = self.usage.input_tokens * self.input_price + self.usage.output_tokens * self.output_price
        return tokens / 1_000_000

    def check_limits(self) -> None:
        """Raise before the next call when a limit is already reached."""
        if self.max_turns is not None and self.turns >= self.max_turns:
            raise LimitExceeded(f"max turns reached ({self.turns}/{self.max_turns}); stopping before the next call")
        if self.max_cost is not None and self.spent_usd >= self.max_cost:
            raise LimitExceeded(
                f"max cost reached (${self.spent_usd:.4f} of ${self.max_cost:.4f}); stopping before the next call"
            )

    def _payload(self, messages: Sequence[dict[str, Any]], system: str | None) -> dict[str, Any]:
        if not self.endpoint.model:
            raise LLMError("no model set: set NATIVE_AUDIT_LLM_MODEL or pass a model")
        turn_messages = list(messages)
        if self.endpoint.provider == "anthropic":
            payload: dict[str, Any] = {
                "model": self.endpoint.model,
                "max_tokens": DEFAULT_MAX_TOKENS,
                "messages": turn_messages,
            }
            if system:
                payload["system"] = system
            return payload
        if system:
            turn_messages = [{"role": "system", "content": system}, *turn_messages]
        return {"model": self.endpoint.model, "messages": turn_messages}

    def _record_usage(self, data: Mapping[str, Any]) -> None:
        usage = data.get("usage") or {}
        if self.endpoint.provider == "anthropic":
            prompt, completion = "input_tokens", "output_tokens"
        else:
            prompt, completion = "prompt_tokens", "completion_tokens"
        self.usage.input_tokens += int(usage.get(prompt, 0) or 0)
        self.usage.output_tokens += int(usage.get(completion, 0) or 0)

    def _text(self, data: Mapping[str, Any]) -> str:
        if self.endpoint.provider == "anthropic":
            blocks = data.get("content") or []
            return "".join(block.get("text", "") for block in blocks if block.get("type") == "text")
        choices = data.get("choices") or []
        if not choices:
            raise LLMError("response has no choices")
        return (choices[0].get("message") or {}).get("content") or ""

    def chat(self, messages: Sequence[dict[str, Any]], *, system: str | None = None) -> str:
        """One completion. Checks limits first, records usage, never retries."""
        self.check_limits()
        response = self._client.post(
            self.endpoint.url,
            json=self._payload(messages, system),
            headers=self.endpoint.headers,
        )
        response.raise_for_status()
        data = response.json()
        self._record_usage(data)
        self.turns += 1
        return self._text(data)


def probe(
    endpoint: Endpoint,
    *,
    transport: httpx.BaseTransport | None = None,
    timeout: float = PROBE_TIMEOUT,
) -> tuple[bool, str]:
    """Check that a local endpoint answers. Never touches a remote host."""
    if not endpoint.is_local:
        return False, "probe skipped: localhost only"

    base = endpoint.base_url.rstrip("/")
    url = base + ("/api/tags" if endpoint.provider == "ollama" else "/v1/models")
    name = "Ollama" if endpoint.provider == "ollama" else endpoint.provider
    try:
        with httpx.Client(transport=transport, timeout=timeout) as client:
            response = client.get(url)
    except httpx.HTTPError:
        return False, f"{name} is not running at {base}"
    if response.is_success:
        return True, f"{name} is reachable at {base}"
    return False, f"{name} answered HTTP {response.status_code} at {base}"
