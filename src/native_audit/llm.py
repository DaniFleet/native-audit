"""Small httpx LLM client with a token and cost guard.

Providers: local Ollama (default), any OpenAI-compatible base URL, Anthropic.
No retries, no streaming, no litellm. Nothing is installed or downloaded here.
"""

from __future__ import annotations

import os
import threading
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import httpx
from pydantic import BaseModel

from .limits import is_budget_stop as _is_budget_stop

DEFAULT_OLLAMA_BASE = "http://localhost:11434"
DEFAULT_ANTHROPIC_BASE = "https://api.anthropic.com"
DEFAULT_GROQ_BASE = "https://api.groq.com/openai/v1"
DEFAULT_OPENROUTER_BASE = "https://openrouter.ai/api/v1"
DEFAULT_OPENCODE_GO_BASE = "https://opencode.ai/inference/go/openai/v1"
# Probed live 2026-12-13: HTTPS chat completions work directly, but the
# gateway rejects requests without an x-opencode-session header before it
# checks credentials; any stable value routes. NATIVE_AUDIT_MODEL overrides.
DEFAULT_OPENCODE_GO_MODEL = "muse-ember-1.1-free"
# Verified live against /v1/models on 2026-12-03. NATIVE_AUDIT_MODEL overrides it.
DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b"
# Guard prices in USD per million tokens, an estimate for --max-cost only.
GROQ_PRICES = {
    "openai/gpt-oss-120b": (0.15, 0.75),
    "openai/gpt-oss-20b": (0.10, 0.50),
    "qwen/qwen3.8-27b": (0.29, 0.59),
}
# Conservative fallback: Claude Sonnet-class list rates, ~20x gpt-oss-120b, so
# an unpriced hosted model trips --max-cost early instead of never.
DEFAULT_HOSTED_PRICES = (3.00, 15.00)
CHAT_PATH = "/v1/chat/completions"
MESSAGES_PATH = "/v1/messages"
PROVIDERS = ("ollama", "openai", "anthropic", "groq", "openrouter", "opencode-go")
HOSTED_PROVIDERS = frozenset({"groq", "openai", "anthropic", "openrouter", "opencode-go"})
CONVENTIONAL_KEYS = {
    "openai": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "groq": "GROQ_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "opencode-go": "NATIVE_AUDIT_LLM_API_KEY",
}
ANTHROPIC_VERSION = "2023-06-01"
DEFAULT_MAX_TOKENS = 1024
PROBE_TIMEOUT = 1.5
MODELS_TIMEOUT = 20.0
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
    session_id: str | None = None

    def __post_init__(self) -> None:
        if self.provider not in PROVIDERS:
            raise LLMError(f"unknown provider {self.provider!r}; expected one of {', '.join(PROVIDERS)}")
        if self.provider == "opencode-go" and not self.session_id:
            object.__setattr__(self, "session_id", uuid.uuid4().hex)
        if not self.base_url.strip():
            raise LLMError("empty base URL")

    @classmethod
    def from_env(
        cls,
        env: Mapping[str, str] | None = None,
        *,
        provider: str | None = None,
    ) -> Endpoint:
        """Read the endpoint from the environment. Hosted providers need an explicit base.

        ``provider`` overrides ``NATIVE_AUDIT_LLM_PROVIDER`` when given; the CLI
        passes it from ``--provider`` so no environment variable can select a
        hosted model on its own. ``groq`` defaults to
        ``https://api.groq.com/openai/v1``, reads its key from ``GROQ_API_KEY``
        only, and takes its model from ``NATIVE_AUDIT_MODEL`` (falling back to
        ``NATIVE_AUDIT_LLM_MODEL``), defaulting to :data:`DEFAULT_GROQ_MODEL`. ``opencode-go`` defaults its base and model the same way (model :data:`DEFAULT_OPENCODE_GO_MODEL`), reads its key from ``NATIVE_AUDIT_LLM_API_KEY`` only, and sends a generated ``x-opencode-session`` header.
        """
        source = os.environ if env is None else env
        if provider is None:
            provider = (source.get("NATIVE_AUDIT_LLM_PROVIDER") or "ollama").strip().lower()
        else:
            provider = provider.strip().lower()
        if provider not in PROVIDERS:
            raise LLMError(
                f"unknown provider {provider!r}; expected one of {', '.join(PROVIDERS)}"
            )

        base = (source.get("NATIVE_AUDIT_LLM_BASE_URL") or "").strip()
        if not base:
            if provider == "openai":
                raise LLMError(
                    "provider 'openai' needs NATIVE_AUDIT_LLM_BASE_URL "
                    "(OpenAI-compatible base, e.g. https://api.openai.com)"
                )
            if provider == "anthropic":
                base = DEFAULT_ANTHROPIC_BASE
            elif provider == "groq":
                base = DEFAULT_GROQ_BASE
            elif provider == "openrouter":
                base = DEFAULT_OPENROUTER_BASE
            elif provider == "opencode-go":
                base = DEFAULT_OPENCODE_GO_BASE
            else:
                base = DEFAULT_OLLAMA_BASE

        conventional_key = CONVENTIONAL_KEYS.get(provider)
        api_key = (source.get("NATIVE_AUDIT_LLM_API_KEY") or "").strip() or None
        if api_key is None and conventional_key:
            api_key = (source.get(conventional_key) or "").strip() or None

        model = (
            (source.get("NATIVE_AUDIT_MODEL") or "").strip()
            or (source.get("NATIVE_AUDIT_LLM_MODEL") or "").strip()
            or None
        )
        if provider == "groq":
            model = model or DEFAULT_GROQ_MODEL
        if provider == "opencode-go":
            model = model or DEFAULT_OPENCODE_GO_MODEL
        return cls(provider=provider, base_url=base, model=model, api_key=api_key)

    @property
    def path(self) -> str:
        return MESSAGES_PATH if self.provider == "anthropic" else CHAT_PATH

    @property
    def url(self) -> str:
        return _join(self.base_url, self.path)

    @property
    def models_url(self) -> str:
        base = self.base_url.rstrip("/")
        if base.endswith("/v1"):
            return base + "/models"
        return base + "/v1/models"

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
        if self.provider == "opencode-go" and self.session_id:
            headers["x-opencode-session"] = self.session_id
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
        # Worst-case USD for calls in flight; removed in chat's finally block.
        self.reserved_usd = 0.0
        # Set when a response pushed recorded spend past --max_cost.
        self.exhausted = False
        self._transport = transport
        self._timeout = timeout
        self._client = httpx.Client(transport=transport, timeout=timeout)
        # Turns are reserved under this lock before the request leaves, so a
        # parallel hunter cannot overshoot --max-turns. Usage is added under it
        # too; httpx.Client itself is safe to share across threads.
        self._lock = threading.Lock()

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
        if self.exhausted:
            raise LimitExceeded("cap exhausted; no further calls")
        if self.max_turns is not None and self.turns >= self.max_turns:
            raise LimitExceeded(f"max turns reached ({self.turns}/{self.max_turns}); stopping before the next call")
        if (
            self.max_cost is not None
            and (self.input_price or self.output_price)
            and self.spent_usd >= self.max_cost
        ):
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
        return {
            "model": self.endpoint.model,
            "max_tokens": DEFAULT_MAX_TOKENS,
            "messages": turn_messages,
        }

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
        """One completion. Admits on a bound, then stops hard on overspend.

        The reservation is admitted under the lock before dispatch, so parallel
        calls cannot collectively cross ``--max_cost`` on the bound: two tokens
        per prompt character plus framing, plus ``max_tokens`` of output.
        ``finally`` releases the reservation and the actual cost is the usage
        recorded on the response. A response that pushes recorded spend past the
        cap sets ``exhausted`` and raises ``LimitExceeded``; every later call is
        refused. Local calls have price 0 and are unaffected.
        """
        payload = self._payload(messages, system)
        reservation = 0.0
        with self._lock:
            self.check_limits()
            if self.max_cost is not None:
                prompt_chars = len(system or "") + sum(
                    len(message.get("content") or "") for message in messages
                )
                # Admission bound, not an estimate: chat framing plus two tokens
                # per prompt character covers tokenization and overhead.
                prompt_tokens = 2 * prompt_chars + 16 * len(messages)
                max_tokens = int(payload.get("max_tokens") or DEFAULT_MAX_TOKENS)
                reservation = (
                    self.input_price * prompt_tokens + self.output_price * max_tokens
                ) / 1_000_000
                if self.spent_usd + self.reserved_usd + reservation > self.max_cost:
                    raise LimitExceeded(
                        "max cost reached "
                        f"(${self.spent_usd:.4f} spent + ${self.reserved_usd:.4f} reserved "
                        f"+ ${reservation:.4f} this call > ${self.max_cost:.4f}); "
                        "stopping before the next call"
                    )
                self.reserved_usd += reservation
            self.turns += 1
        try:
            response = self._client.post(
                self.endpoint.url,
                json=payload,
                headers=self.endpoint.headers,
            )
            response.raise_for_status()
            data = response.json()
            with self._lock:
                self._record_usage(data)
                if self.exhausted:
                    raise LimitExceeded(
                        "cap exceeded earlier in this run; response discarded"
                    )
                if (
                    self.max_cost is not None
                    and (self.input_price or self.output_price)
                    and self.spent_usd > self.max_cost
                ):
                    self.exhausted = True
                    raise LimitExceeded(
                        f"spent ${self.spent_usd:.6f} > cap ${self.max_cost:.6f} after call; run stopped"
                    )
            return self._text(data)
        finally:
            if reservation:
                with self._lock:
                    self.reserved_usd = max(0.0, self.reserved_usd - reservation)


def guard_prices(endpoint: Endpoint) -> tuple[float, float]:
    """Estimated (input, output) USD per million tokens for --max-cost.

    These are guard estimates, not a bill. A local model is free. Any hosted
    model without a price entry uses :data:`DEFAULT_HOSTED_PRICES`, so a
    missing price fails closed instead of making the cap unbounded.
    """
    if endpoint.provider not in HOSTED_PROVIDERS:
        return 0.0, 0.0
    return GROQ_PRICES.get(endpoint.model or "", DEFAULT_HOSTED_PRICES)


def is_budget_stop(reason: str | None) -> bool:
    """Re-exported from :mod:`native_audit.limits`; kept for existing imports."""
    return _is_budget_stop(reason)


def model_available(
    endpoint: Endpoint,
    *,
    transport: httpx.BaseTransport | None = None,
    timeout: float = MODELS_TIMEOUT,
) -> tuple[bool, str]:
    """Ask the provider's ``/models`` list once and confirm the model exists.

    The request is the only network call this function makes and it never
    includes the key in its return value or in any message.
    """
    if not endpoint.model:
        return False, "no model set: NATIVE_AUDIT_MODEL is empty"
    if endpoint.provider == "anthropic":
        return False, "model listing is not supported for anthropic; skipping check"
    try:
        with httpx.Client(transport=transport, timeout=timeout) as client:
            response = client.get(endpoint.models_url, headers=endpoint.headers)
    except httpx.HTTPError as exc:
        return False, f"cannot reach {endpoint.models_url}: {type(exc).__name__}"
    if response.status_code == 401:
        return False, f"the provider rejected the key (HTTP 401); check {CONVENTIONAL_KEYS.get(endpoint.provider, 'the API key environment variable')}"
    if response.status_code == 403:
        return False, "the provider refused the key (HTTP 403)"
    if not response.is_success:
        return False, f"model listing answered HTTP {response.status_code}"
    try:
        entries = response.json().get("data") or []
        names = {entry.get("id") for entry in entries if isinstance(entry, dict)}
    except (ValueError, AttributeError):
        return False, "model listing was not JSON with a data list"
    if endpoint.model in names:
        return True, f"model {endpoint.model} is available"
    nearest = ", ".join(sorted(name for name in names if isinstance(name, str))[:8])
    return False, f"model {endpoint.model} is not in the provider list; saw: {nearest}"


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
