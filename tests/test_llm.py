"""LLM client tests: httpx.MockTransport only. No test touches the network."""

from __future__ import annotations

import json

import httpx
import pytest

from native_audit.llm import (
    DEFAULT_ANTHROPIC_BASE,
    DEFAULT_OLLAMA_BASE,
    Endpoint,
    LimitExceeded,
    LLMClient,
    LLMError,
    probe,
)


def _recorder(payloads: list[dict]) -> tuple[list[httpx.Request], httpx.MockTransport]:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=payloads[min(len(requests) - 1, len(payloads) - 1)])

    return requests, httpx.MockTransport(handler)


def _ollama_reply(text: str = "ok", prompt: int = 10, completion: int = 5) -> dict:
    return {
        "choices": [{"message": {"role": "assistant", "content": text}}],
        "usage": {"prompt_tokens": prompt, "completion_tokens": completion},
    }


def _anthropic_reply(text: str = "ok", prompt: int = 10, completion: int = 5) -> dict:
    return {
        "content": [{"type": "text", "text": text}],
        "usage": {"input_tokens": prompt, "output_tokens": completion},
    }


def test_url_shape_ollama_default() -> None:
    endpoint = Endpoint("ollama", DEFAULT_OLLAMA_BASE, model="qwen2.5-coder")
    assert endpoint.url == "http://localhost:11434/v1/chat/completions"
    assert endpoint.is_local


def test_url_shape_openai_compatible() -> None:
    assert Endpoint("openai", "https://api.openai.com").url == "https://api.openai.com/v1/chat/completions"
    # A base that already ends in /v1 must not double the segment.
    assert (
        Endpoint("openai", "https://openrouter.ai/api/v1").url
        == "https://openrouter.ai/api/v1/chat/completions"
    )


def test_url_shape_anthropic_and_headers() -> None:
    endpoint = Endpoint("anthropic", DEFAULT_ANTHROPIC_BASE, model="claude", api_key="sk-test")
    assert endpoint.url == "https://api.anthropic.com/v1/messages"
    assert endpoint.headers["x-api-key"] == "sk-test"
    assert "anthropic-version" in endpoint.headers
    assert "sk-test" not in endpoint.describe()


def test_client_posts_to_provider_url() -> None:
    requests, transport = _recorder([_anthropic_reply()])
    endpoint = Endpoint("anthropic", DEFAULT_ANTHROPIC_BASE, model="claude", api_key="sk-test")
    with LLMClient(endpoint, transport=transport) as client:
        client.chat([{"role": "user", "content": "hi"}], system="be brief")

    assert len(requests) == 1
    assert str(requests[0].url) == "https://api.anthropic.com/v1/messages"
    body = json.loads(requests[0].read())
    assert body["system"] == "be brief"
    assert body["max_tokens"] == 1024
    assert body["messages"] == [{"role": "user", "content": "hi"}]


def test_usage_accumulates_across_turns() -> None:
    _, transport = _recorder([_ollama_reply(prompt=10, completion=5), _ollama_reply(prompt=20, completion=10)])
    endpoint = Endpoint("ollama", DEFAULT_OLLAMA_BASE, model="qwen2.5-coder")
    with LLMClient(endpoint, transport=transport) as client:
        assert client.chat([{"role": "user", "content": "one"}]) == "ok"
        assert client.chat([{"role": "user", "content": "two"}]) == "ok"
        assert client.turns == 2
        assert client.usage.input_tokens == 30
        assert client.usage.output_tokens == 15
        assert client.usage.total_tokens == 45


def test_anthropic_usage_field_names() -> None:
    _, transport = _recorder([_anthropic_reply(prompt=7, completion=3)])
    endpoint = Endpoint("anthropic", DEFAULT_ANTHROPIC_BASE, model="claude")
    with LLMClient(endpoint, transport=transport) as client:
        client.chat([{"role": "user", "content": "hi"}])
        assert client.usage.input_tokens == 7
        assert client.usage.output_tokens == 3


def test_max_turns_stops_before_the_next_call() -> None:
    requests, transport = _recorder([_ollama_reply()])
    endpoint = Endpoint("ollama", DEFAULT_OLLAMA_BASE, model="qwen2.5-coder")
    with LLMClient(endpoint, transport=transport, max_turns=1) as client:
        client.chat([{"role": "user", "content": "one"}])
        with pytest.raises(LimitExceeded):
            client.chat([{"role": "user", "content": "two"}])

    assert len(requests) == 1


def test_max_turns_zero_makes_no_request() -> None:
    requests, transport = _recorder([_ollama_reply()])
    endpoint = Endpoint("ollama", DEFAULT_OLLAMA_BASE, model="qwen2.5-coder")
    with LLMClient(endpoint, transport=transport, max_turns=0) as client:
        with pytest.raises(LimitExceeded):
            client.chat([{"role": "user", "content": "one"}])

    assert requests == []


def test_max_cost_stops_before_the_next_call() -> None:
    requests, transport = _recorder([_ollama_reply(prompt=3, completion=0)])
    endpoint = Endpoint("openai", "https://api.openai.com", model="m", api_key="k")
    # $1 per input token, so one three-token call already exceeds the budget.
    with LLMClient(
        endpoint, transport=transport, max_cost=2.0, input_price=1_000_000, output_price=1_000_000
    ) as client:
        client.chat([{"role": "user", "content": "one"}])
        assert client.spent_usd == 3.0
        with pytest.raises(LimitExceeded):
            client.chat([{"role": "user", "content": "two"}])

    assert len(requests) == 1


def test_from_env_defaults_to_local_ollama() -> None:
    endpoint = Endpoint.from_env({})
    assert endpoint.provider == "ollama"
    assert endpoint.base_url == DEFAULT_OLLAMA_BASE
    assert endpoint.api_key is None
    assert endpoint.url.endswith("/v1/chat/completions")


def test_from_env_openai_needs_explicit_base() -> None:
    with pytest.raises(LLMError):
        Endpoint.from_env({"NATIVE_AUDIT_LLM_PROVIDER": "openai"})


def test_from_env_reads_provider_key_without_exposing_it() -> None:
    endpoint = Endpoint.from_env(
        {
            "NATIVE_AUDIT_LLM_PROVIDER": "anthropic",
            "NATIVE_AUDIT_LLM_MODEL": "claude",
            "ANTHROPIC_API_KEY": "sk-ant-test",
        }
    )
    assert endpoint.api_key == "sk-ant-test"
    assert "sk-ant-test" not in endpoint.describe()


def test_from_env_rejects_unknown_provider() -> None:
    with pytest.raises(LLMError):
        Endpoint.from_env({"NATIVE_AUDIT_LLM_PROVIDER": "litellm"})


def test_probe_answers_on_local_ollama() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/tags"
        return httpx.Response(200, json={"models": []})

    ok, detail = probe(Endpoint("ollama", DEFAULT_OLLAMA_BASE), transport=httpx.MockTransport(handler))
    assert ok
    assert "reachable" in detail


def test_probe_reports_a_down_ollama() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    ok, detail = probe(Endpoint("ollama", DEFAULT_OLLAMA_BASE), transport=httpx.MockTransport(handler))
    assert not ok
    assert "not running" in detail


def test_probe_never_leaves_localhost() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"probe made a network call: {request.url}")

    ok, detail = probe(
        Endpoint("openai", "https://api.openai.com", model="m"), transport=httpx.MockTransport(handler)
    )
    assert not ok
    assert "localhost only" in detail
