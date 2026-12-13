"""LLM client tests: httpx.MockTransport only. No test touches the network."""

from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from native_audit.llm import (
    DEFAULT_ANTHROPIC_BASE,
    DEFAULT_GROQ_BASE,
    DEFAULT_HOSTED_PRICES,
    DEFAULT_MAX_TOKENS,
    DEFAULT_OLLAMA_BASE,
    DEFAULT_OPENCODE_GO_BASE,
    DEFAULT_OPENCODE_GO_MODEL,
    DEFAULT_OPENROUTER_BASE,
    GROQ_PRICES,
    Endpoint,
    LimitExceeded,
    LLMClient,
    LLMError,
    guard_prices,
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
    # $1 per token. "one" plus framing bounds the first call at 1046 tokens
    # ($1046); after the actual 3-token spend, the next bound no longer fits.
    with LLMClient(
        endpoint, transport=transport, max_cost=1046.5, input_price=1_000_000, output_price=1_000_000
    ) as client:
        client.chat([{"role": "user", "content": "one"}])
        assert client.spent_usd == 3.0
        assert client.reserved_usd == 0.0
        with pytest.raises(LimitExceeded):
            client.chat([{"role": "user", "content": "two"}])

    assert len(requests) == 1


def test_framing_bound_refuses_before_any_request() -> None:
    requests, transport = _recorder([_ollama_reply(prompt=4, completion=0)])
    endpoint = Endpoint("openai", "https://api.openai.com", model="m", api_key="k")

    # One content character still carries framing: (2 * 1 + 16) tokens at $1/M
    # is $0.000018. A chars/4 estimate would admit it; the bound must not.
    with LLMClient(
        endpoint, transport=transport, max_cost=0.00001, input_price=1.0, output_price=0.0
    ) as client:
        with pytest.raises(LimitExceeded, match="max cost"):
            client.chat([{"role": "user", "content": "x"}])
        assert client.reserved_usd == 0.0
        assert client.exhausted is False

    assert requests == []


def test_over_bound_response_trips_the_hard_stop() -> None:
    requests, transport = _recorder([_ollama_reply(prompt=1000, completion=0)])
    endpoint = Endpoint("openai", "https://api.openai.com", model="m", api_key="k")

    # The bound admits the call; the provider reports 1000 input tokens and
    # the actual cost lands far past the cap.
    with LLMClient(
        endpoint, transport=transport, max_cost=0.00006, input_price=3.0, output_price=0.0
    ) as client:
        with pytest.raises(LimitExceeded, match="after call; run stopped"):
            client.chat([{"role": "user", "content": "x"}])
        assert client.exhausted is True
        assert client.spent_usd > client.max_cost
        assert client.reserved_usd == 0.0
        with pytest.raises(LimitExceeded, match="cap exhausted; no further calls"):
            client.chat([{"role": "user", "content": "x"}])

    assert len(requests) == 1


def test_cap_below_one_reservation_refuses_before_any_request() -> None:
    requests, transport = _recorder([_ollama_reply()])
    endpoint = Endpoint("openai", "https://api.openai.com", model="m", api_key="k")

    with LLMClient(
        endpoint, transport=transport, max_cost=0.0001, input_price=3.0, output_price=15.0
    ) as client:
        with pytest.raises(LimitExceeded, match="max cost"):
            client.chat([{"role": "user", "content": "hi"}])
        assert client.reserved_usd == 0.0

    assert requests == []


def test_cost_reservation_releases_the_difference() -> None:
    _, transport = _recorder([_ollama_reply(prompt=10, completion=5)])
    endpoint = Endpoint("openai", "https://api.openai.com", model="m", api_key="k")

    with LLMClient(
        endpoint, transport=transport, max_cost=1.0, input_price=3.0, output_price=15.0
    ) as client:
        client.chat([{"role": "user", "content": "hi"}])
        expected = (3.0 * 10 + 15.0 * 5) / 1_000_000
        assert client.reserved_usd == 0.0
        assert client.spent_usd == pytest.approx(expected)
        assert client.spent_usd < 0.015  # below the released worst case


def test_four_concurrent_calls_never_cross_the_cap() -> None:
    requests, transport = _recorder([_ollama_reply(prompt=10, completion=5)])
    endpoint = Endpoint("openai", "https://api.openai.com", model="m", api_key="k")

    def call(client: LLMClient) -> bool:
        try:
            client.chat([{"role": "user", "content": "hello"}])
            return True
        except LimitExceeded:
            return False

    with LLMClient(
        endpoint,
        transport=transport,
        max_cost=0.001,
        input_price=0.15,
        output_price=0.75,
    ) as client:
        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(call, [client] * 4))
        assert client.reserved_usd == 0.0
        assert client.spent_usd <= 0.001
        assert len(requests) <= 4

    assert any(outcomes)


def test_local_prices_are_free_under_a_cost_cap() -> None:
    requests, transport = _recorder([_ollama_reply(prompt=100, completion=50)])
    endpoint = Endpoint("ollama", DEFAULT_OLLAMA_BASE, model="qwen2.5-coder")

    with LLMClient(endpoint, transport=transport, max_cost=0.0) as client:
        assert client.chat([{"role": "user", "content": "hi"}]) == "ok"
        assert client.spent_usd == 0.0
        assert client.reserved_usd == 0.0

    assert len(requests) == 1


def test_conforming_parallel_calls_stay_within_the_cap() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        time.sleep(0.05)
        # Conforming provider: prompt at 4 chars/token, completion == max_tokens.
        return httpx.Response(200, json=_ollama_reply(prompt=1, completion=1024))

    endpoint = Endpoint("openai", "https://api.openai.com", model="m", api_key="k")

    def call(client: LLMClient) -> bool:
        try:
            client.chat([{"role": "user", "content": "abcd"}])
            return True
        except LimitExceeded:
            return False

    with LLMClient(
        endpoint,
        transport=httpx.MockTransport(handler),
        max_cost=0.001,
        input_price=0.15,
        output_price=0.75,
    ) as client:
        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(call, [client] * 4))
        assert outcomes.count(True) >= 1, "no call was admitted under the cap"
        assert client.spent_usd <= 0.001
        assert client.reserved_usd == 0.0

    assert len(requests) == outcomes.count(True)


def test_oversized_response_stops_the_run_after_one_call() -> None:
    requests, transport = _recorder([_ollama_reply(prompt=1, completion=2250)])
    endpoint = Endpoint("openai", "https://api.openai.com", model="m", api_key="k")

    with LLMClient(
        endpoint,
        transport=transport,
        max_cost=0.05,
        input_price=0.0,
        output_price=40.0,
    ) as client:
        # The reservation covers 1024 output tokens (0.04096 <= 0.05); the
        # provider returns 2250, charged at 0.09, so the hard stop fires.
        with pytest.raises(LimitExceeded, match="after call; run stopped"):
            client.chat([{"role": "user", "content": "abcd"}])
        assert client.spent_usd == pytest.approx(0.09)
        assert client.spent_usd > client.max_cost
        assert client.exhausted is True
        assert client.reserved_usd == 0.0
        with pytest.raises(LimitExceeded, match="cap exhausted; no further calls"):
            client.chat([{"role": "user", "content": "abcd"}])

    assert len(requests) == 1


def test_input_only_priced_parallel_calls_stay_within_the_cap() -> None:
    requests: list[httpx.Request] = []
    content = "x" * 40

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        time.sleep(0.05)
        # A provider at the bound: one token per character of prompt.
        return httpx.Response(200, json=_ollama_reply(prompt=len(content), completion=1))

    endpoint = Endpoint("openai", "https://api.openai.com", model="m", api_key="k")

    def call(client: LLMClient) -> bool:
        try:
            client.chat([{"role": "user", "content": content}])
            return True
        except LimitExceeded:
            return False

    # 40 chars plus framing reserves 96 tokens at $10/M ($0.00096), so the cap
    # admits one call. A chars/4 estimate would admit four and overspend.
    with LLMClient(
        endpoint,
        transport=httpx.MockTransport(handler),
        max_cost=0.001,
        input_price=10.0,
        output_price=0.0,
    ) as client:
        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(call, [client] * 4))
        assert outcomes.count(True) >= 1
        assert client.spent_usd <= 0.001
        assert client.reserved_usd == 0.0

    assert len(requests) == outcomes.count(True)


def test_every_provider_payload_carries_max_tokens() -> None:
    providers = (
        ("openrouter", DEFAULT_OPENROUTER_BASE),
        ("opencode-go", DEFAULT_OPENCODE_GO_BASE),
        ("groq", DEFAULT_GROQ_BASE),
        ("openai", "https://api.openai.com"),
        ("anthropic", DEFAULT_ANTHROPIC_BASE),
    )
    for provider, base in providers:
        with LLMClient(Endpoint(provider, base, model="m", api_key="k")) as client:
            payload = client._payload([{"role": "user", "content": "hi"}], "sys")
        assert payload["max_tokens"] == DEFAULT_MAX_TOKENS, provider


def test_two_crossing_calls_raise_one_stop_and_one_discard() -> None:
    barrier = threading.Barrier(2, timeout=5)
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        try:
            barrier.wait()
        except threading.BrokenBarrierError:
            pass
        return httpx.Response(200, json=_ollama_reply(prompt=1000, completion=0))

    endpoint = Endpoint("openai", "https://api.openai.com", model="m", api_key="k")

    def call(client: LLMClient) -> str | None:
        try:
            client.chat([{"role": "user", "content": "x"}])
            return None
        except LimitExceeded as exc:
            return str(exc)

    with LLMClient(
        endpoint,
        transport=httpx.MockTransport(handler),
        max_cost=0.0002,
        input_price=3.0,
        output_price=0.0,
    ) as client:
        with ThreadPoolExecutor(max_workers=2) as pool:
            messages = [message for message in pool.map(call, [client] * 2) if message]
        assert client.exhausted is True
        assert client.reserved_usd == 0.0
        with pytest.raises(LimitExceeded, match="cap exhausted; no further calls"):
            client.chat([{"role": "user", "content": "x"}])

    assert len(requests) == 2, "the post-exhaustion call must not be dispatched"
    assert sum("after call; run stopped" in message for message in messages) == 1
    assert sum("response discarded" in message for message in messages) == 1


def test_reservation_is_zero_after_success_refusal_and_error() -> None:
    endpoint = Endpoint("openai", "https://api.openai.com", model="m", api_key="k")

    _, transport = _recorder([_ollama_reply(prompt=1, completion=1)])
    with LLMClient(
        endpoint, transport=transport, max_cost=1.0, input_price=0.15, output_price=0.75
    ) as client:
        client.chat([{"role": "user", "content": "abcd"}])
        assert client.reserved_usd == 0.0

    _, transport = _recorder([_ollama_reply()])
    with LLMClient(
        endpoint, transport=transport, max_cost=0.0001, input_price=3.0, output_price=15.0
    ) as client:
        with pytest.raises(LimitExceeded):
            client.chat([{"role": "user", "content": "abcd"}])
        assert client.reserved_usd == 0.0

    def failing(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    with LLMClient(
        endpoint,
        transport=httpx.MockTransport(failing),
        max_cost=1.0,
        input_price=0.15,
        output_price=0.75,
    ) as client:
        with pytest.raises(httpx.ConnectError):
            client.chat([{"role": "user", "content": "abcd"}])
        assert client.reserved_usd == 0.0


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


def test_guard_prices_fail_closed_for_an_unpriced_hosted_provider() -> None:
    openrouter = Endpoint("openrouter", DEFAULT_OPENROUTER_BASE, model="vendor/unknown", api_key="k")
    assert guard_prices(openrouter) == DEFAULT_HOSTED_PRICES
    assert DEFAULT_HOSTED_PRICES == (3.0, 15.0)

    local = Endpoint("ollama", DEFAULT_OLLAMA_BASE, model="qwen2.5-coder")
    assert guard_prices(local) == (0.0, 0.0)

    groq = Endpoint("groq", DEFAULT_GROQ_BASE, model="openai/gpt-oss-120b", api_key="k")
    assert guard_prices(groq) == GROQ_PRICES["openai/gpt-oss-120b"]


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

def test_opencode_go_from_env_defaults_and_session_header() -> None:
    endpoint = Endpoint.from_env({}, provider="opencode-go")
    assert endpoint.base_url == DEFAULT_OPENCODE_GO_BASE
    assert endpoint.model == DEFAULT_OPENCODE_GO_MODEL
    assert endpoint.session_id
    headers = endpoint.headers
    assert headers["x-opencode-session"] == endpoint.session_id
    assert "authorization" not in headers
    keyed = Endpoint.from_env({"NATIVE_AUDIT_LLM_API_KEY": "k"}, provider="opencode-go")
    assert keyed.headers["authorization"] == "Bearer k"


def test_opencode_go_session_is_stable_per_endpoint() -> None:
    first = Endpoint("opencode-go", DEFAULT_OPENCODE_GO_BASE, model="m")
    second = Endpoint("opencode-go", DEFAULT_OPENCODE_GO_BASE, model="m")
    assert first.headers["x-opencode-session"] == first.headers["x-opencode-session"]
    assert first.session_id != second.session_id


def test_other_providers_send_no_session_header() -> None:
    endpoint = Endpoint("groq", DEFAULT_GROQ_BASE, model="m", api_key="k")
    assert "x-opencode-session" not in endpoint.headers
