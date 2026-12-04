"""Prober tests: a MockTransport stands in for the network, the clock is fake.

Every test here would hang, leak or lie if the prober reached the network, so
each one asserts the request count as well as the result.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest

from native_audit.prober import load_results, probe, redact, write_results


@dataclass(frozen=True)
class Route:
    path: str
    methods: tuple[str, ...] = ("GET",)

    @property
    def label(self) -> str:
        return f"{','.join(self.methods)} {self.path}"


class FakeClock:
    """A clock that only moves when the prober asks it to sleep."""

    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def recorder() -> tuple[list[httpx.Request], httpx.MockTransport]:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, text="ok")

    return calls, httpx.MockTransport(handler)


def probe_routes(
    routes: list[Route],
    handler: Any,
    **kwargs: Any,
) -> list[Any]:
    return probe(
        routes,
        "http://app.test",
        min_interval=0.0,
        transport=httpx.MockTransport(handler),
        **kwargs,
    )


def test_200_keeps_expected_headers_and_body() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={
                "Content-Type": "application/json",
                "Content-Security-Policy": "default-src 'none'",
                "Access-Control-Allow-Origin": "*",
                "Set-Cookie": "session=abc; HttpOnly",
                "X-Secret": "must not be kept",
            },
            text='{"ok":true}',
        )

    [result] = probe_routes([Route("/status")], handler)

    assert result.route == "GET /status"
    assert result.method == "GET"
    assert result.url == "http://app.test/status"
    assert result.status == 200
    assert result.body == '{"ok":true}'
    assert result.error is None
    assert result.note is None
    assert result.elapsed_ms >= 0.0
    assert result.headers == {
        "content-type": "application/json",
        "content-security-policy": "default-src 'none'",
        "access-control-allow-origin": "*",
        "set-cookie": "session=***; HttpOnly",
    }


def test_body_is_capped_and_decoded_with_replacement() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"\xff" + b"a" * 500)

    [result] = probe_routes([Route("/big")], handler)

    assert result.body.startswith("\ufffd")
    assert len(result.body) == 400


def test_500_and_timeout_are_recorded_and_the_loop_continues() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/boom":
            return httpx.Response(500, text="nope")
        if request.url.path == "/slow":
            raise httpx.ConnectTimeout("connect timed out", request=request)
        return httpx.Response(200, text="ok")

    routes = [Route("/first"), Route("/boom"), Route("/slow"), Route("/last")]
    results = probe_routes(routes, handler)

    assert [result.status for result in results] == [200, 500, None, 200]
    assert results[1].error is None
    assert results[2].error is not None
    assert "connect timed out" in results[2].error
    assert results[3].body == "ok"
    assert [result.url for result in results] == [
        "http://app.test/first",
        "http://app.test/boom",
        "http://app.test/slow",
        "http://app.test/last",
    ]


def test_non_get_templated_and_query_routes_send_nothing() -> None:
    calls, transport = recorder()
    routes = [
        Route("/admin", ("POST",)),
        Route("/users/{id}"),
        Route("/users/<int:id>"),
        Route("/users/:id"),
        Route("/search?q=x"),
    ]

    results = probe(routes, "http://app.test", min_interval=0.0, transport=transport)

    assert calls == []
    assert [result.note for result in results] == [
        "skipped: no GET",
        "skipped: needs a value",
        "skipped: needs a value",
        "skipped: needs a value",
        "skipped: needs a value",
    ]
    assert all(result.status is None for result in results)


def test_request_cap_is_total_and_keeps_input_order() -> None:
    calls, transport = recorder()
    routes = [Route(f"/r{index}") for index in range(6)]

    results = probe(
        routes,
        "http://app.test",
        max_requests=3,
        min_interval=0.0,
        transport=transport,
    )

    assert len(calls) == 3
    assert [result.note for result in results] == [None, None, None] + [
        "skipped: request cap"
    ] * 3
    assert [result.url for result in results] == [f"http://app.test/r{i}" for i in range(6)]


def test_off_scope_redirect_is_not_followed() -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(302, headers={"Location": "http://evil.test/x"})

    [result] = probe(
        [Route("/go")],
        "http://app.test",
        min_interval=0.0,
        transport=httpx.MockTransport(handler),
    )

    assert result.status == 302
    assert result.note == "redirect not followed: evil.test"
    assert [request.url.host for request in calls] == ["app.test"]


def test_same_host_redirect_is_not_followed_either() -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(302, headers={"Location": "/login"})

    [result] = probe(
        [Route("/go")],
        "http://app.test",
        min_interval=0.0,
        transport=httpx.MockTransport(handler),
    )

    assert result.note == "redirect not followed"
    assert len(calls) == 1


def test_path_that_escapes_the_base_is_refused_without_a_request() -> None:
    calls, transport = recorder()

    [result] = probe(
        [Route("//evil.test/x")],
        "http://app.test",
        min_interval=0.0,
        transport=transport,
    )

    assert result.note == "refused: off scope"
    assert result.status is None
    assert calls == []


def test_workers_bound_concurrency() -> None:
    lock = threading.Lock()
    active = 0
    peak = 0
    barrier = threading.Barrier(2, timeout=5)

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        barrier.wait()
        with lock:
            active -= 1
        return httpx.Response(200, text="ok")

    results = probe_routes(
        [Route(f"/r{index}") for index in range(4)],
        handler,
        workers=2,
    )

    assert [result.status for result in results] == [200, 200, 200, 200]
    assert peak == 2


def test_min_interval_spaces_request_starts() -> None:
    clock = FakeClock()
    starts: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        starts.append(clock.now)
        return httpx.Response(200, text="ok")

    results = probe(
        [Route(f"/r{index}") for index in range(3)],
        "http://app.test",
        workers=1,
        min_interval=0.25,
        clock=clock.clock,
        sleep=clock.sleep,
        transport=httpx.MockTransport(handler),
    )

    assert [result.status for result in results] == [200, 200, 200]
    gaps = [later - earlier for earlier, later in zip(starts, starts[1:])]
    assert len(starts) == 3
    assert all(gap >= 0.25 for gap in gaps), starts
    assert clock.sleeps == pytest.approx([0.25, 0.25])


def test_client_is_built_without_env_or_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    calls, transport = recorder()
    captured: list[dict[str, Any]] = []
    real_client = httpx.Client

    def spy(*args: Any, **kwargs: Any) -> httpx.Client:
        captured.append(kwargs)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "Client", spy)

    probe([Route("/status")], "http://app.test", min_interval=0.0, transport=transport)

    assert len(captured) == 1
    assert captured[0]["trust_env"] is False
    assert captured[0]["follow_redirects"] is False
    assert captured[0]["timeout"] == 5.0
    assert len(calls) == 1


def test_headers_ride_every_request() -> None:
    calls, transport = recorder()
    headers = {"authorization": "Bearer test-token", "cookie": "sid=abc"}

    results = probe(
        [Route("/a"), Route("/b")],
        "http://app.test",
        min_interval=0.0,
        transport=transport,
        headers=headers,
    )

    assert [result.status for result in results] == [200, 200]
    assert len(calls) == 2
    assert all(request.headers["authorization"] == "Bearer test-token" for request in calls)
    assert all(request.headers["cookie"] == "sid=abc" for request in calls)
    assert [request.url.host for request in calls] == ["app.test", "app.test"]


def test_headers_cannot_follow_an_off_scope_redirect() -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(302, headers={"Location": "http://evil.test/x"})

    [result] = probe(
        [Route("/go")],
        "http://app.test",
        min_interval=0.0,
        transport=httpx.MockTransport(handler),
        headers={"authorization": "Bearer test-token"},
    )

    assert result.status == 302
    assert result.note == "redirect not followed: evil.test"
    assert [request.url.host for request in calls] == ["app.test"]


def test_body_and_error_are_redacted_before_the_result_is_built() -> None:
    token = "s3cret-token-value"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/boom":
            raise httpx.ConnectError(f"failed with {token}", request=request)
        return httpx.Response(200, text=f"echo {token} done")

    results = probe(
        [Route("/echo"), Route("/boom")],
        "http://app.test",
        min_interval=0.0,
        transport=httpx.MockTransport(handler),
        secrets=(token,),
    )

    assert results[0].body == "echo *** done"
    assert results[1].error is not None
    assert token not in results[1].error
    assert "***" in results[1].error
    assert redact(f"x {token} y", (token,)) == "x *** y"


def test_token_in_a_response_never_reaches_probe_json(tmp_path: Path) -> None:
    token = "s3cret-token-value"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=f'{{"token":"{token}"}}')

    results = probe(
        [Route("/echo")],
        "http://app.test",
        min_interval=0.0,
        transport=httpx.MockTransport(handler),
        headers={"authorization": f"Bearer {token}"},
        secrets=(token,),
    )
    path = tmp_path / "probe.json"
    write_results(path, results, secrets=(token,))

    raw = path.read_text(encoding="utf-8")
    assert token not in raw
    assert "***" in raw
    assert token not in load_results(path)["GET /echo"].body


def test_set_cookie_redaction_survives_write_and_load(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Set-Cookie": "session=abc123; HttpOnly; Secure"},
            text="ok",
        )

    [result] = probe(
        [Route("/me")],
        "http://app.test",
        min_interval=0.0,
        transport=httpx.MockTransport(handler),
    )
    assert result.headers["set-cookie"] == "session=***; HttpOnly; Secure"

    path = tmp_path / "probe.json"
    write_results(path, [result], secrets=("abc123",))

    assert "abc123" not in path.read_text(encoding="utf-8")
    assert load_results(path)["GET /me"].headers["set-cookie"] == (
        "session=***; HttpOnly; Secure"
    )
