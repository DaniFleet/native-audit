"""CDP bridge tests: a fake browser, no sockets, no Chrome.

The fake speaks just enough protocol: it answers commands, emits a document
response and a load event on navigation, and returns a scripted page
payload. Every boundary the module claims (loopback only, one navigation to
the target, values never exported) is asserted against what the fake saw.
"""

from __future__ import annotations

import json
from collections import deque
from pathlib import Path

import pytest

from native_audit.browser_bridge import (
    BrowserError,
    BrowserReport,
    _clean_paths,
    _endpoint,
    discover,
    write_browser_report,
)
from urllib.parse import urlsplit

BASE = "http://127.0.0.1:8000"
CDP = "http://127.0.0.1:9222"


class FakeConn:
    """A websocket stand-in driven by the commands it receives."""

    def __init__(
        self,
        *,
        paths: list,
        headers: dict[str, str] | None = None,
        document_url: str = BASE + "/",
        fail_evaluate: bool = False,
        fire_load: bool = True,
        bad_reply: bool = False,
        nav_reply: str = "ok",
    ) -> None:
        self.paths = paths
        self.headers = headers or {}
        self.document_url = document_url
        self.fire_load = fire_load
        self.nav_reply = nav_reply
        self.bad_reply = bad_reply
        self.fail_evaluate = fail_evaluate
        self.sent: list[dict] = []
        self.queue: deque[str] = deque()

    def __enter__(self) -> "FakeConn":
        return self

    def __exit__(self, *exc_info: object) -> None:
        return None

    def _push(self, message: dict) -> None:
        self.queue.append(json.dumps(message))

    def send(self, text: str) -> None:
        message = json.loads(text)
        self.sent.append(message)
        if self.bad_reply:
            self._push({"id": []})
            return
        identifier = message["id"]
        method = message["method"]
        if method == "Page.navigate":
            if self.nav_reply == "error":
                self._push({"id": identifier, "result": {"errorText": "fixture"}})
            elif self.nav_reply == "list":
                self._push({"id": identifier, "result": []})
            else:
                self._push({"id": identifier, "result": {"frameId": "F1"}})
            self._push(
                {
                    "method": "Network.responseReceived",
                    "params": {
                        "type": "Document",
                        "response": {
                            "url": self.document_url,
                            "status": 200,
                            "headers": self.headers,
                        },
                    },
                }
            )
            if self.fire_load:
                self._push({"method": "Page.loadEventFired", "params": {}})
        elif method == "Runtime.evaluate":
            if self.fail_evaluate:
                self._push(
                    {
                        "id": identifier,
                        "result": {"result": {"type": "object"}, "exceptionDetails": {}},
                    }
                )
            else:
                self._push(
                    {
                        "id": identifier,
                        "result": {
                            "result": {
                                "type": "object",
                                "value": {"href": self.document_url, "paths": self.paths},
                            }
                        },
                    }
                )
        else:
            self._push({"id": identifier, "result": {}})

    def recv(self, timeout: float | None = None) -> str:
        if not self.queue:
            raise TimeoutError
        return self.queue.popleft()

    def methods(self) -> list[str]:
        return [message["method"] for message in self.sent]

    def params_for(self, method: str) -> dict:
        return next(m["params"] for m in self.sent if m["method"] == method)


def _http(targets: list[dict], calls: list[tuple[str, str]], close_status: int = 200, new_id: object = "T-new", new_ws: str | None = None):
    def handler(method: str, url: str, timeout: float) -> tuple[int, bytes]:
        calls.append((method, url))
        if url.endswith("/json/list"):
            return 200, json.dumps(targets).encode()
        if "/json/new" in url:
            target = {
                "type": "page",
                "url": "about:blank",
                "webSocketDebuggerUrl": new_ws or "ws://127.0.0.1:9222/devtools/page/T-new",
            }
            if new_id is not None:
                target["id"] = new_id
            return 200, json.dumps(target).encode()
        if "/json/close/" in url:
            return close_status, b"Target is closing"
        return 404, b"nope"

    return handler

    return handler


def _connect(conn: FakeConn, seen: list[str]):
    def opener(url: str, timeout: float) -> FakeConn:
        seen.append(url)
        return conn

    return opener


def _page(url: str = BASE + "/") -> dict:
    return {
        "id": "T1",
        "type": "page",
        "url": url,
        "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/page/T1",
    }


def test_endpoint_must_be_loopback_http_without_credentials() -> None:
    assert _endpoint(CDP).authority == "127.0.0.1:9222"
    assert _endpoint("http://localhost").port == 9222
    assert _endpoint("http://[::1]:9222").authority == "[::1]:9222"

    refused = [
        "http://example.com:9222",
        "http://192.168.1.5:9222",
        "ws://127.0.0.1:9222",
        "http://user:hunter2@127.0.0.1:9222",
        "http://127.0.0.1:9222/evil",
        "http://127.0.0.1:notaport",
        "127.0.0.1:9222",
    ]
    for value in refused:
        with pytest.raises(BrowserError) as caught:
            _endpoint(value)
        assert "hunter2" not in str(caught.value), "a refused endpoint is never echoed"


def test_discover_attaches_to_same_origin_page_and_never_opens_a_tab() -> None:
    calls: list[tuple[str, str]] = []
    seen: list[str] = []
    conn = FakeConn(
        paths=["/settings", "/api/client-report", "/static/app.js", "/settings"],
        headers={"Content-Security-Policy": "default-src 'self'"},
    )

    report = discover(
        CDP,
        BASE,
        http_request=_http([_page()], calls),
        connect=_connect(conn, seen),
    )

    assert seen == ["ws://127.0.0.1:9222/devtools/page/T1"]
    assert all("/json/new" not in url for _, url in calls), "the operator's tab is reused"
    assert all("/json/close" not in url for _, url in calls), "and never closed"
    assert report.created is False
    assert report.endpoint == "127.0.0.1:9222"
    assert report.page_url == BASE
    assert report.paths == ("/api/client-report", "/settings"), "assets out, dupes out, sorted"
    assert report.observations == (), "no navigation, so no document response was observed"
    assert "Page.navigate" not in conn.methods()


def test_discover_creates_and_closes_a_tab_when_no_page_matches() -> None:
    calls: list[tuple[str, str]] = []
    conn = FakeConn(paths=["/only-in-js"])

    report = discover(
        CDP,
        BASE,
        http_request=_http([_page("https://127.0.0.1:8000/other")], calls),
        connect=_connect(conn, []),
    )

    new_calls = [(m, u) for m, u in calls if "/json/new" in u]
    assert len(new_calls) == 1 and new_calls[0][0] == "PUT", "Chrome removed GET /json/new"
    assert report.created is True
    assert any(url.endswith("/json/close/T-new") for _, url in calls), "our tab is closed"
    assert report.paths == ("/only-in-js",)


def test_an_attached_tab_is_read_without_navigating() -> None:
    conn = FakeConn(paths=[])

    discover(CDP, BASE, http_request=_http([_page()], []), connect=_connect(conn, []))

    assert "Page.navigate" not in conn.methods(), "an operator tab is never navigated"
    assert conn.methods() == [
        "Page.enable",
        "Runtime.enable",
        "Network.enable",
        "Runtime.evaluate",
    ]
    evaluate = conn.params_for("Runtime.evaluate")
    assert "querySelectorAll" in evaluate["expression"]


def test_a_non_loopback_websocket_from_the_browser_is_refused() -> None:
    page = _page()
    page["webSocketDebuggerUrl"] = "ws://198.51.100.9:9222/devtools/page/T1"
    seen: list[str] = []

    with pytest.raises(BrowserError, match="non-loopback"):
        discover(CDP, BASE, http_request=_http([page], []), connect=_connect(FakeConn(paths=[]), seen))

    assert seen == [], "nothing connects to an address the browser invented"


def test_header_notes_keep_flags_never_values() -> None:
    conn = FakeConn(
        paths=[],
        headers={
            "Access-Control-Allow-Origin": "*",
            "Set-Cookie": "session=topsecretvalue; Path=/; HttpOnly; Secure; SameSite=Lax, theme=dark; SameSite=unexpected",
        },
    )

    report = discover(CDP, BASE, http_request=_http([], []), connect=_connect(conn, []))

    assert report.observations == (
        "csp: missing on the main document",
        "cors: wildcard origin on the main document",
        "cookie: session (HttpOnly, Secure, SameSite=Lax)",
        "cookie: theme (SameSite)",
    )
    assert "topsecretvalue" not in " ".join(report.observations)


def test_a_failed_evaluation_still_closes_the_tab_we_opened() -> None:
    calls: list[tuple[str, str]] = []
    conn = FakeConn(paths=[], fail_evaluate=True)

    with pytest.raises(BrowserError, match="could not read"):
        discover(CDP, BASE, http_request=_http([], calls), connect=_connect(conn, []))

    assert any(url.endswith("/json/close/T-new") for _, url in calls)


def test_an_unreachable_browser_is_a_refusal_not_a_traceback() -> None:
    def dead(method: str, url: str, timeout: float) -> tuple[int, bytes]:
        raise OSError("refused")

    with pytest.raises(BrowserError) as caught:
        discover(CDP, BASE, http_request=dead, connect=_connect(FakeConn(paths=[]), []))

    assert "--remote-debugging-port=9222" in str(caught.value), "the refusal names the fix"


def test_clean_paths_rechecks_origin_and_caps() -> None:
    base = urlsplit(BASE)

    cleaned = _clean_paths(
        [
            "/a",
            "http://127.0.0.1:8000/b",
            "http://127.0.0.1:9000/c",
            "https://evil.example/d",
            "/style.css",
            "/e.",
            "relative",
            42,
            "/z" * 300,
        ],
        base,
        2,
    )

    assert cleaned == ("/a", "/b"), "sorted, same-origin only, asset-free, capped"


def test_caller_secrets_are_scrubbed_from_the_report() -> None:
    conn = FakeConn(paths=["/settings"], headers={"Set-Cookie": "tok=sekret; HttpOnly"})

    report = discover(
        CDP,
        BASE,
        secrets=("sekret",),
        http_request=_http([], []),
        connect=_connect(conn, []),
    )

    assert "sekret" not in json.dumps(report.paths + report.observations)


def test_write_browser_report_is_atomic_and_scrubbed(tmp_path: Path) -> None:
    report = BrowserReport(
        endpoint="127.0.0.1:9222",
        page_url=BASE,
        created=True,
        paths=("/settings",),
        observations=("cookie: session (HttpOnly)",),
    )

    destination = write_browser_report(
        tmp_path / "deep" / "browser.json", report, secrets=("sekret",)
    )

    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert payload == {
        "created": True,
        "closed": True,
        "endpoint": "127.0.0.1:9222",
        "observations": ["cookie: session (HttpOnly)"],
        "page": BASE,
        "paths": ["/settings"],
    }
    assert [p.name for p in destination.parent.iterdir()] == ["browser.json"], "no temp left"


def test_navigation_uses_the_typed_entry_path() -> None:
    conn = FakeConn(paths=["/api/client-report"], document_url=BASE + "/spa")

    report = discover(
        CDP,
        BASE + "/spa",
        http_request=_http([], []),
        connect=_connect(conn, []),
    )

    assert conn.params_for("Page.navigate") == {"url": BASE + "/spa"}
    assert report.page_url == BASE
    assert report.paths == ("/api/client-report",)


def test_a_credentialed_target_is_refused() -> None:
    with pytest.raises(BrowserError, match="credentials"):
        discover(
            CDP,
            "http://user:hunter2@127.0.0.1:8000/spa",
            http_request=_http([], []),
            connect=_connect(FakeConn(paths=[]), []),
        )


def test_a_created_tab_that_never_loads_is_a_refusal() -> None:
    calls: list[tuple[str, str]] = []
    conn = FakeConn(paths=["/never-seen"], fire_load=False)

    with pytest.raises(BrowserError, match="did not finish loading"):
        discover(CDP, BASE, http_request=_http([], calls), connect=_connect(conn, []))

    assert any(url.endswith("/json/close/T-new") for _, url in calls), "our tab is still closed"


def test_a_malformed_reply_is_a_clean_refusal() -> None:
    conn = FakeConn(paths=[], bad_reply=True)

    with pytest.raises(BrowserError, match="malformed"):
        discover(CDP, BASE, http_request=_http([_page()], []), connect=_connect(conn, []))


def test_a_tab_we_cannot_close_is_reported_not_hidden() -> None:
    conn = FakeConn(paths=["/settings"])

    report = discover(
        CDP,
        BASE,
        http_request=_http([], [], close_status=500),
        connect=_connect(conn, []),
    )

    assert report.created is True
    assert report.closed is False, "the caller must learn the tab is still open"
    assert report.paths == ("/settings",), "discovery itself succeeded"


def test_an_operator_tab_on_another_path_is_never_stolen() -> None:
    calls: list[tuple[str, str]] = []
    seen: list[str] = []
    conn = FakeConn(paths=["/from-bridge-tab"])

    report = discover(
        CDP,
        BASE,
        http_request=_http([_page(BASE + "/draft")], calls),
        connect=_connect(conn, seen),
    )

    assert seen == ["ws://127.0.0.1:9222/devtools/page/T-new"], "the operator tab was not attached"
    assert report.created is True
    assert conn.params_for("Page.navigate") == {"url": BASE}


def test_an_empty_csp_header_counts_as_missing() -> None:
    conn = FakeConn(paths=[], headers={"Content-Security-Policy": "  "})

    report = discover(CDP, BASE, http_request=_http([], []), connect=_connect(conn, []))

    assert report.observations == ("csp: missing on the main document",)


def test_a_created_tab_without_an_id_cannot_claim_closed() -> None:
    calls: list[tuple[str, str]] = []
    conn = FakeConn(paths=["/settings"])

    report = discover(
        CDP,
        BASE,
        http_request=_http([], calls, new_id=None),
        connect=_connect(conn, []),
    )

    assert report.created is True
    assert report.closed is False, "no id means no close was ever attempted"
    assert not any("/json/close/" in url for _, url in calls)


def test_a_redirect_close_answer_does_not_count_as_closed() -> None:
    conn = FakeConn(paths=[])

    report = discover(
        CDP,
        BASE,
        http_request=_http([], [], close_status=302),
        connect=_connect(conn, []),
    )

    assert report.closed is False


def test_a_created_tab_with_an_unusable_websocket_is_still_closed() -> None:
    calls: list[tuple[str, str]] = []

    with pytest.raises(BrowserError, match="non-loopback"):
        discover(
            CDP,
            BASE,
            http_request=_http([], calls, new_ws="ws://198.51.100.9:9222/devtools/page/T-new"),
            connect=_connect(FakeConn(paths=[]), []),
        )

    assert any(url.endswith("/json/close/T-new") for _, url in calls), "cleanup runs even on refusal"


def test_a_navigation_error_reply_is_a_refusal() -> None:
    for reply in ("error", "list"):
        conn = FakeConn(paths=[], nav_reply=reply)
        with pytest.raises(BrowserError, match="navigation failed"):
            discover(CDP, BASE, http_request=_http([], []), connect=_connect(conn, []))


def test_cookie_splitting_handles_no_space_newline_and_quotes() -> None:
    from native_audit.browser_bridge import _cookie_notes

    assert _cookie_notes("a=x,b=y; Secure") == [
        "cookie: a (no flags)",
        "cookie: b (Secure)",
    ]
    joined = "a=x" + chr(10) + "b=y; Secure"
    assert _cookie_notes(joined) == ["cookie: a (no flags)", "cookie: b (Secure)"]
    quoted = "a=" + chr(34) + "x, sample=y" + chr(34) + "; Secure"
    assert _cookie_notes(quoted) == ["cookie: a (Secure)"]


def test_a_tab_on_a_different_fragment_is_not_the_entry_tab() -> None:
    seen: list[str] = []
    conn = FakeConn(paths=["/from-bridge-tab"])

    report = discover(
        CDP,
        BASE + "/x#b",
        http_request=_http([_page(BASE + "/x#a")], []),
        connect=_connect(conn, seen),
    )

    assert seen == ["ws://127.0.0.1:9222/devtools/page/T-new"]
    assert report.created is True
