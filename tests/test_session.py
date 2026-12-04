"""Session tests: HAR parsing, environment tokens, and redaction on the way out.

No network: the HAR is a temporary file and the one probe test uses
``httpx.MockTransport``. The tests assert both what is stored and what must
never appear in the stored bytes.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from native_audit.orchestrator import Route
from native_audit.prober import live_block, probe, write_results
from native_audit.session import Session, SessionError, from_env, load_har

ENV_NAME = "NATIVE_AUDIT_TEST_TOKEN"


def har_bytes(entries: list[dict[str, Any]]) -> bytes:
    return json.dumps({"log": {"entries": entries}}).encode("utf-8")


def request(url: str, **headers: str) -> dict[str, Any]:
    return {
        "request": {
            "url": url,
            "headers": [{"name": name, "value": value} for name, value in headers.items()],
        }
    }


def test_only_the_target_origin_contributes_headers(tmp_path: Path) -> None:
    path = tmp_path / "capture.har"
    path.write_bytes(
        har_bytes(
            [
                request(
                    "http://evil.test/login",
                    Authorization="Bearer evil-token",
                    Cookie="evil=1",
                ),
                request(
                    "http://app.test/first",
                    Authorization="Bearer first-token",
                    Cookie="sid=aaa",
                ),
                request(
                    "http://app.test/second",
                    Authorization="Bearer good-token",
                    Cookie="sid=bbb",
                ),
                request("https://app.test/secure", Authorization="Bearer wrong-scheme"),
            ]
        )
    )

    session = load_har(path, "http://app.test")

    assert session.source == "har"
    assert session.headers == {
        "authorization": "Bearer good-token",
        "cookie": "sid=bbb",
    }
    assert "evil-token" not in repr(session.headers)
    assert "wrong-scheme" not in repr(session.headers)
    assert "aaa" not in session.secrets
    assert "good-token" in " ".join(session.secrets)


def test_secrets_are_longest_first(tmp_path: Path) -> None:
    path = tmp_path / "capture.har"
    path.write_bytes(har_bytes([request("http://app.test/", Cookie="sid=abc; long=abcdef")]))

    session = load_har(path, "http://app.test")

    assert session.secrets == ("abcdef", "abc")


def test_blank_header_values_are_dropped(tmp_path: Path) -> None:
    path = tmp_path / "capture.har"
    path.write_bytes(
        har_bytes(
            [
                request("http://app.test/", Cookie="sid=abc"),
                request("http://app.test/blank", Authorization="   ", Cookie=" "),
            ]
        )
    )

    session = load_har(path, "http://app.test")

    assert session.headers == {}
    assert session.secrets == ()


def test_missing_har_is_refused(tmp_path: Path) -> None:
    with pytest.raises(SessionError) as caught:
        load_har(tmp_path / "absent.har", "http://app.test")

    message = str(caught.value)
    assert "cannot read the HAR file" in message
    assert "\n" not in message


def test_non_json_har_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "broken.har"
    path.write_text("not json at all", encoding="utf-8")

    with pytest.raises(SessionError) as caught:
        load_har(path, "http://app.test")

    message = str(caught.value)
    assert "not JSON" in message
    assert "\n" not in message


def test_har_without_log_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "no-log.har"
    path.write_text(json.dumps({"entries": []}), encoding="utf-8")

    with pytest.raises(SessionError) as caught:
        load_har(path, "http://app.test")

    message = str(caught.value)
    assert "no log" in message
    assert "\n" not in message


def test_har_with_no_matching_origin_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "other.har"
    path.write_bytes(har_bytes([request("http://other.test/", Cookie="sid=abc")]))

    with pytest.raises(SessionError) as caught:
        load_har(path, "http://app.test")

    message = str(caught.value)
    assert "no HAR entry matches" in message
    assert "\n" not in message


def test_env_token_becomes_a_bearer_header(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ENV_NAME, "abc123")

    session = from_env(ENV_NAME)

    assert session == Session(
        headers={"authorization": "Bearer abc123"},
        source=f"env:{ENV_NAME}",
        # Both spellings: a body that echoes the token drops "Bearer ".
        secrets=("Bearer abc123", "abc123"),
    )


def test_env_value_with_a_scheme_is_used_verbatim(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ENV_NAME, "Basic xyz")

    session = from_env(ENV_NAME)

    assert session.headers == {"authorization": "Basic xyz"}
    assert session.secrets == ("Basic xyz", "xyz")
    assert session.source == f"env:{ENV_NAME}"


def test_env_unset_or_blank_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(ENV_NAME, raising=False)

    with pytest.raises(SessionError) as unset:
        from_env(ENV_NAME)

    monkeypatch.setenv(ENV_NAME, "   ")

    with pytest.raises(SessionError) as blank:
        from_env(ENV_NAME)

    for caught in (unset, blank):
        message = str(caught.value)
        assert "unset or blank" in message
        assert "\n" not in message


def test_set_cookie_keeps_attributes_and_secrets_keep_the_value(
    tmp_path: Path,
) -> None:
    har = tmp_path / "capture.har"
    har.write_bytes(har_bytes([request("http://app.test/me", Cookie="session=abc123")]))
    session = load_har(har, "http://app.test")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Set-Cookie": "session=abc123; HttpOnly; Secure"},
            text="ok",
        )

    class Route:
        path = "/me"
        methods = ("GET",)
        label = "GET /me"

    [result] = probe(
        [Route()],
        "http://app.test",
        min_interval=0.0,
        transport=httpx.MockTransport(handler),
        headers=session.headers,
        secrets=session.secrets,
    )

    assert result.headers["set-cookie"] == "session=***; HttpOnly; Secure"
    assert session.secrets == ("abc123",)
    assert "abc123" not in result.body


def test_write_results_scrubs_untrusted_fields_only(tmp_path: Path) -> None:
    from native_audit.prober import ProbeResult

    result = ProbeResult(
        route="GET /leak",
        method="GET",
        url="http://app.test/leak",
        status=200,
        headers={"set-cookie": "session=abc123; Path=/abc123; HttpOnly"},
        body="token=abc123",
        error="token=abc123",
        note="redirect not followed",
        elapsed_ms=1.0,
    )
    path = tmp_path / "probe.json"
    write_results(path, [result], secrets=("abc123",))
    raw = path.read_text(encoding="utf-8")
    stored = json.loads(raw)["routes"][0]

    assert "abc123" not in raw, "no untrusted field keeps the secret"
    assert stored["body"] == "token=***"
    assert stored["error"] == "token=***"
    assert stored["headers"]["set-cookie"] == "session=***; Path=/***; HttpOnly"
    # Identity is exact: a redacted URL would stop matching its own route.
    assert stored["route"] == "GET /leak"
    assert stored["url"] == "http://app.test/leak"
    assert stored["method"] == "GET" and stored["status"] == 200


def test_a_har_token_is_a_secret_without_its_scheme_word(tmp_path: Path) -> None:
    path = tmp_path / "capture.har"
    path.write_bytes(
        har_bytes([request("http://app.test/x", Authorization="Bearer tok-abc")])
    )

    session = load_har(path, "http://app.test")

    assert session.secrets == ("Bearer tok-abc", "tok-abc")


def test_a_session_scrubs_its_own_token_end_to_end(tmp_path: Path) -> None:
    """Session -> probe -> probe.json: the shape the CLI will use."""
    path = tmp_path / "capture.har"
    path.write_bytes(
        har_bytes(
            [
                request(
                    "http://app.test/x",
                    Authorization="Bearer tok-abc",
                    Cookie="sid=sid-xyz; theme=dark",
                )
            ]
        )
    )
    session = load_har(path, "http://app.test")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == "Bearer tok-abc"
        assert request.headers["cookie"] == "sid=sid-xyz; theme=dark"
        return httpx.Response(
            200,
            text="echo tok-abc and sid-xyz",
            headers={"set-cookie": "sid=sid-xyz; HttpOnly; Secure"},
        )

    results = probe(
        [Route(path="/x", methods=("GET",), file="a.py", line=1, handler="h")],
        "http://app.test",
        min_interval=0.0,
        transport=httpx.MockTransport(handler),
        headers=session.headers,
        secrets=session.secrets,
    )
    write_results(path.parent / "probe.json", results, secrets=session.secrets)
    written = (path.parent / "probe.json").read_text(encoding="utf-8")

    assert results[0].body == "echo *** and ***"
    assert results[0].headers["set-cookie"] == "sid=***; HttpOnly; Secure"
    for secret in ("tok-abc", "sid-xyz"):
        assert secret not in written, secret
    assert "HttpOnly" in written, "the flags are the evidence, keep them"


def test_a_kept_header_never_carries_a_secret() -> None:
    """A header can echo a credential just as a body can."""
    from native_audit.prober import probe

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text="ok",
            headers={"content-type": "text/plain; x=tok-abc", "x-echo": "tok-abc"},
        )

    [result] = probe(
        [Route(path="/x", methods=("GET",), file="a.py", line=1, handler="h")],
        "http://app.test",
        min_interval=0.0,
        transport=httpx.MockTransport(handler),
        secrets=("tok-abc",),
    )

    assert result.headers["content-type"] == "text/plain; x=***"
    assert "tok-abc" not in "".join(result.headers.values())


def test_redaction_cannot_rename_the_probe_schema(tmp_path: Path) -> None:
    """A secret equal to a key name must not destroy the file."""
    from native_audit.prober import ProbeResult, load_results

    result = ProbeResult(
        route="GET /x",
        method="GET",
        url="http://app.test/x",
        status=200,
        headers={},
        body="routes",
        error=None,
        note=None,
        elapsed_ms=1.0,
    )
    path = tmp_path / "probe.json"
    write_results(path, [result], secrets=("routes", "status"))

    assert '"routes":' in path.read_text(encoding="utf-8"), "the schema survives"
    assert list(load_results(path)) == ["GET /x"]


def test_an_explicit_zero_port_is_not_the_default_port() -> None:
    from native_audit.prober import same_origin

    import urllib.parse

    assert same_origin(
        urllib.parse.urlsplit("http://app.test/x"),
        urllib.parse.urlsplit("http://app.test:0/x"),
    ) is False
    assert same_origin(
        urllib.parse.urlsplit("http://app.test"),
        urllib.parse.urlsplit("http://app.test:80/x"),
    ) is True
    assert same_origin(
        urllib.parse.urlsplit("http://APP.test./x"),
        urllib.parse.urlsplit("http://app.test/x"),
    ) is True, "a trailing dot is the same DNS name"


def test_a_non_utf8_har_is_a_session_error_without_a_snippet(tmp_path: Path) -> None:
    path = tmp_path / "capture.har"
    path.write_bytes(b"\xff\xfe TOK-INSIDE-FILE")

    with pytest.raises(SessionError) as caught:
        load_har(path, "http://app.test")

    message = str(caught.value)
    assert "not UTF-8" in message
    assert "TOK-INSIDE-FILE" not in message, "no file content and no chain"
    assert caught.value.__cause__ is None


def test_a_set_cookie_attribute_cannot_carry_the_secret() -> None:
    """Masking the value is not enough: ``Path=`` is attacker-controlled too."""
    from native_audit.prober import probe

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text="ok",
            headers={"set-cookie": "sid=old; Path=/tok-abc; HttpOnly; Secure"},
        )

    [result] = probe(
        [Route(path="/x", methods=("GET",), file="a.py", line=1, handler="h")],
        "http://app.test",
        min_interval=0.0,
        transport=httpx.MockTransport(handler),
        secrets=("tok-abc",),
    )

    line = result.headers["set-cookie"]
    assert "tok-abc" not in line
    assert line == "sid=***; Path=/***; HttpOnly; Secure"
    assert live_block(result).count("tok-abc") == 0


def test_identity_survives_redaction_so_evidence_still_matches(tmp_path: Path) -> None:
    """A redacted URL would stop the resumed run matching its own evidence."""
    from native_audit.prober import ProbeResult, evidence_for, load_results

    result = ProbeResult(
        route="GET /profile",
        method="GET",
        url="http://app.test/profile",
        status=200,
        headers={"content-type": "application/json"},
        body='{"profile": "ok"}',
        error=None,
        note=None,
        elapsed_ms=2.0,
    )
    path = tmp_path / "probe.json"
    write_results(path, [result], secrets=("profile",))

    recorded = load_results(path)
    route = Route(path="/profile", methods=("GET",), file="a.py", line=1, handler="h")

    found = evidence_for(recorded, route, "http://app.test")
    assert found is not None, "the stored URL must still describe its own route"
    assert found.status == 200
    assert "profile" not in found.body, "the body stays scrubbed"


def test_a_missing_har_never_echoes_its_name(tmp_path: Path) -> None:
    """A file can be named after a secret; the error line is printed."""
    with pytest.raises(SessionError) as caught:
        load_har(tmp_path / "tok-abc.har", "http://app.test")

    message = str(caught.value)
    assert "cannot read the HAR file" in message
    assert "tok-abc" not in message
    assert caught.value.__cause__ is None


def test_a_response_note_is_scrubbed_in_memory() -> None:
    """The verifier reads the note; scrubbing only on write is too late."""
    from native_audit.prober import probe

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "http://tok-abc.test/next"})

    [result] = probe(
        [Route(path="/x", methods=("GET",), file="a.py", line=1, handler="h")],
        "http://app.test",
        min_interval=0.0,
        transport=httpx.MockTransport(handler),
        secrets=("tok-abc",),
    )

    assert result.note == "redirect not followed: ***.test"
    assert "tok-abc" not in live_block(result)


def test_a_damaged_findings_file_leaves_the_directory_alone(tmp_path: Path) -> None:
    from native_audit.ledger import FINDINGS_FILE, SCOPE_FILE as SCOPE, Ledger, LedgerError

    audit = tmp_path / "audit"
    audit.mkdir()
    (audit / SCOPE).write_text("{}", encoding="utf-8")
    (audit / FINDINGS_FILE).write_bytes(b"{")

    with pytest.raises(LedgerError):
        Ledger.open(audit)

    assert sorted(path.name for path in audit.iterdir()) == [FINDINGS_FILE, SCOPE]
    assert str(SCOPE) not in str(audit)
