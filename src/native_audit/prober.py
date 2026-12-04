"""Read-only live prober: GET each route once, within scope, and record it.

This module sends traffic, so every rule that keeps it boring is explicit:

* one ``httpx.Client`` with ``trust_env=False`` (no proxy from the environment)
  and ``follow_redirects=False`` (a redirect is evidence, not an invitation);
* GET only, no retries; session headers go to this origin only;
* a route with a template marker or a query string is not called at all, because
  inventing a value is active testing;
* the resolved URL must keep the base scheme, host and port, or nothing is sent;
* a request cap, a worker cap and a minimum gap between request starts.

Credentials never leave this module in the clear: ``set-cookie`` keeps names and
attributes with every value replaced by ``***``, and the caller's secrets are
scrubbed from bodies, errors and the serialised result file.

A failure on one route is data: it becomes ``error`` on that result, never an
exception out of ``probe``. Results stay in input route order.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast
from urllib.parse import SplitResult, urljoin, urlsplit

import httpx

from .prompts import LIVE_NOT_PROBED

PROBE_FILE = "probe.json"
BODY_LIMIT = 400
LIVE_BODY_CHARS = 300
TEMPLATE_MARKERS = ("{", "<", ":")
KEPT_HEADERS = (
    "content-type",
    "location",
    "content-security-policy",
    "access-control-allow-origin",
    "set-cookie",
)
DEFAULT_PORTS = {"http": 80, "https": 443}


class RouteLike(Protocol):
    """The parts of ``orchestrator.Route`` the prober reads."""

    path: str
    methods: Sequence[str]
    label: str


@dataclass(frozen=True)
class ProbeResult:
    """One route's live outcome. ``status`` is ``None`` when no response arrived."""

    route: str
    method: str
    url: str
    status: int | None
    headers: dict[str, str]
    body: str
    error: str | None
    note: str | None
    elapsed_ms: float


@dataclass(frozen=True)
class _Job:
    index: int
    label: str
    url: str


class _StartGate:
    """Space request starts by ``min_interval`` using the injected clock/sleep."""

    def __init__(
        self,
        clock: Callable[[], float],
        sleep: Callable[[float], None],
        interval: float,
    ) -> None:
        self._clock = clock
        self._sleep = sleep
        self._interval = max(0.0, interval)
        self._lock = threading.Lock()
        self._next: float | None = None

    def wait(self) -> None:
        with self._lock:
            now = self._clock()
            if self._next is not None and now < self._next:
                self._sleep(self._next - now)
                now = self._clock()
            self._next = now + self._interval


def probe(
    routes: Sequence[RouteLike],
    base_url: str,
    *,
    workers: int = 4,
    max_requests: int = 50,
    timeout: float = 5.0,
    min_interval: float = 0.1,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    transport: httpx.BaseTransport | None = None,
    headers: Mapping[str, str] | None = None,
    secrets: Sequence[str] = (),
) -> list[ProbeResult]:
    """GET ``routes`` under ``base_url`` and return one result per route, in order.

    Skips and refusals are decided before any request, in input order, so the
    request cap never depends on thread timing. The rest run on one shared
    client, at most ``workers`` in flight. ``headers`` (a session) ride every
    request, but the origin rule and the no-redirect rule still hold, so they
    cannot reach another host. ``secrets`` are scrubbed from each result.
    """
    items = list(routes)
    base = urlsplit(base_url)
    results: list[ProbeResult | None] = [None] * len(items)
    jobs: list[_Job] = []
    slots = max(0, max_requests)

    for index, route in enumerate(items):
        path = route.path
        methods = tuple(str(method).upper() for method in route.methods)
        try:
            url = _build_url(base_url, path)
        except ValueError:
            url = path
        method = "GET" if "GET" in methods else ""

        if not method:
            results[index] = _skipped(route.label, "", url, "skipped: no GET")
            continue
        if any(marker in path for marker in TEMPLATE_MARKERS) or "?" in path:
            results[index] = _skipped(route.label, method, url, "skipped: needs a value")
            continue
        try:
            in_scope = same_origin(base, urlsplit(url))
        except ValueError:
            in_scope = False
        if not in_scope:
            results[index] = _skipped(route.label, method, url, "refused: off scope")
            continue
        if slots <= 0:
            results[index] = _skipped(route.label, method, url, "skipped: request cap")
            continue

        slots -= 1
        jobs.append(_Job(index=index, label=route.label, url=url))

    if jobs:
        gate = _StartGate(clock, sleep, min_interval)
        with httpx.Client(
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
            transport=transport,
            headers=dict(headers or {}),
        ) as client:

            def run(job: _Job) -> None:
                gate.wait()
                results[job.index] = _fetch(client, job.label, job.url, clock, secrets)

            with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
                for _ in pool.map(run, jobs):
                    pass

    return [cast(ProbeResult, result) for result in results]


def redact(text: str, secrets: Sequence[str]) -> str:
    """Replace every secret in ``text`` with ``***``, longest first.

    Longest first means a secret that contains another never leaves a residue
    behind when the shorter one is replaced first. Blank entries are ignored so
    an empty string cannot rewrite the whole text.
    """
    for secret in sorted((item for item in secrets if item), key=len, reverse=True):
        text = text.replace(secret, "***")
    return text


def _ms(elapsed: float) -> str:
    return f"{elapsed:.0f}ms"


def live_block(result: ProbeResult | None, *, authenticated: bool = False) -> str:
    """The skeptic's ``live`` block for one route: always one block, three shapes.

    Probed: status, elapsed, kept headers, the first ``LIVE_BODY_CHARS`` of the
    body. Recorded but skipped: the note, without pretending a request ran.
    No result at all: the literal "not probed", so the prompt shape never moves.
    ``Authenticated:`` is always the block's last line: a 200 obtained with the
    operator's own session is not the same claim as an anonymous 200.
    """
    auth = f"Authenticated: {'yes' if authenticated else 'no'}"
    if result is None:
        return f"{LIVE_NOT_PROBED}\n{auth}"
    if result.note is not None:
        return f"Live response: not sent ({result.note})\n{auth}"
    if result.status is None:
        return f"Live response: no response ({result.error or 'unknown error'})\n{auth}"
    headers = "; ".join(f"{name}={value}" for name, value in result.headers.items())
    return "\n".join(
        [
            f"Live response: {result.status} in {_ms(result.elapsed_ms)}",
            f"Headers: {headers}",
            f"Body: {result.body[:LIVE_BODY_CHARS]}",
            auth,
        ]
    )


def live_line(result: ProbeResult | None, *, authenticated: bool = False) -> str | None:
    """The one-line ``Finding.live`` observation, or ``None`` when not probed.

    ``authenticated`` marks a line that came from a request carrying the
    operator's session, so a reader cannot mistake it for an anonymous answer.
    A skip never sent a request, so it never carries the suffix.
    """
    if result is None:
        return None
    if result.note is not None:
        return f"not sent ({result.note})"
    if result.status is None:
        return f"no response ({result.error or 'unknown error'})"
    parts = [f"{result.status} in {_ms(result.elapsed_ms)}"]
    parts += [f"{name}={value}" for name, value in result.headers.items()]
    line = "; ".join(parts)
    return f"{line}; authenticated" if authenticated else line


def contacted(result: ProbeResult | None, base_url: str | None = None) -> bool:
    """True when a request was actually attempted for this route, at this origin.

    A pre-dispatch skip (no GET, a value needed, over the cap) is recorded but
    is not checked: a resumed run may plan it again without sending a request.
    When ``base_url`` is given, a record whose URL belongs to another origin is
    not current evidence — an old deployment must never answer for this one.
    """
    if result is None:
        return False
    # Only a redirect note may accompany a real answer; any other note says the
    # request was not really sent, and a row cannot claim both.
    if result.note is not None and not result.note.startswith(NOTE_WITH_ANSWER):
        return False
    if result.status is None and result.error is None:
        return False
    if base_url is None:
        return True
    try:
        return same_origin(urlsplit(base_url), urlsplit(result.url))
    except ValueError:
        return False


NOTE_WITH_ANSWER = ("redirect not followed",)


def evidence_for(
    recorded: Mapping[str, ProbeResult],
    route: RouteLike,
    base_url: str,
) -> ProbeResult | None:
    """The recorded row for ``route`` only when it answers *this* request.

    The cache is keyed by route label, so a row from another origin, another
    path, or a skip must not stand in as this route's live evidence.
    """
    entry = recorded.get(route.label)
    if entry is None or not contacted(entry, base_url):
        return None
    try:
        expected = urlsplit(_build_url(base_url, route.path))
        actual = urlsplit(entry.url)
    except ValueError:
        return None
    if same_origin(expected, actual) is False:
        return None
    if actual.query or actual.fragment:
        return None
    # Exact path: ``/health/`` can be a different handler from ``/health``.
    return entry if expected.path == actual.path else None


def load_results(path: str | os.PathLike[str]) -> dict[str, ProbeResult]:
    """Read ``probe.json`` keyed by route label.

    A missing or unreadable file means no route is checked, so the run probes
    what it can and rewrites the file. Guessing at a broken file would either
    skip a route or re-request one, and both lie.
    """
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        items = data["routes"]
        return {str(item["route"]): _row(item) for item in items}
    except (OSError, KeyError, TypeError, ValueError):
        return {}


def write_results(
    path: str | os.PathLike[str],
    results: Sequence[ProbeResult],
    *,
    secrets: Sequence[str] = (),
) -> None:
    """Write one entry per result: atomic, sorted keys, route order, same bytes.

    The same results always produce the same file, so a resumed run that only
    adds entries leaves the earlier ones byte for byte as they were. The
    serialised text is redacted once more, so no code path can write a secret.
    """
    file = Path(path)
    payload = {
        "routes": [
            {
                "body": redact(result.body, secrets),
                "elapsed_ms": result.elapsed_ms,
                "error": redact(result.error, secrets) if result.error else None,
                "headers": {
                    name: redact(value, secrets)
                    for name, value in result.headers.items()
                },
                "method": result.method,
                "note": redact(result.note, secrets) if result.note else None,
                "route": result.route,
                "status": result.status,
                # Structural, built by us from the base and the route path.
                # Redacting it would rename the route and make a resumed run
                # fail to match its own evidence.
                "url": result.url,
            }
            for result in results
        ]
    }
    # Redaction happens on untrusted values only: serialised text is never
    # scrubbed (a secret equal to a key would rename the schema), and identity
    # fields are never scrubbed (a redacted URL would stop matching its route).
    text = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    file.parent.mkdir(parents=True, exist_ok=True)
    temporary: str | None = None
    try:
        descriptor, temporary = tempfile.mkstemp(
            dir=str(file.parent), prefix=f".{file.name}.", suffix=".tmp"
        )
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, file)
    except OSError:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass
        raise


def _row(item: dict[str, object]) -> ProbeResult:
    headers = item["headers"]
    if not isinstance(headers, dict):
        raise TypeError("headers must be a mapping")
    status = item["status"]
    error = item["error"]
    note = item["note"]
    return ProbeResult(
        route=str(item["route"]),
        method=str(item["method"]),
        url=str(item["url"]),
        status=None if status is None else int(str(status)),
        headers={str(name): str(value) for name, value in headers.items()},
        body=str(item["body"]),
        error=None if error is None else str(error),
        note=None if note is None else str(note),
        elapsed_ms=float(str(item["elapsed_ms"])),
    )


def _build_url(base_url: str, path: str) -> str:
    """Resolve ``path`` against ``base_url``; ``//host/x`` must not escape."""
    base = base_url if base_url.endswith("/") else base_url + "/"
    return urljoin(base, path)


def _origin(parts: SplitResult) -> tuple[str, str, int | None] | None:
    scheme = parts.scheme.lower()
    try:
        port = parts.port
    except ValueError:
        return None
    host = (parts.hostname or "").lower().rstrip(".")
    # An explicit port is never the default, so ``:0`` cannot borrow ``:80``.
    return (scheme, host, port if port is not None else DEFAULT_PORTS.get(scheme))


def same_origin(base: SplitResult, target: SplitResult) -> bool:
    """True only when scheme, host and port all match the base.

    Exported so a HAR session keeps the same origin rule the prober enforces.
    """
    return _origin(base) == _origin(target)


def _skipped(label: str, method: str, url: str, note: str) -> ProbeResult:
    return ProbeResult(
        route=label,
        method=method,
        url=url,
        status=None,
        headers={},
        body="",
        error=None,
        note=note,
        elapsed_ms=0.0,
    )


def _fetch(
    client: httpx.Client,
    label: str,
    url: str,
    clock: Callable[[], float],
    secrets: Sequence[str],
) -> ProbeResult:
    started = clock()
    try:
        response = client.get(url)
    except Exception as exc:  # one bad route is a result, not a crash
        return ProbeResult(
            route=label,
            method="GET",
            url=url,
            status=None,
            headers={},
            body="",
            error=redact(str(exc), secrets),
            note=None,
            elapsed_ms=(clock() - started) * 1000.0,
        )

    elapsed_ms = (clock() - started) * 1000.0
    # The note names a host taken from the response, so it is untrusted text
    # like a body: scrub it here, where the verifier reads it, not only where
    # it is written.
    note = _redirect_note(response, url)
    return ProbeResult(
        route=label,
        method="GET",
        url=url,
        status=response.status_code,
        headers=_kept_headers(response, secrets),
        body=redact(_body_text(response), secrets)[:BODY_LIMIT],
        error=None,
        note=redact(note, secrets) if note is not None else None,
        elapsed_ms=elapsed_ms,
    )


def _kept_headers(
    response: httpx.Response, secrets: Sequence[str] = ()
) -> dict[str, str]:
    """The evidence headers, with every secret and every cookie value masked.

    A header can echo a credential just as a body can — a ``content-type`` that
    carries a session id is rare but real — so every kept value is scrubbed,
    not only ``set-cookie``. Cookie names and flags stay: a missing ``HttpOnly``
    or ``Secure`` is the finding, and the value is the credential. A blank value
    is kept as ``name=***`` because an empty session cookie is still evidence.
    """
    kept: dict[str, str] = {}
    for name in KEPT_HEADERS:
        if name == "set-cookie":
            cookies = response.headers.get_list("set-cookie")
            if cookies:
                kept[name] = redact(_redact_set_cookie(cookies), secrets)
        elif name in response.headers:
            kept[name] = redact(response.headers[name], secrets)
    return kept


def _redact_set_cookie(cookies: Sequence[str]) -> str:
    return ", ".join(_redact_cookie(cookie) for cookie in cookies)


def _redact_cookie(cookie: str) -> str:
    parts = [part.strip() for part in cookie.split(";")]
    name, separator, _ = parts[0].partition("=")
    if not separator:
        return cookie
    attributes = [part for part in parts[1:] if part]
    redacted = f"{name.strip()}=***"
    if attributes:
        redacted += "; " + "; ".join(attributes)
    return redacted


def _body_text(response: httpx.Response) -> str:
    encoding = response.encoding or "utf-8"
    try:
        return response.content.decode(encoding, errors="replace")
    except LookupError:
        return response.content.decode("utf-8", errors="replace")


def _redirect_note(response: httpx.Response, request_url: str) -> str | None:
    if not 300 <= response.status_code < 400:
        return None
    location = response.headers.get("location")
    if not location:
        return "redirect not followed"
    target = urlsplit(location)
    host = (target.hostname or "").lower()
    base_host = (urlsplit(request_url).hostname or "").lower()
    if target.netloc and host and host != base_host:
        return f"redirect not followed: {host}"
    return "redirect not followed"
