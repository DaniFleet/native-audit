"""CDP bridge: read the rendered target in the operator's own browser.

Opt-in (``--cdp``). The bridge connects to a Chromium/Chrome/Brave the
operator started themselves with ``--remote-debugging-port``; it installs
nothing and launches nothing.

Every rule that keeps this boring is explicit:

* the endpoint, and every websocket address the browser hands back, must be
  loopback. CDP is full browser control, so a remote endpoint is refused
  before any connection is made;
* only a tab already sitting exactly on the entry URL is attached, and it is
  read as-is: never navigated, never closed. Otherwise a new tab at the target
  URL is created, navigated once, and closed again when the bridge finishes; a
  failed close is reported, never hidden;
* no clicks, no form fills, no interaction. The only script evaluated on a
  bridge tab collects same-origin paths (link and form targets plus the
  resources the page itself requested);
* cookie and header values are never read into output: header observations
  keep names and flags only, and the caller's secrets are scrubbed from
  everything the bridge returns or writes.

A failure is a :class:`BrowserError` with a message safe to print (an
endpoint carrying credentials is refused without echoing it), never a
traceback and never a half-open browser session.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import SplitResult, quote, urlsplit

import httpx

from .prober import redact, same_origin

__all__ = [
    "BROWSER_FILE",
    "BrowserError",
    "BrowserReport",
    "discover",
    "write_browser_report",
]

BROWSER_FILE = "browser.json"
DEFAULT_MAX_PATHS = 50
MAX_PATH_CHARS = 200
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_ASSET_SUFFIXES = (
    ".js",
    ".css",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".map",
    ".webmanifest",
)

# Collect, in the page: link/form targets and every same-origin resource the
# page requested while loading (its own fetches included). Paths only: a
# query string can carry a token and is never kept.
_EXTRACT_JS = """
(() => {
  const paths = new Set();
  const clean = (value) => {
    try {
      const url = new URL(value, location.href);
      if (url.origin !== location.origin) return null;
      return url.pathname;
    } catch {
      return null;
    }
  };
  document.querySelectorAll('a[href]').forEach((a) => {
    const p = clean(a.href);
    if (p) paths.add(p);
  });
  document.querySelectorAll('form[action]').forEach((form) => {
    const p = clean(form.action);
    if (p) paths.add(p);
  });
  (performance.getEntriesByType('resource') || []).forEach((entry) => {
    const p = clean(entry.name);
    if (p) paths.add(p);
  });
  return { href: location.href, paths: [...paths] };
})()
"""


class BrowserError(ValueError):
    """The bridge could not run. The message is safe to print."""


@dataclass(frozen=True)
class BrowserReport:
    """What one bridge run saw: discovered paths and header observations.

    ``endpoint`` is ``host:port`` of the loopback debugging endpoint only.
    ``page_url`` is the target origin. ``created`` says the bridge opened its
    own tab rather than attaching to an existing one. ``closed`` is False
    only when a tab the bridge opened could not be confirmed closed.
    """

    endpoint: str
    page_url: str
    created: bool
    paths: tuple[str, ...]
    observations: tuple[str, ...]
    closed: bool = True


@dataclass(frozen=True)
class _Endpoint:
    scheme: str
    host: str
    port: int

    @property
    def authority(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"

    @property
    def base(self) -> str:
        return f"{self.scheme}://{self.authority}"


def _endpoint(value: str) -> _Endpoint:
    """Validate an operator-supplied CDP endpoint: loopback http(s) only.

    The refusal never echoes the value: it can carry credentials, and the
    reason already names the problem.
    """
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        raise BrowserError(
            "cdp endpoint refused: need a loopback http URL like http://127.0.0.1:9222"
        ) from None
    if (
        parts.scheme not in ("http", "https")
        or parts.username
        or parts.password
        or not parts.hostname
        or parts.hostname.lower() not in _LOOPBACK_HOSTS
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
    ):
        raise BrowserError(
            "cdp endpoint refused: need a loopback http URL like http://127.0.0.1:9222"
        )
    if port is None:
        port = 443 if parts.scheme == "https" else 9222
    return _Endpoint(scheme=parts.scheme, host=parts.hostname.lower(), port=port)


def _websocket_url(value: object) -> str:
    """Validate a websocket address the browser handed back: loopback only."""
    if not isinstance(value, str) or not value:
        raise BrowserError("browser returned no websocket address; refusing to continue")
    try:
        parts = urlsplit(value)
    except ValueError:
        raise BrowserError("browser returned a bad websocket address; refusing") from None
    if (
        parts.scheme not in ("ws", "wss")
        or parts.username
        or parts.password
        or not parts.hostname
        or parts.hostname.lower() not in _LOOPBACK_HOSTS
    ):
        raise BrowserError("browser returned a non-loopback websocket address; refusing")
    return value


def _clean_paths(raw: object, base: SplitResult, max_paths: int) -> tuple[str, ...]:
    """Same-origin route paths from the page, assets dropped, sorted, capped.

    The collector already reduces every URL to a pathname; this re-checks
    defensively (an absolute URL from another origin is dropped, never
    trusted) and drops static assets, which are files, not routes.
    """
    if not isinstance(raw, list):
        return ()
    found: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            continue
        try:
            parts = urlsplit(item)
        except ValueError:
            continue
        if parts.netloc and not same_origin(base, parts):
            continue
        path = parts.path
        if (
            not path.startswith("/")
            or len(path) > MAX_PATH_CHARS
            or path.endswith(".")
            or path.lower().endswith(_ASSET_SUFFIXES)
        ):
            continue
        found.add(path)
    return tuple(sorted(found)[:max_paths])


def _split_cookies(header: str) -> list[str]:
    """Split a possibly comma-joined Set-Cookie value into single cookies.

    A comma (or newline) outside quotes separates only when a cookie-name
    token and an equals sign follow, so the comma inside an Expires date
    and separators inside a quoted value never split.
    """
    pieces: list[str] = []
    current: list[str] = []
    quoted = False
    for index, char in enumerate(header):
        if char == "\"":
            quoted = not quoted
            current.append(char)
            continue
        if char in (",", chr(10)) and not quoted and re.match(r" *[^ ;,=]+ *=", header[index + 1:]):
            pieces.append("".join(current))
            current = []
            continue
        current.append(char)
    pieces.append("".join(current))
    return pieces


def _cookie_notes(header: str) -> list[str]:
    """One note per cookie in a possibly comma-joined Set-Cookie header."""
    notes: list[str] = []
    for piece in _split_cookies(header):
        note = _cookie_note(piece)
        if note:
            notes.append(note)
    return notes


def _cookie_note(header: str) -> str | None:
    """``session=***; flags`` from a Set-Cookie header: name and flags only."""
    name = header.split("=", 1)[0].strip()
    if not name or ";" in name or "," in name:
        return None
    flags: list[str] = []
    for part in header.split(";")[1:]:
        flag = part.strip()
        lowered = flag.lower()
        if lowered in ("httponly", "secure"):
            flags.append(flag)
        elif lowered.startswith("samesite="):
            value = flag.split("=", 1)[1].strip().lower()
            canonical = {"lax": "SameSite=Lax", "strict": "SameSite=Strict", "none": "SameSite=None"}
            flags.append(canonical.get(value, "SameSite"))
    return f"cookie: {name} ({', '.join(flags)})" if flags else f"cookie: {name} (no flags)"


def _observations(
    events: Sequence[tuple[str, dict[str, Any]]], base: SplitResult
) -> tuple[str, ...]:
    """Header notes from the main document response: presence and flags only."""
    for method, params in events:
        if method != "Network.responseReceived" or params.get("type") != "Document":
            continue
        response = params.get("response")
        if not isinstance(response, dict):
            continue
        try:
            if not same_origin(base, urlsplit(str(response.get("url", "")))):
                continue
        except ValueError:
            continue
        raw_headers = response.get("headers")
        headers: dict[str, str] = {}
        if isinstance(raw_headers, dict):
            headers = {str(k).lower(): str(v) for k, v in raw_headers.items()}
        notes: list[str] = [
            "csp: present"
            if "content-security-policy" in headers and headers["content-security-policy"].strip()
            else "csp: missing on the main document"
        ]
        if headers.get("access-control-allow-origin", "").strip() == "*":
            notes.append("cors: wildcard origin on the main document")
        cookie = headers.get("set-cookie")
        if cookie:
            for note in _cookie_notes(cookie):
                notes.append(note)
        return tuple(notes)
    return ()


class _Session:
    """One CDP page session over a synchronous websocket-like connection."""

    def __init__(self, connection: Any) -> None:
        self.connection = connection
        self.next_id = 0
        self.responses: dict[int, dict[str, Any]] = {}
        self.events: list[tuple[str, dict[str, Any]]] = []

    def _send(self, method: str, params: dict[str, Any] | None = None) -> int:
        self.next_id += 1
        message: dict[str, Any] = {"id": self.next_id, "method": method}
        if params is not None:
            message["params"] = params
        self.connection.send(json.dumps(message))
        return self.next_id

    def _pump_until(self, done: Callable[[], bool], deadline: float) -> None:
        while not done():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            try:
                raw = self.connection.recv(timeout=remaining)
            except TimeoutError:
                return
            except Exception as exc:
                raise BrowserError("browser connection closed during discovery") from exc
            try:
                message = json.loads(raw)
            except (TypeError, ValueError):
                continue
            if not isinstance(message, dict):
                continue
            if "id" in message and "method" not in message:
                identifier = message["id"]
                if type(identifier) is not int:
                    raise BrowserError("browser sent a malformed reply")
                self.responses[identifier] = message
            elif "method" in message:
                params = message.get("params")
                self.events.append(
                    (str(message["method"]), params if isinstance(params, dict) else {})
                )

    def _has_event(self, method: str) -> bool:
        return any(name == method for name, _ in self.events)

    def call(
        self,
        method: str,
        params: dict[str, Any] | None,
        *,
        timeout: float,
        event: str | None = None,
    ) -> dict[str, Any]:
        """Send one command and pump until its answer (and event) arrive."""
        identifier = self._send(method, params)
        deadline = time.monotonic() + timeout
        self._pump_until(
            lambda: identifier in self.responses
            and (event is None or self._has_event(event)),
            deadline,
        )
        response = self.responses.get(identifier)
        if response is None:
            raise BrowserError(f"browser did not answer {method}")
        if "error" in response:
            raise BrowserError(f"browser refused {method}")
        return response


def _default_http(method: str, url: str, timeout: float) -> tuple[int, bytes]:
    with httpx.Client(trust_env=False, timeout=timeout) as client:
        response = client.request(method, url)
    return response.status_code, response.content


def _default_connect(url: str, timeout: float) -> Any:
    from websockets.sync.client import connect

    return connect(url, open_timeout=timeout)


def _http_json(
    http_request: Callable[[str, str, float], tuple[int, bytes]],
    method: str,
    url: str,
    timeout: float,
    what: str,
) -> Any:
    try:
        status, body = http_request(method, url, timeout)
    except Exception:
        raise BrowserError(f"cannot reach the browser ({what}); start it with --remote-debugging-port=9222") from None
    if status >= 400:
        raise BrowserError(f"browser refused ({what})")
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise BrowserError(f"browser answered ({what}) with unreadable data") from None


def _same_entry(base: SplitResult, url: str) -> bool:
    """True when a tab already sits exactly on the entry URL.

    Only that tab may be read without navigating: navigating an operator
    tab elsewhere on the origin would discard whatever they have open.
    """
    try:
        other = urlsplit(url)
    except ValueError:
        return False
    return (
        same_origin(base, other)
        and (base.path or "/") == (other.path or "/")
        and base.query == other.query
        and base.fragment == other.fragment
    )


def _close_tab(request, endpoint: _Endpoint, target_id: object, timeout: float) -> bool:
    """Best-effort close of a bridge tab; True only on a 2xx answer."""
    try:
        status, _ = request(
            "GET",
            f"{endpoint.base}/json/close/{quote(str(target_id), safe='')}",
            timeout,
        )
    except Exception:
        return False
    return 200 <= status < 300


def discover(
    cdp_url: str,
    base_url: str,
    *,
    timeout: float = 10.0,
    settle: float = 1.0,
    max_paths: int = DEFAULT_MAX_PATHS,
    secrets: Sequence[str] = (),
    http_request: Callable[[str, str, float], tuple[int, bytes]] | None = None,
    connect: Callable[[str, float], Any] | None = None,
) -> BrowserReport:
    """Discover client routes and header notes from the rendered target.

    Attaches to an existing same-origin tab or creates (and closes) its own.
    Any failure raises :class:`BrowserError`; a tab created here is closed
    either way, and an operator tab is left exactly as found.
    """
    endpoint = _endpoint(cdp_url)
    try:
        base = urlsplit(base_url)
    except ValueError:
        raise BrowserError("target url refused: need an http(s) URL") from None
    if base.scheme not in ("http", "https") or not base.hostname:
        raise BrowserError("target url refused: need an http(s) URL")
    if base.username or base.password:
        raise BrowserError("target url refused: credentials are not allowed")
    request = http_request or _default_http
    opener = connect or _default_connect

    listing = _http_json(request, "GET", f"{endpoint.base}/json/list", timeout, "listing tabs")
    targets = listing if isinstance(listing, list) else []
    ws_url: str | None = None
    target_id: Any = None
    created = False
    navigate = False
    for target in targets:
        if not isinstance(target, dict) or target.get("type") != "page":
            continue
        try:
            if not _same_entry(base, str(target.get("url", ""))):
                continue
        except ValueError:
            continue
        ws_url = _websocket_url(target.get("webSocketDebuggerUrl"))
        target_id = target.get("id")
        break

    if ws_url is None:
        created_target = _http_json(
            request,
            "PUT",
            f"{endpoint.base}/json/new?{quote(base_url, safe='')}",
            timeout,
            "opening a tab",
        )
        if not isinstance(created_target, dict):
            raise BrowserError("browser answered (opening a tab) with unreadable data")
        target_id = created_target.get("id")
        created = True
        navigate = True
        try:
            ws_url = _websocket_url(created_target.get("webSocketDebuggerUrl"))
        except BrowserError:
            if target_id is not None:
                _close_tab(request, endpoint, target_id, timeout)
            raise

    collected: tuple[str, ...] = ()
    closed = True
    notes: tuple[str, ...] = ()
    try:
        try:
            connection_context = opener(ws_url, timeout)
        except BrowserError:
            raise
        except Exception:
            raise BrowserError(
                f"cannot connect to the browser at {endpoint.authority}"
            ) from None
        with connection_context as connection:
            session = _Session(connection)
            session.call("Page.enable", None, timeout=timeout)
            session.call("Runtime.enable", None, timeout=timeout)
            session.call("Network.enable", None, timeout=timeout)
            if navigate:
                navigation = session.call(
                    "Page.navigate",
                    {"url": base_url},
                    timeout=timeout,
                    event="Page.loadEventFired",
                )
                nav_result = navigation.get("result")
                if not isinstance(nav_result, dict) or nav_result.get("errorText"):
                    raise BrowserError("browser reported the navigation failed")
                if not session._has_event("Page.loadEventFired"):
                    raise BrowserError("target page did not finish loading")
            # fetch() does not hold the load event open, so give the page a
            # moment to ask for its data before collecting resource entries.
            if settle > 0:
                session._pump_until(lambda: False, time.monotonic() + settle)
            reply = session.call(
                "Runtime.evaluate",
                {"expression": _EXTRACT_JS, "returnByValue": True},
                timeout=timeout,
            )
            result = reply.get("result")
            inner = result.get("result") if isinstance(result, dict) else None
            if not isinstance(inner, dict) or "value" not in inner:
                raise BrowserError("browser could not read the rendered page")
            value = inner.get("value")
            raw_paths = value.get("paths") if isinstance(value, dict) else None
            collected = _clean_paths(raw_paths, base, max_paths)
            notes = _observations(session.events, base)
    finally:
        if created and target_id is not None:
            closed = _close_tab(request, endpoint, target_id, timeout)
        elif created:
            closed = False

    page_url = f"{base.scheme}://{base.netloc}"
    return BrowserReport(
        endpoint=endpoint.authority,
        page_url=page_url,
        created=created,
        closed=closed,
        paths=tuple(redact(path, secrets) for path in collected),
        observations=tuple(redact(note, secrets) for note in notes),
    )


def write_browser_report(
    path: str | os.PathLike[str],
    report: BrowserReport,
    *,
    secrets: Sequence[str] = (),
) -> Path:
    """Write ``browser.json``: atomic, sorted keys, secrets scrubbed once more."""
    destination = Path(path)
    payload = {
        "created": report.created,
        "closed": report.closed,
        "endpoint": report.endpoint,
        "observations": [redact(note, secrets) for note in report.observations],
        "page": report.page_url,
        "paths": [redact(item, secrets) for item in report.paths],
    }
    text = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary: str | None = None
    try:
        descriptor, temporary = tempfile.mkstemp(
            dir=str(destination.parent), prefix=f".{destination.name}.", suffix=".tmp"
        )
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
    except OSError:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass
        raise
    return destination
