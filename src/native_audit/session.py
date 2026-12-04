"""Authenticated probing sessions: replay headers, never print the credential.

A session is a tiny, immutable bundle: the headers to send, where they came
from, and every literal value that must never be written, printed or egressed.
Two sources are supported:

* a HAR capture — one ``cookie`` and one ``authorization`` header, taken only
  from entries that share the base origin, the last matching entry winning;
* one environment variable — a bearer token (or an already-prefixed value such
  as ``Basic xyz``).

The origin rule is imported from :mod:`native_audit.prober`, so a HAR entry can
never widen the target the probe already enforces. Errors are one line and
never echo a header value.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .prober import same_origin

_KEPT = ("cookie", "authorization")


class SessionError(ValueError):
    """A session could not be loaded. The message is safe to print."""


@dataclass(frozen=True)
class Session:
    """Headers for every in-scope request, their source, and the secrets.

    ``headers`` are lowercased and ready to hand to ``probe``. ``secrets`` is
    longest first, so replacing a shorter secret cannot leave a longer one in
    pieces.
    """

    headers: dict[str, str]
    source: str
    secrets: tuple[str, ...]


def load_har(path: str | os.PathLike[str], base_url: str) -> Session:
    """Replay the last same-origin ``cookie`` and ``authorization`` from a HAR.

    Entries from another scheme, host or port are ignored entirely, so a HAR
    that captured several sites never leaks a token onto this target. Blank
    header values are dropped, and a file with no matching entry is refused
    rather than silently sent unauthenticated.
    """
    file = Path(path)
    # No path, no basename, no chained exception: a file can be *named* after a
    # secret, and this line is printed to a terminal and may reach a log.
    try:
        text = file.read_text(encoding="utf-8")
    except OSError:
        raise SessionError("cannot read the HAR file given to --har") from None
    except UnicodeDecodeError:
        raise SessionError("the HAR file is not UTF-8 text") from None
    try:
        document = json.loads(text)
    except ValueError:
        raise SessionError("the HAR file is not JSON") from None

    log = document.get("log") if isinstance(document, dict) else None
    if not isinstance(log, dict):
        raise SessionError("the HAR file has no log object")
    entries = log.get("entries")
    if not isinstance(entries, list):
        raise SessionError("the HAR file has no log.entries list")

    base = urlsplit(base_url)
    headers: dict[str, str] = {}
    matched = False

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        request = entry.get("request")
        if not isinstance(request, dict):
            continue
        url = request.get("url")
        if not isinstance(url, str):
            continue
        try:
            parts = urlsplit(url)
        except ValueError:
            continue
        if not same_origin(base, parts):
            continue
        matched = True
        request_headers = request.get("headers")
        if not isinstance(request_headers, list):
            continue
        for header in request_headers:
            if not isinstance(header, dict):
                continue
            name = str(header.get("name", "")).lower()
            value = header.get("value")
            if name not in _KEPT or not isinstance(value, str):
                continue
            value = value.strip()
            if not value:
                headers.pop(name, None)
                continue
            headers[name] = value

    if not matched:
        raise SessionError(f"no HAR entry matches {base_url}")

    # Only what is actually sent can leak, so only that is a secret: a value a
    # later entry superseded is not in any request this run makes.
    secrets: list[str] = []
    if "authorization" in headers:
        secrets.extend(_auth_secrets(headers["authorization"]))
    if "cookie" in headers:
        secrets.extend(_cookie_values(headers["cookie"]))
    return Session(
        headers=headers,
        source="har",
        secrets=_longest_first(secrets),
    )


def from_env(name: str) -> Session:
    """Build a session from one token in ``os.environ[name]``.

    The value is the token. It becomes ``Bearer <token>`` unless it already
    starts with a scheme word (``Basic xyz``, ``Bearer abc``), in which case it
    is used verbatim. Unset or blank is an error, not an anonymous request.
    """
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        raise SessionError(f"{name} is unset or blank")
    token = raw.strip()
    scheme, separator, _ = token.partition(" ")
    header = token if separator and scheme.isalpha() else f"Bearer {token}"
    return Session(
        headers={"authorization": header},
        source=f"env:{name}",
        secrets=_longest_first([token, *_auth_secrets(header)]),
    )


def _auth_secrets(header_value: str) -> list[str]:
    """The whole header and the credential after its scheme word.

    A response that echoes the token usually drops ``Bearer `` or ``Basic ``,
    so scrubbing only the full header would leave the token itself in a body,
    a report or the next model prompt.
    """
    values = [header_value]
    scheme, separator, credential = header_value.partition(" ")
    if separator and scheme.isalpha() and credential.strip():
        values.append(credential.strip())
    return values


def _cookie_values(cookie_header: str) -> list[str]:
    """Every value in ``name=value; name2=value2``, never the names."""
    values: list[str] = []
    for part in cookie_header.split(";"):
        _, separator, value = part.strip().partition("=")
        if separator:
            value = value.strip()
            if value:
                values.append(value)
    return values


def _longest_first(values: list[str]) -> tuple[str, ...]:
    unique = list(dict.fromkeys(values))
    return tuple(sorted(unique, key=len, reverse=True))
