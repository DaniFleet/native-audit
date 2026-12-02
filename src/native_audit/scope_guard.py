"""Scope lock: a pure allowlist over the targets the user typed.

No side effects: nothing here executes, writes or opens a connection. Every
check returns a reason instead of raising, because URL and path text is user
input and a crash is not a refusal.

The allowlist is built from ``--url`` (scheme, host, port) and ``--repo``
(real path). Lookups are exact: a host matches only itself, never a suffix.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

ALLOWED_SCHEMES = frozenset({"http", "https"})
DEFAULT_PORTS = {"http": 80, "https": 443}

_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOSTNAME_RE = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*$")
_MAX_HOST_LEN = 253

TargetKey = tuple[str, str, int]  # (scheme, host, port)


@dataclass(frozen=True)
class Decision:
    """Outcome of a scope check, with a human-readable reason on refusal."""

    allowed: bool
    reason: str = ""
    value: str | None = None

    def __bool__(self) -> bool:
        return self.allowed


@dataclass(frozen=True)
class CommandDecision:
    """Outcome of an argv check. ``argv`` is the resolved command when allowed."""

    allowed: bool
    reason: str = ""
    argv: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return self.allowed


def _normalise_host(host: str) -> str | None:
    """Canonical host: lower-case, no brackets, no trailing dot, IP compressed."""
    candidate = host.strip().strip("[]").rstrip(".").lower()
    if not candidate or len(candidate) > _MAX_HOST_LEN or not candidate.isascii():
        return None
    try:
        return ipaddress.ip_address(candidate).compressed
    except ValueError:
        pass
    if not _HOSTNAME_RE.match(candidate):
        return None
    return candidate


def _format_key(key: TargetKey) -> str:
    scheme, host, port = key
    shown = f"[{host}]" if ":" in host else host
    return f"{scheme}://{shown}:{port}"


def _parse_url(text: object) -> tuple[TargetKey | None, str]:
    """Parse one URL into (scheme, host, port). Returns (None, reason) on refusal."""
    if not isinstance(text, str):
        return None, "URL is not a string"
    raw = text.strip()
    if not raw:
        return None, "empty URL"
    if any(char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F for char in raw):
        return None, "URL contains whitespace or control characters"
    if "\\" in raw:
        return None, "URL contains a backslash"
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        return None, f"unparsable URL: {exc}"

    scheme = parts.scheme.lower()
    if not scheme:
        return None, "URL has no scheme (expected http or https)"
    if scheme not in ALLOWED_SCHEMES:
        return None, f"scheme {scheme!r} is not http(s)"
    if parts.username is not None or parts.password is not None:
        return None, "userinfo is not allowed in a target URL"
    host = parts.hostname
    if not host:
        return None, "URL has no host"
    if not host.isascii():
        return None, "non-ASCII host is not allowed"
    if "%" in host:
        return None, "percent-encoded host is not allowed"
    try:
        port = parts.port
    except ValueError as exc:
        return None, f"invalid port: {exc}"

    normalised = _normalise_host(host)
    if normalised is None:
        return None, f"invalid host {host!r}"
    if port is None:
        port = DEFAULT_PORTS[scheme]
    if not 1 <= port <= 65535:
        return None, "port out of range"
    return (scheme, normalised, port), ""


def _has_separator(text: str) -> bool:
    separators = [os.sep]
    if os.altsep:
        separators.append(os.altsep)
    return any(separator in text for separator in separators)


def _same_or_under(child: str, parent: str) -> bool:
    """True when ``child`` is ``parent`` or below it, case-folded on Windows."""
    folded_child = os.path.normcase(os.path.normpath(child))
    folded_parent = os.path.normcase(os.path.normpath(parent))
    if folded_child == folded_parent:
        return True
    return folded_child.startswith(folded_parent.rstrip(os.sep) + os.sep)


class ScopeGuard:
    """Exact allowlist for URLs, filesystem paths and argv tokens.

    ``urls`` are the ``--url`` values the user typed; ``repo`` is ``--repo``.
    Invalid typed targets are recorded in ``rejected_targets`` rather than
    raising, so the CLI can show them.
    """

    def __init__(
        self,
        urls: Sequence[str] = (),
        repo: str | os.PathLike[str] | None = None,
    ) -> None:
        keys: set[TargetKey] = set()
        rejected: list[tuple[str, str]] = []
        for raw in urls:
            key, reason = _parse_url(raw)
            if key is None:
                rejected.append((str(raw), reason))
            else:
                keys.add(key)
        self._allowed: frozenset[TargetKey] = frozenset(keys)
        self.rejected_targets: tuple[tuple[str, str], ...] = tuple(rejected)

        self._repo: Path | None = None
        self.repo_reason = ""
        if repo is not None:
            try:
                text = os.fspath(repo)
                if not isinstance(text, str) or not text.strip() or "\x00" in text:
                    raise ValueError("empty or invalid repository path")
                self._repo = Path(os.path.realpath(text))
            except (TypeError, ValueError, OSError) as exc:
                self.repo_reason = f"invalid --repo: {exc}"

    @property
    def allowed(self) -> frozenset[TargetKey]:
        return self._allowed

    @property
    def repo(self) -> Path | None:
        return self._repo

    # -- URL ---------------------------------------------------------------

    def check_url(self, url: object) -> Decision:
        """Allow only an exact (scheme, host, port) match of a typed ``--url``."""
        key, reason = _parse_url(url)
        if key is None:
            return Decision(False, reason)
        if key in self._allowed:
            return Decision(True, "", _format_key(key))
        shown = _format_key(key)
        return Decision(False, f"target {shown} is not in the --url allowlist")

    # -- path --------------------------------------------------------------

    def check_path(self, path: str | os.PathLike[str]) -> Decision:
        """Allow only a real path inside ``--repo``; symlinks and ``..`` resolved."""
        if self._repo is None:
            return Decision(False, self.repo_reason or "no --repo allowlist")
        try:
            text = os.fspath(path)
        except TypeError:
            return Decision(False, "path is not a string or path")
        if not isinstance(text, str) or not text.strip():
            return Decision(False, "empty path")
        if "\x00" in text:
            return Decision(False, "path contains a NUL byte")
        try:
            resolved = os.path.realpath(text)
        except (OSError, RuntimeError, ValueError) as exc:
            return Decision(False, f"unresolvable path: {exc}")
        if _same_or_under(resolved, str(self._repo)):
            return Decision(True, "", resolved)
        return Decision(False, f"path {resolved} escapes --repo {self._repo}")

    # -- command -----------------------------------------------------------

    def check_command(
        self,
        argv: Sequence[str] | str,
        roots: Sequence[str] = (),
    ) -> CommandDecision:
        """Refuse a bare string and any URL/IP token outside the allowlist.

        Every operand that carries a path separator is also checked against the
        ``--repo`` real path plus ``roots`` (existing files must resolve inside;
        new output files must have a parent that resolves inside). A relative
        operand resolves against ``--repo``, the base the confined child runs
        in, so the guard and the child agree; without ``--repo`` there is no
        base and the operand refuses. A bare relative name with no separator is
        left alone, because it is indistinguishable from a hostname. Returns
        the resolved argv it would run.
        """
        if isinstance(argv, (str, bytes)):
            return CommandDecision(
                False,
                "command must be an argv sequence, not a string (shell=True shape)",
            )
        try:
            items = tuple(argv)
        except TypeError:
            return CommandDecision(False, "command is not an argv sequence")
        if not items:
            return CommandDecision(False, "empty command")
        for item in items:
            if not isinstance(item, str):
                return CommandDecision(False, "argv element is not a string")
            if "\x00" in item:
                return CommandDecision(False, "argv element contains a NUL byte")

        programme = items[0].strip()
        if not programme:
            return CommandDecision(False, "empty programme name")

        resolved = self._resolve_programme(programme)
        if resolved is None:
            return CommandDecision(False, f"programme not found or not executable: {programme}")

        for token in items[1:]:
            decision = self._check_token(token)
            if not decision.allowed:
                return CommandDecision(False, decision.reason)
            path_decision = self._check_path_operand(token, roots)
            if not path_decision.allowed:
                return CommandDecision(False, path_decision.reason)

        return CommandDecision(True, "", (resolved, *items[1:]))

    @staticmethod
    def _resolve_programme(programme: str) -> str | None:
        if os.sep in programme or (os.altsep and os.altsep in programme):
            candidate = os.path.realpath(programme)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
            return None
        found = shutil.which(programme)
        return os.path.realpath(found) if found else None

    def _check_token(self, token: str) -> Decision:
        if not token or not token.strip():
            return Decision(True)
        candidate = token
        if token.startswith("-") and "=" in token:
            _, _, candidate = token.partition("=")
            if not candidate:
                return Decision(True)
        if "://" in candidate:
            return self.check_url(candidate)

        if "/" in candidate:
            # A path, or a CIDR. Only a single-address range can be allowlisted.
            try:
                network = ipaddress.ip_network(candidate, strict=False)
            except ValueError:
                return Decision(True)  # ordinary file path
            if network.num_addresses != 1:
                return Decision(
                    False, f"CIDR range {candidate} covers addresses outside the allowlist"
                )
            return self._check_host_token(network.network_address.compressed, None, candidate)
        if "\\" in candidate or candidate.startswith("-"):
            return Decision(True)

        split = _split_host_port(candidate)
        if split is None:
            return Decision(True)
        host, port = split
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            if port is None:
                # Bare relative name: indistinguishable from a hostname, so it
                # is left alone. Network tools still need confirmation.
                return Decision(True)
            normalised = _normalise_host(host)
            if normalised is None:
                return Decision(True)
            return self._check_host_token(normalised, port, candidate)
        return self._check_host_token(address.compressed, port, candidate)

    def _check_path_operand(self, token: str, roots: Sequence[str]) -> Decision:
        candidate = token
        if token.startswith("-"):
            if "=" not in token:
                return Decision(True)
            _, _, candidate = token.partition("=")
            if not candidate:
                return Decision(True)
        if "://" in candidate or not _has_separator(candidate):
            return Decision(True)
        try:
            ipaddress.ip_network(candidate, strict=False)
        except ValueError:
            pass
        else:
            return Decision(True)  # a CIDR, handled by the host check

        boundaries = self._allowed_roots(roots)
        shown = f"{token!r}"
        if not boundaries:
            return Decision(
                False,
                f"path operand {shown} refused: no --repo or root allowlist",
            )
        joined = ", ".join(f"{boundary!r}" for boundary in boundaries)
        target = candidate
        base = str(self._repo) if self._repo is not None else None
        if base is not None and not os.path.isabs(target):
            target = os.path.join(base, target)
        try:
            resolved = os.path.realpath(target)
        except (OSError, RuntimeError, ValueError) as exc:
            return Decision(False, f"path operand {shown} is unresolvable: {exc}")

        if os.path.exists(resolved):
            if any(_same_or_under(resolved, boundary) for boundary in boundaries):
                return Decision(True)
            return Decision(
                False,
                f"path operand {shown} resolves to {resolved}, outside {joined}",
            )

        parent = os.path.realpath(os.path.dirname(resolved))
        if any(_same_or_under(parent, boundary) for boundary in boundaries):
            return Decision(True)
        return Decision(
            False,
            f"path operand {shown} (output parent {parent}) is outside {joined}",
        )

    def _allowed_roots(self, roots: Sequence[str]) -> tuple[str, ...]:
        boundaries: list[str] = []
        if self._repo is not None:
            boundaries.append(str(self._repo))
        for raw in roots:
            try:
                text = os.fspath(raw)
            except TypeError:
                continue
            if not isinstance(text, str) or not text.strip() or "\x00" in text:
                continue
            try:
                boundaries.append(os.path.realpath(text))
            except (OSError, RuntimeError, ValueError):
                continue
        return tuple(dict.fromkeys(boundaries))

    def _check_host_token(self, host: str, port: int | None, shown: str) -> Decision:
        for _scheme, allowed_host, allowed_port in self._allowed:
            if allowed_host != host:
                continue
            if port is None or port == allowed_port:
                return Decision(True)
        target = f"{host}:{port}" if port is not None else host
        if shown == target:
            return Decision(False, f"host {target} is not in the allowlist")
        return Decision(False, f"host {target} ({shown}) is not in the allowlist")


def _split_host_port(token: str) -> tuple[str, int | None] | None:
    """Split ``host[:port]``, ``[v6][:port]`` or a bare IPv6 literal."""
    if token.startswith("["):
        end = token.find("]")
        if end < 0:
            return None
        host = token[1:end]
        rest = token[end + 1 :]
        if not rest:
            return host, None
        if not rest.startswith(":"):
            return None
        digits = rest[1:]
        if not digits.isdigit():
            return None
        port = int(digits)
        return (host, port) if 1 <= port <= 65535 else None
    if token.count(":") > 1:
        return token, None  # bare IPv6 literal
    if token.count(":") == 1:
        host, _, digits = token.partition(":")
        if not digits.isdigit():
            return None
        port = int(digits)
        return (host, port) if host and 1 <= port <= 65535 else None
    return token, None


# One-shot helpers. An omitted allowlist denies everything: fail closed.

def check_url(url: object, *, urls: Sequence[str] = (), repo: str | os.PathLike[str] | None = None) -> Decision:
    """Check one URL against an ad-hoc allowlist (empty allowlist refuses all)."""
    return ScopeGuard(urls=urls, repo=repo).check_url(url)


def check_path(path: str | os.PathLike[str], *, repo: str | os.PathLike[str] | None = None) -> Decision:
    """Check one path against ``repo`` (no repo refuses all)."""
    return ScopeGuard(repo=repo).check_path(path)


def check_command(
    argv: Sequence[str] | str,
    *,
    urls: Sequence[str] = (),
    repo: str | os.PathLike[str] | None = None,
) -> CommandDecision:
    """Check one argv against an ad-hoc allowlist (empty allowlist refuses hosts)."""
    return ScopeGuard(urls=urls, repo=repo).check_command(argv)
