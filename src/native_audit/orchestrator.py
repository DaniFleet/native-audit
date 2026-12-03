"""Static route extraction plus the parallel Hunter phase.

Routing is found first, never guessed: decorators, a ``path -> (methods,
handler)`` table and explicit path comparisons in ``*.py`` files under the
read-only ``--repo``. The Hunter only reports; coverage is the caller's call.
A route becomes checked only after its verdict is durable, never at hunt time.

Every candidate is opened with ``O_NOFOLLOW`` and checked: only a regular file
with one link whose open fd resolves under the repository is read. Symlinks,
hardlinks, directories and any file outside the repository are refused and
counted, for routes and for excerpts alike. A filesystem race outside those
checks cannot be excluded.

One Hunter prompt per route returns a strict JSON array of candidates. Invalid
JSON gets exactly one repair attempt; a second failure is recorded and the
route is skipped. Threads are bounded and the shared LLM client reserves a turn
under its own lock, so ``--max-turns`` cannot be overshot.
"""

from __future__ import annotations

import os
import re
import stat
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from .ledger import Ledger, Severity
from .llm import LLMClient, LLMError, LimitExceeded, is_budget_stop
from .prompts import HUNTER_SYSTEM, REPAIR, hunter_messages

SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".audit",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        "site-packages",
    }
)
MAX_FILES = 200
MAX_FILE_BYTES = 262_144
MAX_ROUTE_CHARS = 200
MAX_CANDIDATES_PER_ROUTE = 5
EXCERPT_MAX_LINES = 90
EXCERPT_MAX_CHARS = 6_000
DEFAULT_WORKERS = 4

_DECORATOR_RE = re.compile(
    r"@(?P<obj>[A-Za-z_][\w.]*)\.(?P<verb>route|get|post|put|patch|delete)"
    r"\(\s*['\"](?P<path>/[^'\"\s]*)['\"]"
)
_METHODS_ARG_RE = re.compile(r"methods\s*=\s*\[(?P<body>[^\]]*)\]")
_TABLE_RE = re.compile(
    r"['\"](?P<path>/[^'\"\s]*)['\"]\s*:\s*\(\s*"
    r"(?P<methods>\([^)]*\)|['\"][A-Z]+['\"])\s*,\s*"
    r"(?P<handler>[A-Za-z_]\w*)\s*\)"
)
_TABLE_PLAIN_RE = re.compile(
    r"['\"](?P<path>/[^'\"\s]*)['\"]\s*:\s*(?P<handler>[A-Za-z_]\w*)\s*[,}]"
)
_COMPARE_RE = re.compile(
    r"(?:self\.path|request\.path|path|route)\s*(?:==|\.startswith\()\s*"
    r"['\"](?P<path>/[^'\"\s]*)"
)
_DEF_RE = re.compile(r"^(?P<indent>\s*)def\s+(?P<name>[A-Za-z_]\w*)\s*\(")
_STRING_RE = re.compile(r"['\"]([A-Za-z]+)['\"]")
_VERBS = {"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE"}


class Candidate(BaseModel):
    """One Hunter claim. Strict: a malformed reply is retried, not repaired."""

    model_config = ConfigDict(strict=True, extra="forbid")

    bug_class: str = Field(min_length=1)
    severity: Severity
    rationale: str = Field(min_length=1)
    file: str | None = None
    line: int | None = Field(default=None, ge=1)


_CANDIDATES = TypeAdapter(list[Candidate])


@dataclass(frozen=True)
class Route:
    """One endpoint, with the file and handler that implement it."""

    path: str
    methods: tuple[str, ...]
    file: str
    line: int
    handler: str | None = None

    @property
    def method_text(self) -> str:
        return ",".join(self.methods)

    @property
    def label(self) -> str:
        return f"{self.method_text} {self.path}"


@dataclass(frozen=True)
class Hunted:
    """Hunter outcome for one route. ``checked`` false means the route is still pending."""

    route: Route
    candidates: tuple[Candidate, ...] = ()
    reason: str | None = None
    checked: bool = True
    stop: bool = False


@dataclass
class HunterResult:
    routes: list[Route]
    hunted: list[Hunted]
    stopped: str | None = None

    @property
    def candidates(self) -> list[tuple[Route, Candidate]]:
        pairs: list[tuple[Route, Candidate]] = []
        for outcome in self.hunted:
            pairs.extend((outcome.route, candidate) for candidate in outcome.candidates)
        return pairs


def _valid_route_path(path: str) -> bool:
    return bool(path) and path.startswith("/") and len(path) <= MAX_ROUTE_CHARS and not path.endswith(".")


def _method_names(text: str) -> tuple[str, ...]:
    names = [match for match in _STRING_RE.findall(text) if match.isupper()]
    return tuple(sorted(dict.fromkeys(names))) or ("GET",)


def _python_files(repo: Path) -> list[Path]:
    found: list[Path] = []
    for root, dirs, files in os.walk(repo):
        dirs[:] = sorted(name for name in dirs if name not in SKIP_DIRS and not name.startswith("."))
        for name in sorted(files):
            if name.endswith(".py"):
                found.append(Path(root) / name)
                if len(found) >= MAX_FILES:
                    return found
    return found


def _contained_fd(path: Path, root: Path) -> tuple[int, Path] | None:
    """Open ``path`` only if it is a contained, single-link regular file.

    ``O_NOFOLLOW`` refuses a symlink at the path, ``O_NONBLOCK`` keeps a FIFO
    from blocking the open, ``fstat`` refuses anything but a regular file with
    one link (hardlinks included), and the open fd must resolve under ``root``.
    Any refusal returns ``None``; the caller owns the fd.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            os.close(fd)
            return None
        try:
            resolved = Path(f"/proc/self/fd/{fd}").resolve()
        except OSError:
            os.close(fd)
            return None
        if resolved != root and root not in resolved.parents:
            os.close(fd)
            return None
        return fd, resolved
    except OSError:
        os.close(fd)
        return None


def read_python_file(
    path: str | os.PathLike[str], repo: str | os.PathLike[str]
) -> str | None:
    """Text of a contained source file, or ``None`` when the open is refused.

    The one reader used by route extraction and excerpts. It reads from the
    verified fd, never from the path again, so a swap after the check cannot
    change what is read.
    """
    root = Path(os.path.realpath(repo))
    opened = _contained_fd(Path(path), root)
    if opened is None:
        return None
    fd, _ = opened
    try:
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        os.close(fd)


def safe_python_files(repo: str | os.PathLike[str]) -> tuple[list[Path], int]:
    """Python files that pass the containment check, and how many were refused.

    Returns ``(kept, skipped)``. A symlink, hardlink, directory or file whose
    open fd leaves the repo is skipped and counted; ``kept`` is unique by the
    fd's resolved path, so an alias and its target are read once.
    """
    root = Path(os.path.realpath(repo))
    kept: list[Path] = []
    seen: set[Path] = set()
    skipped = 0
    for path in _python_files(root):
        opened = _contained_fd(path, root)
        if opened is None:
            skipped += 1
            continue
        fd, resolved = opened
        os.close(fd)
        if resolved in seen:
            continue
        seen.add(resolved)
        kept.append(resolved)
    return kept, skipped


def source_file_stats(repo: str | os.PathLike[str]) -> tuple[int, int]:
    """(files read, files skipped as outside the repo) for the egress line."""
    kept, skipped = safe_python_files(repo)
    return len(kept), skipped


def source_file_count(repo: str | os.PathLike[str]) -> int:
    """How many ``*.py`` files the run reads, using the extractor's own rule."""
    return source_file_stats(repo)[0]


def extract_routes(repo: str | os.PathLike[str]) -> list[Route]:
    """Find routes under ``repo``. Deterministic order, duplicates collapsed."""
    root = Path(os.path.realpath(repo))
    files, _ = safe_python_files(root)
    found: dict[tuple[str, tuple[str, ...]], Route] = {}
    for path in files:
        text = read_python_file(path, root)
        if text is None or len(text) > MAX_FILE_BYTES:
            continue
        lines = text.splitlines()
        relative = str(path.relative_to(root))

        for index, line in enumerate(lines):
            if line.lstrip().startswith("#"):
                continue  # commented-out routes are not routes
            for match in _DECORATOR_RE.finditer(line):
                verb = match.group("verb")
                methods = (
                    _VERBS[verb] if verb != "route" else "GET"
                )
                if verb == "route":
                    methods_arg = _METHODS_ARG_RE.search(line)
                    methods_tuple = _method_names(methods_arg.group("body")) if methods_arg else ("GET",)
                else:
                    methods_tuple = (methods,)
                handler = None
                for follow in range(index + 1, min(index + 7, len(lines))):
                    def_match = _DEF_RE.match(lines[follow])
                    if def_match:
                        handler = def_match.group("name")
                        break
                _add(found, Route(
                    path=match.group("path"),
                    methods=methods_tuple,
                    file=relative,
                    line=index + 1,
                    handler=handler,
                ))

            for match in _TABLE_RE.finditer(line):
                handler = match.group("handler")
                _add(found, Route(
                    path=match.group("path"),
                    methods=_method_names(match.group("methods")),
                    file=relative,
                    line=index + 1,
                    handler=handler,
                ))

            for match in _TABLE_PLAIN_RE.finditer(line):
                handler = match.group("handler")
                _add(found, Route(
                    path=match.group("path"),
                    methods=("GET",),
                    file=relative,
                    line=index + 1,
                    handler=handler,
                ))

            for match in _COMPARE_RE.finditer(line):
                _add(found, Route(
                    path=match.group("path"),
                    methods=("GET",),
                    file=relative,
                    line=index + 1,
                ))

    return sorted(found.values(), key=lambda route: (route.path, route.methods))


def _add(found: dict[tuple[str, tuple[str, ...]], Route], route: Route) -> None:
    if not _valid_route_path(route.path):
        return
    found.setdefault((route.path, route.methods), route)


def _handler_span(lines: list[str], handler: str) -> tuple[int, int] | None:
    start = None
    for index, line in enumerate(lines):
        match = _DEF_RE.match(line)
        if match and match.group("name") == handler:
            start = index
            break
    if start is None:
        return None
    indent = len(_DEF_RE.match(lines[start]).group("indent"))  # type: ignore[union-attr]
    end = len(lines)
    for index in range(start + 1, len(lines)):
        line = lines[index]
        stripped = line.strip()
        if not stripped:
            continue
        if len(line) - len(line.lstrip()) <= indent and (
            stripped.startswith("def ")
            or stripped.startswith("class ")
            or stripped.startswith("@")
        ):
            end = index
            break
    return start, end


def excerpt_for(route: Route, repo: str | os.PathLike[str]) -> str:
    """Bounded source excerpt for the handler, or around the route literal."""
    root = Path(os.path.realpath(repo))
    text = read_python_file(root / route.file, root)
    if text is None:
        return ""
    lines = text.splitlines()
    span = _handler_span(lines, route.handler) if route.handler else None
    if span is not None:
        start, end = span
        start = max(0, start - 1)
        end = min(end, start + EXCERPT_MAX_LINES)
    else:
        start = max(0, route.line - 5)
        end = min(len(lines), start + EXCERPT_MAX_LINES)
    text = "\n".join(lines[start:end])
    if len(text) > EXCERPT_MAX_CHARS:
        text = text[:EXCERPT_MAX_CHARS] + "\n# ... excerpt truncated ..."
    return text


def strip_fence(text: str) -> str:
    """Remove a single surrounding Markdown code fence, nothing else."""
    stripped = text.strip()
    if not stripped.startswith("```"):
        return stripped
    stripped = re.sub(r"^```[A-Za-z0-9_+-]*\s*", "", stripped)
    return re.sub(r"\s*```$", "", stripped).strip()


def parse_candidates(text: str) -> list[Candidate]:
    return list(_CANDIDATES.validate_json(strip_fence(text)))


def http_reason(error: httpx.HTTPStatusError) -> str:
    status = error.response.status_code
    if status in {401, 403}:
        return f"provider rejected the key (HTTP {status}); no retry"
    if status == 429:
        return "provider rate-limited the run (HTTP 429); no retry"
    detail = " ".join(error.response.text.split())[:160]
    return f"provider HTTP {status}: {detail}" if detail else f"provider HTTP {status}"


class Orchestrator:
    """Runs the Hunter phase over the routes it is given.

    It never writes coverage: the caller records the drop and marks a route
    checked only after the verdict is durable.
    """

    def __init__(
        self,
        client: LLMClient,
        repo: str | os.PathLike[str],
        ledger: Ledger,
        *,
        workers: int = DEFAULT_WORKERS,
    ) -> None:
        self.client = client
        self.repo = Path(repo)
        self.ledger = ledger
        self.workers = max(1, workers)

    def run(self, routes: list[Route], *, resume: bool = False) -> HunterResult:
        if resume:
            # A resumed ledger owns the queue: only its pending routes are
            # dispatched, and a pending label with no route in the tree stays
            # pending instead of being rewritten away.
            targets = [route for route in routes if route.label in self.ledger.pending()]
        else:
            targets = list(routes)
        if not targets:
            return HunterResult(routes=routes, hunted=[])

        hunted: dict[str, Hunted] = {}
        stopped: str | None = None
        queued = list(targets)
        limit = min(self.workers, len(targets))
        with ThreadPoolExecutor(max_workers=limit) as pool:
            futures = {}
            while queued and len(futures) < limit:
                route = queued.pop(0)
                futures[pool.submit(self._hunt, route)] = route
            while futures:
                done, _ = wait(futures, return_when=FIRST_COMPLETED)
                for future in done:
                    route = futures.pop(future)
                    try:
                        outcome = future.result()
                    except Exception as exc:  # one bad route must not lose the rest
                        outcome = Hunted(
                            route=route,
                            reason=f"hunter crashed: {type(exc).__name__}",
                            checked=False,
                        )
                    hunted[route.label] = outcome
                    if outcome.stop or (outcome.reason and _is_limit(outcome.reason)):
                        if stopped is None or _stop_rank(outcome.reason) > _stop_rank(stopped):
                            stopped = outcome.reason
                        continue  # budget stop: not a drop, the route stays pending
                    # No coverage write here: a route is checked only after its
                    # verdict (finding or drop) is on disk. The caller does it.
                while queued and len(futures) < limit and stopped is None:
                    route = queued.pop(0)
                    futures[pool.submit(self._hunt, route)] = route

        ordered = [hunted[route.label] for route in targets if route.label in hunted]
        return HunterResult(routes=routes, hunted=ordered, stopped=stopped)

    def _hunt(self, route: Route) -> Hunted:
        excerpt = excerpt_for(route, self.repo)
        messages = hunter_messages(
            method_text=route.method_text,
            path=route.path,
            file=route.file,
            line=route.line,
            excerpt=excerpt,
        )
        reply, reason, limit = self._ask(messages)
        if reply is None:
            return Hunted(route=route, reason=reason, checked=not limit, stop=limit)
        try:
            candidates = parse_candidates(reply)
        except ValidationError:
            repair_messages = [
                *messages,
                {"role": "assistant", "content": reply},
                {"role": "user", "content": REPAIR},
            ]
            reply, reason, limit = self._ask(repair_messages)
            if reply is None:
                return Hunted(route=route, reason=reason, checked=not limit, stop=limit)
            try:
                candidates = parse_candidates(reply)
            except ValidationError:
                return Hunted(route=route, reason="invalid JSON after one retry; skipped")
        return Hunted(route=route, candidates=tuple(candidates[:MAX_CANDIDATES_PER_ROUTE]))

    def _ask(self, messages: list[dict[str, str]]) -> tuple[str | None, str | None, bool]:
        try:
            return self.client.chat(messages, system=HUNTER_SYSTEM), None, False
        except LimitExceeded as exc:
            return None, str(exc), True
        except httpx.HTTPStatusError as exc:
            return None, http_reason(exc), False
        except httpx.HTTPError as exc:
            return None, f"transport error: {type(exc).__name__}", False
        except LLMError as exc:
            return None, f"llm error: {exc}", False


def _is_limit(reason: str | None) -> bool:
    return is_budget_stop(reason)


# Strongest stop wins regardless of arrival order. The crossing message is
# above a generic exhausted stop; a discard only says another call crossed.
_STOP_RANKS = (
    (4, ("after call; run stopped",)),
    (3, ("cap exhausted",)),
    (2, ("max turns",)),
    (1, ("discarded",)),
)


def _stop_rank(reason: str) -> int:
    for rank, markers in _STOP_RANKS:
        if any(marker in reason for marker in markers):
            return rank
    return 2  # rate-limit and key stops are hard stops, not discards


__all__ = [
    "Candidate",
    "HunterResult",
    "Hunted",
    "Orchestrator",
    "Route",
    "excerpt_for",
    "extract_routes",
    "http_reason",
    "parse_candidates",
    "read_python_file",
    "safe_python_files",
    "source_file_count",
    "source_file_stats",
    "strip_fence",
]
