"""Orchestrator tests: extraction, strict JSON, retry, threads, turn ceiling.

No test touches the network: every LLM call goes through httpx.MockTransport or
a local stub object.
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from native_audit.ledger import Coverage, Ledger
from native_audit.llm import Endpoint, LLMClient, LimitExceeded
from native_audit.orchestrator import (
    Orchestrator,
    Route,
    excerpt_for,
    extract_routes,
    parse_candidates,
    read_python_file,
    safe_python_files,
    source_file_stats,
)

ENDPOINT = Endpoint("openai", "https://api.openai.com", model="stub", api_key="k")


def _reply(text: str) -> dict:
    return {
        "choices": [{"message": {"role": "assistant", "content": text}}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 2},
    }


def _transport(replies: list[str]) -> tuple[list[httpx.Request], httpx.MockTransport]:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        index = min(len(requests) - 1, len(replies) - 1)
        return httpx.Response(200, json=_reply(replies[index]))

    return requests, httpx.MockTransport(handler)


def _write(repo: Path, name: str, text: str) -> Path:
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_extract_routes_decorator_table_and_comments(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "app.py",
        "from flask import Flask\n"
        "app = Flask(__name__)\n"
        "\n"
        "@app.get('/users')\n"
        "def users():\n"
        "    return 'ok'\n"
        "\n"
        "# @app.get('/ghost')\n"
        "# '/ghost': ghost,\n"
        "\n"
        "TABLE = {\n"
        "    '/health': health,\n"
        "    '/items': (('GET', 'POST'), items),\n"
        "}\n",
    )
    _write(tmp_path, ".venv/hidden.py", "@app.get('/ignored')\ndef ignored():\n    pass\n")

    routes = extract_routes(tmp_path)
    by_path = {route.path: route for route in routes}

    assert set(by_path) == {"/users", "/health", "/items"}
    assert "/ghost" not in by_path
    assert "/ignored" not in by_path
    assert by_path["/users"].methods == ("GET",)
    assert by_path["/users"].handler == "users"
    assert by_path["/items"].methods == ("GET", "POST")
    assert by_path["/items"].handler == "items"
    assert by_path["/health"].methods == ("GET",)
    assert [route.path for route in routes] == sorted(route.path for route in routes)


def test_parse_candidates_accepts_only_the_strict_shape() -> None:
    payload = json.dumps(
        [
            {
                "bug_class": "reflected XSS",
                "severity": "high",
                "rationale": "query value is formatted into HTML",
                "file": "app.py",
                "line": 12,
            }
        ]
    )

    assert parse_candidates(payload)[0].bug_class == "reflected XSS"
    assert parse_candidates(f"```json\n{payload}\n```")[0].severity.value == "high"
    with pytest.raises(ValidationError):
        parse_candidates('{"bug_class":"x"}')
    with pytest.raises(ValidationError):
        parse_candidates('[{"bug_class":"x","severity":"catastrophic","rationale":"r"}]')


def test_invalid_json_is_retried_once_then_reported_for_a_drop(tmp_path: Path) -> None:
    _write(tmp_path, "app.py", "def handler():\n    return 'ok'\n")
    requests, transport = _transport(["not json", "still not json"])
    ledger = Ledger.open(tmp_path / ".audit")
    ledger.coverage = Coverage(checked=[], pending=["GET /x"])
    ledger.save()
    route = Route(path="/x", methods=("GET",), file="app.py", line=1, handler="handler")

    with LLMClient(ENDPOINT, transport=transport, max_turns=4) as client:
        result = Orchestrator(client, tmp_path, ledger, workers=1).run([route])

    assert len(requests) == 2
    outcome = result.hunted[0]
    assert outcome.candidates == ()
    assert outcome.reason is not None and "invalid JSON after one retry" in outcome.reason
    assert ledger.pending() == ["GET /x"], "the Hunter must not advance coverage"
    assert ledger.coverage.checked == []
    assert ledger.coverage.dropped == []


class _CountingClient:
    """Stub client that records peak concurrency and counts calls."""

    def __init__(self, delay: float = 0.05) -> None:
        self.delay = delay
        self.calls = 0
        self.active = 0
        self.peak = 0
        self._lock = threading.Lock()

    def chat(self, messages, *, system=None) -> str:  # noqa: ANN001 - test stub
        with self._lock:
            self.calls += 1
            self.active += 1
            self.peak = max(self.peak, self.active)
        time.sleep(self.delay)
        with self._lock:
            self.active -= 1
        return "[]"


def test_thread_pool_is_bounded_and_parallel(tmp_path: Path) -> None:
    _write(tmp_path, "app.py", "def handler():\n    return 'ok'\n")
    ledger = Ledger.open(tmp_path / ".audit")
    routes = [
        Route(path=f"/r{index}", methods=("GET",), file="app.py", line=1, handler="handler")
        for index in range(6)
    ]
    client = _CountingClient()

    result = Orchestrator(client, tmp_path, ledger, workers=2).run(routes)

    assert client.calls == 6
    assert client.peak <= 2, f"peak concurrency {client.peak} exceeded the pool size"
    assert client.peak >= 2, "the pool did not run any route in parallel"
    assert len(result.hunted) == 6


def test_budget_stop_sets_stopped_and_leaves_later_routes_unrun(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def handler():\n    return 'ok'\n", encoding="utf-8")
    ledger = Ledger.open(tmp_path / ".audit")
    routes = [
        Route(path=f"/r{index}", methods=("GET",), file="app.py", line=1, handler="handler")
        for index in range(4)
    ]
    ledger.coverage = Coverage(pending=[route.label for route in routes])
    ledger.save()

    class StoppingClient:
        def __init__(self) -> None:
            self.calls = 0

        def chat(self, messages, *, system=None):
            self.calls += 1
            raise LimitExceeded(
                "spent $0.090000 > cap $0.050000 after call; run stopped"
            )

    client = StoppingClient()
    result = Orchestrator(client, repo, ledger, workers=2).run(routes)

    assert result.stopped is not None and "run stopped" in result.stopped
    assert client.calls == 2, "only the two in-flight routes ran"
    assert len(result.hunted) == 2
    assert len(ledger.pending()) == 4, "stopped routes stay pending, not dropped"
    assert ledger.coverage.checked == []
    assert ledger.coverage.dropped == []


STOP_SPEND = "spent $0.090000 > cap $0.050000 after call; run stopped"
STOP_DISCARD = "cap exceeded earlier in this run; response discarded"
STOP_TURNS = "max turns reached (2/2); stopping before the next call"
STOP_EXHAUSTED = "cap exhausted; no further calls"


def _ordered_client(first: str, second: str):
    class Client:
        def __init__(self) -> None:
            self.calls = 0
            self.first_raised = threading.Event()

        def chat(self, messages, *, system=None):
            self.calls += 1
            if self.calls == 1:
                self.first_raised.set()
                raise LimitExceeded(first)
            self.first_raised.wait(timeout=2)
            time.sleep(0.05)
            raise LimitExceeded(second)

    return Client()


@pytest.mark.parametrize("order", [("stop", "discard"), ("discard", "stop")])
def test_strongest_stop_reason_wins_regardless_of_arrival_order(
    tmp_path: Path, order: tuple[str, str]
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def handler():\n    return 'ok'\n", encoding="utf-8")
    ledger = Ledger.open(tmp_path / ".audit")
    routes = [
        Route(path=f"/r{index}", methods=("GET",), file="app.py", line=1, handler="handler")
        for index in range(3)
    ]
    ledger.coverage = Coverage(pending=[route.label for route in routes])
    ledger.save()
    reasons = {"stop": STOP_SPEND, "discard": STOP_DISCARD}
    client = _ordered_client(reasons[order[0]], reasons[order[1]])

    result = Orchestrator(client, repo, ledger, workers=2).run(routes)

    assert client.calls == 2
    assert result.stopped == STOP_SPEND, "the spend/cap reason must beat a discard"
    assert len(ledger.pending()) == 3


def test_crossing_reason_beats_cap_exhausted_in_both_orders(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def handler():\n    return 'ok'\n", encoding="utf-8")
    ledger = Ledger.open(tmp_path / ".audit")
    routes = [
        Route(path=f"/r{index}", methods=("GET",), file="app.py", line=1, handler="handler")
        for index in range(3)
    ]

    for first, second in ((STOP_SPEND, STOP_EXHAUSTED), (STOP_EXHAUSTED, STOP_SPEND)):
        result = Orchestrator(
            _ordered_client(first, second), repo, ledger, workers=2
        ).run(routes)
        assert result.stopped == STOP_SPEND


def test_unclassified_limit_exceeded_is_still_a_stop(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def handler():\n    return 'ok'\n", encoding="utf-8")
    ledger = Ledger.open(tmp_path / ".audit")
    routes = [
        Route(path=f"/r{index}", methods=("GET",), file="app.py", line=1, handler="handler")
        for index in range(3)
    ]
    ledger.coverage = Coverage(pending=[route.label for route in routes])
    ledger.save()

    class Client:
        def __init__(self) -> None:
            self.calls = 0

        def chat(self, messages, *, system=None):
            self.calls += 1
            raise LimitExceeded("unclassified budget interruption")

    result = Orchestrator(Client(), repo, ledger, workers=2).run(routes)

    assert result.stopped == "unclassified budget interruption"
    assert len(result.hunted) == 2
    assert all(outcome.stop for outcome in result.hunted)
    assert len(ledger.pending()) == 3
    assert ledger.coverage.checked == []
    assert ledger.coverage.dropped == [], "a limit is a stop, never a drop"


def test_stop_and_ordinary_failure_in_one_batch(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def handler():\n    return 'ok'\n", encoding="utf-8")
    ledger = Ledger.open(tmp_path / ".audit")
    routes = [
        Route(path=f"/r{index}", methods=("GET",), file="app.py", line=1, handler="handler")
        for index in range(2)
    ]
    ledger.coverage = Coverage(pending=[route.label for route in routes])
    ledger.save()

    class Client:
        def __init__(self) -> None:
            self.calls = 0

        def chat(self, messages, *, system=None):
            self.calls += 1
            if self.calls == 1:
                raise LimitExceeded(STOP_SPEND)
            return "not json"

    result = Orchestrator(Client(), repo, ledger, workers=2).run(routes)

    assert result.stopped == STOP_SPEND
    assert any(
        outcome.reason and "invalid JSON" in outcome.reason
        for outcome in result.hunted
    ), "the ordinary failure is reported for the caller to drop"
    assert ledger.coverage.dropped == []
    assert len(ledger.pending()) == 2


def test_max_turns_stop_beats_a_discard(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def handler():\n    return 'ok'\n", encoding="utf-8")
    ledger = Ledger.open(tmp_path / ".audit")
    routes = [
        Route(path=f"/r{index}", methods=("GET",), file="app.py", line=1, handler="handler")
        for index in range(3)
    ]

    client = _ordered_client(STOP_TURNS, STOP_DISCARD)
    result = Orchestrator(client, repo, ledger, workers=2).run(routes)

    assert result.stopped == STOP_TURNS
    assert "discarded" not in (result.stopped or "")


def test_max_turns_is_never_overshot_by_parallel_hunters(tmp_path: Path) -> None:
    _write(tmp_path, "app.py", "def handler():\n    return 'ok'\n")
    requests, transport = _transport(["[]"])
    ledger = Ledger.open(tmp_path / ".audit")
    routes = [
        Route(path=f"/r{index}", methods=("GET",), file="app.py", line=1, handler="handler")
        for index in range(4)
    ]
    ledger.coverage = Coverage(pending=[route.label for route in routes])
    ledger.save()

    with LLMClient(ENDPOINT, transport=transport, max_turns=2) as client:
        result = Orchestrator(client, tmp_path, ledger, workers=4).run(routes)

        assert client.turns == 2
    assert len(requests) == 2, "a parallel hunter made a call after the budget was spent"
    assert sum(1 for item in result.hunted if item.reason is None) == 2, (
        "exactly two routes were hunted"
    )
    assert ledger.coverage.checked == [], "the Hunter never marks a route checked"
    assert len(ledger.pending()) == 4
    assert result.stopped is not None and "max turns" in result.stopped


def test_symlinks_are_refused_and_counted(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()

    (repo / "app.py").write_text(
        "@app.get('/safe')\ndef safe():\n    return 'ok'\n", encoding="utf-8"
    )
    (outside / "evil.py").write_text(
        "@app.get('/evil')\ndef evil():\n    return 'x'\n", encoding="utf-8"
    )
    (repo / "evil_link.py").symlink_to(outside / "evil.py")

    (repo / ".venv").mkdir()
    (repo / ".venv" / "inner.py").write_text(
        "@app.get('/inner')\ndef inner():\n    return 'x'\n", encoding="utf-8"
    )
    (repo / "inner_link.py").symlink_to(repo / ".venv" / "inner.py")

    files, skipped = safe_python_files(repo)
    routes = extract_routes(repo)
    labels = {route.path for route in routes}

    assert skipped == 2, "both symlinks are refused at open, inside or outside"
    assert [path.name for path in files] == ["app.py"], "only the real file is read"
    assert source_file_stats(repo) == (1, 2)
    assert labels == {"/safe"}
    assert "/evil" not in labels and "/inner" not in labels

    inner = Route(path="/inner", methods=("GET",), file="inner_link.py", line=1, handler="inner")
    assert excerpt_for(inner, repo) == ""
    evil = Route(path="/evil", methods=("GET",), file="evil_link.py", line=1, handler="evil")
    assert excerpt_for(evil, repo) == ""
    escaping = Route(path="/evil", methods=("GET",), file="../outside/evil.py", line=1)
    assert excerpt_for(escaping, repo) == ""


def test_hardlink_to_outside_content_is_skipped(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    (repo / "app.py").write_text(
        "@app.get('/safe')\ndef safe():\n    return 'ok'\n", encoding="utf-8"
    )
    seed = outside / "seed.py"
    seed.write_text("@app.get('/hidden')\ndef hidden():\n    return 'x'\n", encoding="utf-8")
    os.link(seed, repo / "link.py")

    files, skipped = safe_python_files(repo)
    labels = {route.path for route in extract_routes(repo)}

    assert skipped == 1
    assert [path.name for path in files] == ["app.py"]
    assert source_file_stats(repo) == (1, 1)
    assert labels == {"/safe"}
    route = Route(path="/hidden", methods=("GET",), file="link.py", line=1, handler="hidden")
    assert excerpt_for(route, repo) == ""


def test_path_swapped_for_a_symlink_between_enumeration_and_read(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    target = repo / "app.py"
    target.write_text("@app.get('/safe')\ndef safe():\n    return 'ok'\n", encoding="utf-8")
    (outside / "evil.py").write_text(
        "@app.get('/evil')\ndef evil():\n    return 'x'\n", encoding="utf-8"
    )

    files, skipped = safe_python_files(repo)
    assert (len(files), skipped) == (1, 0)

    target.unlink()
    target.symlink_to(outside / "evil.py")

    assert read_python_file(target, repo) is None, "a symlink at open must be refused"
    assert extract_routes(repo) == []
    assert source_file_stats(repo) == (0, 1)


def test_file_renamed_away_after_enumeration_is_refused(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "@app.get('/safe')\ndef safe():\n    return 'ok'\n", encoding="utf-8"
    )

    files, skipped = safe_python_files(repo)
    assert (len(files), skipped) == (1, 0)
    files[0].rename(repo / "moved.py")

    assert read_python_file(files[0], repo) is None, "a renamed path must not be read"


def test_fifo_named_py_is_refused_without_blocking(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    os.mkfifo(repo / "pipe.py")

    result: dict[str, object] = {}
    thread = threading.Thread(
        target=lambda: result.update(stats=safe_python_files(repo)), daemon=True
    )
    started = time.monotonic()
    thread.start()
    thread.join(timeout=2.0)
    elapsed = time.monotonic() - started

    assert not thread.is_alive(), "a FIFO blocked the open"
    assert result["stats"] == ([], 1)
    assert elapsed < 1.0, "the refusal must not wait on the FIFO"
    assert extract_routes(repo) == []


def test_socket_named_py_is_refused(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        listener.bind(str(repo / "s.py"))
        assert safe_python_files(repo) == ([], 1)
        assert extract_routes(repo) == []
    finally:
        listener.close()


def test_normal_file_is_read_once_with_its_bytes(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    content = "@app.get('/safe')\ndef safe():\n    return 'ok'\n"
    (repo / "app.py").write_text(content, encoding="utf-8")

    files, skipped = safe_python_files(repo)
    assert (len(files), skipped) == (1, 0)
    assert read_python_file(files[0], repo) == content
