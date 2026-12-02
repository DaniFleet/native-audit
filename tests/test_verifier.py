"""Verifier tests: the skeptic's teeth. All LLM calls are MockTransport only."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from native_audit.llm import Endpoint, LLMClient
from native_audit.orchestrator import Route
from native_audit.verifier import Verifier, quote_in_excerpt

ENDPOINT = Endpoint("openai", "https://api.openai.com", model="stub", api_key="k")

SOURCE = (
    "import json\n"
    "CONFIG = {'debug': True}\n"
    "\n"
    "def admin(handler, query):\n"
    "    return json.dumps(CONFIG)\n"
)
ROUTE = Route(path="/admin", methods=("GET",), file="app.py", line=4, handler="admin")
EVIDENCE = "return json.dumps(CONFIG)"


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


def _verdict(**overrides: object) -> str:
    payload = {
        "verdict": "real",
        "evidence": EVIDENCE,
        "severity": "high",
        "root_cause": "the admin handler never checks a session or role",
        "fix": "require an authenticated admin before returning CONFIG",
    }
    payload.update(overrides)
    return json.dumps(payload)


def _setup(tmp_path: Path) -> Path:
    (tmp_path / "app.py").write_text(SOURCE, encoding="utf-8")
    return tmp_path


def test_real_with_verbatim_evidence_is_kept(tmp_path: Path) -> None:
    repo = _setup(tmp_path)
    _, transport = _transport([_verdict()])

    with LLMClient(ENDPOINT, transport=transport, max_turns=2) as client:
        result = Verifier(client, repo).verify(ROUTE, _candidate(), "F-001")

    assert result.kept
    finding = result.finding
    assert finding is not None
    assert finding.endpoint == "GET /admin"
    assert finding.evidence == EVIDENCE
    assert finding.severity.value == "high"
    assert finding.fix.startswith("require an authenticated admin")


def _candidate():
    from native_audit.ledger import Severity
    from native_audit.orchestrator import Candidate

    return Candidate(
        bug_class="missing authorization",
        severity=Severity.HIGH,
        rationale="admin returns config",
        file="app.py",
        line=4,
    )


def test_false_positive_is_dropped_with_reason(tmp_path: Path) -> None:
    repo = _setup(tmp_path)
    _, transport = _transport([_verdict(verdict="false_positive", evidence="def admin(handler, query):")])

    with LLMClient(ENDPOINT, transport=transport, max_turns=2) as client:
        result = Verifier(client, repo).verify(ROUTE, _candidate(), "F-001")

    assert not result.kept
    assert result.reason is not None and result.reason.startswith("false positive")


def test_evidence_outside_the_excerpt_is_rejected(tmp_path: Path) -> None:
    repo = _setup(tmp_path)
    _, transport = _transport([_verdict(evidence="if user.role != 'admin': raise Forbidden")])

    with LLMClient(ENDPOINT, transport=transport, max_turns=2) as client:
        result = Verifier(client, repo).verify(ROUTE, _candidate(), "F-001")

    assert not result.kept
    assert result.reason is not None and "not a quoted line from the excerpt" in result.reason
    assert not quote_in_excerpt("if user.role != 'admin': raise Forbidden", SOURCE)


def test_malformed_verdict_is_retried_once(tmp_path: Path) -> None:
    repo = _setup(tmp_path)
    requests, transport = _transport(["not json", _verdict()])

    with LLMClient(ENDPOINT, transport=transport, max_turns=2) as client:
        result = Verifier(client, repo).verify(ROUTE, _candidate(), "F-001")

    assert len(requests) == 2
    assert result.kept


def test_second_malformed_verdict_is_dropped(tmp_path: Path) -> None:
    repo = _setup(tmp_path)
    requests, transport = _transport(["not json", "still not json"])

    with LLMClient(ENDPOINT, transport=transport, max_turns=2) as client:
        result = Verifier(client, repo).verify(ROUTE, _candidate(), "F-001")

    assert len(requests) == 2
    assert not result.kept
    assert result.reason is not None and "invalid JSON after one retry" in result.reason
