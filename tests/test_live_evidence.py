"""Live evidence: the probe block in the skeptic prompt, ``Finding.live``, report.

No network: probe results are constructed directly, the skeptic is a
``MockTransport`` reply, and the scan path swaps in a recording-free stub.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from native_audit import cli
from native_audit.ledger import FINDINGS_FILE, Coverage, Finding, Ledger, Severity
from native_audit.llm import Endpoint, LLMClient
from native_audit.orchestrator import Candidate, Hunted, HunterResult, Route
from native_audit.prober import ProbeResult, live_block, live_line
from native_audit.prompts import skeptic_messages
from native_audit.reporters.markdown import render_report
from native_audit.verifier import Verifier

URL = "http://127.0.0.1:8000"

ENV_NAMES = (
    "NATIVE_AUDIT_LLM_PROVIDER",
    "NATIVE_AUDIT_LLM_BASE_URL",
    "NATIVE_AUDIT_LLM_MODEL",
    "NATIVE_AUDIT_MODEL",
    "NATIVE_AUDIT_LLM_API_KEY",
    "GROQ_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "OPENROUTER_API_KEY",
)

PROBED = ProbeResult(
    route="GET /search",
    method="GET",
    url=f"{URL}/search",
    status=200,
    headers={"content-type": "application/json"},
    body='{"results": []}',
    error=None,
    note=None,
    elapsed_ms=4.0,
)
SKIPPED = ProbeResult(
    route="GET /invoice",
    method="GET",
    url=f"{URL}/invoice",
    status=None,
    headers={},
    body="",
    error=None,
    note="skipped: needs a value",
    elapsed_ms=0.0,
)


def _prompt(live: str, path: str = "/search") -> str:
    return skeptic_messages(
        method_text="GET",
        path=path,
        file="app.py",
        candidate_summary="- class: xss\n- claimed severity: high",
        excerpt="return f'<p>{term}</p>'",
        live=live,
    )[0]["content"]


def test_prompt_carries_exactly_one_live_block_per_case() -> None:
    probed = _prompt(live_block(PROBED))
    skipped = _prompt(live_block(SKIPPED), path="/invoice")
    absent = _prompt(live_block(None), path="/health")

    assert probed.count("Live response: 200 in 4ms") == 1
    assert "Headers: content-type=application/json" in probed
    assert 'Body: {"results": []}' in probed
    assert skipped.count("Live response: not sent (skipped: needs a value)") == 1
    assert absent.count("Live response: not probed") == 1

    joined = "\n".join((probed, skipped, absent))
    assert live_line(PROBED) == "200 in 4ms; content-type=application/json"
    assert live_line(SKIPPED) == "not sent (skipped: needs a value)"
    assert live_line(None) is None

    assert joined.count("Live response: 200 in 4ms") == 1
    assert joined.count("Live response: not sent (skipped: needs a value)") == 1
    assert joined.count("Live response: not probed") == 1
    for text in (probed, skipped, absent):
        assert "is a disproof" in text, "the live rule is always present"


def test_prompt_body_is_cut_at_300_chars() -> None:
    long_body = ProbeResult(
        route="GET /search",
        method="GET",
        url=f"{URL}/search",
        status=200,
        headers={},
        body="x" * 400,
        error=None,
        note=None,
        elapsed_ms=1.0,
    )

    block = live_block(long_body)

    assert block.count("x" * 300) == 1
    assert "x" * 301 not in block


SOURCE = (
    "import json\n"
    "CONFIG = {'debug': True}\n"
    "\n"
    "def admin(handler, query):\n"
    "    return json.dumps(CONFIG)\n"
)
ROUTE = Route(path="/admin", methods=("GET",), file="app.py", line=4, handler="admin")
EVIDENCE = "return json.dumps(CONFIG)"


def _candidate() -> Candidate:
    return Candidate(
        bug_class="missing authorization",
        severity=Severity.HIGH,
        rationale="admin returns config",
        file="app.py",
        line=4,
    )


def _reply(text: str) -> dict:
    return {
        "choices": [{"message": {"role": "assistant", "content": text}}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 2},
    }


def _transport(text: str) -> tuple[list[httpx.Request], httpx.MockTransport]:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=_reply(text))

    return requests, httpx.MockTransport(handler)


def _verdict() -> str:
    return json.dumps(
        {
            "verdict": "real",
            "evidence": EVIDENCE,
            "severity": "high",
            "root_cause": "the admin handler never checks a session or role",
            "fix": "require an authenticated admin before returning CONFIG",
        }
    )


def test_finding_carries_live_and_survives_ledger_reopen(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(SOURCE, encoding="utf-8")
    requests, transport = _transport(_verdict())
    endpoint = Endpoint("openai", "https://api.openai.com", model="stub", api_key="k")

    with LLMClient(endpoint, transport=transport, max_turns=2) as client:
        result = Verifier(client, tmp_path).verify(ROUTE, _candidate(), "F-001", probe=PROBED)

    finding = result.finding
    assert finding is not None
    assert finding.live == "200 in 4ms; content-type=application/json"
    prompt = json.loads(requests[0].content)["messages"][-1]["content"]
    assert "Live response: 200 in 4ms" in prompt

    audit = tmp_path / ".audit"
    ledger = Ledger.open(audit)
    ledger.add_finding(finding)
    stored = json.loads((audit / FINDINGS_FILE).read_text(encoding="utf-8"))
    assert stored[0]["live"] == "200 in 4ms; content-type=application/json"

    reopened = Ledger.open(audit)
    assert reopened.findings[0].live == "200 in 4ms; content-type=application/json"


def test_old_finding_without_live_still_loads_and_verifier_keeps_none(tmp_path: Path) -> None:
    audit = tmp_path / ".audit"
    audit.mkdir()
    (audit / FINDINGS_FILE).write_text(
        json.dumps(
            [
                {
                    "id": "F-001",
                    "severity": "high",
                    "bug_class": "auth bypass",
                    "endpoint": "GET /admin",
                    "file": None,
                    "evidence": "return CONFIG",
                    "root_cause": "no session check",
                    "fix": "require_admin()",
                    "confidence": 0.9,
                }
            ]
        ),
        encoding="utf-8",
    )

    assert Ledger.open(audit).findings[0].live is None

    (tmp_path / "app.py").write_text(SOURCE, encoding="utf-8")
    _, transport = _transport(_verdict())
    endpoint = Endpoint("openai", "https://api.openai.com", model="stub", api_key="k")
    with LLMClient(endpoint, transport=transport, max_turns=2) as client:
        result = Verifier(client, tmp_path).verify(ROUTE, _candidate(), "F-002")

    assert result.kept
    assert result.finding is not None and result.finding.live is None


def _finding(identifier: str, *, live: str | None = None) -> Finding:
    return Finding(
        id=identifier,
        severity=Severity.HIGH,
        endpoint="GET /admin",
        bug_class="auth bypass",
        evidence="return json.dumps(CONFIG)",
        root_cause="no session check",
        fix="require_admin()",
        confidence=0.9,
        live=live,
    )


def _render(findings: list[Finding]) -> str:
    return render_report(
        target=URL,
        repo="lab-target",
        routes=["GET /admin"],
        coverage=Coverage(checked=["GET /admin"], pending=[]),
        findings=findings,
        model="groq:openai/gpt-oss-120b",
        turns=3,
        input_tokens=10,
        output_tokens=2,
    )


NO_LIVE_REPORT = """\
# Security audit report

- Target: `http://127.0.0.1:8000`
- Repo: `lab-target`
- Routes found: 1
- Findings kept: 1 (0 candidate(s) dropped)
- Model: `groq:openai/gpt-oss-120b` — 3 turns, 10 input + 2 output tokens

## Summary

- critical: 0
- high: 1
- medium: 0
- low: 0
- info: 0

### 1. HIGH — `GET /admin`

**Evidence:** `return json.dumps(CONFIG)`

**Root cause:** no session check

**Fix:** `require_admin()`
"""


def test_report_without_live_is_byte_identical() -> None:
    assert _render([_finding("F-001")]) == NO_LIVE_REPORT
    assert "**Live:**" not in _render([_finding("F-001")])


def test_report_prints_live_only_when_set() -> None:
    text = _render([_finding("F-001", live="200 in 4ms; content-type=application/json")])

    assert text.count("**Live:**") == 1
    assert "**Live:** 200 in 4ms; content-type=application/json" in text
    assert text.index("**Evidence:**") < text.index("**Live:**") < text.index("**Root cause:**")


def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NATIVE_AUDIT_LLM_MODEL", "stub")


def _probe_entry(route: str, status: int, *, body: str, headers: dict[str, str]) -> dict:
    return {
        "route": route,
        "method": "GET",
        "url": f"{URL}{route.split(' ', 1)[1]}",
        "status": status,
        "headers": headers,
        "body": body,
        "error": None,
        "note": None,
        "elapsed_ms": 4.0,
    }


class _TwoRouteHunter:
    def __init__(self, client, repo, ledger, *, workers=4) -> None:
        pass

    def run(self, routes, *, resume=False):
        candidate = Candidate(
            bug_class="missing authorization",
            severity=Severity.HIGH,
            rationale="the handler returns data with no check",
            file="app.py",
            line=4,
        )
        return HunterResult(
            routes=list(routes),
            hunted=[Hunted(route=route, candidates=(candidate,)) for route in routes],
        )


def test_403_probe_with_false_positive_is_a_drop_not_a_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "import json\n"
        "CONFIG = {'debug': True}\n"
        "\n"
        "@app.get('/admin')\n"
        "def admin():\n"
        "    return json.dumps(CONFIG)\n"
        "\n"
        "@app.get('/health')\n"
        "def health():\n"
        "    return 'ok'\n",
        encoding="utf-8",
    )
    audit = tmp_path / "audit"
    audit.mkdir()
    (audit / "probe.json").write_text(
        json.dumps(
            {
                "routes": [
                    _probe_entry(
                        "GET /admin",
                        200,
                        body='{"debug": true}',
                        headers={"content-type": "application/json"},
                    ),
                    _probe_entry(
                        "GET /health", 403, body="forbidden", headers={"content-type": "text/plain"}
                    ),
                ]
            }
        ),
        encoding="utf-8",
    )
    _clean_env(monkeypatch)
    monkeypatch.setattr(
        "native_audit.llm.probe", lambda *a, **k: (True, "local model is reachable")
    )
    monkeypatch.setattr("native_audit.sandbox.available", lambda: True)
    monkeypatch.setattr("native_audit.orchestrator.Orchestrator", _TwoRouteHunter)

    real = json.dumps(
        {
            "verdict": "real",
            "evidence": "return json.dumps(CONFIG)",
            "severity": "high",
            "root_cause": "the admin handler never checks a session",
            "fix": "require_admin() before returning CONFIG",
        }
    )
    dropped = json.dumps({"verdict": "false_positive", "evidence": "403 from the live route"})

    def chat(self, messages: list[dict[str, str]], *, system: str | None = None) -> str:
        return real if "GET /admin" in messages[0]["content"] else dropped

    monkeypatch.setattr("native_audit.llm.LLMClient.chat", chat)

    code = cli.main(["scan", "--repo", str(repo), "--url", URL, "--audit-dir", str(audit)])
    capsys.readouterr()

    assert code == 0, "the 403 route must not stop the scan"
    report = (audit / "REPORT.md").read_text(encoding="utf-8")
    assert "- Findings kept: 1 (1 candidate(s) dropped)" in report
    assert report.count("### ") == 1
    assert "**Live:** 200 in 4ms; content-type=application/json" in report
    assert "**Live:** 403" not in report
    assert "GET /health [missing authorization]: false positive" in report

    stored = json.loads((audit / FINDINGS_FILE).read_text(encoding="utf-8"))
    assert len(stored) == 1
    assert stored[0]["endpoint"] == "GET /admin"
    assert stored[0]["live"] == "200 in 4ms; content-type=application/json"

    # The same kept finding reaches CI, located at the handler that holds it.
    sarif = json.loads((audit / "results.sarif").read_text(encoding="utf-8"))
    [run] = sarif["runs"]
    [result] = run["results"]
    assert result["ruleId"] == "missing-authorization"
    assert result["level"] == "error"
    assert result["partialFingerprints"]["nativeAuditFindingId/v1"] == stored[0]["id"]
    assert result["properties"]["live"] == "200 in 4ms; content-type=application/json"
    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "app.py"
    assert location["region"]["startLine"] == 4
