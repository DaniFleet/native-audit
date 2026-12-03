"""Markdown report tests: counts, evidence, fix, drops, determinism."""

from __future__ import annotations

from native_audit.ledger import Coverage, Finding, Severity
from native_audit.reporters.markdown import render_report


def _finding(identifier: str, severity: Severity, endpoint: str, evidence: str) -> Finding:
    return Finding(
        id=identifier,
        severity=severity,
        endpoint=endpoint,
        bug_class="auth bypass",
        evidence=evidence,
        root_cause="no session check before the handler body",
        fix="require_admin() before the handler body",
        confidence=0.9,
    )


def _report() -> str:
    findings = [
        _finding("F-002", Severity.MEDIUM, "GET /search", "<p>Results for {term}</p>"),
        _finding("F-001", Severity.HIGH, "GET /admin", "return json.dumps(CONFIG)"),
    ]
    coverage = Coverage(
        checked=["GET /admin", "GET /search"],
        pending=[],
        dropped=["GET /health [xss]: false positive: static JSON body"],
    )
    return render_report(
        target="http://127.0.0.1:8000",
        repo="lab-target",
        routes=["GET /admin", "GET /health", "GET /search"],
        coverage=coverage,
        findings=findings,
        model="groq:openai/gpt-oss-120b",
        turns=7,
        input_tokens=1234,
        output_tokens=456,
        stopped=None,
    )


def test_report_has_counts_evidence_fix_and_drops() -> None:
    text = _report()

    assert "- Routes found: 3" in text
    assert "- Findings kept: 2 (1 candidate(s) dropped)" in text
    assert "high: 1" in text
    assert "medium: 1" in text
    assert "`GET /admin`" in text
    assert "`return json.dumps(CONFIG)`" in text
    assert "`require_admin() before the handler body`" in text
    assert "Dropped candidates" in text
    assert "static JSON body" in text


def test_report_is_deterministic_and_orders_by_severity() -> None:
    first = _report()
    second = _report()

    assert first == second
    assert first.index("GET /admin") < first.index("GET /search")
    assert "Generated" not in first
    assert "2026" not in first


def test_report_names_an_early_stop() -> None:
    text = render_report(
        target="http://127.0.0.1:8000",
        repo="lab-target",
        routes=["GET /admin"],
        coverage=Coverage(checked=[], pending=["GET /admin"]),
        findings=[],
        model="groq:openai/gpt-oss-120b",
        turns=1,
        input_tokens=10,
        output_tokens=2,
        stopped="provider rate-limited the run (HTTP 429); no retry",
    )

    assert "Stopped early: provider rate-limited" in text
    assert "No candidate survived the skeptic pass." in text
