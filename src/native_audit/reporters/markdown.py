"""Markdown report: counts, then one block per kept finding. No template fat."""

from __future__ import annotations

import os
from pathlib import Path

from ..ledger import Coverage, Finding, Severity

_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def _counts(findings: list[Finding]) -> dict[Severity, int]:
    counts = {severity: 0 for severity in Severity}
    for finding in findings:
        counts[finding.severity] += 1
    return counts


def render_report(
    *,
    target: str,
    repo: str,
    routes: list[str],
    coverage: Coverage,
    findings: list[Finding],
    model: str,
    turns: int,
    input_tokens: int,
    output_tokens: int,
    stopped: str | None = None,
) -> str:
    """Render REPORT.md. Deterministic: no timestamp, no absolute local paths."""
    ordered = sorted(findings, key=lambda item: (_SEVERITY_ORDER[item.severity], item.id))
    counts = _counts(ordered)
    lines: list[str] = [
        "# Security audit report",
        "",
        f"- Target: `{target}`",
        f"- Repo: `{repo}`",
        f"- Routes found: {len(routes)}",
        f"- Findings kept: {len(ordered)} ({len(coverage.dropped)} candidate(s) dropped)",
        f"- Model: `{model}` — {turns} turns, {input_tokens} input + {output_tokens} output tokens",
    ]
    if stopped:
        lines.append(f"- Stopped early: {stopped}")
    lines += ["", "## Summary", ""]
    for severity in Severity:
        lines.append(f"- {severity.value}: {counts[severity]}")
    if not ordered:
        lines += ["", "No candidate survived the skeptic pass."]

    for index, finding in enumerate(ordered, start=1):
        lines += [
            "",
            f"### {index}. {finding.severity.value.upper()} — `{finding.endpoint}`",
            "",
            f"**Evidence:** `{finding.evidence}`",
        ]
        if finding.live is not None:
            lines += ["", f"**Live:** {finding.live}"]
        lines += [
            "",
            f"**Root cause:** {finding.root_cause}",
            "",
            f"**Fix:** `{finding.fix}`",
        ]

    if coverage.dropped:
        lines += ["", "## Dropped candidates", ""]
        lines += [f"- {reason}" for reason in coverage.dropped]

    return "\n".join(lines) + "\n"


def write_report(
    path: str | os.PathLike[str],
    *,
    target: str,
    repo: str,
    routes: list[str],
    coverage: Coverage,
    findings: list[Finding],
    model: str,
    turns: int,
    input_tokens: int,
    output_tokens: int,
    stopped: str | None = None,
) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    text = render_report(
        target=target,
        repo=repo,
        routes=routes,
        coverage=coverage,
        findings=findings,
        model=model,
        turns=turns,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        stopped=stopped,
    )
    destination.write_text(text, encoding="utf-8", newline="\n")
    return destination


__all__ = ["render_report", "write_report"]
