"""Skeptic phase: try to disprove every Hunter candidate.

The skeptic reads the same bounded excerpt as the Hunter and must quote a line
from it. Only a ``real`` verdict with a verbatim quote, a root cause and a
one-line fix becomes a :class:`~native_audit.ledger.Finding`. Everything else
is dropped with a reason that lands in ``coverage.json``.
"""

from __future__ import annotations

import re
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .ledger import Finding, Severity
from .llm import LLMClient, LLMError, LimitExceeded
from .orchestrator import (
    Candidate,
    Route,
    excerpt_for,
    http_reason,
    strip_fence,
)
from .prompts import REPAIR, SKEPTIC_SYSTEM, skeptic_messages
from .prober import ProbeResult, live_block, live_line

_LINE_NUMBER_RE = re.compile(r"^\s*\d+\s*:\s?")


class SkepticVerdict(BaseModel):
    """Strict shape for one adversarial verdict."""

    model_config = ConfigDict(strict=True, extra="forbid")

    verdict: Literal["real", "false_positive"]
    evidence: str = Field(min_length=1)
    severity: Severity | None = None
    root_cause: str | None = None
    fix: str | None = None


@dataclass(frozen=True)
class Verification:
    """A kept finding, or the reason this candidate was dropped."""

    finding: Finding | None = None
    reason: str | None = None

    @property
    def kept(self) -> bool:
        return self.finding is not None


def _normalise(text: str) -> str:
    return " ".join(text.split())


def quote_in_excerpt(evidence: str, excerpt: str) -> bool:
    """True when the quote is a verbatim line from the excerpt, whitespace aside."""
    quote = _normalise(_LINE_NUMBER_RE.sub("", evidence.strip().strip("`'\"")))
    return bool(quote) and quote in _normalise(excerpt)


def _single_line(text: str, limit: int = 240) -> str:
    return " ".join(text.split())[:limit]


class Verifier:
    """One Skeptic call per candidate. Sequential: deterministic ids and spend."""

    def __init__(self, client: LLMClient, repo: str | os.PathLike[str]) -> None:
        self.client = client
        self.repo = Path(repo)

    def verify(
        self,
        route: Route,
        candidate: Candidate,
        finding_id: str,
        probe: ProbeResult | None = None,
        *,
        authenticated: bool = False,
    ) -> Verification:
        """Verify one candidate. ``authenticated`` marks the probe evidence as
        having been obtained with the operator's session, not anonymously."""
        excerpt = excerpt_for(route, self.repo)
        summary = (
            f"- class: {candidate.bug_class}\n"
            f"- claimed severity: {candidate.severity.value}\n"
            f"- rationale: {candidate.rationale}\n"
            f"- hint: file={candidate.file or route.file} line={candidate.line or route.line}"
        )
        messages = skeptic_messages(
            method_text=route.method_text,
            path=route.path,
            file=route.file,
            candidate_summary=summary,
            excerpt=excerpt,
            live=live_block(probe, authenticated=authenticated),
        )
        reply, reason = self._ask(messages)
        if reply is None:
            return Verification(reason=reason)
        try:
            verdict = SkepticVerdict.model_validate_json(strip_fence(reply))
        except ValidationError:
            repair_messages = [
                *messages,
                {"role": "assistant", "content": reply},
                {"role": "user", "content": REPAIR},
            ]
            reply, reason = self._ask(repair_messages)
            if reply is None:
                return Verification(reason=reason)
            try:
                verdict = SkepticVerdict.model_validate_json(strip_fence(reply))
            except ValidationError:
                return Verification(reason="skeptic returned invalid JSON after one retry")

        if verdict.verdict == "false_positive":
            return Verification(reason=f"false positive: {_single_line(verdict.evidence)}")
        if not quote_in_excerpt(verdict.evidence, excerpt):
            return Verification(
                reason=f"evidence is not a quoted line from the excerpt: {_single_line(verdict.evidence)}"
            )
        if not verdict.root_cause or not verdict.root_cause.strip():
            return Verification(reason="skeptic said real but gave no root cause")
        if not verdict.fix or not verdict.fix.strip():
            return Verification(reason="skeptic said real but gave no fix line")

        finding = Finding(
            id=finding_id,
            severity=verdict.severity or candidate.severity,
            bug_class=candidate.bug_class,
            endpoint=route.label,
            evidence=_single_line(verdict.evidence),
            root_cause=_single_line(verdict.root_cause),
            fix=_single_line(verdict.fix),
            confidence=0.9,
            live=live_line(probe, authenticated=authenticated),
        )
        return Verification(finding=finding)

    def _ask(self, messages: list[dict[str, str]]) -> tuple[str | None, str | None]:
        try:
            return self.client.chat(messages, system=SKEPTIC_SYSTEM), None
        except LimitExceeded as exc:
            return None, str(exc)
        except httpx.HTTPStatusError as exc:
            return None, http_reason(exc)
        except httpx.HTTPError as exc:
            return None, f"transport error: {type(exc).__name__}"
        except LLMError as exc:
            return None, f"llm error: {exc}"


__all__ = ["SkepticVerdict", "Verification", "Verifier", "quote_in_excerpt"]
