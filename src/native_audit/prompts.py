"""Hunter and Skeptic prompt text. Pure strings: no client, no state.

Both prompts demand one JSON value and nothing else. The orchestrator parses
with strict pydantic models and retries once before recording a skip.
"""

from __future__ import annotations

HUNTER_SYSTEM = (
    "You are a grey-box security hunter reading source code. "
    "Report only concrete, code-backed weaknesses: missing authorization, "
    "missing ownership checks, injection into a sink, unsafe defaults. "
    "Do not report style, hardening wishes or speculative issues. "
    "Reply with one JSON array and nothing else. An empty array is a valid answer."
)

HUNTER_SHAPE = (
    '[{"bug_class": "short name", "severity": "critical|high|medium|low|info", '
    '"rationale": "one sentence explaining the missing check or unsafe sink", '
    '"file": "relative/path.py", "line": 42}]'
)

SKEPTIC_SYSTEM = (
    "You are an adversarial code reviewer. Your job is to disprove a claimed "
    "security bug. Read the full excerpt: if any check, guard, escaping step or "
    "framework behaviour already prevents the issue, answer false_positive. "
    "A real finding needs a quoted line from the excerpt as evidence and a "
    "one-line code fix. Reply with one JSON object and nothing else."
)

SKEPTIC_SHAPE = (
    '{"verdict": "real|false_positive", "evidence": "exact quoted line from the excerpt", '
    '"severity": "critical|high|medium|low|info", "root_cause": "one sentence", '
    '"fix": "one-line patch instruction"}'
)

REPAIR = (
    "Your previous reply was not valid JSON in the required shape. "
    "Reply again with JSON only, no prose and no code fence."
)

LIVE_NOT_PROBED = "Live response: not probed"


def hunter_messages(
    *, method_text: str, path: str, file: str, line: int, excerpt: str
) -> list[dict[str, str]]:
    return [
        {
            "role": "user",
            "content": (
                f"Route under review: {method_text} {path}\n"
                f"File: {file} (definition near line {line})\n"
                "Surrounding source:\n"
                "```python\n"
                f"{excerpt}\n"
                "```\n\n"
                "Check this route and its handlers for exactly the classes above.\n"
                f"Reply with a JSON array of candidates in this shape: {HUNTER_SHAPE}\n"
                "Return [] when the code has no concrete weakness."
            ),
        }
    ]


def skeptic_messages(
    *,
    method_text: str,
    path: str,
    file: str,
    candidate_summary: str,
    excerpt: str,
    live: str = LIVE_NOT_PROBED,
) -> list[dict[str, str]]:
    return [
        {
            "role": "user",
            "content": (
                f"Claimed finding on {method_text} {path} ({file}):\n"
                f"{candidate_summary}\n\n"
                "Source excerpt for this route:\n"
                "```python\n"
                f"{excerpt}\n"
                "```\n\n"
                "Live evidence for this route, observed by the scanner (you did "
                "not send it):\n"
                f"{live}\n\n"
                "A live status that contradicts the claim (401, 403, 404, 5xx, or "
                "a body that already shows the input escaped) is a disproof: say "
                "so in verdict, and do not repeat the code-level claim as if the "
                "response agreed. A 200 obtained with the operator's own session "
                "shows the endpoint answers this credential; it does not show the "
                "endpoint is reachable without one. Do not call the endpoint "
                "publicly accessible on that evidence alone.\n\n"
                "Decide. Evidence must be copied verbatim from the excerpt above, "
                "without line numbers. If the excerpt already contains a guard or "
                "escape that defeats the claim, answer false_positive.\n"
                f"Reply with one JSON object: {SKEPTIC_SHAPE}"
            ),
        }
    ]
