"""Budget-stop classification. Standard library only: safe to import early."""

from __future__ import annotations

BUDGET_STOP_MARKERS = (
    "max turns",
    "max cost",
    "run stopped",
    "cap exhausted",
    "cap exceeded earlier",
    "rate-limited",
    "rejected the key",
    "refused the key",
)


def is_budget_stop(reason: str | None) -> bool:
    """True when ``reason`` is a budget stop, not a route-level failure."""
    return bool(reason) and any(marker in reason for marker in BUDGET_STOP_MARKERS)
