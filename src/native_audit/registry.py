"""Host capability detection: report what already exists on $PATH.

A missing tool is absent. Nothing here installs, downloads or executes a tool.
"""

from __future__ import annotations

import os
import shutil

from pydantic import BaseModel, ConfigDict, Field

AUDIT_TOOLS: tuple[str, ...] = ("nmap", "httpx", "semgrep", "trivy", "curl", "jq", "git")
BROWSERS: tuple[str, ...] = ("chromium", "google-chrome", "brave")


class CapabilityProfile(BaseModel):
    """Which audit tools and browsers exist, and where.

    ``searched_path`` records the PATH used, so a report can show what was scanned.
    """

    model_config = ConfigDict(frozen=True)

    tools: dict[str, str] = Field(default_factory=dict)
    browsers: dict[str, str] = Field(default_factory=dict)
    searched_path: str = ""

    def has(self, name: str) -> bool:
        return name in self.tools or name in self.browsers

    def path_of(self, name: str) -> str | None:
        return self.tools.get(name) or self.browsers.get(name)

    def missing(self) -> list[str]:
        return [name for name in (*AUDIT_TOOLS, *BROWSERS) if not self.has(name)]

    @property
    def browser(self) -> str | None:
        """Path of the first available browser, in preference order."""
        for name in BROWSERS:
            if name in self.browsers:
                return self.browsers[name]
        return None


def discover(path: str | None = None) -> CapabilityProfile:
    """Resolve the known tools against ``path`` (default: the process PATH)."""
    search = os.environ.get("PATH", "") if path is None else path
    found: dict[str, str] = {}
    if search:
        for name in (*AUDIT_TOOLS, *BROWSERS):
            located = shutil.which(name, path=search)
            if located:
                found[name] = located

    return CapabilityProfile(
        tools={name: found[name] for name in AUDIT_TOOLS if name in found},
        browsers={name: found[name] for name in BROWSERS if name in found},
        searched_path=search,
    )
