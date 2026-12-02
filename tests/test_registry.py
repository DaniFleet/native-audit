"""Registry tests: a fake PATH, plus one smoke test against the real PATH."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from native_audit.registry import AUDIT_TOOLS, BROWSERS, discover


def _executable(directory: Path, name: str) -> Path:
    suffix = ".exe" if os.name == "nt" else ""
    path = directory / f"{name}{suffix}"
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def test_detects_only_what_the_fake_path_holds(tmp_path: Path) -> None:
    _executable(tmp_path, "nmap")
    _executable(tmp_path, "git")
    _executable(tmp_path, "chromium")

    profile = discover(path=str(tmp_path))

    assert set(profile.tools) == {"nmap", "git"}
    assert set(profile.browsers) == {"chromium"}
    assert profile.has("nmap")
    assert not profile.has("semgrep")
    assert profile.tools["nmap"].startswith(str(tmp_path))
    assert profile.missing() == ["httpx", "semgrep", "trivy", "curl", "jq", "google-chrome", "brave"]


def test_browser_preference_order(tmp_path: Path) -> None:
    _executable(tmp_path, "brave")
    _executable(tmp_path, "chromium")

    profile = discover(path=str(tmp_path))

    assert profile.browser == profile.browsers["chromium"]


def test_empty_path_finds_nothing(tmp_path: Path) -> None:
    _executable(tmp_path, "nmap")

    profile = discover(path="")

    assert profile.tools == {}
    assert profile.browsers == {}
    assert profile.browser is None
    assert len(profile.missing()) == len(AUDIT_TOOLS) + len(BROWSERS)


@pytest.mark.skipif(os.name == "nt", reason="X_OK is meaningless on Windows")
def test_non_executable_file_is_not_a_tool(tmp_path: Path) -> None:
    plain = tmp_path / "nmap"
    plain.write_text("not a program\n", encoding="utf-8")
    plain.chmod(stat.S_IRUSR | stat.S_IWUSR)

    profile = discover(path=str(tmp_path))

    assert not profile.has("nmap")


def test_real_path_smoke_matches_shutil_which() -> None:
    """One smoke test on the real PATH: report agrees with shutil.which, nothing is installed."""
    import shutil

    profile = discover()

    for name in (*AUDIT_TOOLS, *BROWSERS):
        located = shutil.which(name)
        if located:
            assert profile.path_of(name) == located
        else:
            assert not profile.has(name)
