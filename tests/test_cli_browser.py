"""CLI browser tests: --cdp discovery, --browser-only, merge behaviour.

The bridge is stubbed at the module boundary, so no test opens a socket
or needs a browser. Refusals must never build an LLM client.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from native_audit import cli
from native_audit.browser_bridge import BrowserError, BrowserReport
from native_audit.llm import Usage
from native_audit.orchestrator import HunterResult

URL = "http://127.0.0.1:8000"
CDP = "http://127.0.0.1:9222"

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


def _clean_env(monkeypatch: pytest.MonkeyPatch, **values: str) -> None:
    for name in ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    for name, value in values.items():
        monkeypatch.setenv(name, value)


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(
        "@app.get(\x27/health\x27)\ndef health():\n    return \x27ok\x27\n", encoding="utf-8"
    )
    return root


class _FakeClient:
    def __init__(self, endpoint, *, max_turns=None, max_cost=None, **kwargs):
        self.endpoint = endpoint
        self.usage = Usage()
        self.turns = 0
        self.spent_usd = 0.0

    def __enter__(self) -> "_FakeClient":
        return self

    def __exit__(self, *exc_info: object) -> None:
        return None


class _HunterStub:
    seen: list[str] = []

    def __init__(self, client, repo, ledger, *, workers=4) -> None:
        pass

    def run(self, routes, *, resume=False):
        _HunterStub.seen = [route.label for route in routes]
        return HunterResult(routes=list(routes), hunted=[])


def _fake_report(path, **kwargs):
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text("stub report\n", encoding="utf-8")
    return destination


def _bomb(*args: object, **kwargs: object):
    raise AssertionError("a refused path built a client or opened the browser")


def _stub_discover(paths: tuple[str, ...], **overrides: object):
    report = BrowserReport(
        endpoint="127.0.0.1:9222",
        page_url=URL,
        created=True,
        paths=paths,
        observations=("csp: missing on the main document",),
    )
    for key, value in overrides.items():
        report = report.__class__(**{**report.__dict__, key: value})
    return lambda *args, **kwargs: report


@pytest.fixture(autouse=True)
def _reset():
    _HunterStub.seen = []
    yield


def test_browser_only_needs_cdp_and_builds_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    monkeypatch.setattr("native_audit.llm.LLMClient", _bomb)
    monkeypatch.setattr("native_audit.browser_bridge.discover", _bomb)

    code = cli.main([
        "scan", "--repo", str(_repo(tmp_path)), "--url", URL, "--browser-only",
    ])

    assert code == 2
    assert "--browser-only needs --cdp" in capsys.readouterr().err


def test_browser_only_refuses_probe_session_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    monkeypatch.setattr("native_audit.browser_bridge.discover", _bomb)

    code = cli.main([
        "scan", "--repo", str(_repo(tmp_path)), "--url", URL,
        "--cdp", CDP, "--browser-only", "--har", "capture.har",
    ])

    assert code == 2
    assert "belong to the probe" in capsys.readouterr().err


def test_browser_only_prints_discovery_and_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    monkeypatch.setattr(
        "native_audit.browser_bridge.discover",
        _stub_discover(("/api/client-report", "/client-settings")), 
    )
    repo = _repo(tmp_path)
    audit = tmp_path / "audit"

    code = cli.main([
        "scan", "--repo", str(repo), "--url", URL,
        "--cdp", CDP, "--browser-only", "--audit-dir", str(audit),
    ])
    out = capsys.readouterr().out

    assert code == 0
    assert "GET /api/client-report" in out
    assert "GET /client-settings" in out
    assert "csp: missing on the main document" in out
    assert "tab opened and closed" in out
    assert not (audit / "browser.json").exists(), "browser-only writes no ledger artifacts"
    assert not (audit / "REPORT.md").exists()


def test_browser_only_bridge_refusal_is_exit_2_without_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")

    def refused(*args: object, **kwargs: object):
        raise BrowserError("cdp endpoint refused: need a loopback http URL")

    monkeypatch.setattr("native_audit.browser_bridge.discover", refused)

    code = cli.main([
        "scan", "--repo", str(_repo(tmp_path)), "--url", URL,
        "--cdp", "http://127.0.0.1:9222", "--browser-only",
    ])
    captured = capsys.readouterr()

    assert code == 2
    assert "loopback" in captured.err
    assert "Traceback" not in captured.err + captured.out


def test_a_non_loopback_cdp_is_refused_before_any_model_work(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    monkeypatch.setattr("native_audit.llm.LLMClient", _bomb)
    monkeypatch.setattr("native_audit.sandbox.available", lambda: True)

    code = cli.main([
        "scan", "--repo", str(_repo(tmp_path)), "--url", URL,
        "--cdp", "http://198.51.100.9:9222",
        "--audit-dir", str(tmp_path / "audit"),
    ])

    assert code == 2
    assert "loopback" in capsys.readouterr().err


def test_full_scan_merges_browser_routes_without_hunting_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    monkeypatch.setattr(
        "native_audit.browser_bridge.discover",
        _stub_discover(("/health", "/client-only")), 
    )
    monkeypatch.setattr(
        "native_audit.llm.probe", lambda *a, **k: (True, "local model is reachable")
    )
    monkeypatch.setattr("native_audit.llm.LLMClient", _FakeClient)
    monkeypatch.setattr("native_audit.orchestrator.Orchestrator", _HunterStub)
    monkeypatch.setattr("native_audit.reporters.markdown.write_report", _fake_report)
    monkeypatch.setattr("native_audit.sandbox.available", lambda: True)
    repo = _repo(tmp_path)
    audit = tmp_path / "audit"

    code = cli.main([
        "scan", "--repo", str(repo), "--url", URL,
        "--cdp", CDP, "--audit-dir", str(audit),
    ])
    out = capsys.readouterr().out

    assert code == 0, out
    assert "1 client route(s) discovered" in out, "/health is owned by the extractor"
    assert _HunterStub.seen == ["GET /health"], "browser routes are never hunted"
    coverage = json.loads((audit / "coverage.json").read_text(encoding="utf-8"))
    assert "GET /client-only" in coverage["checked"]
    assert any(
        item.startswith("GET /client-only: client route discovered")
        for item in coverage["dropped"]
    ), coverage["dropped"]
    browser = json.loads((audit / "browser.json").read_text(encoding="utf-8"))
    assert sorted(browser["paths"]) == ["/client-only", "/health"]
    assert "browser.json" in out


def test_resume_accepts_cdp_and_refuses_before_any_browser_work(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    monkeypatch.setattr("native_audit.browser_bridge.discover", _bomb)

    code = cli.main([
        "resume", "--audit-dir", str(tmp_path / "empty"), "--cdp", CDP,
    ])

    assert code == 2
    assert "no recorded target" in capsys.readouterr().err


def test_browser_only_with_probe_is_refused_not_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    monkeypatch.setattr("native_audit.browser_bridge.discover", _bomb)

    code = cli.main([
        "scan", "--repo", str(_repo(tmp_path)), "--url", URL,
        "--cdp", CDP, "--browser-only", "--probe",
    ])

    assert code == 2
    assert "--probe belongs to a full scan" in capsys.readouterr().err
