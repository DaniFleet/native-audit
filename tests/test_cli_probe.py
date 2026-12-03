"""CLI probe tests: opt-in live GETs, probe-only mode, ``probe.json`` reuse.

The prober's ``httpx.Client`` is swapped for a real client carrying a
``MockTransport``, so no test opens a socket. The LLM client is stubbed the
same way ``test_cli_scan`` does it.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from native_audit import cli
from native_audit.llm import Usage
from native_audit.orchestrator import HunterResult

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


def _clean_env(monkeypatch: pytest.MonkeyPatch, **values: str) -> None:
    for name in ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    for name, value in values.items():
        monkeypatch.setenv(name, value)


def _repo(tmp_path: Path, body: str) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(body, encoding="utf-8")
    return root


def _get_repo(tmp_path: Path) -> Path:
    return _repo(
        tmp_path,
        "@app.get('/health')\ndef health():\n    return 'ok'\n",
    )


class _FakeClient:
    """Enough of ``LLMClient`` for the scan body; never used for a real call."""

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
    def __init__(self, client, repo, ledger, *, workers=4) -> None:
        self.routes: list[object] = []

    def run(self, routes, *, resume=False):
        self.routes = list(routes)
        return HunterResult(routes=list(routes), hunted=[])


def _fake_report(path, **kwargs):
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text("stub report\n", encoding="utf-8")
    return destination


def _stub_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("native_audit.llm.probe", lambda *a, **k: (True, "local model is reachable"))
    monkeypatch.setattr("native_audit.llm.LLMClient", _FakeClient)
    monkeypatch.setattr("native_audit.orchestrator.Orchestrator", _HunterStub)
    monkeypatch.setattr("native_audit.reporters.markdown.write_report", _fake_report)
    monkeypatch.setattr("native_audit.sandbox.available", lambda: True)


def _probe_target(monkeypatch: pytest.MonkeyPatch, *, status: int = 200) -> list[httpx.Request]:
    """Give the prober a real ``httpx.Client`` wired to a recording transport."""
    seen: list[httpx.Request] = []
    real_client = httpx.Client

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            status, json={"ok": True}, headers={"content-type": "application/json"}
        )

    def factory(*args, **kwargs):  # noqa: ANN002, ANN003 - mirrors httpx.Client
        if kwargs.get("transport") is None:
            kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("native_audit.prober.httpx.Client", factory)
    return seen


def _bomb_client(*args: object, **kwargs: object):
    raise AssertionError("a model client was built on a probe-only path")


def test_probe_only_prints_a_table_and_needs_no_model(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _get_repo(tmp_path)
    audit = tmp_path / "audit"
    _clean_env(monkeypatch)
    seen = _probe_target(monkeypatch)
    monkeypatch.setattr("native_audit.llm.LLMClient", _bomb_client)

    code = cli.main(
        [
            "scan",
            "--repo",
            str(repo),
            "--url",
            URL,
            "--audit-dir",
            str(audit),
            "--probe",
            "--probe-only",
        ]
    )
    out = capsys.readouterr().out

    assert code == 0
    assert len(seen) == 1
    assert "GET /health" in out
    assert "200" in out
    assert not audit.exists(), "probe-only writes no ledger"


def test_probe_only_needs_probe_and_a_sane_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _get_repo(tmp_path)
    _clean_env(monkeypatch)
    _probe_target(monkeypatch)

    code = cli.main(["scan", "--repo", str(repo), "--url", URL, "--probe-only"])
    assert code == 2
    assert "--probe-only needs --probe" in capsys.readouterr().err

    code = cli.main(["scan", "--repo", str(repo), "--url", URL, "--probe", "--max-requests", "0"])
    assert code == 2
    assert "--max-requests" in capsys.readouterr().err


def test_probe_writes_json_and_a_resumed_scan_reuses_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _get_repo(tmp_path)
    audit = tmp_path / "audit"
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    _stub_scan(monkeypatch)
    seen = _probe_target(monkeypatch)

    def scan() -> int:
        return cli.main(
            ["scan", "--repo", str(repo), "--url", URL, "--audit-dir", str(audit), "--probe"]
        )

    assert scan() == 0
    capsys.readouterr()
    assert len(seen) == 1, "one route, one request"
    payload = json.loads((audit / "probe.json").read_text(encoding="utf-8"))
    assert [entry["route"] for entry in payload["routes"]] == ["GET /health"]
    first_bytes = (audit / "probe.json").read_bytes()

    assert scan() == 0
    capsys.readouterr()

    assert len(seen) == 1, "a recorded route is not requested twice"
    assert (audit / "probe.json").read_bytes() == first_bytes, "rewrite is byte-identical"


def test_probe_with_only_unprobeable_routes_still_scans(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _repo(
        tmp_path,
        "@app.post('/submit')\ndef submit():\n    return 'ok'\n",
    )
    audit = tmp_path / "audit"
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    _stub_scan(monkeypatch)
    seen = _probe_target(monkeypatch)

    code = cli.main(
        ["scan", "--repo", str(repo), "--url", URL, "--audit-dir", str(audit), "--probe"]
    )
    out = capsys.readouterr().out

    assert code == 0
    assert seen == [], "a POST-only route is never probed"
    assert "skipped" in out
    assert (audit / "probe.json").is_file()


def test_a_scan_without_probe_touches_no_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _get_repo(tmp_path)
    audit = tmp_path / "audit"
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    _stub_scan(monkeypatch)
    seen = _probe_target(monkeypatch)

    code = cli.main(["scan", "--repo", str(repo), "--url", URL, "--audit-dir", str(audit)])
    capsys.readouterr()

    assert code == 0
    assert seen == [], "the probe is opt-in"
    assert not (audit / "probe.json").exists()


def test_a_recorded_route_from_another_origin_is_not_current_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _get_repo(tmp_path)
    audit = tmp_path / "audit"
    audit.mkdir()
    (audit / "probe.json").write_text(
        json.dumps(
            {
                "routes": [
                    {
                        "body": "old deployment",
                        "elapsed_ms": 1.0,
                        "error": None,
                        "headers": {},
                        "method": "GET",
                        "note": None,
                        "route": "GET /health",
                        "status": 200,
                        "url": "https://old.example/health",
                    }
                ]
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    _stub_scan(monkeypatch)
    seen = _probe_target(monkeypatch)

    code = cli.main(
        ["scan", "--repo", str(repo), "--url", URL, "--audit-dir", str(audit), "--probe"]
    )
    capsys.readouterr()
    payload = json.loads((audit / "probe.json").read_text(encoding="utf-8"))

    assert code == 0
    assert len(seen) == 1, "an entry from another origin must not suppress the request"
    assert [entry["url"] for entry in payload["routes"]] == [f"{URL}/health"]


def _row(route: str, url: str, *, status: int | None = 200, note: str | None = None) -> dict:
    return {
        "body": "",
        "elapsed_ms": 1.0,
        "error": None,
        "headers": {},
        "method": "GET",
        "note": note,
        "route": route,
        "status": status,
        "url": url,
    }


def _seed_probe(audit: Path, rows: list[dict]) -> None:
    audit.mkdir(parents=True, exist_ok=True)
    (audit / "probe.json").write_text(
        json.dumps({"routes": rows}, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def test_a_cached_status_from_the_wrong_path_is_not_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _get_repo(tmp_path)
    audit = tmp_path / "audit"
    _seed_probe(audit, [_row("GET /health", f"{URL}/other")])
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    _stub_scan(monkeypatch)
    seen = _probe_target(monkeypatch)

    code = cli.main(
        ["scan", "--repo", str(repo), "--url", URL, "--audit-dir", str(audit), "--probe"]
    )
    capsys.readouterr()
    payload = json.loads((audit / "probe.json").read_text(encoding="utf-8"))

    assert code == 0
    assert len(seen) == 1, "same origin, wrong path must be re-probed"
    assert [entry["url"] for entry in payload["routes"]] == [f"{URL}/health"]


def test_a_row_that_claims_both_a_status_and_a_skip_is_not_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _get_repo(tmp_path)
    audit = tmp_path / "audit"
    _seed_probe(audit, [_row("GET /health", f"{URL}/health", status=200, note="skipped: request cap")])
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    _stub_scan(monkeypatch)
    seen = _probe_target(monkeypatch)

    code = cli.main(
        ["scan", "--repo", str(repo), "--url", URL, "--audit-dir", str(audit), "--probe"]
    )
    capsys.readouterr()

    assert code == 0
    assert len(seen) == 1, "a skip note wins over a contradictory status"


@pytest.mark.parametrize(
    "cached_url",
    [
        f"{URL}/health?x=1",
        f"{URL}/health#x",
        f"{URL}/health/",
    ],
)
def test_a_variant_of_the_same_url_is_not_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys, cached_url: str
) -> None:
    repo = _get_repo(tmp_path)
    audit = tmp_path / "audit"
    _seed_probe(audit, [_row("GET /health", cached_url)])
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    _stub_scan(monkeypatch)
    seen = _probe_target(monkeypatch)

    code = cli.main(
        ["scan", "--repo", str(repo), "--url", URL, "--audit-dir", str(audit), "--probe"]
    )
    capsys.readouterr()

    assert code == 0
    assert len(seen) == 1, cached_url


def test_a_row_with_an_unprefixed_skip_note_is_not_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _get_repo(tmp_path)
    audit = tmp_path / "audit"
    _seed_probe(audit, [_row("GET /health", f"{URL}/health", status=200, note="over cap")])
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    _stub_scan(monkeypatch)
    seen = _probe_target(monkeypatch)

    code = cli.main(
        ["scan", "--repo", str(repo), "--url", URL, "--audit-dir", str(audit), "--probe"]
    )
    capsys.readouterr()

    assert code == 0
    assert len(seen) == 1, "a note that is not a redirect means nothing was answered"
