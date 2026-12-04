"""CLI session tests: ``--har`` / ``--bearer-env``, the auth scope rule, redaction.

No network. The prober's client is a ``MockTransport``; the model is stubbed and
never called. The secrets are fictional values that must never appear on disk,
in stdout, or in stderr.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from native_audit import cli
from native_audit.ledger import FINDINGS_FILE, SCOPE_FILE
from native_audit.llm import Usage
from native_audit.orchestrator import HunterResult
from native_audit.prober import ProbeResult, live_block, live_line
from native_audit.prompts import skeptic_messages

URL = "http://127.0.0.1:8000"
ENV_NAME = "NATIVE_AUDIT_TEST_SESSION_TOKEN"
TOKEN = "tok-session-abc"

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
    ENV_NAME,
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
        "@app.get('/health')\ndef health():\n    return 'ok'\n", encoding="utf-8"
    )
    return root


class _FakeClient:
    def __init__(self, endpoint, *, max_turns=None, max_cost=None, **kwargs):
        self.endpoint = endpoint
        self.usage = Usage()
        self.turns = 0
        self.spent_usd = 0.0

    def __enter__(self) -> _FakeClient:
        return self

    def __exit__(self, *exc_info: object) -> None:
        return None


class _HunterStub:
    def __init__(self, client, repo, ledger, *, workers=4) -> None:
        pass

    def run(self, routes, *, resume=False):
        return HunterResult(routes=list(routes), hunted=[])


def _fake_report(path, **kwargs):
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text("stub report\n", encoding="utf-8")
    return destination


def _stub_model(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("native_audit.llm.probe", lambda *a, **k: (True, "reachable"))
    monkeypatch.setattr("native_audit.llm.LLMClient", _FakeClient)
    monkeypatch.setattr("native_audit.orchestrator.Orchestrator", _HunterStub)
    monkeypatch.setattr("native_audit.reporters.markdown.write_report", _fake_report)
    monkeypatch.setattr("native_audit.sandbox.available", lambda: True)


def _probe_target(monkeypatch: pytest.MonkeyPatch) -> list[httpx.Request]:
    seen: list[httpx.Request] = []
    real_client = httpx.Client

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, text="ok", headers={"content-type": "text/plain"})

    def factory(*args, **kwargs):
        if kwargs.get("transport") is None:
            kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr("native_audit.prober.httpx.Client", factory)
    return seen


def _har(tmp_path: Path, *, cookie: str = "session=letmein") -> Path:
    path = tmp_path / "capture.har"
    path.write_text(
        json.dumps(
            {
                "log": {
                    "entries": [
                        {
                            "request": {
                                "url": f"{URL}/profile",
                                "headers": [{"name": "Cookie", "value": cookie}],
                            }
                        }
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    return path


def test_both_session_flags_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _repo(tmp_path)
    _clean_env(monkeypatch, **{ENV_NAME: TOKEN})
    seen = _probe_target(monkeypatch)

    code = cli.main(
        [
            "scan",
            "--repo",
            str(repo),
            "--url",
            URL,
            "--probe",
            "--probe-only",
            "--har",
            str(_har(tmp_path)),
            "--bearer-env",
            ENV_NAME,
        ]
    )

    assert code == 2
    assert "pass one session source" in capsys.readouterr().err
    assert seen == []


def test_a_missing_har_is_one_line_and_no_audit_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _repo(tmp_path)
    audit = tmp_path / "audit"
    _clean_env(monkeypatch)
    seen = _probe_target(monkeypatch)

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
            "--har",
            str(tmp_path / "nope.har"),
        ]
    )
    err = capsys.readouterr().err

    assert code == 2
    assert "cannot read the HAR file" in err
    assert seen == []
    assert not audit.exists()


def test_a_bearer_env_probes_and_prints_its_source_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _repo(tmp_path)
    _clean_env(monkeypatch, **{ENV_NAME: TOKEN})
    seen = _probe_target(monkeypatch)

    code = cli.main(
        [
            "scan",
            "--repo",
            str(repo),
            "--url",
            URL,
            "--probe",
            "--probe-only",
            "--bearer-env",
            ENV_NAME,
        ]
    )
    captured = capsys.readouterr()

    assert code == 0
    assert len(seen) == 1
    assert seen[0].headers["authorization"] == f"Bearer {TOKEN}"
    assert f"session: env:{ENV_NAME}" in captured.out
    assert TOKEN not in captured.out and TOKEN not in captured.err


def test_a_scope_records_the_source_never_the_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _repo(tmp_path)
    audit = tmp_path / "audit"
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub", **{ENV_NAME: TOKEN})
    _stub_model(monkeypatch)

    code = cli.main(
        [
            "scan",
            "--repo",
            str(repo),
            "--url",
            URL,
            "--audit-dir",
            str(audit),
            "--bearer-env",
            ENV_NAME,
        ]
    )
    capsys.readouterr()
    scope = (audit / SCOPE_FILE).read_text(encoding="utf-8")

    assert code == 0
    assert json.loads(scope)["auth"] == f"env:{ENV_NAME}"
    assert TOKEN not in scope
    assert TOKEN not in (audit / FINDINGS_FILE).read_text(encoding="utf-8")


def test_a_resume_with_a_different_auth_source_is_refused_before_any_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _repo(tmp_path)
    audit = tmp_path / "audit"
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub", **{ENV_NAME: TOKEN})
    _stub_model(monkeypatch)
    seen = _probe_target(monkeypatch)

    base = ["scan", "--repo", str(repo), "--url", URL, "--audit-dir", str(audit)]
    assert cli.main([*base, "--bearer-env", ENV_NAME]) == 0
    capsys.readouterr()
    before = (audit / SCOPE_FILE).read_bytes()

    code = cli.main([*base, "--har", str(_har(tmp_path))])
    err = capsys.readouterr().err

    assert code == 2
    assert "this audit dir was scanned with env:" in err
    assert "pass --bearer-env to match" in err
    assert seen == [], "a refusal must not touch the target"
    assert (audit / SCOPE_FILE).read_bytes() == before

    assert cli.main([*base, "--bearer-env", ENV_NAME]) == 0
    assert "refused" not in capsys.readouterr().err


def test_an_authenticated_observation_is_marked_on_the_finding() -> None:
    probed = ProbeResult(
        route="GET /profile",
        method="GET",
        url=f"{URL}/profile",
        status=200,
        headers={"content-type": "application/json"},
        body='{"profile": "ok"}',
        error=None,
        note=None,
        elapsed_ms=3.0,
    )

    assert live_line(probed, authenticated=True).endswith("; authenticated")
    assert not live_line(probed, authenticated=False).endswith("; authenticated")
    assert "Authenticated: yes" in live_block(probed, authenticated=True)
    assert "Authenticated: no" in live_block(probed, authenticated=False)


def test_the_prompt_says_authenticated_exactly_once() -> None:
    probed = ProbeResult(
        route="GET /profile",
        method="GET",
        url=f"{URL}/profile",
        status=200,
        headers={},
        body="{}",
        error=None,
        note=None,
        elapsed_ms=1.0,
    )
    text = skeptic_messages(
        method_text="GET",
        path="/profile",
        file="app.py",
        candidate_summary="- class: auth bypass\n- claimed severity: high",
        excerpt="return {'profile': 'ok'}",
        live=live_block(probed, authenticated=True),
    )[0]["content"]

    assert text.count("Authenticated: yes") == 1
    assert "does not show the endpoint is reachable without one" in text


def test_a_scope_holding_a_token_is_refused_without_echoing_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    audit = tmp_path / "audit"
    audit.mkdir()
    (audit / SCOPE_FILE).write_text(
        json.dumps(
            {
                "auth": TOKEN,
                "provider": None,
                "repo": str(tmp_path),
                "targets": [],
                "tools": [],
                "url": URL,
            }
        ),
        encoding="utf-8",
    )
    _clean_env(monkeypatch)

    code = cli.main(["resume", "--audit-dir", str(audit)])
    err = capsys.readouterr().err

    assert code == 2
    assert "invalid scope.json" in err
    assert TOKEN not in err, "the rejected value is never printed"
    assert "input_value" not in err


def test_a_resume_refuses_both_session_flags(tmp_path: Path, capsys) -> None:
    code = cli.main(
        ["resume", "--audit-dir", str(tmp_path), "--har", "x.har", "--bearer-env", "VAR"]
    )

    assert code == 2
    assert "pass one session source" in capsys.readouterr().err


def test_a_session_mismatch_is_refused_before_the_provider_is_touched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _repo(tmp_path)
    audit = tmp_path / "audit"
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub", **{ENV_NAME: TOKEN})
    _stub_model(monkeypatch)

    base = ["scan", "--repo", str(repo), "--url", URL, "--audit-dir", str(audit)]
    assert cli.main([*base, "--bearer-env", ENV_NAME]) == 0
    capsys.readouterr()

    touched: list[str] = []

    def bomb(*args: object, **kwargs: object) -> object:
        touched.append("provider")
        raise AssertionError("the provider was resolved before the refusal")

    monkeypatch.setattr("native_audit.llm.probe", bomb)
    monkeypatch.setattr("native_audit.llm.model_available", bomb)

    code = cli.main([*base, "--har", str(_har(tmp_path))])
    err = capsys.readouterr().err

    assert code == 2
    assert "this audit dir was scanned with env:" in err
    assert touched == [], "a refused run costs no network call"
    assert TOKEN not in err
    assert "letmein" not in err


def test_a_refused_resume_creates_no_ledger_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    audit = tmp_path / "audit"
    audit.mkdir()
    (audit / SCOPE_FILE).write_text(
        json.dumps(
            {
                "auth": "har",
                "provider": None,
                "repo": str(repo),
                "targets": [],
                "tools": [],
                "url": URL,
            }
        ),
        encoding="utf-8",
    )
    _clean_env(monkeypatch, **{ENV_NAME: TOKEN})

    code = cli.main(["resume", "--audit-dir", str(audit), "--bearer-env", ENV_NAME])
    err = capsys.readouterr().err

    assert code == 2
    assert "pass --har to match" in err
    assert sorted(path.name for path in audit.iterdir()) == [SCOPE_FILE]


def test_a_non_utf8_scope_is_a_sanitised_error(tmp_path: Path) -> None:
    from native_audit.ledger import Ledger, LedgerError

    audit = tmp_path / "audit"
    audit.mkdir()
    (audit / SCOPE_FILE).write_bytes(b"\xff\xfe tok-inside")

    for opener in (Ledger.peek_scope, Ledger.open):
        try:
            opener(audit)
        except LedgerError as exc:
            assert "not UTF-8" in str(exc)
            assert "tok-inside" not in str(exc)
        else:  # pragma: no cover - the failure mode is the point
            raise AssertionError(f"{opener} accepted a non-UTF-8 scope")


def test_a_resume_over_a_damaged_findings_file_creates_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "@app.get('/health')\ndef health():\n    return 'ok'\n", encoding="utf-8"
    )
    audit = tmp_path / "audit"
    audit.mkdir()
    (audit / SCOPE_FILE).write_text(
        json.dumps(
            {
                "auth": "har",
                "provider": None,
                "repo": str(repo),
                "targets": [],
                "tools": [],
                "url": URL,
            }
        ),
        encoding="utf-8",
    )
    (audit / FINDINGS_FILE).write_bytes(b"{")
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    _stub_model(monkeypatch)

    code = cli.main(["resume", "--audit-dir", str(audit), "--har", str(_har(tmp_path))])
    err = capsys.readouterr().err

    assert code == 2
    assert "invalid findings.json" in err
    assert sorted(path.name for path in audit.iterdir()) == [FINDINGS_FILE, SCOPE_FILE]


def test_a_target_url_with_credentials_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _repo(tmp_path)
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    _stub_model(monkeypatch)
    seen = _probe_target(monkeypatch)

    code = cli.main(
        [
            "scan",
            "--repo",
            str(repo),
            "--url",
            "http://user:tok-abc@127.0.0.1:8000",
            "--probe",
            "--probe-only",
        ]
    )
    err = capsys.readouterr().err

    assert code == 2
    assert "userinfo" in err
    assert "tok-abc" not in err
    assert seen == []
