"""CLI scan tests: provider consent, egress line, refusals, limit passthrough.

Every path is network-free: refusals never build a client, and the happy path
swaps in a local client and hunter stub.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from native_audit import cli
from native_audit.ledger import Severity
from native_audit.llm import LimitExceeded, Usage
from native_audit.orchestrator import Candidate, Hunted, HunterResult, Route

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


def _route_repo(tmp_path: Path) -> Path:
    (tmp_path / "app.py").write_text(
        "@app.get('/health')\ndef health():\n    return 'ok'\n", encoding="utf-8"
    )
    return tmp_path


class _FakeClient:
    instances: list[_FakeClient] = []

    def __init__(self, endpoint, *, max_turns=None, max_cost=None, input_price=0.0, output_price=0.0):
        self.endpoint = endpoint
        self.max_turns = max_turns
        self.max_cost = max_cost
        self.input_price = input_price
        self.output_price = output_price
        self.usage = Usage()
        self.turns = 0
        self.spent_usd = 0.0
        _FakeClient.instances.append(self)

    def __enter__(self) -> _FakeClient:
        return self

    def __exit__(self, *exc_info: object) -> None:
        return None


class _HunterStub:
    calls = 0

    def __init__(self, client, repo, ledger, *, workers=4) -> None:
        self.routes: list[object] = []

    def run(self, routes, *, resume=False):
        _HunterStub.calls += 1
        self.routes = list(routes)
        return HunterResult(routes=list(routes), hunted=[])


def _fake_report(path, **kwargs):
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text("stub report\n", encoding="utf-8")
    return destination


@pytest.fixture(autouse=True)
def _reset_fakes():
    _FakeClient.instances.clear()
    _HunterStub.calls = 0
    yield


def _bomb_client(*args: object, **kwargs: object):
    raise AssertionError("a client was built on a refused path")


def test_refused_url_never_starts_the_loop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    calls: list[str] = []

    class HunterBomb:
        def __init__(self, *args: object, **kwargs: object) -> None:
            calls.append("init")

        def run(self, *args: object, **kwargs: object) -> object:
            calls.append("run")
            raise AssertionError("the hunter loop started for a refused URL")

    monkeypatch.setattr("native_audit.orchestrator.Orchestrator", HunterBomb)
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")

    code = cli.main(["scan", "--repo", str(tmp_path), "--url", "ftp://127.0.0.1:8000"])

    assert code == 2
    assert calls == []
    assert "not http(s)" in capsys.readouterr().err


def test_no_provider_uses_unreachable_local_default_and_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _route_repo(tmp_path)
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    monkeypatch.setattr("native_audit.llm.probe", lambda *a, **k: (False, "Ollama is not running"))
    monkeypatch.setattr("native_audit.llm.LLMClient", _bomb_client)

    code = cli.main(
        [
            "scan",
            "--repo",
            str(tmp_path),
            "--url",
            "http://127.0.0.1:8000",
            "--audit-dir",
            str(tmp_path.with_name(tmp_path.name + "-audit")),
        ]
    )

    assert code == 2
    assert "local model is not reachable" in capsys.readouterr().err
    assert _FakeClient.instances == []


def test_env_provider_alone_does_not_select_hosted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _route_repo(tmp_path)
    _clean_env(
        monkeypatch,
        NATIVE_AUDIT_LLM_PROVIDER="groq",
        NATIVE_AUDIT_MODEL="openai/gpt-oss-120b",
        GROQ_API_KEY="test-key",
    )
    monkeypatch.setattr("native_audit.llm.LLMClient", _bomb_client)

    code = cli.main(
        [
            "scan",
            "--repo",
            str(tmp_path),
            "--url",
            "http://127.0.0.1:8000",
            "--audit-dir",
            str(tmp_path.with_name(tmp_path.name + "-audit")),
        ]
    )

    assert code == 2
    error = capsys.readouterr().err
    assert "NATIVE_AUDIT_LLM_PROVIDER" in error
    assert "--provider groq" in error
    assert _FakeClient.instances == []


def test_groq_egress_line_precedes_the_first_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _route_repo(tmp_path)
    _clean_env(
        monkeypatch,
        GROQ_API_KEY="test-key",
        NATIVE_AUDIT_MODEL="openai/gpt-oss-120b",
    )
    seen: dict[str, str] = {}

    def fake_model_check(endpoint, **kwargs):
        seen["before_request"] = capsys.readouterr().out
        return True, f"model {endpoint.model} is available"

    monkeypatch.setattr("native_audit.llm.model_available", fake_model_check)
    monkeypatch.setattr("native_audit.llm.LLMClient", _FakeClient)
    monkeypatch.setattr("native_audit.orchestrator.Orchestrator", _HunterStub)
    monkeypatch.setattr("native_audit.reporters.markdown.write_report", _fake_report)
    monkeypatch.setattr("native_audit.sandbox.available", lambda: True)

    code = cli.main(
        [
            "scan",
            "--repo",
            str(tmp_path),
            "--url",
            "http://127.0.0.1:8000",
            "--provider",
            "groq",
            "--audit-dir",
            str(tmp_path.parent / f"{tmp_path.name}-audit"),
        ]
    )

    assert code == 0
    before = seen["before_request"]
    egress = next(line for line in before.splitlines() if line.startswith("egress:"))
    assert "host=api.groq.com" in egress
    assert "files=1" in egress
    assert "skipped=0" in egress
    assert "code_chars=" in egress
    assert "leave this box" in egress
    assert "def " not in egress and "return" not in egress
    assert _FakeClient.instances and _FakeClient.instances[-1].max_turns == 12


def test_unpriced_hosted_provider_gets_a_conservative_cost_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _route_repo(tmp_path)
    _clean_env(
        monkeypatch,
        OPENROUTER_API_KEY="test-key",
        NATIVE_AUDIT_MODEL="vendor/unpriced-model",
    )
    monkeypatch.setattr("native_audit.llm.model_available", lambda *a, **k: (True, "stub"))
    monkeypatch.setattr("native_audit.llm.LLMClient", _FakeClient)
    monkeypatch.setattr("native_audit.orchestrator.Orchestrator", _HunterStub)
    monkeypatch.setattr("native_audit.reporters.markdown.write_report", _fake_report)
    monkeypatch.setattr("native_audit.sandbox.available", lambda: True)

    code = cli.main(
        [
            "scan",
            "--repo",
            str(tmp_path),
            "--url",
            "http://127.0.0.1:8000",
            "--provider",
            "openrouter",
            "--max-cost",
            "0.25",
            "--audit-dir",
            str(tmp_path.parent / f"{tmp_path.name}-audit"),
        ]
    )

    assert code == 0
    client = _FakeClient.instances[-1]
    assert client.max_cost == 0.25
    assert (client.input_price, client.output_price) == (3.0, 15.0), (
        "an unpriced hosted provider must not leave --max-cost unbounded"
    )


def test_missing_groq_key_refuses_clearly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _clean_env(monkeypatch, NATIVE_AUDIT_MODEL="openai/gpt-oss-120b")

    def bomb(*args: object, **kwargs: object) -> object:
        raise AssertionError("model listing ran without a key")

    monkeypatch.setattr("native_audit.llm.model_available", bomb)

    code = cli.main(
        [
            "scan",
            "--repo",
            str(tmp_path),
            "--url",
            "http://127.0.0.1:8000",
            "--provider",
            "groq",
            "--audit-dir",
            str(tmp_path.with_name(tmp_path.name + "-audit")),
        ]
    )

    assert code == 2
    assert "GROQ_API_KEY" in capsys.readouterr().err


def test_missing_model_refuses_clearly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _clean_env(
        monkeypatch,
        NATIVE_AUDIT_LLM_BASE_URL="https://api.openai.com",
    )

    code = cli.main(
        [
            "scan",
            "--repo",
            str(tmp_path),
            "--url",
            "http://127.0.0.1:8000",
            "--provider",
            "openai",
            "--audit-dir",
            str(tmp_path.with_name(tmp_path.name + "-audit")),
        ]
    )

    assert code == 2
    assert "no model set" in capsys.readouterr().err


def test_max_turns_is_passed_to_the_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _route_repo(tmp_path)
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    monkeypatch.setattr("native_audit.llm.probe", lambda *a, **k: (True, "Ollama is reachable"))
    monkeypatch.setattr("native_audit.llm.LLMClient", _FakeClient)
    monkeypatch.setattr("native_audit.orchestrator.Orchestrator", _HunterStub)
    monkeypatch.setattr("native_audit.reporters.markdown.write_report", _fake_report)
    monkeypatch.setattr("native_audit.sandbox.available", lambda: True)

    code = cli.main(
        [
            "scan",
            "--repo",
            str(tmp_path),
            "--url",
            "http://127.0.0.1:8000",
            "--provider",
            "ollama",
            "--max-turns",
            "3",
            "--audit-dir",
            str(tmp_path.parent / f"{tmp_path.name}-audit"),
        ]
    )

    assert code == 0
    assert _FakeClient.instances
    assert _FakeClient.instances[-1].max_turns == 3
    assert _HunterStub.calls == 1


def test_audit_dir_inside_repo_is_refused_before_any_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _route_repo(tmp_path)
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    monkeypatch.setattr("native_audit.llm.LLMClient", _bomb_client)

    code = cli.main(
        [
            "scan",
            "--repo",
            str(tmp_path),
            "--url",
            "http://127.0.0.1:8000",
            "--audit-dir",
            str(tmp_path / ".audit"),
        ]
    )

    assert code == 2
    assert "outside --repo" in capsys.readouterr().err
    assert not (tmp_path / ".audit").exists()
    assert _FakeClient.instances == []


class _StoppedHunter:
    def __init__(self, client, repo, ledger, *, workers=4) -> None:
        pass

    def run(self, routes, *, resume=False):
        return HunterResult(
            routes=list(routes),
            hunted=[],
            stopped="spent $0.090000 > cap $0.050000 after call; run stopped",
        )


def test_budget_stop_aborts_the_scan_with_exit_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _route_repo(tmp_path)
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    monkeypatch.setattr("native_audit.llm.probe", lambda *a, **k: (True, "Ollama is reachable"))
    monkeypatch.setattr("native_audit.llm.LLMClient", _FakeClient)
    monkeypatch.setattr("native_audit.orchestrator.Orchestrator", _StoppedHunter)
    monkeypatch.setattr("native_audit.sandbox.available", lambda: True)

    def no_report(*args: object, **kwargs: object) -> None:
        raise AssertionError("a stopped run must not write a report")

    monkeypatch.setattr("native_audit.reporters.markdown.write_report", no_report)
    audit = tmp_path.parent / f"{tmp_path.name}-audit"

    code = cli.main(
        [
            "scan",
            "--repo",
            str(tmp_path),
            "--url",
            "http://127.0.0.1:8000",
            "--provider",
            "ollama",
            "--audit-dir",
            str(audit),
        ]
    )

    out = capsys.readouterr().out
    assert code == 2
    assert "scan stopped: spent $0.090000 > cap $0.050000 after call; run stopped" in out
    assert "scan done" not in out
    assert not (audit / "REPORT.md").exists()


class _OneCandidateHunter:
    def __init__(self, client, repo, ledger, *, workers=4) -> None:
        pass

    def run(self, routes, *, resume=False):
        route = routes[0]
        candidate = Candidate(bug_class="xss", severity=Severity.HIGH, rationale="reflects input")
        return HunterResult(
            routes=list(routes),
            hunted=[Hunted(route=route, candidates=(candidate,))],
        )


def test_verifier_budget_stop_exits_2_without_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _route_repo(tmp_path)
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    monkeypatch.setattr("native_audit.llm.probe", lambda *a, **k: (True, "Ollama is reachable"))
    monkeypatch.setattr("native_audit.llm.model_available", lambda *a, **k: (True, "stub"))

    def stop_chat(*args: object, **kwargs: object) -> None:
        raise LimitExceeded("spent $0.090000 > cap $0.050000 after call; run stopped")

    monkeypatch.setattr("native_audit.llm.LLMClient.chat", stop_chat)
    monkeypatch.setattr("native_audit.orchestrator.Orchestrator", _OneCandidateHunter)
    monkeypatch.setattr("native_audit.sandbox.available", lambda: True)

    def no_report(*args: object, **kwargs: object) -> None:
        raise AssertionError("a stopped run must not write a report")

    monkeypatch.setattr("native_audit.reporters.markdown.write_report", no_report)
    audit = tmp_path.parent / f"{tmp_path.name}-audit"

    code = cli.main(
        [
            "scan",
            "--repo",
            str(tmp_path),
            "--url",
            "http://127.0.0.1:8000",
            "--provider",
            "ollama",
            "--audit-dir",
            str(audit),
        ]
    )

    out = capsys.readouterr()
    assert code == 2
    assert "scan stopped: spent $0.090000 > cap $0.050000 after call; run stopped" in out.out
    assert "scan done" not in out.out
    assert "Traceback" not in out.err
    assert not (audit / "REPORT.md").exists()


def _snapshot(root: Path) -> dict[str, bytes]:
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def test_scan_leaves_the_target_repo_byte_identical(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "@app.get('/health')\ndef health():\n    return 'ok'\n", encoding="utf-8"
    )
    audit = tmp_path / "audit"
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    monkeypatch.setattr("native_audit.llm.probe", lambda *a, **k: (True, "Ollama is reachable"))
    monkeypatch.setattr("native_audit.llm.LLMClient", _FakeClient)
    monkeypatch.setattr("native_audit.orchestrator.Orchestrator", _HunterStub)
    monkeypatch.setattr("native_audit.reporters.markdown.write_report", _fake_report)
    monkeypatch.setattr("native_audit.sandbox.available", lambda: True)

    before = _snapshot(repo)
    code = cli.main(
        [
            "scan",
            "--repo",
            str(repo),
            "--url",
            "http://127.0.0.1:8000",
            "--provider",
            "ollama",
            "--audit-dir",
            str(audit),
        ]
    )
    after = _snapshot(repo)

    assert code == 0
    assert after == before, "the scan wrote inside the target repo"
    assert (audit / "REPORT.md").exists()


def test_a_scan_writes_sarif_beside_the_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _route_repo(tmp_path)
    _clean_env(monkeypatch, NATIVE_AUDIT_LLM_MODEL="stub")
    monkeypatch.setattr(
        "native_audit.llm.probe", lambda *a, **k: (True, "local model is reachable")
    )
    monkeypatch.setattr("native_audit.llm.LLMClient", _FakeClient)
    monkeypatch.setattr("native_audit.orchestrator.Orchestrator", _HunterStub)
    monkeypatch.setattr("native_audit.reporters.markdown.write_report", _fake_report)
    monkeypatch.setattr("native_audit.sandbox.available", lambda: True)
    audit = tmp_path.with_name(tmp_path.name + "-audit")

    code = cli.main(
        ["scan", "--repo", str(tmp_path), "--url", "http://127.0.0.1:8000", "--audit-dir", str(audit)]
    )
    out = capsys.readouterr().out

    assert code == 0
    assert f"sarif: {audit / 'results.sarif'}" in out, "the operator learns the CI artifact exists"
    document = json.loads((audit / "results.sarif").read_text(encoding="utf-8"))
    assert document["version"] == "2.1.0"
    assert document["runs"][0]["tool"]["driver"]["name"] == "native-audit"


def test_missing_opencode_go_key_refuses_clearly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _clean_env(monkeypatch)

    def bomb(*args: object, **kwargs: object) -> object:
        raise AssertionError("model listing ran without a key")

    monkeypatch.setattr("native_audit.llm.model_available", bomb)

    code = cli.main(
        [
            "scan",
            "--repo",
            str(tmp_path),
            "--url",
            "http://127.0.0.1:8000",
            "--provider",
            "opencode-go",
            "--audit-dir",
            str(tmp_path.with_name(tmp_path.name + "-audit")),
        ]
    )

    assert code == 2
    assert "NATIVE_AUDIT_LLM_API_KEY" in capsys.readouterr().err
