"""CLI resume tests: ledger replay, scope refusal, monotonic ids, report.

Every request is served by ``httpx.MockTransport``; no test touches the
network. The real ``LLMClient`` runs; only its transport is replaced.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import httpx
import pytest

from native_audit import cli
from native_audit.ledger import (
    Coverage,
    Finding,
    Ledger,
    LedgerError,
    ProviderConfig,
    Scope,
    Severity,
)
from native_audit.llm import LLMClient

URL = "http://127.0.0.1:8000"
OTHER_URL = "http://127.0.0.1:9000"
BASE = "https://anthropic.test/v1"
MODEL = "claude-test"
VULN = "return eval(request.args['q'])"

CANDIDATE = [
    {
        "bug_class": "code injection",
        "severity": "high",
        "rationale": "request input reaches eval",
        "file": "app.py",
        "line": 3,
    }
]
VERDICT = {
    "verdict": "real",
    "evidence": VULN,
    "severity": "high",
    "root_cause": "request input reaches eval with no guard",
    "fix": "replace eval with a literal lookup",
}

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


def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    """A hosted endpoint that needs no model listing: anthropic skips it."""
    for name in ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NATIVE_AUDIT_LLM_BASE_URL", BASE)
    monkeypatch.setenv("NATIVE_AUDIT_LLM_MODEL", MODEL)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")


def _repo(root: Path, *names: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    body = "".join(
        f"@app.get('/{name}')\ndef {name}():\n    {VULN}\n\n" for name in names
    )
    (root / "app.py").write_text(body, encoding="utf-8")
    return root


def _finding(finding_id: str, endpoint: str = "GET /alpha") -> Finding:
    return Finding(
        id=finding_id,
        severity=Severity.HIGH,
        endpoint=endpoint,
        bug_class="auth bypass",
        evidence="carried evidence",
        root_cause="carried root cause",
        fix="carried fix",
        confidence=0.9,
    )


def _seed(
    audit: Path,
    *,
    repo: Path,
    checked: tuple[str, ...] | list[str] = (),
    pending: tuple[str, ...] | list[str] = (),
    findings: tuple[Finding, ...] | list[Finding] = (),
    provider: str = "anthropic",
    base: str = BASE,
    model: str = MODEL,
) -> Ledger:
    ledger = Ledger.open(audit)
    ledger.set_scope(
        Scope(
            targets=[URL, str(repo)],
            tools=[],
            provider=ProviderConfig(provider=provider, base_url=base, model=model),
            url=URL,
            repo=str(repo),
        )
    )
    ledger.coverage = Coverage(checked=list(checked), pending=list(pending))
    ledger.save()
    for item in findings:
        ledger.add_finding(item)
    return ledger


def _queue(audit: Path, label: str) -> None:
    """Add a pending route, as a crashed run would leave one."""
    ledger = Ledger.open(audit)
    ledger.coverage = Coverage(
        checked=list(ledger.coverage.checked),
        pending=[*ledger.coverage.pending, label],
        dropped=list(ledger.coverage.dropped),
    )
    ledger.save()


def _prune(audit: Path, finding_id: str) -> None:
    """Hand-edit ``findings.json`` down to a gap, in the ledger's own bytes."""
    path = audit / "findings.json"
    kept = [
        item
        for item in json.loads(path.read_text(encoding="utf-8"))
        if item["id"] != finding_id
    ]
    text = json.dumps(kept, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8", newline="\n")


def _snapshot(audit: Path) -> dict[str, bytes]:
    return {
        name: (audit / name).read_bytes() for name in ("scope.json", "findings.json")
    }


def _wire(
    monkeypatch: pytest.MonkeyPatch,
    *,
    hunter: list[dict] | None = None,
    skeptic: dict | None = None,
) -> list[httpx.Request]:
    """Real ``LLMClient``, ``httpx.MockTransport`` transport, recorded requests."""
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        body = json.loads(request.content)
        system = body.get("system") or ""
        if "adversarial" in system:
            payload: object = VERDICT if skeptic is None else skeptic
        else:
            payload = [] if hunter is None else hunter
        return httpx.Response(
            200,
            json={
                "content": [{"type": "text", "text": json.dumps(payload)}],
                "usage": {"input_tokens": 3, "output_tokens": 2},
            },
        )

    transport = httpx.MockTransport(handler)

    class MockedClient(LLMClient):
        def __init__(self, endpoint, **kwargs):  # noqa: ANN001 - mirrors LLMClient
            kwargs.pop("transport", None)
            super().__init__(endpoint, transport=transport, **kwargs)

    monkeypatch.setattr("native_audit.llm.LLMClient", MockedClient)
    return requests


def _scan(repo: Path, audit: Path) -> int:
    return cli.main(
        [
            "scan",
            "--repo",
            str(repo),
            "--url",
            URL,
            "--provider",
            "anthropic",
            "--audit-dir",
            str(audit),
        ]
    )


def test_resume_hunts_only_pending_routes_and_keeps_the_carried_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _repo(tmp_path / "repo", "alpha", "beta", "gamma")
    audit = tmp_path / "audit"
    _seed(
        audit,
        repo=repo,
        checked=["GET /alpha"],
        pending=["GET /beta", "GET /gamma"],
        findings=[_finding("F-001")],
    )
    _env(monkeypatch)
    requests = _wire(monkeypatch)

    code = _scan(repo, audit)
    capsys.readouterr()

    assert code == 0
    assert len(requests) == 2, [str(item.url) for item in requests]
    assert [finding.id for finding in Ledger.open(audit).findings] == ["F-001"]
    report = (audit / "REPORT.md").read_text(encoding="utf-8")
    assert "Routes found: 3" in report
    assert "Findings kept: 1" in report
    assert "GET /alpha" in report
    assert "carried evidence" in report


def test_scope_mismatch_by_url_refuses_before_any_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _repo(tmp_path / "repo", "alpha")
    audit = tmp_path / "audit"
    _seed(audit, repo=repo, pending=["GET /alpha"], findings=[_finding("F-001")])
    before = _snapshot(audit)
    _env(monkeypatch)
    requests = _wire(monkeypatch)

    code = cli.main(
        [
            "scan",
            "--repo",
            str(repo),
            "--url",
            OTHER_URL,
            "--provider",
            "anthropic",
            "--audit-dir",
            str(audit),
        ]
    )
    err = capsys.readouterr().err

    assert code == 2
    assert f"belongs to {URL}" in err
    assert requests == []
    assert _snapshot(audit) == before


def test_scope_mismatch_by_repo_refuses_before_any_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    stored_repo = _repo(tmp_path / "stored", "alpha")
    other_repo = _repo(tmp_path / "other", "alpha")
    audit = tmp_path / "audit"
    _seed(audit, repo=stored_repo, pending=["GET /alpha"], findings=[_finding("F-001")])
    before = _snapshot(audit)
    _env(monkeypatch)
    requests = _wire(monkeypatch)

    code = _scan(other_repo, audit)
    err = capsys.readouterr().err

    assert code == 2
    assert f"belongs to {URL}" in err
    assert requests == []
    assert _snapshot(audit) == before


def test_ids_continue_across_runs_and_over_a_pruned_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _repo(tmp_path / "repo", "alpha")
    audit = tmp_path / "audit"
    _env(monkeypatch)
    requests = _wire(monkeypatch, hunter=CANDIDATE, skeptic=VERDICT)

    assert _scan(repo, audit) == 0
    assert [finding.id for finding in Ledger.open(audit).findings] == ["F-001"]

    _repo(repo, "alpha", "beta")
    _queue(audit, "GET /beta")
    requests.clear()
    assert _scan(repo, audit) == 0
    assert [finding.id for finding in Ledger.open(audit).findings] == ["F-001", "F-002"]

    # A hand-pruned finding leaves a gap: the next id must not reuse F-002.
    _prune(audit, "F-001")
    _repo(repo, "alpha", "beta", "gamma")
    _queue(audit, "GET /gamma")
    requests.clear()
    assert _scan(repo, audit) == 0
    assert [finding.id for finding in Ledger.open(audit).findings] == ["F-002", "F-003"]

    with pytest.raises(LedgerError, match="duplicate finding id: F-002"):
        Ledger.open(audit).add_finding(_finding("F-002"))
    capsys.readouterr()


def test_every_route_checked_writes_the_report_with_zero_requests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path / "repo", "alpha", "beta", "gamma")
    audit = tmp_path / "audit"
    _seed(
        audit,
        repo=repo,
        checked=["GET /alpha", "GET /beta", "GET /gamma"],
        pending=[],
    )
    _env(monkeypatch)
    requests = _wire(monkeypatch)

    code = _scan(repo, audit)

    assert code == 0
    assert requests == []
    report = (audit / "REPORT.md").read_text(encoding="utf-8")
    assert "Routes found: 3" in report
    assert "Findings kept: 0" in report


def test_resume_replays_the_stored_target_and_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _repo(tmp_path / "repo", "alpha")
    audit = tmp_path / "audit"
    stored_base = "https://stored.example"
    _seed(
        audit,
        repo=repo,
        pending=["GET /alpha"],
        provider="anthropic",
        base=stored_base,
        model="stored-model",
    )
    _env(monkeypatch)
    requests = _wire(monkeypatch)

    code = cli.main(["resume", "--audit-dir", str(audit)])
    out = capsys.readouterr().out

    assert code == 0
    assert f"scope: {URL} repo={Path(os.path.realpath(repo))}" in out
    assert "provider: anthropic https://stored.example/v1/messages model=stored-model" in out
    assert len(requests) == 1
    assert str(requests[0].url) == f"{stored_base}/v1/messages"


def test_resume_refuses_a_dir_with_no_recorded_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    empty = tmp_path / "empty"
    _env(monkeypatch)
    requests = _wire(monkeypatch)

    code = cli.main(["resume", "--audit-dir", str(empty)])
    err = capsys.readouterr().err

    assert code == 2
    assert f"resume refused: no recorded target in {empty}" in err
    assert requests == []


def test_old_scope_without_url_or_repo_still_loads(tmp_path: Path, capsys) -> None:
    audit = tmp_path / "audit"
    audit.mkdir()
    (audit / "scope.json").write_text(
        json.dumps(
            {
                "targets": [URL],
                "tools": ["nmap"],
                "provider": {"provider": "anthropic", "base_url": None, "model": None},
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )

    ledger = Ledger.open(audit)

    assert ledger.scope is not None
    assert ledger.scope.url is None
    assert ledger.scope.repo is None
    assert ledger.scope.provider is not None
    assert ledger.scope.provider.provider == "anthropic"
    assert ledger.scope.tools == ["nmap"]

    # No recorded target means nothing to replay.
    code = cli.main(["resume", "--audit-dir", str(audit)])
    assert code == 2
    assert "resume refused: no recorded target in" in capsys.readouterr().err

def test_crash_after_the_finding_is_durable_leaves_the_route_pending(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    """A kill between `add_finding` and `mark_checked` must not lose a finding."""
    repo = _repo(tmp_path / "repo", "alpha")
    audit = tmp_path / "audit"
    _env(monkeypatch)
    requests = _wire(monkeypatch, hunter=CANDIDATE, skeptic=VERDICT)

    state = {"crash": True}
    original = Ledger.mark_checked

    def flaky(self: Ledger, item: str) -> None:
        if state["crash"]:
            raise RuntimeError("simulated crash before mark_checked")
        return original(self, item)

    monkeypatch.setattr(Ledger, "mark_checked", flaky)

    with pytest.raises(RuntimeError):
        _scan(repo, audit)

    crashed = Ledger.open(audit)
    assert [finding.id for finding in crashed.findings] == ["F-001"]
    assert "GET /alpha" in crashed.pending(), "a route is checked only after its verdict"

    state["crash"] = False
    requests.clear()
    code = _scan(repo, audit)
    out = capsys.readouterr().out

    assert code == 0
    assert len(requests) == 2, "the pending route is re-hunted and re-verified"
    assert "kept existing F-001" in out
    resumed = Ledger.open(audit)
    assert [finding.id for finding in resumed.findings] == ["F-001"], "no duplicate"
    assert resumed.coverage.checked == ["GET /alpha"]
    assert resumed.pending() == []


def test_crash_before_any_write_rehunts_the_route(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _repo(tmp_path / "repo", "alpha")
    audit = tmp_path / "audit"
    _env(monkeypatch)
    requests = _wire(monkeypatch, hunter=CANDIDATE, skeptic=VERDICT)

    from native_audit.verifier import Verifier

    state = {"crash": True}
    original = Verifier.verify

    def flaky(self, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003 - mirrors the method
        if state["crash"]:
            raise RuntimeError("simulated crash before the verdict")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Verifier, "verify", flaky)

    with pytest.raises(RuntimeError):
        _scan(repo, audit)

    crashed = Ledger.open(audit)
    assert crashed.findings == ()
    assert "GET /alpha" in crashed.pending()

    state["crash"] = False
    requests.clear()
    assert _scan(repo, audit) == 0

    assert len(requests) == 2
    resumed = Ledger.open(audit)
    assert [finding.id for finding in resumed.findings] == ["F-001"]
    assert resumed.coverage.checked == ["GET /alpha"]
    capsys.readouterr()


def test_a_route_with_no_candidates_is_checked_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    repo = _repo(tmp_path / "repo", "alpha")
    audit = tmp_path / "audit"
    _env(monkeypatch)
    requests = _wire(monkeypatch, hunter=[])

    assert _scan(repo, audit) == 0
    capsys.readouterr()

    assert len(requests) == 1, "no skeptic turn without a candidate"
    ledger = Ledger.open(audit)
    assert ledger.coverage.checked == ["GET /alpha"]
    assert ledger.pending() == []
    assert ledger.findings == ()
    assert (audit / "REPORT.md").is_file()


def test_duplicate_verdict_returns_the_stored_id_and_writes_nothing(
    tmp_path: Path,
) -> None:
    audit = tmp_path / "audit"
    ledger = Ledger.open(audit)
    assert ledger.add_finding(_finding("F-001")) == "F-001"

    before = (audit / "findings.json").read_bytes()
    again = ledger.add_finding(_finding("F-002", endpoint="GET /alpha"))
    assert again == "F-001", "same location and bug_class is not a new finding"
    assert (audit / "findings.json").read_bytes() == before
    assert len(ledger.findings) == 1
    assert ledger.next_id() == 2, "the id counter does not advance on a dedupe"

    other_class = _finding("F-002", endpoint="GET /alpha").model_copy(
        update={"bug_class": "xss"}
    )
    assert ledger.add_finding(other_class) == "F-002", "a different class is new"
    assert [finding.id for finding in ledger.findings] == ["F-001", "F-002"]
    assert ledger.coverage.dropped == [], "an identical verdict leaves no trace"

    changed = _finding("F-003", endpoint="GET /alpha").model_copy(
        update={"severity": Severity.LOW}
    )
    assert ledger.add_finding(changed) == "F-001", "the stored finding wins"
    assert ledger.findings[0].severity is Severity.HIGH
    assert len(ledger.findings) == 2
    assert any(
        "superseded verdict ignored" in reason and "severity" in reason
        for reason in ledger.coverage.dropped
    ), ledger.coverage.dropped
