"""SARIF reporter: the same findings a CI scanner can read.

Every test is offline. The document is checked against the shape GitHub code
scanning consumes: one run, slug rule ids, a rule index that matches, a level
per severity, and a location that points at the code when a route owns it.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from native_audit.ledger import Finding, Severity
from native_audit.orchestrator import Route
from native_audit.reporters.sarif import render_sarif, write_sarif


def _finding(
    *, id: str = "F-001", severity: Severity = Severity.HIGH,
    bug_class: str = "auth bypass", endpoint: str = "GET /health",
) -> Finding:
    return Finding(
        id=id,
        severity=severity,
        bug_class=bug_class,
        endpoint=endpoint,
        evidence="handler returns data before the check",
        root_cause="the decorator runs after the body",
        fix="check the session before reading the row",
        confidence=0.9,
    )


def _route() -> Route:
    return Route(path="/health", methods=("GET",), file="app.py", line=7, handler="health")


def _render(findings: list[Finding], routes: list[Route] | None = None) -> str:
    return render_sarif(
        target="http://127.0.0.1:8000",
        routes=[_route()] if routes is None else routes,
        findings=findings,
        tool_version="0.0.1",
    )


def _document(text: str) -> dict:
    return json.loads(text)


def test_the_document_is_one_sarif_run() -> None:
    document = _document(_render([_finding()]))

    assert document["version"] == "2.1.0"
    assert "sarif" in document["$schema"]
    [run] = document["runs"]
    assert run["tool"]["driver"]["name"] == "native-audit"
    assert run["tool"]["driver"]["version"] == "0.0.1"
    assert run["properties"]["target"] == "http://127.0.0.1:8000"
    assert len(run["results"]) == 1


@pytest.mark.parametrize(
    ("severity", "level"),
    [
        (Severity.CRITICAL, "error"),
        (Severity.HIGH, "error"),
        (Severity.MEDIUM, "warning"),
        (Severity.LOW, "note"),
        (Severity.INFO, "none"),
    ],
)
def test_every_severity_maps_to_a_sarif_level(severity: Severity, level: str) -> None:
    [result] = _document(_render([_finding(severity=severity)]))["runs"][0]["results"]

    assert result["level"] == level
    assert result["properties"]["severity"] == severity.value


def test_a_bug_class_is_one_rule_however_many_findings() -> None:
    findings = [
        _finding(id="F-001", severity=Severity.LOW),
        _finding(id="F-002", severity=Severity.CRITICAL),
    ]
    run = _document(_render(findings))["runs"][0]

    [rule] = run["tool"]["driver"]["rules"]
    assert rule["id"] == "auth-bypass"
    assert rule["name"] == "auth bypass"
    assert rule["defaultConfiguration"]["level"] == "error", "the worst level wins"
    assert [item["ruleIndex"] for item in run["results"]] == [0, 0]


def test_rule_ids_are_slugs_and_sorted() -> None:
    findings = [
        _finding(id="F-001", bug_class="SQL injection"),
        _finding(id="F-002", bug_class="auth bypass"),
        _finding(id="F-003", bug_class="!!!"),
    ]
    rules = _document(_render(findings))["runs"][0]["tool"]["driver"]["rules"]

    assert [rule["id"] for rule in rules] == ["auth-bypass", "finding", "sql-injection"]


def test_a_route_gives_the_result_a_code_location() -> None:
    [result] = _document(_render([_finding(endpoint="GET /health")]))["runs"][0]["results"]

    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "app.py", "repo-relative, never absolute"
    assert location["region"]["startLine"] == 7


def test_an_endpoint_with_no_route_stays_visible() -> None:
    [result] = _document(
        _render([_finding(endpoint="GET /gone")], routes=[])
    )["runs"][0]["results"]

    location = result["locations"][0]
    assert "physicalLocation" not in location
    assert location["logicalLocations"][0]["fullyQualifiedName"] == "GET /gone"
    assert result["properties"]["endpoint"] == "GET /gone"


def test_a_file_finding_keeps_its_own_location() -> None:
    finding = Finding(
        id="F-009",
        severity=Severity.MEDIUM,
        bug_class="weak check",
        file="src/auth.py",
        evidence="comparison is not constant time",
        root_cause="== on a secret",
        fix="use hmac.compare_digest",
        confidence=0.7,
    )
    [result] = _document(_render([finding], routes=[]))["runs"][0]["results"]

    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "src/auth.py"
    assert "region" not in location


def test_the_finding_id_is_the_fingerprint() -> None:
    [result] = _document(_render([_finding(id="F-042")]))["runs"][0]["results"]

    assert result["partialFingerprints"]["nativeAuditFindingId/v1"] == "F-042"


def test_the_message_carries_cause_and_fix() -> None:
    text = _document(_render([_finding()]))["runs"][0]["results"][0]["message"]["text"]

    assert "the decorator runs after the body" in text
    assert "check the session before reading the row" in text


def test_rendering_is_deterministic() -> None:
    findings = [
        _finding(id="F-001", severity=Severity.LOW),
        _finding(id="F-002", severity=Severity.CRITICAL),
        _finding(id="F-003", bug_class="xss", severity=Severity.MEDIUM),
    ]

    first = _render(findings)
    second = _render(list(reversed(findings)))

    assert first == second
    severities = [item["properties"]["severity"] for item in _document(first)["runs"][0]["results"]]
    assert severities == ["critical", "medium", "low"]


def test_no_absolute_local_path_reaches_the_file(tmp_path: Path) -> None:
    destination = write_sarif(
        tmp_path / "won't" / "report.sarif",
        target="http://127.0.0.1:8000",
        routes=[_route()],
        findings=[_finding()],
        tool_version="0.0.1",
    )

    text = destination.read_text(encoding="utf-8")
    assert destination.parent.is_dir()
    assert str(tmp_path) not in text
    assert text.endswith("\n")


def test_two_classes_that_slug_alike_are_one_rule() -> None:
    """One id must not appear twice: a reader resolves a result by rule id."""
    findings = [
        _finding(id="F-001", bug_class="auth bypass", severity=Severity.LOW),
        _finding(id="F-002", bug_class="Auth-Bypass", severity=Severity.HIGH),
    ]
    run = _document(_render(findings))["runs"][0]

    [rule] = run["tool"]["driver"]["rules"]
    assert rule["id"] == "auth-bypass"
    assert rule["defaultConfiguration"]["level"] == "error"
    assert {item["ruleId"] for item in run["results"]} == {"auth-bypass"}
    assert [item["ruleIndex"] for item in run["results"]] == [0, 0]


def test_a_backslash_is_a_separator_only_on_windows() -> None:
    """On POSIX ``pkg\\app.py`` is one file whose name holds a backslash."""
    from urllib.parse import unquote

    route = Route(path="/health", methods=("GET",), file="pkg\\app.py", line=7, handler="health")
    [result] = _document(_render([_finding()], routes=[route]))["runs"][0]["results"]

    uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    if os.sep == "\\":
        assert uri == "pkg/app.py"
    else:
        assert uri == "pkg%5Capp.py", "a literal backslash is encoded, not rewritten"
        assert unquote(uri) == "pkg\\app.py"


def test_an_absolute_file_is_reduced_to_its_name() -> None:
    finding = Finding(
        id="F-010",
        severity=Severity.LOW,
        bug_class="weak check",
        file="/home/someone/repo/src/auth.py",
        evidence="comparison is not constant time",
        root_cause="== on a secret",
        fix="use hmac.compare_digest",
        confidence=0.7,
    )
    [result] = _document(_render([finding], routes=[]))["runs"][0]["results"]

    uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "auth.py", "no home directory reaches a CI artifact"


def test_a_filename_with_a_hash_is_percent_encoded() -> None:
    """``uri`` is a URI: ``#`` starts a fragment there, not a filename."""
    from urllib.parse import unquote, urlsplit

    route = Route(path="/x", methods=("GET",), file="auth#v2.py", line=3, handler="x")
    [result] = _document(_render([_finding(endpoint="GET /x")], routes=[route]))["runs"][0]["results"]
    location = result["locations"][0]["physicalLocation"]

    uri = location["artifactLocation"]["uri"]
    assert uri == "auth%23v2.py"
    parsed = urlsplit(uri)
    assert parsed.fragment == "" and parsed.query == ""
    assert unquote(parsed.path) == "auth#v2.py", "CI can still recover the name"


def test_an_absolute_finding_path_loses_its_host_part_on_any_os() -> None:
    """A ledger path from another host must not carry its layout into CI."""
    from native_audit.reporters.sarif import _file_uri

    assert _file_uri(r"C:\Users\fixture\repo\src\auth.py") == "auth.py"
    assert _file_uri(r"\\server\share\src\auth.py") == "auth.py"
    assert _file_uri("/home/fixture/repo/src/auth.py") == "auth.py"
    assert _file_uri("src/auth.py") == "src/auth.py"


def test_two_routes_with_one_label_resolve_the_same_way() -> None:
    first = Route(path="/health", methods=("GET",), file="a.py", line=1, handler="health")
    second = Route(path="/health", methods=("GET",), file="b.py", line=2, handler="health")

    forward = _document(_render([_finding()], routes=[first, second]))["runs"][0]["results"][0]
    backward = _document(_render([_finding()], routes=[second, first]))["runs"][0]["results"][0]

    uri = forward["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "a.py", "the choice is by file, not by input order"
    assert forward == backward


def test_a_file_finding_never_matches_an_empty_label() -> None:
    class _EmptyLabel:
        label = ""
        file = "wrong.py"
        line = 1

    empty = _EmptyLabel()
    finding = Finding(
        id="F-011",
        severity=Severity.LOW,
        bug_class="weak check",
        file="src/auth.py",
        evidence="== on a secret",
        root_cause="== on a secret",
        fix="use hmac.compare_digest",
        confidence=0.7,
    )
    [result] = _document(_render([finding], routes=[empty]))["runs"][0]["results"]

    uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "src/auth.py"


def test_the_reporter_exports_finding_text_as_written() -> None:
    """Boundary, not a filter: prose comes from the ledger, redaction happens
    where the secret enters. The same text is already in REPORT.md."""
    finding = _finding()
    [result] = _document(_render([finding]))["runs"][0]["results"]

    assert result["properties"]["evidence"] == finding.evidence
    assert result["properties"]["fix"] == finding.fix
    assert finding.root_cause in result["message"]["text"]



def test_a_name_that_is_not_utf8_still_renders() -> None:
    """A POSIX filename is bytes; an export must not abort on a weird one."""
    from urllib.parse import unquote_to_bytes

    name = os.fsdecode(b"auth\xff.py")
    route = Route(path="/health", methods=("GET",), file=name, line=7, handler="health")
    [result] = _document(_render([_finding()], routes=[route]))["runs"][0]["results"]

    uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert unquote_to_bytes(uri) == b"auth\xff.py"


def test_a_literal_name_is_never_rewritten() -> None:
    """A relative path is a name, not a Windows path, on a POSIX host."""
    from urllib.parse import unquote

    from native_audit.reporters.sarif import _file_uri, _route_uri

    assert _file_uri(r"C:src\auth.py") == "C%3Asrc%5Cauth.py"
    assert unquote(_file_uri(r"C:src\auth.py")) == r"C:src\auth.py"
    assert _file_uri("///") != "", "a location must never be empty"
    assert _file_uri("C:/") != ""


def test_the_prose_test_covers_every_exported_field() -> None:
    """A drop or edit of any field the reporter copies must fail somewhere."""
    finding = _finding()
    finding = finding.model_copy(update={"live": "200 in 4ms; content-type=text/plain"})
    [result] = _document(_render([finding]))["runs"][0]["results"]

    assert result["properties"]["live"] == "200 in 4ms; content-type=text/plain"



def test_a_route_name_that_looks_windows_is_kept_exactly() -> None:
    """The extractor builds route paths on this host; they are names, not guesses."""
    from urllib.parse import unquote

    for name in (r"C:src\auth.py", "\\\\auth.py"):
        route = Route(path="/health", methods=("GET",), file=name, line=7, handler="health")
        [result] = _document(_render([_finding()], routes=[route]))["runs"][0]["results"]
        uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert unquote(uri) == name, f"{name!r} became {uri!r}"


def test_prose_with_a_lone_surrogate_still_writes(tmp_path: Path) -> None:
    finding = _finding().model_copy(update={"live": os.fsdecode(b"200 \xff")})
    destination = write_sarif(
        tmp_path / "results.sarif",
        target="http://127.0.0.1:8000",
        routes=[_route()],
        findings=[finding],
        tool_version="0.0.1",
    )

    document = json.loads(destination.read_text(encoding="utf-8"))
    live = document["runs"][0]["results"][0]["properties"]["live"]
    assert live.encode("utf-8", "surrogateescape") == b"200 \xff"


def test_a_failed_render_leaves_the_old_artifact_intact(tmp_path: Path, monkeypatch) -> None:
    destination = tmp_path / "results.sarif"
    destination.write_text("previous\n", encoding="utf-8")

    def bomb(**kwargs: object) -> str:
        raise RuntimeError("boom")

    monkeypatch.setattr("native_audit.reporters.sarif.render_sarif", bomb)
    with pytest.raises(RuntimeError):
        write_sarif(destination, target="x", routes=[], findings=[], tool_version="0")

    assert destination.read_text(encoding="utf-8") == "previous\n"
    assert sorted(path.name for path in tmp_path.iterdir()) == ["results.sarif"]


def test_a_path_that_climbs_out_of_the_repo_keeps_its_name() -> None:
    from native_audit.reporters.sarif import _file_uri

    assert _file_uri("../outside.py") == "outside.py"
    assert _file_uri("a/../../b.py") == "b.py"
    assert _file_uri("..foo") == "..foo", "two dots are a legal filename prefix"
    assert _file_uri("src/../auth.py") == "src/../auth.py"


def test_a_route_with_no_file_falls_back_to_a_logical_location() -> None:
    class _NoFile:
        label = "GET /health"
        file = ""
        line = 1

    [result] = _document(_render([_finding()], routes=[_NoFile()]))["runs"][0]["results"]

    location = result["locations"][0]
    assert "physicalLocation" not in location
    assert location["logicalLocations"][0]["fullyQualifiedName"] == "GET /health"


def test_two_writers_never_share_a_temp_file(tmp_path: Path, monkeypatch) -> None:
    import os as real_os

    names: list[str] = []
    real_replace = real_os.replace

    def capture(source: str, destination: str) -> None:
        names.append(real_os.path.basename(source))
        real_replace(source, destination)

    monkeypatch.setattr("native_audit.reporters.sarif.os.replace", capture)
    destination = tmp_path / "results.sarif"
    for _ in range(2):
        write_sarif(destination, target="http://x", routes=[], findings=[], tool_version="0")

    assert len(names) == 2
    assert len(set(names)) == 2, "each writer created its own exclusive temp file"


def test_a_failed_replace_keeps_the_old_artifact_and_no_temp(
    tmp_path: Path, monkeypatch
) -> None:
    destination = tmp_path / "results.sarif"
    destination.write_text("previous\n", encoding="utf-8")

    def failing_replace(source: str, target: str) -> None:
        raise OSError("EXDEV")

    monkeypatch.setattr("native_audit.reporters.sarif.os.replace", failing_replace)
    with pytest.raises(OSError):
        write_sarif(destination, target="http://x", routes=[], findings=[], tool_version="0")

    assert destination.read_text(encoding="utf-8") == "previous\n"
    assert sorted(path.name for path in tmp_path.iterdir()) == ["results.sarif"]


def test_a_fdopen_failure_closes_the_descriptor(tmp_path: Path, monkeypatch) -> None:
    import tempfile as real_tempfile

    seen: list[int] = []
    real_mkstemp = real_tempfile.mkstemp

    def recording(*args: object, **kwargs: object) -> tuple[int, str]:
        fd, name = real_mkstemp(*args, **kwargs)
        seen.append(fd)
        return fd, name

    monkeypatch.setattr("native_audit.reporters.sarif.tempfile.mkstemp", recording)

    def failing_fdopen(fd: int, *args: object, **kwargs: object) -> object:
        raise OSError("cannot wrap the descriptor")

    monkeypatch.setattr("native_audit.reporters.sarif.os.fdopen", failing_fdopen)
    destination = tmp_path / "results.sarif"

    with pytest.raises(OSError):
        write_sarif(destination, target="http://x", routes=[], findings=[], tool_version="0")

    [descriptor] = seen
    with pytest.raises(OSError):
        os.fstat(descriptor)  # EBADF: the descriptor was closed
    assert list(tmp_path.iterdir()) == [], "the temp file is gone"
