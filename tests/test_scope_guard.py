"""Scope-guard tests: exact allowlists, refusal reasons, no exceptions on input."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from native_audit.scope_guard import ScopeGuard


def test_allows_exact_host_case_insensitively() -> None:
    guard = ScopeGuard(urls=["http://example.com"])

    decision = guard.check_url("http://EXAMPLE.com/admin?x=1")

    assert decision.allowed
    assert decision.value == "http://example.com:80"


def test_default_https_port_is_the_typed_port() -> None:
    guard = ScopeGuard(urls=["https://example.com"])

    assert guard.check_url("https://example.com/").allowed
    assert not guard.check_url("https://example.com:8443/").allowed


def test_suffix_hosts_are_refused() -> None:
    guard = ScopeGuard(urls=["http://example.com"])

    for url in (
        "http://evil-example.com/",
        "http://example.com.evil.com/",
        "http://notexample.com/",
    ):
        decision = guard.check_url(url)
        assert not decision.allowed, url
        assert "not in the --url allowlist" in decision.reason


def test_userinfo_is_refused_even_when_the_tail_host_is_allowed() -> None:
    guard = ScopeGuard(urls=["http://example.com"])

    smuggled = guard.check_url("http://example.com@evil.com/")
    credentialed = guard.check_url("http://user:pass@example.com/")

    assert not smuggled.allowed
    assert "userinfo" in smuggled.reason
    assert not credentialed.allowed
    assert "userinfo" in credentialed.reason


def test_non_http_scheme_is_refused() -> None:
    guard = ScopeGuard(urls=["http://example.com"])

    for url in ("ftp://example.com/", "file:///etc/passwd", "javascript:alert(1)"):
        decision = guard.check_url(url)
        assert not decision.allowed, url
        assert "scheme" in decision.reason


def test_port_must_match_the_typed_target() -> None:
    guard = ScopeGuard(urls=["http://example.com:8080"])

    assert guard.check_url("http://example.com:8080/x").allowed
    decision = guard.check_url("http://example.com/")
    assert not decision.allowed
    assert "example.com:80" in decision.reason


def test_unparsable_and_hostile_text_is_a_reason_not_an_exception() -> None:
    guard = ScopeGuard(urls=["http://example.com"])

    for value in (
        "",
        "   ",
        "not a url",
        "http://",
        "http://[::1",
        "http://exa mple.com/",
        "http://example.com\\@evil.com/",
        "http://ex%61mple.com/",
        None,
        42,
    ):
        decision = guard.check_url(value)
        assert not decision.allowed, value
        assert decision.reason


def test_trailing_dot_is_the_same_dns_name() -> None:
    guard = ScopeGuard(urls=["http://example.com"])

    assert guard.check_url("http://example.com./").allowed


def test_invalid_typed_targets_are_recorded_not_raised() -> None:
    guard = ScopeGuard(urls=["example.com", "http://ok.example.com:8000"])

    assert guard.rejected_targets == (("example.com", "URL has no scheme (expected http or https)"),)
    assert guard.check_url("http://ok.example.com:8000/").allowed


def test_path_inside_repo_is_allowed_and_outside_is_not(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    (repo / "pkg").mkdir(parents=True)
    outside.mkdir()
    inside_file = repo / "pkg" / "app.py"
    inside_file.write_text("print('hi')\n", encoding="utf-8")
    outside_file = outside / "secret.txt"
    outside_file.write_text("secret\n", encoding="utf-8")

    guard = ScopeGuard(repo=repo)

    assert guard.check_path(inside_file).allowed
    assert guard.check_path(repo).allowed
    assert not guard.check_path(outside_file).allowed
    assert not guard.check_path(repo / ".." / "outside" / "secret.txt").allowed
    assert not guard.check_path(str(tmp_path / "repo" / ".." / "outside")).allowed


def test_symlink_out_of_repo_is_refused(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    (outside / "secret.txt").write_text("secret\n", encoding="utf-8")
    link = repo / "escape.txt"
    os.symlink(outside / "secret.txt", link)

    guard = ScopeGuard(repo=repo)

    decision = guard.check_path(link)
    assert not decision.allowed
    assert "escapes --repo" in decision.reason


def test_symlinked_repo_root_is_resolved(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    (real / "app.py").write_text("x\n", encoding="utf-8")
    alias = tmp_path / "alias"
    os.symlink(real, alias)

    guard = ScopeGuard(repo=alias)

    assert guard.check_path(real / "app.py").allowed
    assert guard.check_path(alias / "app.py").allowed


def test_path_checks_without_repo_or_bad_input_refuse(tmp_path: Path) -> None:
    guard = ScopeGuard()

    assert not guard.check_path(tmp_path).allowed
    assert not guard.check_path("").allowed
    assert not guard.check_path("\x00bad").allowed


def test_bare_string_command_is_refused() -> None:
    guard = ScopeGuard(urls=["http://example.com"])

    for command in ("nmap -sV example.com", b"printf hi"):
        decision = guard.check_command(command)
        assert not decision.allowed
        assert "argv sequence" in decision.reason


def test_allowed_command_returns_resolved_argv() -> None:
    guard = ScopeGuard(urls=["http://example.com"])

    decision = guard.check_command(["printf", "hello", "http://example.com:80/"])

    assert decision.allowed
    assert decision.argv[0] == os.path.realpath(shutil.which("printf") or "")
    assert decision.argv[1:] == ("hello", "http://example.com:80/")


def test_url_and_ip_tokens_outside_the_allowlist_are_refused() -> None:
    guard = ScopeGuard(urls=["http://example.com:80", "http://127.0.0.1:3000"])

    for token in (
        "http://evil.com/",
        "https://example.com/",
        "example.com:8080",
        "127.0.0.2",
        "127.0.0.1:9999",
        "--target=evil.com:80",
        "--url=https://evil.com/",
        "192.168.1.0/24",
    ):
        decision = guard.check_command(["printf", token])
        assert not decision.allowed, token
        assert decision.reason


def test_allowlisted_host_ports_and_flags_pass() -> None:
    guard = ScopeGuard(urls=["http://example.com:80", "http://127.0.0.1:3000"])

    for token in ("example.com:80", "127.0.0.1:3000", "-n"):
        decision = guard.check_command(["printf", token])
        assert decision.allowed, (token, decision.reason)


def test_path_operands_inside_repo_are_allowed_outside_refused(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "out"
    repo.mkdir()
    outside.mkdir()
    inside = repo / "x.txt"
    inside.write_text("x\n", encoding="utf-8")
    secret = outside / "secret.txt"
    secret.write_text("s\n", encoding="utf-8")
    link = repo / "link.txt"
    os.symlink(secret, link)
    guard = ScopeGuard(repo=repo)

    assert guard.check_command(["cat", str(inside)]).allowed
    assert guard.check_command(["cat", str(repo / "new.txt")]).allowed

    for target, marker in (
        (secret, "outside"),
        (outside / "new.txt", "output parent"),
        (link, "outside"),
        ("--config=/etc/passwd", "outside"),
    ):
        decision = guard.check_command(["cat", str(target)])
        assert not decision.allowed, target
        assert str(target) in decision.reason
        assert marker in decision.reason
        assert str(repo) in decision.reason


def test_extra_root_allows_audit_output(tmp_path: Path) -> None:
    guard = ScopeGuard()
    target = tmp_path / ".audit" / "logs" / "x.log"

    assert not guard.check_command(["cat", str(target)]).allowed
    assert guard.check_command(["cat", str(target)], roots=(tmp_path / ".audit",)).allowed


def test_bare_relative_names_are_left_alone(tmp_path: Path) -> None:
    guard = ScopeGuard(repo=tmp_path)

    assert guard.check_command(["cat", "notes.txt"]).allowed
    assert guard.check_command(["cat", "example.com"]).allowed


def test_path_without_repo_or_root_is_refused(tmp_path: Path) -> None:
    guard = ScopeGuard()

    decision = guard.check_command(["cat", str(tmp_path / "x.txt")])

    assert not decision.allowed
    assert "no --repo or root allowlist" in decision.reason


def test_relative_operand_resolves_against_repo(tmp_path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    guard = ScopeGuard(repo=repo)

    monkeypatch.chdir(tmp_path)
    assert guard.check_command(["sort", "-o", "sub/../.audit/out.txt", "in.txt"]).allowed
    assert not guard.check_command(["cat", "../../etc/passwd"]).allowed
    assert not ScopeGuard().check_command(["cat", "sub/../etc/passwd"]).allowed


def test_ipv6_allowlist_matches_exact_address() -> None:
    guard = ScopeGuard(urls=["http://[::1]:8080"])

    assert guard.check_url("http://[::1]:8080/").allowed
    assert guard.check_command(["printf", "[::1]:8080"]).allowed
    assert not guard.check_command(["printf", "[::2]:8080"]).allowed


def test_malformed_argv_is_refused() -> None:
    guard = ScopeGuard()

    assert not guard.check_command([]).allowed
    assert not guard.check_command(["printf", 1]).allowed  # type: ignore[list-item]
    assert not guard.check_command(["printf", "a\x00b"]).allowed
    assert not guard.check_command(["definitely-not-a-real-program-xyz"]).allowed


@pytest.mark.parametrize("empty", ["", "   "])
def test_empty_programme_is_refused(empty: str) -> None:
    guard = ScopeGuard()

    assert not guard.check_command([empty]).allowed


def test_module_level_helpers_are_fail_closed_and_allowlist_aware(tmp_path: Path) -> None:
    from native_audit import scope_guard

    assert "userinfo" in scope_guard.check_url("http://example.com@evil.com/").reason
    assert not scope_guard.check_url("http://example.com").allowed
    assert scope_guard.check_url("http://example.com", urls=["http://example.com"]).allowed
    assert not scope_guard.check_path(tmp_path).allowed
    assert scope_guard.check_path(tmp_path, repo=tmp_path).allowed
    assert not scope_guard.check_command(["printf", "example.com:80"]).allowed
    assert scope_guard.check_command(["printf", "example.com:80"], urls=["http://example.com"]).allowed
