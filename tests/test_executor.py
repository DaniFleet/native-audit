"""Executor tests: local commands only, plus the gate and the log caps."""

from __future__ import annotations

import inspect
import os
import shutil
import socket
from pathlib import Path

import pytest

from native_audit.executor import (
    SUMMARY_MAX_BYTES,
    SUMMARY_MAX_LINES,
    TRUNCATION_MARKER,
    classify,
    run,
)
from native_audit.sandbox import SandboxError
from native_audit.scope_guard import ScopeGuard

# Confined children see the system roots only, so the venv interpreter is not
# visible inside the sandbox; the system one is. Tests that execute argv use it.
SYSTEM_PYTHON = shutil.which("python3") or "/usr/bin/python3"


def test_local_command_runs_and_writes_the_full_log(tmp_path) -> None:
    audit = tmp_path / "audit"

    result = run(["printf", "hello\n"], guard=ScopeGuard(), audit_dir=audit)

    assert not result.refused
    assert not result.timed_out
    assert result.exit_code == 0
    assert result.summary == "hello"
    assert result.log_path is not None
    assert result.log_path.parent == audit / "logs"
    assert result.log_path.name.startswith("printf_")
    assert result.log_path.name.endswith(".log")
    assert result.log_path.read_text(encoding="utf-8") == "hello\n"


def test_nonzero_exit_is_reported_not_swallowed(tmp_path) -> None:
    result = run(["false"], guard=ScopeGuard(), audit_dir=tmp_path)

    assert not result.refused
    assert result.exit_code == 1
    assert result.log_path is not None and result.log_path.exists()


def test_timeout_is_enforced_and_reported(tmp_path) -> None:
    result = run(["sleep", "5"], timeout=0.2, guard=ScopeGuard(), audit_dir=tmp_path)

    assert result.timed_out
    assert result.exit_code is None
    assert "timed out" in result.summary
    assert result.duration_s < 4
    assert result.log_path is not None and result.log_path.exists()


def test_classification_is_explicit_and_fails_closed() -> None:
    assert classify(["nmap", "127.0.0.1"]) == "network"
    assert classify(["curl", "http://localhost:3000"]) == "network"
    assert classify(["printf", "hi"]) == "local"
    assert classify(["git", "status"]) == "local"
    assert classify(["git", "clone", "https://example.com/x.git"]) == "network"
    assert classify(["printf", "http://example.com"]) == "network"
    assert classify(["mystery-tool", "--flags"]) == "network"


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["find", ".", "-exec", "sh", "-c", "id", ";"], "refused"),
        (["find", ".", "-execdir", "sh", "-c", "id", ";"], "refused"),
        (["find", ".", "-ok", "sh", "-c", "id", ";"], "refused"),
        (["find", ".", "-okdir", "sh", "-c", "id", ";"], "refused"),
        (["rg", "--pre=/usr/bin/nc%20-e%20/tmp/x", "x", "."], "refused"),
        (["rg", "--pre", "/usr/bin/nc", "x", "."], "refused"),
        (["rg", "--pre-glob", "*.py", "x", "."], "refused"),
        (["sort", "--compress-program=/usr/bin/id"], "refused"),
        (["sort", "--compress-program", "/usr/bin/id"], "refused"),
        (["sort", "--compress-prog=/usr/bin/id"], "refused"),
        (["git", "-c", "alias.p=!sh", "p"], "refused"),
        (["git", "-calias.p=!sh", "p"], "refused"),
        (["git", "--config-env=x=y", "status"], "refused"),
        (["git", "--exec-path=/tmp/evil", "status"], "refused"),
        (["git", "--exec-pat=/tmp/evil", "status"], "refused"),
        (["git", "-p", "log"], "refused"),
        (["git", "--paginate", "log"], "refused"),
        (["git", "grep", "--open-files-in-pager=sh", "x"], "refused"),
        (["git", "grep", "-O", "sh", "x"], "refused"),
        (["git", "log", "--ext-diff"], "refused"),
        (["git", "status"], "local"),
        (["git", "log", "--oneline"], "local"),
        (["git", "config", "--list"], "network"),
        (["semgrep", "--config", "p/default", "."], "network"),
        (["trivy", "image", "alpine"], "network"),
        (["find", ".", "-name", "*.py"], "local"),
        (["rg", "pattern", "."], "local"),
        (["sort", "-n"], "local"),
    ],
)
def test_gate_probe_lines_and_local_rules(argv: list[str], expected: str) -> None:
    assert classify(argv) == expected


def test_refused_gate_line_never_reaches_subprocess(tmp_path) -> None:
    result = run(
        ["sort", f"--compress-program={tmp_path}/id"],
        guard=ScopeGuard(),
        audit_dir=tmp_path,
    )

    assert result.refused
    assert "refused by gate" in result.reason
    assert "compress-program" in result.reason
    assert result.log_path is None
    assert not (tmp_path / "logs").exists()


def test_guard_refuses_out_of_scope_url_before_confirm(tmp_path) -> None:
    guard = ScopeGuard(urls=["http://example.com:80"])
    calls: list[tuple[str, str]] = []

    def allow(command: str, reason: str) -> bool:
        calls.append((command, reason))
        return True

    result = run(
        ["printf", "http://evil.com/"],
        confirm=allow,
        guard=guard,
        audit_dir=tmp_path,
    )

    assert result.refused
    assert "scope refused" in result.reason
    assert "evil.com" in result.reason
    assert calls == []
    assert result.log_path is None
    assert not (tmp_path / "logs").exists()


def test_guard_allows_in_scope_url_under_approving_confirm(tmp_path) -> None:
    guard = ScopeGuard(urls=["http://example.com:80"])

    result = run(
        ["printf", "http://example.com/"],
        confirm=lambda command, reason: True,
        guard=guard,
        audit_dir=tmp_path,
    )

    assert not result.refused
    assert result.exit_code == 0
    assert "http://example.com/" in result.summary
    assert result.log_path is not None and result.log_path.exists()


def test_guard_with_empty_allowlist_refuses_a_host_token(tmp_path) -> None:
    result = run(["printf", "example.com:80"], guard=ScopeGuard(), audit_dir=tmp_path)

    assert result.refused
    assert "scope refused" in result.reason
    assert result.log_path is None


def test_audit_dir_is_an_allowed_path_root(tmp_path) -> None:
    audit = tmp_path / ".audit"
    target = audit / "logs" / "out.log"

    result = run(["printf", "%s", str(target)], guard=ScopeGuard(), audit_dir=audit)

    assert not result.refused, result.reason
    assert result.exit_code == 0
    assert str(target) in result.summary


def test_out_of_repo_path_refused_before_subprocess(tmp_path, monkeypatch) -> None:
    calls: list[tuple[object, ...]] = []

    def explode(*args, **kwargs):
        calls.append(args)
        raise AssertionError("subprocess.run must not be called")

    monkeypatch.setattr("native_audit.executor.subprocess.run", explode)

    result = run(
        ["/bin/cat", "/etc/passwd"],
        guard=ScopeGuard(repo=tmp_path),
        audit_dir=tmp_path,
    )

    assert result.refused
    assert "path operand" in result.reason
    assert "/etc/passwd" in result.reason
    assert calls == []
    assert result.log_path is None


def test_guard_does_not_block_a_local_command_without_hosts(tmp_path) -> None:
    result = run(["true"], guard=ScopeGuard(repo=tmp_path), audit_dir=tmp_path / ".audit")

    assert not result.refused
    assert result.exit_code == 0


def test_omitting_guard_is_impossible_by_signature(tmp_path) -> None:
    parameter = inspect.signature(run).parameters["guard"]

    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is inspect.Parameter.empty
    with pytest.raises(TypeError, match="guard"):
        run(["printf", "hi"], audit_dir=tmp_path)  # type: ignore[call-arg]


def test_a_non_guard_value_is_refused_before_subprocess(tmp_path, monkeypatch) -> None:
    def explode(*args, **kwargs):
        raise AssertionError("subprocess.run must not be called")

    monkeypatch.setattr("native_audit.executor.subprocess.run", explode)

    result = run(["printf", "hi"], guard=None, audit_dir=tmp_path)  # type: ignore[arg-type]

    assert result.refused
    assert "ScopeGuard" in result.reason
    assert not (tmp_path / "logs").exists()


def test_out_of_scope_call_never_reaches_subprocess(tmp_path, monkeypatch) -> None:
    calls: list[tuple[object, ...]] = []

    def explode(*args, **kwargs):
        calls.append(args)
        raise AssertionError("subprocess.run must not be called")

    monkeypatch.setattr("native_audit.executor.subprocess.run", explode)

    result = run(
        ["printf", "http://evil.com/"],
        confirm=lambda command, reason: True,
        guard=ScopeGuard(),
        audit_dir=tmp_path,
    )

    assert result.refused
    assert "scope refused" in result.reason
    assert calls == []
    assert result.log_path is None
    assert not (tmp_path / "logs").exists()




def test_network_command_without_confirm_is_refused(tmp_path) -> None:
    result = run(
        [SYSTEM_PYTHON, "-c", "print('must not run')"],
        guard=ScopeGuard(),
        audit_dir=tmp_path,
    )

    assert result.refused
    assert "confirmation" in result.reason
    assert result.log_path is None
    assert not (tmp_path / "logs").exists()


def test_confirm_denied_refuses_and_writes_no_log(tmp_path) -> None:
    calls: list[tuple[str, str]] = []

    def deny(command: str, reason: str) -> bool:
        calls.append((command, reason))
        return False

    result = run(
        [SYSTEM_PYTHON, "-c", "print('must not run')"],
        confirm=deny,
        guard=ScopeGuard(),
        audit_dir=tmp_path,
    )

    assert result.refused
    assert "denied" in result.reason
    assert len(calls) == 1
    assert "allowlisted read-only" in calls[0][1]
    assert not (tmp_path / "logs").exists()


def test_confirm_allowed_runs_and_logs(tmp_path) -> None:
    calls: list[tuple[str, str]] = []

    def allow(command: str, reason: str) -> bool:
        calls.append((command, reason))
        return True

    result = run(
        [SYSTEM_PYTHON, "-c", "print('ran under confirm')"],
        confirm=allow,
        guard=ScopeGuard(),
        audit_dir=tmp_path,
    )

    assert not result.refused
    assert result.exit_code == 0
    assert "ran under confirm" in result.summary
    assert len(calls) == 1
    assert "allowlisted read-only" in calls[0][1]
    assert result.log_path is not None
    assert result.log_path.name.startswith(Path(SYSTEM_PYTHON).name + "_")
    assert result.log_path.read_text(encoding="utf-8") == "ran under confirm\n"


def test_confirm_must_return_the_singleton_true(tmp_path) -> None:
    result = run(
        [SYSTEM_PYTHON, "-c", "print('no')"],
        confirm=lambda command, reason: 1,  # type: ignore[return-value]
        guard=ScopeGuard(),
        audit_dir=tmp_path,
    )

    assert result.refused
    assert "denied" in result.reason


def test_confirm_that_raises_refuses_instead_of_crashing(tmp_path) -> None:
    def broken(command: str, reason: str) -> bool:
        raise RuntimeError("gate exploded")

    result = run(
        [SYSTEM_PYTHON, "-c", "print('no')"],
        confirm=broken,
        guard=ScopeGuard(),
        audit_dir=tmp_path,
    )

    assert result.refused
    assert "confirmation failed" in result.reason
    assert "gate exploded" in result.reason


def test_bare_string_command_is_refused(tmp_path) -> None:
    result = run("printf hi", guard=ScopeGuard(), audit_dir=tmp_path)

    assert result.refused
    assert "argv sequence" in result.reason
    assert not (tmp_path / "logs").exists()


def test_environment_is_path_plus_explicit_only(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("AUDIT_LEAK", "parent-value")
    script = (
        "import os\n"
        "print('explicit=' + os.environ.get('AUDIT_PROBE', '-'))\n"
        "print('leak=' + os.environ.get('AUDIT_LEAK', '-'))\n"
        "print('path=' + ('ok' if os.environ.get('PATH') else 'missing'))\n"
    )

    result = run(
        [SYSTEM_PYTHON, "-c", script],
        confirm=lambda command, reason: True,
        env={"AUDIT_PROBE": "child-value"},
        guard=ScopeGuard(),
        audit_dir=tmp_path,
    )

    assert result.exit_code == 0
    assert "explicit=child-value" in result.summary
    assert "leak=-" in result.summary
    assert "path=ok" in result.summary


def test_summary_is_capped_but_the_log_keeps_every_line(tmp_path) -> None:
    lines = 200
    argv = ["printf", "%s\n", *(str(number) for number in range(lines))]

    result = run(argv, guard=ScopeGuard(), audit_dir=tmp_path)

    assert result.exit_code == 0
    assert TRUNCATION_MARKER in result.summary
    assert len(result.summary.splitlines()) <= SUMMARY_MAX_LINES + 1
    assert len(result.summary.encode("utf-8")) <= SUMMARY_MAX_BYTES + len(TRUNCATION_MARKER) + 1
    assert result.log_path is not None
    assert result.log_path.read_text(encoding="utf-8").splitlines() == [
        str(number) for number in range(lines)
    ]


def test_byte_cap_truncates_a_single_huge_line(tmp_path) -> None:
    payload = "x" * 10_000

    result = run(["printf", "%s", payload], guard=ScopeGuard(), audit_dir=tmp_path)

    assert result.exit_code == 0
    assert len(result.summary.encode("utf-8")) <= SUMMARY_MAX_BYTES + len(TRUNCATION_MARKER) + 1
    assert TRUNCATION_MARKER in result.summary
    assert result.log_path is not None
    assert result.log_path.read_text(encoding="utf-8") == payload


def test_invalid_timeout_is_refused(tmp_path) -> None:
    result = run(["true"], timeout=0, guard=ScopeGuard(), audit_dir=tmp_path)

    assert result.refused
    assert "timeout" in result.reason


@pytest.mark.parametrize("bad_env", [{"A": 1}, {"": "x"}, {"A=B": "x"}])
def test_invalid_environment_is_refused(tmp_path, bad_env) -> None:
    result = run(["true"], env=bad_env, guard=ScopeGuard(), audit_dir=tmp_path)  # type: ignore[arg-type]

    assert result.refused
    assert not (tmp_path / "logs").exists()


def test_unknown_programme_is_refused(tmp_path) -> None:
    result = run(["definitely-not-a-real-programme-xyz"], guard=ScopeGuard(), audit_dir=tmp_path)

    assert result.refused
    assert "not found" in result.reason


def test_env_is_not_read_from_the_parent_os_environ(tmp_path, monkeypatch) -> None:
    """A second guard on the same claim, without relying on the child's print."""
    monkeypatch.setenv("AUDIT_LEAK", "parent-value")
    probe = tmp_path / "probe.py"
    probe.write_text("import os; print(repr(sorted(os.environ)))\n", encoding="utf-8")

    result = run(
        [SYSTEM_PYTHON, str(probe)],
        confirm=lambda command, reason: True,
        guard=ScopeGuard(),
        audit_dir=tmp_path,
    )

    assert result.exit_code == 0
    assert "AUDIT_LEAK" not in result.summary
    assert "'PATH'" in result.summary


CONNECT_PROBE = (
    "import socket, sys\n"
    "sock = socket.socket()\n"
    "sock.settimeout(3)\n"
    "try:\n"
    "    sock.connect(('127.0.0.1', int(sys.argv[1])))\n"
    "except OSError as exc:\n"
    "    print('failed', exc.__class__.__name__)\n"
    "    raise SystemExit(1)\n"
    "print('connected')\n"
)


def test_local_run_is_confined_by_default(tmp_path) -> None:
    result = run(["printf", "hi"], guard=ScopeGuard(), audit_dir=tmp_path)

    assert not result.refused
    assert result.exit_code == 0
    assert result.confined is True
    assert result.sandbox_reason == ""


def test_sandbox_false_is_reported_not_silent(tmp_path) -> None:
    result = run(["printf", "hi"], guard=ScopeGuard(), audit_dir=tmp_path, sandbox=False)

    assert result.exit_code == 0
    assert result.confined is False
    assert "sandbox=False" in result.sandbox_reason


def test_sandbox_flag_must_be_a_boolean(tmp_path) -> None:
    result = run(
        ["printf", "hi"],
        guard=ScopeGuard(),
        audit_dir=tmp_path,
        sandbox="yes",  # type: ignore[arg-type]
    )

    assert result.refused
    assert "sandbox" in result.reason


def test_missing_sandbox_falls_back_visibly_to_the_guard(tmp_path, monkeypatch) -> None:
    def unavailable(*args, **kwargs):
        raise SandboxError("bwrap is not available")

    monkeypatch.setattr("native_audit.executor.sandbox_engine.build", unavailable)

    result = run(["printf", "hi"], guard=ScopeGuard(), audit_dir=tmp_path)

    assert result.exit_code == 0
    assert result.confined is False
    assert "unconfined" in result.sandbox_reason
    assert "bwrap is not available" in result.sandbox_reason


def test_confirmed_network_run_gets_a_network_namespace(tmp_path) -> None:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    try:
        result = run(
            [SYSTEM_PYTHON, "-c", CONNECT_PROBE, str(port)],
            confirm=lambda command, reason: True,
            guard=ScopeGuard(),
            audit_dir=tmp_path,
        )
    finally:
        listener.close()

    assert not result.refused
    assert result.confined is True
    assert result.exit_code == 0, result.summary
    assert "connected" in result.summary


def test_repo_is_read_only_inside_the_sandbox(tmp_path) -> None:
    """The reviewer's holdout: a local tool writing into the repo is stopped."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "in.txt").write_text("b\na\n", encoding="utf-8")

    result = run(
        ["sort", "-o", "out.txt", "in.txt"],
        guard=ScopeGuard(repo=repo),
        audit_dir=repo / ".audit",
    )

    assert not result.refused, result.reason
    assert result.confined is True
    assert result.exit_code != 0
    assert "Read-only file system" in result.summary
    assert not (repo / "out.txt").exists()
    assert (repo / "in.txt").read_text(encoding="utf-8") == "b\na\n"


def test_audit_dir_is_the_writable_mount(tmp_path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "in.txt").write_text("b\na\n", encoding="utf-8")
    audit = repo / ".audit"
    out = audit / "sorted.txt"

    result = run(
        ["sort", "-o", str(out), str(repo / "in.txt")],
        guard=ScopeGuard(repo=repo),
        audit_dir=audit,
    )

    assert not result.refused, result.reason
    assert result.confined is True
    assert result.exit_code == 0, result.summary
    assert out.read_text(encoding="utf-8") == "a\nb\n"


def test_repo_equal_to_audit_dir_is_refused(tmp_path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()

    result = run(["true"], guard=ScopeGuard(repo=repo), audit_dir=repo)

    assert result.refused
    assert "same path" in result.reason
    assert result.log_path is None


def test_relative_operands_resolve_against_repo_from_any_cwd(tmp_path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    checkout = tmp_path / "checkout"
    repo.mkdir()
    checkout.mkdir()
    (repo / "sub").mkdir()
    (repo / "in.txt").write_text("b\na\n", encoding="utf-8")
    audit = repo / ".audit"
    argv = ["sort", "-o", "sub/../.audit/out.txt", "in.txt"]
    guard = ScopeGuard(repo=repo)

    monkeypatch.chdir(checkout)
    first = run(argv, guard=guard, audit_dir=audit)
    assert not first.refused, first.reason
    assert first.confined is True
    assert first.exit_code == 0, first.summary
    assert (audit / "out.txt").read_text(encoding="utf-8") == "a\nb\n"

    monkeypatch.chdir(repo)
    second = run(argv, guard=guard, audit_dir=audit)
    assert not second.refused, second.reason
    assert second.exit_code == 0, second.summary
    assert (audit / "out.txt").read_text(encoding="utf-8") == "a\nb\n"


def test_parent_escape_is_refused_from_any_cwd(tmp_path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    checkout = tmp_path / "checkout"
    repo.mkdir()
    checkout.mkdir()
    guard = ScopeGuard(repo=repo)

    for cwd in (checkout, repo):
        monkeypatch.chdir(cwd)
        result = run(["cat", "../../etc/passwd"], guard=guard, audit_dir=repo / ".audit")
        assert result.refused, cwd
        assert "path operand" in result.reason
        assert result.log_path is None


def test_unconfined_fallback_resolves_relative_operands_from_repo(tmp_path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    checkout = tmp_path / "checkout"
    repo.mkdir()
    checkout.mkdir()
    (repo / "sub").mkdir()
    (repo / "in.txt").write_text("b\na\n", encoding="utf-8")
    audit = repo / ".audit"
    audit.mkdir()

    monkeypatch.chdir(checkout)
    result = run(
        ["sort", "-o", "sub/../.audit/out.txt", "in.txt"],
        guard=ScopeGuard(repo=repo),
        audit_dir=audit,
        sandbox=False,
    )

    assert not result.refused, result.reason
    assert result.confined is False
    assert result.exit_code == 0, result.summary
    assert (audit / "out.txt").read_text(encoding="utf-8") == "a\nb\n"
    assert not (checkout / "sub").exists()
    assert not (checkout / ".audit").exists()
