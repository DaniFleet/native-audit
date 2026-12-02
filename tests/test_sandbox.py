"""Sandbox tests: real bubblewrap runs on this Linux box.

The tree exposes a fixed system image (``/usr``, ``/bin``, ``/sbin``, ``/lib``,
``/lib64``, ``/etc`` read-only), a private ``/tmp`` and writable ``repo`` plus
``audit_dir`` only, so these tests execute the built argv for real instead of
asserting on a dry-run string.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
from pathlib import Path

import pytest

from native_audit import sandbox
from native_audit.sandbox import SandboxError

# Confined children see the system roots only; the venv interpreter lives
# outside them, so these probes use the system one.
SYSTEM_PYTHON = shutil.which("python3") or "/usr/bin/python3"

WRITE_PROBE = (
    "import errno, pathlib, sys\n"
    "for path in sys.argv[1:]:\n"
    "    try:\n"
    "        pathlib.Path(path).write_text('probe', encoding='utf-8')\n"
    "        print(f'ok {path}')\n"
    "    except OSError as exc:\n"
    "        print(f'{errno.errorcode.get(exc.errno, type(exc).__name__)} {path}')\n"
)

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


def _roots(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    audit = tmp_path / "audit"
    repo.mkdir()
    audit.mkdir()
    return repo, audit


def _run(built: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(built),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _listener() -> tuple[socket.socket, int]:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    return listener, listener.getsockname()[1]


def test_bwrap_is_available_on_this_box() -> None:
    assert sandbox.available() is True


def _triples(command: tuple[str, ...], flag: str) -> set[tuple[str, str, str]]:
    return {
        (command[index], command[index + 1], command[index + 2])
        for index, token in enumerate(command[:-2])
        if token == flag
    }


def test_build_prefix_read_only_target_and_single_writable_mount(tmp_path: Path) -> None:
    repo, audit = _roots(tmp_path)

    local = sandbox.build(["printf", "hi"], repo=repo, audit_dir=audit, network=False)
    networked = sandbox.build(["printf", "hi"], repo=repo, audit_dir=audit, network=True)

    assert Path(local[0]).name == "bwrap"
    assert "--share-net" not in local
    assert "--share-net" in networked
    assert networked.index("--share-net") > networked.index("--unshare-all")
    for flag in ("--unshare-all", "--die-with-parent", "--tmpfs", "--dev", "--proc", "--clearenv"):
        assert flag in local
    assert ("--ro-bind", str(repo.resolve()), str(repo.resolve())) in _triples(local, "--ro-bind")
    assert ("--bind", str(repo.resolve()), str(repo.resolve())) not in _triples(local, "--bind")
    assert ("--bind", str(audit.resolve()), str(audit.resolve())) in _triples(local, "--bind")
    assert local[-2:] == ("printf", "hi")
    assert local[local.index("--chdir") + 1] == str(repo.resolve())
    assert local[local.index("HOME") + 1] == str(audit.resolve())
    read_only = _triples(local, "--ro-bind")
    for root in ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc"):
        if Path(root).is_dir():
            assert ("--ro-bind", root, root) in read_only


def test_writes_land_only_in_the_audit_dir(tmp_path: Path) -> None:
    repo, audit = _roots(tmp_path)
    etc_target = f"/etc/strix-sandbox-probe-{os.getpid()}"
    inside_repo = repo / "ok.txt"
    inside_audit = audit / "ok.txt"

    built = sandbox.build(
        [SYSTEM_PYTHON, "-c", WRITE_PROBE, etc_target, str(inside_repo), str(inside_audit)],
        repo=repo,
        audit_dir=audit,
        network=False,
    )
    completed = _run(built)

    assert completed.returncode == 0, completed.stderr
    lines = completed.stdout.splitlines()
    assert lines[0].startswith(("EROFS", "EACCES", "EPERM")), lines[0]
    assert lines[1] == f"EROFS {inside_repo}"
    assert lines[2] == f"ok {inside_audit}"
    assert not inside_repo.exists()
    assert inside_audit.read_text(encoding="utf-8") == "probe"
    assert not Path(etc_target).exists()


def test_outside_the_bound_roots_is_read_only(tmp_path: Path) -> None:
    repo, audit = _roots(tmp_path)
    outside = Path.home() / f".cache/strix-sandbox-probe-{os.getpid()}"
    outside.parent.mkdir(parents=True, exist_ok=True)

    built = sandbox.build(
        [SYSTEM_PYTHON, "-c", WRITE_PROBE, str(outside)],
        repo=repo,
        audit_dir=audit,
        network=False,
    )
    completed = _run(built)

    assert completed.stdout.startswith(("EROFS", "EACCES", "EPERM", "ENOENT")), completed.stdout
    assert not completed.stdout.startswith("ok ")
    assert not outside.exists()


def test_nested_audit_is_bound_after_the_read_only_repo(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    audit = repo / ".audit"
    audit.mkdir()

    built = sandbox.build(["true"], repo=repo, audit_dir=audit, network=False)

    repo_at = next(
        index
        for index, token in enumerate(built[:-2])
        if (token, built[index + 1], built[index + 2]) == ("--ro-bind", str(repo.resolve()), str(repo.resolve()))
    )
    audit_at = next(
        index
        for index, token in enumerate(built[:-2])
        if (token, built[index + 1], built[index + 2]) == ("--bind", str(audit.resolve()), str(audit.resolve()))
    )
    assert repo_at < audit_at, built


def test_repo_equal_to_audit_dir_is_refused(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()

    with pytest.raises(SandboxError, match="same path"):
        sandbox.build(["true"], repo=repo, audit_dir=repo, network=False)


def test_local_run_has_no_network_and_network_mode_does(tmp_path: Path) -> None:
    repo, audit = _roots(tmp_path)
    listener, port = _listener()
    try:
        argv = [SYSTEM_PYTHON, "-c", CONNECT_PROBE, str(port)]
        local = _run(sandbox.build(argv, repo=repo, audit_dir=audit, network=False))
        networked = _run(sandbox.build(argv, repo=repo, audit_dir=audit, network=True))
    finally:
        listener.close()

    assert local.returncode != 0
    assert "connected" not in local.stdout
    assert networked.returncode == 0, networked.stderr
    assert "connected" in networked.stdout


def test_a_missing_writable_root_is_refused(tmp_path: Path) -> None:
    repo, audit = _roots(tmp_path)

    with pytest.raises(SandboxError, match="audit_dir"):
        sandbox.build(["true"], repo=repo, audit_dir=tmp_path / "missing", network=False)
    with pytest.raises(SandboxError, match="repo"):
        sandbox.build(["true"], repo=tmp_path / "missing", audit_dir=audit, network=False)


def test_missing_bwrap_is_refused_and_unavailable(tmp_path: Path, monkeypatch) -> None:
    repo, audit = _roots(tmp_path)
    monkeypatch.setattr("native_audit.sandbox.shutil.which", lambda name: None)

    assert sandbox.available() is False
    with pytest.raises(SandboxError, match="not available"):
        sandbox.build(["true"], repo=repo, audit_dir=audit, network=False)


def test_env_is_passed_by_setenv_and_home_is_forced(tmp_path: Path) -> None:
    repo, audit = _roots(tmp_path)

    built = sandbox.build(
        ["true"],
        repo=repo,
        audit_dir=audit,
        network=False,
        env={"PROBE": "value", "HOME": "/etc", "PATH": "/evil"},
    )

    assert ("--setenv", "PROBE", "value") == tuple(built[built.index("PROBE") - 1 : built.index("PROBE") + 2])
    assert str(audit.resolve()) == built[built.index("HOME") + 1]
    assert "/evil" not in built
