"""Kernel-enforced confinement for every executed command, via bubblewrap.

The scope guard decides whether a command may run at all; this module decides
what the running process can touch. A confined process sees a read-only system
(``/usr``, ``/bin``, ``/sbin``, ``/lib``, ``/lib64``, ``/etc``), a private
``/tmp``, a read-only target repository, and one writable mount for the
audit directory only.
It has its own user, PID, IPC, UTS and network namespaces.

There is no partial mode. When ``bwrap`` is missing or a writable root does not
exist, :func:`build` raises :class:`SandboxError` and the caller must report the
unconfined fallback in its result instead of hiding it.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence

BWRAP = "bwrap"
READ_ONLY_ROOTS = ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc")
DEFAULT_PATH = "/usr/local/bin:/usr/bin:/bin"
PROBE_TIMEOUT_S = 10


class SandboxError(RuntimeError):
    """Confinement cannot be built; the message says why."""


def _bwrap_path() -> str | None:
    if not sys.platform.startswith("linux"):
        return None
    return shutil.which(BWRAP)


def available() -> bool:
    """True when ``bwrap`` exists and starts once on this machine."""
    binary = _bwrap_path()
    if binary is None:
        return False
    probe = shutil.which("true")
    if probe is None:
        return False
    try:
        completed = subprocess.run(
            [binary, "--unshare-all", "--die-with-parent", "--ro-bind", "/", "/", probe],
            capture_output=True,
            timeout=PROBE_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return completed.returncode == 0


def _existing_root(value: str | os.PathLike[str], label: str) -> str:
    if isinstance(value, (bytes, bytearray)):
        raise SandboxError(f"{label} must be a path, not bytes")
    try:
        text = os.fspath(value)
    except TypeError as exc:
        raise SandboxError(f"{label} is not a path: {exc}") from None
    if not isinstance(text, str) or not text.strip() or "\x00" in text:
        raise SandboxError(f"{label} is empty or invalid")
    resolved = os.path.realpath(text)
    if not os.path.exists(resolved):
        raise SandboxError(f"{label} {resolved!r} does not exist; the sandbox needs it")
    if not os.path.isdir(resolved):
        raise SandboxError(f"{label} {resolved!r} is not a directory")
    return resolved


def _extra_env(env: Mapping[str, str] | None) -> list[tuple[str, str]]:
    if env is None:
        return []
    entries: list[tuple[str, str]] = []
    for key, value in env.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise SandboxError("sandbox environment keys and values must be strings")
        if not key or "=" in key or "\x00" in key or "\x00" in value:
            raise SandboxError(f"sandbox environment entry {key!r} is invalid")
        if key in {"PATH", "HOME"}:
            continue  # PATH and HOME are fixed by this module
        entries.append((key, value))
    return entries


def build(
    argv: Sequence[str],
    *,
    repo: str | os.PathLike[str],
    audit_dir: str | os.PathLike[str],
    network: bool,
    env: Mapping[str, str] | None = None,
) -> tuple[str, ...]:
    """Return the bubblewrap prefix plus ``argv``. Pure: no process, no writes.

    ``network`` adds ``--share-net``; without it the process has no network at
    all. ``env`` entries become ``--setenv`` pairs after ``--clearenv``; ``PATH``
    and ``HOME`` are always set by this module, with ``HOME`` inside
    ``audit_dir``.
    """
    binary = _bwrap_path()
    if binary is None:
        raise SandboxError(f"{BWRAP} is not available on this platform")
    if isinstance(argv, (str, bytes)):
        raise SandboxError("sandbox argv must be a sequence, not a string")
    try:
        items = tuple(argv)
    except TypeError as exc:
        raise SandboxError(f"sandbox argv is not a sequence: {exc}") from None
    if not items:
        raise SandboxError("sandbox argv is empty")
    for item in items:
        if not isinstance(item, str) or not item:
            raise SandboxError("sandbox argv must be non-empty strings")
        if "\x00" in item:
            raise SandboxError("sandbox argv contains a NUL byte")

    repo_root = _existing_root(repo, "repo")
    audit_root = _existing_root(audit_dir, "audit_dir")
    if audit_root == repo_root:
        raise SandboxError(
            f"audit_dir {audit_root!r} is the same path as repo; "
            "a run needs a read-only target and a writable audit dir"
        )
    extra = _extra_env(env)
    path = os.environ.get("PATH") or DEFAULT_PATH

    command: list[str] = [binary, "--unshare-all"]
    if network:
        command.append("--share-net")
    command += ["--die-with-parent", "--tmpfs", "/tmp", "--dev", "/dev", "--proc", "/proc"]
    for root in READ_ONLY_ROOTS:
        if os.path.isdir(root):
            command += ["--ro-bind", root, root]
    command += ["--ro-bind", repo_root, repo_root, "--bind", audit_root, audit_root]
    command += ["--chdir", repo_root, "--clearenv", "--setenv", "PATH", path]
    for key, value in extra:
        command += ["--setenv", key, value]
    command += ["--setenv", "HOME", audit_root]
    command += list(items)
    return tuple(command)


__all__ = ["BWRAP", "DEFAULT_PATH", "READ_ONLY_ROOTS", "SandboxError", "available", "build"]
