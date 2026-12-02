"""Safe subprocess runner with a network gate and a log truncator.

Every command is an argv list run with ``shell=False``. A network command is
refused unless an injected ``confirm`` callable approves it; without one the
answer is always no, because a missing TTY is not consent.

Full stdout and stderr go to ``.audit/logs/<tool>_<UTC timestamp>.log``. The
returned summary is capped by line and byte so it is cheap to pass to an LLM.
No retries, no pipes, no inherited environment beyond ``PATH`` plus ``env``.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import sandbox as sandbox_engine
from .scope_guard import ScopeGuard

SUMMARY_MAX_LINES = 40
SUMMARY_MAX_BYTES = 4096
TRUNCATION_MARKER = "[... output truncated; full log kept ...]"

# Tools that touch the network. Everything unknown is treated as network too.
NETWORK_TOOLS = frozenset(
    {
        "curl",
        "dig",
        "ffuf",
        "gobuster",
        "host",
        "httpx",
        "masscan",
        "nc",
        "ncat",
        "netcat",
        "nikto",
        "nmap",
        "nuclei",
        "openssl",
        "ping",
        "rsync",
        "scp",
        "sqlmap",
        "ssh",
        "traceroute",
        "wget",
        "whois",
    }
)

# Read-only local tools. A command here cannot execute another programme and
# cannot open a socket; any argv token carrying a URL still reclassifies it as
# network. Tools that can spawn (find, rg, sort, git) are handled by explicit
# rules below, never by membership in this set.
LOCAL_READ_ONLY = frozenset(
    {
        "basename",
        "cat",
        "cmp",
        "cut",
        "date",
        "diff",
        "dirname",
        "echo",
        "false",
        "file",
        "grep",
        "head",
        "jq",
        "ls",
        "printf",
        "pwd",
        "realpath",
        "sleep",
        "stat",
        "tail",
        "tree",
        "true",
        "uniq",
        "wc",
        "which",
    }
)

# Local only through an explicit rule, because a flag or subcommand can spawn.
LOCAL_RULE_TOOLS = frozenset({"find", "rg", "sort", "git"})

# Refused for every local tool: each one launches another programme (or a pager).
DENIED_LOCAL_FLAGS = (
    "-exec",
    "-execdir",
    "-ok",
    "-okdir",
    "--pre",
    "--pre-glob",
    "--compress-program",
    "--open-files-in-pager",
)

GIT_LOCAL_SUBCOMMANDS = frozenset(
    {
        "blame",
        "cat-file",
        "describe",
        "diff",
        "grep",
        "log",
        "ls-files",
        "ls-tree",
        "rev-parse",
        "shortlog",
        "show",
        "status",
    }
)

GIT_DENIED_FLAGS = (
    *DENIED_LOCAL_FLAGS,
    "-O",
    "-c",
    "--config-env",
    "--exec-path",
    "--ext-diff",
    "-p",
    "--paginate",
)

# Global git options whose value is the next argv element.
GIT_VALUE_FLAGS = frozenset({"-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix"})

ConfirmFn = Callable[[str, str], bool]


@dataclass(frozen=True)
class Result:
    """What one command did. A refusal never ran, so it has no log."""

    argv: tuple[str, ...]
    exit_code: int | None
    summary: str
    log_path: Path | None
    refused: bool = False
    timed_out: bool = False
    reason: str = ""
    duration_s: float = 0.0
    confined: bool = False
    sandbox_reason: str = ""

    @property
    def command(self) -> str:
        return shlex.join(self.argv) if self.argv else ""


def _flag_matches(token: str, flag: str) -> bool:
    if token == flag or token.startswith(f"{flag}="):
        return True
    # GNU tools accept unambiguous long-option abbreviations: refuse those too.
    name, _, _ = token.partition("=")
    return name.startswith("--") and len(name) >= 6 and flag.startswith(name)


def _denied_flag(argv: Sequence[str], flags: Sequence[str]) -> str | None:
    for token in argv[1:]:
        for flag in flags:
            if _flag_matches(token, flag):
                return flag
    return None


def _classify_git(argv: Sequence[str]) -> tuple[str, str]:
    denied = _denied_flag(argv, GIT_DENIED_FLAGS)
    if denied is not None:
        return "refused", f"git flag {denied} can execute another programme or page output"
    if any(
        argument.startswith("-c") and not argument.startswith("--") for argument in argv[1:]
    ):
        return "refused", "git -c can load an alias that executes a shell"
    if any(argument.startswith("!") or "=!" in argument for argument in argv[1:]):
        return "refused", "git alias value starting with ! can execute a shell"

    subcommand: str | None = None
    index = 1
    while index < len(argv):
        token = argv[index]
        if token == "--":
            if index + 1 < len(argv):
                subcommand = argv[index + 1]
            break
        if token.startswith("-"):
            index += 2 if token in GIT_VALUE_FLAGS else 1
            continue
        subcommand = token
        break

    if subcommand is None:
        return "network", "git without a read-only subcommand"
    if subcommand in GIT_LOCAL_SUBCOMMANDS:
        return "local", ""
    return "network", f"git subcommand {subcommand!r} is not on the read-only list"


def _classify(argv: Sequence[str]) -> tuple[str, str]:
    """Return (``local`` | ``network`` | ``refused``, reason)."""
    if not argv:
        return "refused", "empty command"
    if any(not isinstance(argument, str) for argument in argv):
        return "refused", "argv element is not a string"

    tool = Path(argv[0]).name.lower()
    if tool.endswith(".exe"):
        tool = tool[:-4]
    if tool in NETWORK_TOOLS:
        return "network", f"{tool} is a network tool"
    if tool not in LOCAL_READ_ONLY and tool not in LOCAL_RULE_TOOLS:
        return "network", f"{tool} is not an allowlisted read-only local tool"

    denied = _denied_flag(argv, DENIED_LOCAL_FLAGS)
    if denied is not None:
        return "refused", f"flag {denied} can execute another programme or page output"
    if any("://" in argument for argument in argv[1:]):
        return "network", "argv carries a URL"
    if tool == "git":
        return _classify_git(argv)
    return "local", ""


def classify(argv: Sequence[str]) -> str:
    """Return ``"local"``, ``"network"`` or ``"refused"``; unknown means network."""
    return _classify(argv)[0]


def _resolve_programme(programme: str) -> str | None:
    if os.sep in programme or (os.altsep and os.altsep in programme):
        candidate = os.path.realpath(programme)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
        return None
    found = shutil.which(programme)
    return os.path.realpath(found) if found else None


def _child_env(env: Mapping[str, str] | None) -> dict[str, str]:
    child = {"PATH": os.environ.get("PATH", "")}
    if env:
        for key, value in env.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise ValueError("env keys and values must be strings")
            if not key or "=" in key or "\x00" in key or "\x00" in value:
                raise ValueError(f"invalid environment entry {key!r}")
            child[key] = value
    return child


def _as_text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def _truncate(text: str, timed_out: bool, timeout: float) -> str:
    normalised = text.replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    lines = normalised.split("\n") if normalised else []
    truncated = False
    if len(lines) > SUMMARY_MAX_LINES:
        lines = lines[:SUMMARY_MAX_LINES]
        truncated = True
    summary = "\n".join(lines)
    if len(summary.encode("utf-8")) > SUMMARY_MAX_BYTES:
        summary = summary.encode("utf-8")[:SUMMARY_MAX_BYTES].decode("utf-8", "ignore")
        truncated = True
    if timed_out:
        note = f"[timed out after {timeout:g}s]"
        summary = f"{summary}\n{note}" if summary else note
    if truncated:
        summary = f"{summary}\n{TRUNCATION_MARKER}" if summary else TRUNCATION_MARKER
    return summary


def _log_name(tool: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", tool).strip("._") or "command"
    return safe


def _write_log(directory: Path, tool: str, stdout: str, stderr: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    base = f"{_log_name(tool)}_{stamp}"
    for attempt in range(1, 100):
        candidate = directory / (f"{base}.log" if attempt == 1 else f"{base}_{attempt}.log")
        try:
            with candidate.open("x", encoding="utf-8", newline="\n") as handle:
                handle.write(stdout)
                handle.write(stderr)
            return candidate
        except FileExistsError:
            continue
    raise OSError(f"could not create a unique log name for {tool}")


def _refused(argv: tuple[str, ...], reason: str) -> Result:
    return Result(argv=argv, exit_code=None, summary=reason, log_path=None, refused=True, reason=reason)


def run(
    argv: Sequence[str] | str,
    timeout: float = 60,
    *,
    confirm: ConfirmFn | None = None,
    env: Mapping[str, str] | None = None,
    audit_dir: str | os.PathLike[str] = ".audit",
    guard: ScopeGuard,
    sandbox: bool = True,
) -> Result:
    """Run one argv list safely, or refuse it with a reason.

    ``guard`` is a required precondition: the resolved argv must pass
    ``guard.check_command`` before anything runs or any confirmation is asked.
    ``confirm(command, reason)`` is required for every network command and must
    return the singleton ``True``. ``env`` adds variables to a child
    environment that otherwise holds only ``PATH``.

    ``sandbox=True`` dispatches through bubblewrap: read-only system mounts, a
    private ``/tmp``, writable ``repo`` and ``audit_dir`` only, and no network
    unless ``network`` was confirmed. ``confined`` and ``sandbox_reason`` on the
    result always say which mode ran; ``sandbox=False`` is reported, never
    silent.
    """
    if isinstance(argv, (str, bytes)):
        return _refused((), "command must be an argv sequence, not a string (shell=True shape)")
    try:
        items = tuple(argv)
    except TypeError:
        return _refused((), "command is not an argv sequence")
    if not items:
        return _refused((), "empty command")
    for item in items:
        if not isinstance(item, str):
            return _refused(items, "argv element is not a string")
        if "\x00" in item:
            return _refused(items, "argv element contains a NUL byte")

    if not isinstance(guard, ScopeGuard):
        return _refused(items, "guard is required: a ScopeGuard instance must be supplied")

    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
        return _refused(items, "timeout must be a positive number of seconds")
    if confirm is not None and not callable(confirm):
        return _refused(items, "confirm must be callable or None")
    if not isinstance(sandbox, bool):
        return _refused(items, "sandbox must be a boolean")
    try:
        child_env = _child_env(env)
    except ValueError as exc:
        return _refused(items, str(exc))
    try:
        audit_root = os.fspath(audit_dir)
    except TypeError:
        return _refused(items, "audit_dir is not a path")

    resolved = _resolve_programme(items[0])
    if resolved is None:
        return _refused(items, f"programme not found or not executable: {items[0]}")
    resolved_items = (resolved, *items[1:])

    decision = guard.check_command(resolved_items, roots=(audit_root,))
    if not decision.allowed:
        return _refused(resolved_items, f"scope refused: {decision.reason}")
    kind, gate_reason = _classify(resolved_items)
    if kind == "refused":
        return _refused(resolved_items, f"refused by gate: {gate_reason}")

    network_reason = gate_reason or f"{Path(items[0]).name} is classified as a network command"
    if kind == "network":
        if confirm is None:
            return _refused(resolved_items, f"refused without confirmation: {network_reason}")
        try:
            approved = confirm(shlex.join(resolved_items), network_reason)
        except Exception as exc:  # noqa: BLE001 - a broken gate is a refusal
            return _refused(resolved_items, f"confirmation failed: {type(exc).__name__}: {exc}")
        if approved is not True:
            return _refused(resolved_items, f"confirmation denied: {network_reason}")

    command: tuple[str, ...] = resolved_items
    child_cwd = str(guard.repo) if guard.repo is not None else None
    confined = False
    sandbox_reason = ""
    if sandbox:
        try:
            Path(os.path.realpath(audit_root)).mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            sandbox_reason = f"unconfined: audit_dir cannot be created: {exc}"
        else:
            repo_root = guard.repo if guard.repo is not None else Path.cwd()
            if os.path.realpath(repo_root) == os.path.realpath(audit_root):
                return _refused(
                    resolved_items,
                    "sandbox refused: audit_dir and repo resolve to the same path",
                )
            try:
                command = sandbox_engine.build(
                    resolved_items,
                    repo=repo_root,
                    audit_dir=audit_root,
                    network=kind == "network",
                    env=child_env,
                )
            except sandbox_engine.SandboxError as exc:
                sandbox_reason = f"unconfined: {exc}"
            else:
                confined = True
    else:
        sandbox_reason = "unconfined: sandbox=False was requested"

    started = time.monotonic()
    timed_out = False
    try:
        completed = subprocess.run(
            list(command),
            shell=False,
            timeout=timeout,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=child_env,
            cwd=child_cwd,
            check=False,
        )
        stdout = completed.stdout
        stderr = completed.stderr
        exit_code: int | None = completed.returncode
    except subprocess.TimeoutExpired as exc:
        stdout = _as_text(exc.stdout)
        stderr = _as_text(exc.stderr)
        exit_code = None
        timed_out = True
    except OSError as exc:
        return Result(
            argv=resolved_items,
            exit_code=None,
            summary=f"failed to start: {exc}",
            log_path=None,
            reason=f"failed to start: {exc}",
            duration_s=time.monotonic() - started,
            confined=confined,
            sandbox_reason=sandbox_reason,
        )
    duration = time.monotonic() - started

    log_path: Path | None = None
    log_error = ""
    try:
        log_path = _write_log(Path(audit_dir) / "logs", Path(items[0]).name, stdout, stderr)
    except OSError as exc:
        log_error = f"log write failed: {exc}"

    summary = _truncate(stdout + stderr, timed_out, timeout)
    return Result(
        argv=resolved_items,
        exit_code=exit_code,
        summary=summary,
        log_path=log_path,
        refused=False,
        timed_out=timed_out,
        reason=log_error,
        duration_s=duration,
        confined=confined,
        sandbox_reason=sandbox_reason,
    )
