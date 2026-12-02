"""CLI entry point. argparse only: no colour, table or completion library.

``--version`` needs argparse, the package version and the shared budget-stop
check; ``doctor`` and ``scan`` pull in their other modules lazily.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__
from .limits import is_budget_stop

DESCRIPTION = "Docker-free grey-box security audit agent: use the tools already on your host."


def _version() -> str:
    return f"native-audit {__version__}"


def _print_table(rows: list[tuple[str, str, str, str]]) -> None:
    """Aligned plain-text columns: Tool, Kind, Status, Path."""
    headers = ("Tool", "Kind", "Status", "Path")
    widths = [max(len(row[i]) for row in (*rows, headers)) for i in range(4)]
    print("Host capabilities")
    print("  ".join(cell.ljust(width) for cell, width in zip(headers, widths)).rstrip())
    print("  ".join("-" * width for width in widths))
    for row in rows:
        print("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip())


def doctor(_args: argparse.Namespace | None = None) -> int:
    """Show detected tools, browsers, and the LLM endpoint in use."""
    from .llm import Endpoint, LLMError, probe
    from .registry import AUDIT_TOOLS, BROWSERS, discover

    profile = discover()

    rows: list[tuple[str, str, str, str]] = []
    for name in AUDIT_TOOLS:
        path = profile.tools.get(name)
        rows.append((name, "tool", "ok" if path else "missing", path or "-"))
    for name in BROWSERS:
        path = profile.browsers.get(name)
        rows.append((name, "browser", "ok" if path else "missing", path or "-"))
    _print_table(rows)

    if profile.browser is None:
        print("No Chromium/Chrome/Brave on PATH; CDP features need one later.")
    else:
        print(f"Browser for CDP: {profile.browser}")

    try:
        endpoint = Endpoint.from_env()
    except LLMError as exc:
        print(f"LLM config error: {exc}", file=sys.stderr)
        return 2

    print(f"LLM endpoint: {endpoint.describe()}")
    if endpoint.is_local:
        ok, detail = probe(endpoint)
        print(detail)
        if not ok:
            print("Start the local model server yourself; native-audit installs nothing.")
    else:
        print("LLM probe skipped: localhost only.")

    print("Nothing was installed.")
    return 0


def _egress_line(endpoint, files: int, skipped: int, code_chars: int) -> str:  # noqa: ANN001 - Endpoint lazily imported
    """One line, no code text: what the model will receive and where it goes."""
    host = urlsplit(endpoint.url).netloc
    from .llm import HOSTED_PROVIDERS

    if endpoint.provider in HOSTED_PROVIDERS:
        return (
            f"egress: host={host} files={files} skipped={skipped} code_chars={code_chars} "
            "(route excerpts leave this box)"
        )
    return (
        f"egress: none host={host} files={files} skipped={skipped} code_chars={code_chars} "
        "(local model; code stays on this box)"
    )


def scan(args: argparse.Namespace) -> int:
    """Guard, sandbox check, ledger, Hunter, Skeptic, report."""
    from . import sandbox
    from .ledger import Coverage, Ledger, ProviderConfig, Scope
    from .llm import (
        CONVENTIONAL_KEYS,
        HOSTED_PROVIDERS,
        Endpoint,
        LLMClient,
        LLMError,
        guard_prices,
        model_available,
        probe,
    )
    from .orchestrator import (
        Orchestrator,
        excerpt_for,
        extract_routes,
        source_file_stats,
    )
    from .reporters.markdown import write_report
    from .scope_guard import ScopeGuard
    from .verifier import Verifier

    repo = os.path.realpath(args.repo)
    if not os.path.isdir(repo):
        print(f"scan refused: --repo {args.repo!r} is not a directory", file=sys.stderr)
        return 2

    guard = ScopeGuard(urls=[args.url], repo=repo)
    if guard.rejected_targets:
        raw, reason = guard.rejected_targets[0]
        print(f"scan refused: --url {raw!r}: {reason}", file=sys.stderr)
        return 2
    decision = guard.check_url(args.url)
    if not decision.allowed:
        print(f"scan refused: {decision.reason}", file=sys.stderr)
        return 2
    if guard.repo is None:
        print(f"scan refused: {guard.repo_reason or 'no --repo allowlist'}", file=sys.stderr)
        return 2

    audit_dir = Path(args.audit_dir) if args.audit_dir else Path.cwd() / ".audit"
    audit_real = Path(os.path.realpath(audit_dir))
    repo_path = Path(repo)
    if audit_real == repo_path or repo_path in audit_real.parents:
        print(
            "scan refused: --audit-dir must be outside --repo; "
            "the audit writes never touch the target",
            file=sys.stderr,
        )
        return 2
    confinement = (
        "bubblewrap available: tool commands would be kernel-confined"
        if sandbox.available()
        else "no bubblewrap: tool commands would fall back to the guard (confined=False)"
    )

    try:
        provider = (args.provider or "ollama").strip().lower()
        env_provider = (os.environ.get("NATIVE_AUDIT_LLM_PROVIDER") or "").strip().lower()
        if args.provider is None and env_provider in HOSTED_PROVIDERS:
            print(
                "scan refused: NATIVE_AUDIT_LLM_PROVIDER does not select a provider; "
                f"name --provider {env_provider} to consent to hosted egress",
                file=sys.stderr,
            )
            return 2
        endpoint = Endpoint.from_env(provider=provider)
    except LLMError as exc:
        print(f"scan refused: LLM config error: {exc}", file=sys.stderr)
        return 2
    local_probe: tuple[bool, str] | None = None
    if endpoint.provider in HOSTED_PROVIDERS:
        if not endpoint.model:
            print(
                "scan refused: no model set (NATIVE_AUDIT_MODEL or NATIVE_AUDIT_LLM_MODEL)",
                file=sys.stderr,
            )
            return 2
        if not endpoint.api_key:
            key = CONVENTIONAL_KEYS.get(endpoint.provider, "an API key")
            print(
                f"scan refused: provider '{endpoint.provider}' needs {key} in the environment",
                file=sys.stderr,
            )
            return 2
    else:
        if not endpoint.is_local:
            print(
                "scan refused: local provider 'ollama' has a non-local base; "
                "name a hosted --provider for a remote model",
                file=sys.stderr,
            )
            return 2
        local_probe = probe(endpoint)
        if not local_probe[0]:
            print(
                "scan refused: local model is not reachable; start it or name a hosted --provider",
                file=sys.stderr,
            )
            return 2
        if not endpoint.model:
            print(
                "scan refused: no model set (NATIVE_AUDIT_MODEL or NATIVE_AUDIT_LLM_MODEL)",
                file=sys.stderr,
            )
            return 2

    routes = extract_routes(repo)
    if not routes:
        print(f"scan refused: no routes found under {args.repo}", file=sys.stderr)
        return 2

    files_read, files_skipped = source_file_stats(repo)
    code_chars = sum(len(excerpt_for(route, repo)) for route in routes)

    print(f"scope: {decision.value} repo={repo}")
    print(f"sandbox: {confinement}")
    print(f"provider: {endpoint.describe()}")
    print(_egress_line(endpoint, files_read, files_skipped, code_chars))
    if endpoint.provider in HOSTED_PROVIDERS:
        if endpoint.provider != "anthropic":
            ok, detail = model_available(endpoint)
            print(f"model check: {detail}")
            if not ok:
                print("scan refused: model check failed; no turns were spent", file=sys.stderr)
                return 2
        else:
            print("model check: skipped for anthropic")
    elif local_probe is not None:
        print(f"local model: {local_probe[1]}")
    print(f"routes: {len(routes)}")
    for route in routes:
        print(f"  {route.label}  ({route.file}:{route.line})")

    ledger = Ledger.open(audit_dir)
    ledger.set_scope(
        Scope(
            targets=[decision.value or args.url, repo],
            tools=[],
            provider=ProviderConfig(
                provider=endpoint.provider,
                base_url=endpoint.base_url,
                model=endpoint.model,
            ),
        )
    )

    input_price, output_price = guard_prices(endpoint)
    stopped: str | None = None
    kept = 0
    pairs = []
    with LLMClient(
        endpoint,
        max_turns=args.max_turns,
        max_cost=args.max_cost,
        input_price=input_price,
        output_price=output_price,
    ) as client:
        hunter = Orchestrator(client, repo, ledger, workers=args.workers)
        result = hunter.run(routes)
        pairs = result.candidates
        stopped = result.stopped
        print(f"hunter: {len(pairs)} candidate(s) from {len(result.hunted)} route(s)")

        if stopped is not None:
            print(f"scan stopped: {stopped}")
            return 2

        verifier = Verifier(client, repo)
        next_id = len(ledger.findings) + 1
        for route, candidate in pairs:
            verification = verifier.verify(route, candidate, f"F-{next_id:03d}")
            if verification.finding is not None:
                ledger.add_finding(verification.finding)
                kept += 1
                next_id += 1
                continue
            reason = verification.reason or "no verdict"
            if _fatal(reason):
                stopped = reason
                break
            ledger.record_drop(f"{route.label} [{candidate.bug_class}]: {reason}")

        if stopped is not None:
            print(f"scan stopped: {stopped}")
            return 2

        usage = client.usage
        turns = client.turns
        spent = client.spent_usd
        report = write_report(
            audit_dir / "REPORT.md",
            target=decision.value or args.url,
            repo=args.repo,
            routes=[route.label for route in routes],
            coverage=ledger.coverage,
            findings=list(ledger.findings),
            model=f"{endpoint.provider}:{endpoint.model}",
            turns=turns,
            input_tokens=usage.input_tokens,
            output_tokens=usage.output_tokens,
            stopped=stopped,
        )

    print(
        f"scan done: {len(routes)} routes, {len(pairs)} candidates, "
        f"{kept} finding(s) kept, {len(ledger.coverage.dropped)} dropped"
    )
    print(
        f"spend: {turns} turns, {usage.input_tokens} input + "
        f"{usage.output_tokens} output tokens (~${spent:.4f} at guard prices)"
    )
    print(f"report: {report}")
    return 0


def _fatal(reason: str) -> bool:
    return is_budget_stop(reason)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="native-audit", description=DESCRIPTION)
    parser.add_argument("--version", action="version", version=_version())
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    doctor_cmd = sub.add_parser(
        "doctor", help="Show detected tools, browsers, and the LLM endpoint in use."
    )
    doctor_cmd.set_defaults(handler=doctor)

    scan_cmd = sub.add_parser("scan", help="Audit one repo and one allowlisted URL.")
    scan_cmd.add_argument("--repo", required=True, help="Read-only target repository.")
    scan_cmd.add_argument("--url", required=True, help="Exact http(s) target to allow.")
    scan_cmd.add_argument(
        "--provider",
        choices=("ollama", "openai", "anthropic", "groq", "openrouter"),
        default=None,
        help="Model provider; default ollama (local). A hosted provider must be named here.",
    )
    scan_cmd.add_argument("--max-turns", type=int, default=12, help="Hard LLM turn cap (default 12).")
    scan_cmd.add_argument("--max-cost", type=float, default=None, help="Hard USD cap, estimated.")
    scan_cmd.add_argument("--workers", type=int, default=4, help="Hunter threads (default 4).")
    scan_cmd.add_argument(
        "--audit-dir", default=None, help="Ledger and report directory (default REPO/.audit)."
    )
    scan_cmd.set_defaults(handler=scan)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = getattr(args, "handler", None)
    if handler is None:
        parser.print_help()
        return 0
    return handler(args)


if __name__ == "__main__":
    sys.exit(main())
