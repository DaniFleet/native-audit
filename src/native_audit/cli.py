"""CLI entry point. argparse only: no colour, table or completion library.

``--version`` needs argparse, the package version and the shared budget-stop
check; ``doctor`` and ``scan`` pull in their other modules lazily.
"""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import replace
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
        print(
            "CDP: start it with --remote-debugging-port=9222, "
            "then pass --cdp http://127.0.0.1:9222 to scan"
        )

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
    """Audit one repo and one allowlisted URL."""
    if args.har and args.bearer_env:
        print(
            "scan refused: --har and --bearer-env are exclusive; pass one session source",
            file=sys.stderr,
        )
        return 2
    if args.probe_only and not args.probe:
        print("scan refused: --probe-only needs --probe", file=sys.stderr)
        return 2
    if args.max_requests < 1:
        print("scan refused: --max-requests must be >= 1", file=sys.stderr)
        return 2
    if args.browser_only and not args.cdp:
        print("scan refused: --browser-only needs --cdp", file=sys.stderr)
        return 2
    if args.browser_only and (args.har or args.bearer_env):
        print(
            "scan refused: --browser-only reads the browser own session; "
            "--har/--bearer-env belong to the probe",
            file=sys.stderr,
        )
        return 2
    if args.browser_only and args.probe:
        print(
            "scan refused: --probe belongs to a full scan; "
            "--browser-only stops after discovery",
            file=sys.stderr,
        )
        return 2
    return _audit(
        repository=args.repo,
        url=args.url,
        provider=args.provider,
        audit_dir=args.audit_dir,
        max_turns=args.max_turns,
        max_cost=args.max_cost,
        workers=args.workers,
        probe_enabled=args.probe or args.probe_only,
        probe_only=args.probe_only,
        max_requests=args.max_requests,
        har=args.har,
        bearer_env=args.bearer_env,
        cdp_url=args.cdp,
        browser_only=args.browser_only,
    )


def resume(args: argparse.Namespace) -> int:
    """Continue the run recorded in --audit-dir, with its stored target."""
    from .ledger import SCOPE_FILE, Ledger, LedgerError

    if args.har and args.bearer_env:
        print("resume refused: --har and --bearer-env are exclusive; pass one session source", file=sys.stderr)
        return 2
    audit_path = Path(args.audit_dir) if args.audit_dir else Path.cwd() / ".audit"
    if not (audit_path / SCOPE_FILE).exists():
        print(f"resume refused: no recorded target in {audit_path}", file=sys.stderr)
        return 2
    # Read-only: a resume that refuses must not leave coverage.json or
    # findings.json behind in a directory it never used.
    try:
        stored = Ledger.peek_scope(audit_path)
    except LedgerError as exc:
        print(f"resume refused: {exc}", file=sys.stderr)
        return 2
    if stored is None or stored.url is None or stored.repo is None:
        print(f"resume refused: no recorded target in {audit_path}", file=sys.stderr)
        return 2
    return _audit(
        repository=stored.repo,
        url=stored.url,
        provider=stored.provider.provider if stored.provider else None,
        provider_config=stored.provider,
        audit_dir=audit_path,
        max_turns=args.max_turns,
        max_cost=args.max_cost,
        workers=4,
        har=args.har,
        bearer_env=args.bearer_env,
        cdp_url=args.cdp,
        command="resume",
    )


def _audit(
    *,
    repository: str,
    url: str,
    provider: str | None,
    provider_config: ProviderConfig | None = None,
    audit_dir: str | os.PathLike[str] | None,
    max_turns: int,
    max_cost: float | None,
    workers: int,
    probe_enabled: bool = False,
    probe_only: bool = False,
    max_requests: int = 50,
    har: str | None = None,
    bearer_env: str | None = None,
    cdp_url: str | None = None,
    browser_only: bool = False,
    command: str = "scan",
) -> int:
    """Guard, routes, optional live probe, sandbox check, ledger, Hunter, report.

    The one body shared by ``scan`` and ``resume``: a stored scope that matches
    this target resumes, and the ledger dispatches only its pending routes.
    ``probe_only`` stops after the probe: no provider, no ledger, no report.
    ``browser_only`` stops after CDP discovery the same way. A ``cdp_url`` on a
    full scan merges browser-discovered routes in for probing; they carry no
    server source, so they are recorded and marked checked without a hunt.
    """
    from . import sandbox
    from .ledger import Coverage, Ledger, LedgerError, ProviderConfig, Scope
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
    from .reporters.sarif import write_sarif
    from .scope_guard import ScopeGuard
    from .verifier import Verifier

    repo = os.path.realpath(repository)
    if not os.path.isdir(repo):
        print(f"scan refused: --repo {repository!r} is not a directory", file=sys.stderr)
        return 2

    guard = ScopeGuard(urls=[url], repo=repo)
    if guard.rejected_targets:
        # The rejected text is not echoed: it can be a URL that carries
        # credentials, and the reason already names the problem.
        _, reason = guard.rejected_targets[0]
        print(f"scan refused: --url was refused: {reason}", file=sys.stderr)
        return 2
    decision = guard.check_url(url)
    if not decision.allowed:
        print(f"scan refused: {decision.reason}", file=sys.stderr)
        return 2
    if guard.repo is None:
        print(f"scan refused: {guard.repo_reason or 'no --repo allowlist'}", file=sys.stderr)
        return 2

    target = decision.value or url
    session = None
    if har or bearer_env:
        # Before the probe and before any provider work: a bad session is a
        # refusal, never an anonymous request. The error line is the module's
        # own and never echoes a header value.
        from .session import SessionError, from_env, load_har

        try:
            session = load_har(har, target) if har else from_env(str(bearer_env))
        except SessionError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        if session is not None and not session.headers:
            print(f"scan refused: {session.source} carries no cookie or authorization header", file=sys.stderr)
            return 2

    audit_path = Path(audit_dir) if audit_dir else Path.cwd() / ".audit"
    audit_real = Path(os.path.realpath(audit_path))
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

    routes = extract_routes(repo)

    if browser_only:
        # Nothing after discovery: no provider, key, model, ledger or report.
        # The browser reads with its own session; --har/--bearer-env were
        # refused in scan() because they belong to the probe, not this read.
        browser_report = _browser_discover(cdp_url or "", url, session)
        if browser_report is None:
            return 2
        _print_browser_report(browser_report)
        return 0

    if probe_only:
        # Nothing after the probe: no provider, key, model, ledger or report.
        if not routes:
            print(f"scan refused: no routes found under {repository}", file=sys.stderr)
            return 2
        _print_probe_table(
            _probe(
                routes,
                target,
                workers=workers,
                max_requests=max_requests,
                session=session,
            )
        )
        _print_session(session)
        return 0

    session_source = session.source if session is not None else None
    # Before the provider, the model check and any request: a directory that
    # belongs to another target or another session is refused here, read-only,
    # so a mismatch never costs a network call or a written file.
    try:
        stored_early = Ledger.peek_scope(audit_path)
    except LedgerError as exc:
        print(f"{command} refused: {exc}", file=sys.stderr)
        return 2
    if stored_early is not None and stored_early.url is not None and stored_early.repo is not None:
        if (stored_early.url, stored_early.repo) != (decision.value, repo):
            print(
                f"{command} refused: {audit_path} belongs to {stored_early.url}; "
                "use a new --audit-dir",
                file=sys.stderr,
            )
            return 2
        reason = _auth_mismatch(stored_early.auth, session_source)
        if reason is not None:
            print(f"{command} refused: {reason}", file=sys.stderr)
            return 2

    browser_report = None
    browser_labels: set[str] = set()
    if cdp_url:
        # After the scope refusal above (which must cost no network call) and
        # before any model work: one navigation, then the routes are merged
        # so the probe, the ledger queue and the report all see them.
        browser_report = _browser_discover(cdp_url, url, session)
        if browser_report is None:
            return 2
        routes, browser_labels = _merge_browser_routes(routes, browser_report.paths)
        print(
            f"browser: {len(browser_labels)} client route(s) discovered "
            f"via {browser_report.endpoint}"
        )
        for observation in browser_report.observations:
            print(f"browser: {observation}")
        if browser_report.created and not browser_report.closed:
            print(
                f"browser: warning: the tab opened at {browser_report.endpoint} "
                "was not closed; close it manually"
            )

    try:
        provider_name = (provider or "ollama").strip().lower()
        env_provider = (os.environ.get("NATIVE_AUDIT_LLM_PROVIDER") or "").strip().lower()
        if provider is None and env_provider in HOSTED_PROVIDERS:
            print(
                "scan refused: NATIVE_AUDIT_LLM_PROVIDER does not select a provider; "
                f"name --provider {env_provider} to consent to hosted egress",
                file=sys.stderr,
            )
            return 2
        endpoint = Endpoint.from_env(provider=provider_name)
        if provider_config is not None:
            if provider_config.base_url:
                endpoint = replace(endpoint, base_url=provider_config.base_url)
            if provider_config.model:
                endpoint = replace(endpoint, model=provider_config.model)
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

    if not routes:
        print(f"scan refused: no routes found under {repository}", file=sys.stderr)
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
        where = "browser" if route.label in browser_labels else f"{route.file}:{route.line}"
        print(f"  {route.label}  ({where})")

    try:
        ledger = Ledger.open(audit_path)
    except LedgerError as exc:
        print(f"{command} refused: {exc}", file=sys.stderr)
        return 2
    stored = ledger.scope
    resuming = stored is not None and stored.url is not None and stored.repo is not None
    if probe_enabled and routes:
        # After the scope check: a refused directory must not touch the target.
        _probe_scan(
            routes,
            target,
            audit_path,
            workers=workers,
            max_requests=max_requests,
            session=session,
        )
    _print_session(session)
    # One read of the recorded evidence. A resumed scan without ``--probe`` still
    # uses what the target already answered, and no route is probed twice.
    from .prober import PROBE_FILE, evidence_for, load_results

    recorded_probe = load_results(audit_path / PROBE_FILE)
    ledger.set_scope(
        Scope(
            targets=[decision.value or url, repo],
            tools=[],
            provider=ProviderConfig(
                provider=endpoint.provider,
                base_url=endpoint.base_url,
                model=endpoint.model,
            ),
            url=decision.value or url,
            repo=repo,
            auth=session_source,
        )
    )
    if resuming:
        labels = {route.label for route in routes}
        stale = [item for item in ledger.pending() if item not in labels]
        if stale:
            print(
                f"resume: {len(stale)} pending route(s) no longer in the tree stay pending: "
                f"{', '.join(stale)}"
            )
    else:
        # A fresh ledger owns its own queue. Coverage moves here so the Hunter
        # stays pure and every checked route has a durable verdict on disk.
        labels = [route.label for route in routes]
        checked = [item for item in ledger.coverage.checked if item in labels]
        pending = [label for label in labels if label not in checked]
        ledger.coverage = Coverage(
            checked=checked,
            pending=pending,
            dropped=list(ledger.coverage.dropped),
        )
        ledger.save()

    if browser_labels:
        # Client routes have no server excerpt for a skeptic to quote, so
        # hunting one would only spend turns to reach a foregone drop. They
        # were still probed above; record why, then mark them checked so a
        # resume does not record the drop twice.
        fresh = [
            label
            for label in sorted(browser_labels)
            if label not in ledger.coverage.checked
        ]
        for label in fresh:
            ledger.record_drop(
                f"{label}: client route discovered in the browser; "
                "no server source to verify against"
            )
            ledger.mark_checked(label)
        if fresh:
            print(
                f"browser: {len(fresh)} client route(s) not hunted; "
                "no server source to verify against"
            )
    hunter_routes = [route for route in routes if route.label not in browser_labels]

    input_price, output_price = guard_prices(endpoint)
    stopped: str | None = None
    kept = 0
    pairs = []
    with LLMClient(
        endpoint,
        max_turns=max_turns,
        max_cost=max_cost,
        input_price=input_price,
        output_price=output_price,
    ) as client:
        hunter = Orchestrator(client, repo, ledger, workers=workers)
        result = hunter.run(hunter_routes, resume=resuming)
        pairs = result.candidates
        stopped = result.stopped
        print(f"hunter: {len(pairs)} candidate(s) from {len(result.hunted)} route(s)")

        if stopped is not None:
            print(f"scan stopped: {stopped}")
            return 2

        verifier = Verifier(client, repo)
        next_id = ledger.next_id()
        for outcome in result.hunted:
            route = outcome.route
            if outcome.stop or not outcome.checked:
                continue  # a crash or a stop leaves the route pending
            if outcome.reason:
                # The Hunter itself reached a verdict for the whole route.
                ledger.record_drop(f"{route.label}: {outcome.reason}")
                ledger.mark_checked(route.label)
                continue
            for candidate in outcome.candidates:
                verification = verifier.verify(
                    route,
                    candidate,
                    f"F-{next_id:03d}",
                    probe=evidence_for(recorded_probe, route, decision.value or url),
                    authenticated=session is not None,
                )
                if verification.finding is not None:
                    kept_id = ledger.add_finding(verification.finding)
                    if kept_id != verification.finding.id:
                        print(f"kept existing {kept_id}")
                        continue
                    kept += 1
                    next_id += 1
                    continue
                reason = verification.reason or "no verdict"
                if _fatal(reason):
                    stopped = reason
                    break
                ledger.record_drop(f"{route.label} [{candidate.bug_class}]: {reason}")
            if stopped is not None:
                break
            # Marked only now: every candidate on this route has a finding or a
            # drop on disk. A crash before this re-hunts the route, and the
            # ledger's dedupe keeps a repeated finding.
            ledger.mark_checked(route.label)

        if stopped is not None:
            print(f"scan stopped: {stopped}")
            return 2

        usage = client.usage
        turns = client.turns
        spent = client.spent_usd
        report = write_report(
            audit_path / "REPORT.md",
            target=decision.value or url,
            repo=repository,
            routes=[route.label for route in routes],
            coverage=ledger.coverage,
            findings=list(ledger.findings),
            model=f"{endpoint.provider}:{endpoint.model}",
            turns=turns,
            input_tokens=usage.input_tokens,
            output_tokens=usage.output_tokens,
            stopped=stopped,
        )
        browser_file = None
        if browser_report is not None:
            from .browser_bridge import write_browser_report

            browser_file = write_browser_report(
                audit_path / "browser.json",
                browser_report,
                secrets=session.secrets if session is not None else (),
            )
        # The same findings for a CI consumer. Written every run, beside the
        # report, so an upload never depends on remembering a flag.
        sarif = write_sarif(
            audit_path / "results.sarif",
            target=decision.value or url,
            routes=routes,
            findings=list(ledger.findings),
            tool_version=__version__,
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
    print(f"sarif: {sarif}")
    if browser_file is not None:
        print(f"browser: {browser_file}")
    return 0


def _auth_mismatch(shown: str | None, given: str | None) -> str | None:
    """The refusal line when a stored session source differs from this run's.

    One direction is as bad as the other: an anonymous 401 must never overwrite
    an authenticated 200, and an authenticated run must not silently claim
    coverage the anonymous one did not have.
    """
    if (shown or None) == (given or None):
        return None
    seen = f"with {shown}" if shown else "without auth"
    if shown == "har":
        hint = "pass --har to match"
    elif shown:
        hint = "pass --bearer-env to match"
    else:
        hint = "pass no session source to match"
    return f"this audit dir was scanned {seen}; {hint}, or use a new --audit-dir"


def _browser_discover(cdp_url: str, target: str, session=None):  # noqa: ANN001, ANN202
    """Discover via CDP, or print the refusal and return None."""
    from .browser_bridge import BrowserError, discover

    try:
        return discover(
            cdp_url,
            target,
            secrets=session.secrets if session is not None else (),
        )
    except BrowserError as exc:
        print(f"scan refused: {exc}", file=sys.stderr)
        return None


def _merge_browser_routes(routes, paths):  # noqa: ANN001, ANN202 - lazily imported
    """Static routes plus browser-discovered ones a static path does not own.

    A path the extractor already found keeps the extractor file, line and
    methods. A browser-only path gets an empty file: there is no server
    source to point at, and the reporters already know that shape.
    """
    from .orchestrator import Route

    known = {route.path for route in routes}
    extra = [
        Route(path=path, methods=("GET",), file="", line=1, handler=None)
        for path in paths
        if path not in known
    ]
    labels = {route.label for route in extra}
    merged = sorted([*routes, *extra], key=lambda route: (route.path, route.methods))
    return merged, labels


def _print_browser_report(report) -> None:  # noqa: ANN001 - lazily imported
    """One line per discovery: paths first, then the header observations."""
    if report.created and report.closed:
        tab = " (tab opened and closed by the bridge)"
    elif report.created:
        tab = " (tab opened by the bridge but NOT closed; close it manually)"
    else:
        tab = ""
    print(f"browser: {report.endpoint} page {report.page_url}{tab}")
    for path in report.paths:
        print(f"  GET {path}")
    for observation in report.observations:
        print(f"  {observation}")
    if not report.paths:
        print("browser: no client routes beyond this page")


def _print_session(session) -> None:  # noqa: ANN001 - Session lazily imported
    """One line naming the session source only, never a header value."""
    if session is not None:
        print(f"session: {session.source}")


def _probe(routes, base_url: str, *, workers: int, max_requests: int, session=None):  # noqa: ANN001, ANN202 - Route/ProbeResult/Session lazily imported
    """One GET per probeable route, in scope, under the cap.

    ``session`` headers ride every in-scope request and its secrets scrub every
    result on the way out.
    """
    from .prober import probe as probe_routes

    return probe_routes(
        routes,
        base_url,
        workers=workers,
        max_requests=max_requests,
        headers=session.headers if session is not None else None,
        secrets=session.secrets if session is not None else (),
    )


def _probe_scan(
    routes,  # noqa: ANN001 - Route lazily imported
    base_url: str,
    audit_path: Path,
    *,
    workers: int,
    max_requests: int,
    session=None,  # noqa: ANN001 - Session lazily imported
) -> None:
    """Probe the routes with no contact yet and merge them into ``probe.json``.

    A route already contacted keeps its recorded result: the file is the
    evidence, so a resume must not send that request twice.
    """
    from .prober import PROBE_FILE, evidence_for, load_results, write_results

    recorded = load_results(audit_path / PROBE_FILE)
    fresh = [route for route in routes if evidence_for(recorded, route, base_url) is None]
    print(
        f"probe: {len(fresh)} routes on {base_url} "
        f"(GET only, {workers} workers, {max_requests} requests max)"
    )
    results = _probe(
        fresh,
        base_url,
        workers=workers,
        max_requests=max_requests,
        session=session,
    )
    skipped = sum(1 for result in results if result.note is not None)
    if skipped:
        print(f"probe: {skipped} skipped (no GET | needs a value | cap)")
    merged = dict(recorded)
    for result in results:
        merged[result.route] = result
    write_results(
        audit_path / PROBE_FILE,
        [merged[route.label] for route in routes],
        secrets=session.secrets if session is not None else (),
    )


def _print_probe_table(results) -> None:  # noqa: ANN001 - ProbeResult lazily imported
    """One aligned line per route: label, status or note, elapsed ms."""
    rows = [
        (
            result.route,
            str(result.status)
            if result.status is not None
            else result.note or result.error or "no response",
            f"{result.elapsed_ms:.0f}ms",
        )
        for result in results
    ]
    widths = [max(len(row[index]) for row in rows) for index in range(3)] if rows else []
    for row in rows:
        print("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip())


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
        choices=("ollama", "openai", "anthropic", "groq", "openrouter", "opencode-go"),
        default=None,
        help="Model provider; default ollama (local). A hosted provider must be named here.",
    )
    scan_cmd.add_argument("--max-turns", type=int, default=12, help="Hard LLM turn cap (default 12).")
    scan_cmd.add_argument("--max-cost", type=float, default=None, help="Hard USD cap, estimated.")
    scan_cmd.add_argument("--workers", type=int, default=4, help="Hunter and probe threads (default 4).")
    scan_cmd.add_argument(
        "--probe",
        action="store_true",
        help="GET each in-scope route once before the audit; opt-in live egress.",
    )
    scan_cmd.add_argument(
        "--probe-only",
        action="store_true",
        help="Only run the probe and print its table; also needs --probe.",
    )
    scan_cmd.add_argument(
        "--har",
        default=None,
        metavar="PATH",
        help="Replay cookie/authorization from a HAR capture of this origin (memory only).",
    )
    scan_cmd.add_argument(
        "--bearer-env",
        default=None,
        metavar="VAR",
        help="Send environment variable VAR as authorization for this origin (memory only).",
    )
    scan_cmd.add_argument(
        "--max-requests", type=int, default=50, help="Live probe request cap (default 50)."
    )
    scan_cmd.add_argument(
        "--cdp",
        default=None,
        metavar="URL",
        help="Loopback CDP endpoint of your running browser, e.g. http://127.0.0.1:9222. "
        "Discovers routes that exist only after JavaScript; never launches a browser.",
    )
    scan_cmd.add_argument(
        "--browser-only",
        action="store_true",
        help="Only discover client routes and header notes over CDP and print them; needs --cdp.",
    )
    scan_cmd.add_argument(
        "--audit-dir", default=None, help="Ledger and report directory (default REPO/.audit)."
    )
    scan_cmd.set_defaults(handler=scan)

    resume_cmd = sub.add_parser(
        "resume", help="Continue the audit recorded in --audit-dir."
    )
    resume_cmd.add_argument(
        "--audit-dir", default=None, help="Ledger and report directory (default ./.audit)."
    )
    resume_cmd.add_argument(
        "--har",
        default=None,
        metavar="PATH",
        help="Replay cookie/authorization from a HAR capture (needed if the run used one).",
    )
    resume_cmd.add_argument(
        "--bearer-env",
        default=None,
        metavar="VAR",
        help="Send environment variable VAR as authorization (needed if the run used one).",
    )
    resume_cmd.add_argument(
        "--cdp",
        default=None,
        metavar="URL",
        help="Loopback CDP endpoint, as on scan (needed to re-discover client routes).",
    )
    resume_cmd.add_argument("--max-turns", type=int, default=12, help="Hard LLM turn cap (default 12).")
    resume_cmd.add_argument("--max-cost", type=float, default=None, help="Hard USD cap, estimated.")
    resume_cmd.set_defaults(handler=resume)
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
