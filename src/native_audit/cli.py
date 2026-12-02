"""CLI entry point. argparse only: no colour, table or completion library.

``--version`` imports nothing beyond argparse; ``doctor`` pulls in the registry and
LLM client lazily so the cheap path stays cheap.
"""

from __future__ import annotations

import argparse
import sys

from . import __version__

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


def doctor() -> int:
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="native-audit", description=DESCRIPTION)
    parser.add_argument("--version", action="version", version=_version())
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    doctor_cmd = sub.add_parser(
        "doctor", help="Show detected tools, browsers, and the LLM endpoint in use."
    )
    doctor_cmd.set_defaults(handler=doctor)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = getattr(args, "handler", None)
    if handler is None:
        parser.print_help()
        return 0
    return handler()


if __name__ == "__main__":
    sys.exit(main())
