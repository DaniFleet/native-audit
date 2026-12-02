"""CLI entry point. Only commands that work are registered."""

from __future__ import annotations

import typer
from rich.console import Console
from rich.table import Table

from . import __version__

console = Console()
app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Docker-free grey-box security audit agent: use the tools already on your host.",
)


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"native-audit {__version__}")
        raise typer.Exit()


@app.callback()
def root(
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True, help="Show version and exit."
    ),
) -> None:
    """native-audit — host tools, user's browser, no Docker."""


@app.command()
def doctor() -> None:
    """Show detected tools, browsers, and the LLM endpoint in use."""
    from .llm import Endpoint, LLMError, probe
    from .registry import AUDIT_TOOLS, BROWSERS, discover

    profile = discover()

    table = Table(title="Host capabilities")
    table.add_column("Tool")
    table.add_column("Kind")
    table.add_column("Status")
    table.add_column("Path")
    for name in AUDIT_TOOLS:
        path = profile.tools.get(name)
        table.add_row(name, "tool", "[green]ok[/green]" if path else "[yellow]missing[/yellow]", path or "-")
    for name in BROWSERS:
        path = profile.browsers.get(name)
        table.add_row(name, "browser", "[green]ok[/green]" if path else "[yellow]missing[/yellow]", path or "-")
    console.print(table)

    if profile.browser is None:
        console.print("[yellow]No Chromium/Chrome/Brave on PATH; CDP features need one later.[/yellow]")
    else:
        console.print(f"Browser for CDP: {profile.browser}")

    try:
        endpoint = Endpoint.from_env()
    except LLMError as exc:
        console.print(f"[red]LLM config error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    console.print(f"LLM endpoint: {endpoint.describe()}")
    if endpoint.is_local:
        ok, detail = probe(endpoint)
        console.print(f"[green]{detail}[/green]" if ok else f"[yellow]{detail}[/yellow]")
        if not ok:
            console.print("Start the local model server yourself; native-audit installs nothing.")
    else:
        console.print("LLM probe skipped: localhost only.")

    console.print("Nothing was installed.")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
