"""Pact CLI entry point — Typer application."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console

from pact import __version__

app = typer.Typer(
    name="pact",
    help="Policy and trust control plane for AI agents.",
    add_completion=False,
    no_args_is_help=True,
)

console = Console(legacy_windows=False)


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"pact {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        Optional[bool],
        typer.Option("--version", "-V", callback=_version_callback, is_eager=True),
    ] = None,
) -> None:
    """Pact — policy and trust control plane for AI agents."""


@app.command("validate")
def validate(
    policy_file: Annotated[Path, typer.Argument(help="Path to the .yaml policy file")],
) -> None:
    """Lint and display a policy file."""
    from pact.cli.validate import validate_command
    validate_command(policy_file)


@app.command("run")
def run(
    policy: Annotated[Path, typer.Option("--policy", "-p", help="Policy YAML file")],
    target: Annotated[
        list[str],
        typer.Argument(help="Target MCP server command (after --)"),
    ],
) -> None:
    """Launch an MCP server under a Pact policy proxy."""
    from pact.cli.run import run_command
    run_command(policy, target)


@app.command("audit")
def audit(
    log_file: Annotated[
        Optional[Path],
        typer.Option("--log", "-l", help="JSONL audit log file (defaults to today's log)"),
    ] = None,
    session_id: Annotated[
        Optional[str],
        typer.Option("--session", "-s", help="Filter by session ID"),
    ] = None,
    verify: Annotated[
        bool,
        typer.Option("--verify", help="Verify hash chain integrity"),
    ] = False,
) -> None:
    """Pretty-print the audit log."""
    from pact.cli.audit_cmd import audit_command
    audit_command(log_file, session_id, verify)


@app.command("demo")
def demo(
    policy_file: Annotated[Path, typer.Option("--policy", "-p", help="Policy YAML file")],
    non_interactive: Annotated[
        bool,
        typer.Option("--no-prompt", help="Auto-deny approval prompts (non-interactive)"),
    ] = False,
) -> None:
    """Simulate agent tool calls and show policy enforcement UX."""
    from pact.cli.demo import demo_command
    demo_command(policy_file, non_interactive)


if __name__ == "__main__":
    app()
