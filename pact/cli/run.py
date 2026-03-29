"""pact run — launch an MCP server under a Pact policy proxy."""

from __future__ import annotations

import secrets
from pathlib import Path

import typer
from rich.console import Console

from pact.audit.logger import AuditLogger
from pact.intercept.runtime import run_proxy
from pact.policy.parser import PolicyParseError, load_policy

console = Console(stderr=True, legacy_windows=False)


def run_command(policy_file: Path, target_args: list[str]) -> None:
    """Launch the MCP proxy with the given policy and target command."""
    try:
        spec, policy_hash = load_policy(policy_file)
    except PolicyParseError as exc:
        console.print(f"[red bold]✗ Policy error:[/red bold] {exc}")
        raise typer.Exit(1)

    session_id = secrets.token_hex(4)
    console.print(
        f"[bold]Pact[/bold] v0.1  |  Session [cyan]{session_id}[/cyan]  |  "
        f"Policy [bold]{spec.name!r}[/bold]  |  "
        f"Hash [dim]{policy_hash[:12]}[/dim]"
    )
    console.print(f"[dim]Target: {' '.join(target_args)}[/dim]\n")

    log_dir = str(spec.audit.log_dir) if spec.audit.log_dir else None
    logger = AuditLogger(
        session_id=session_id,
        policy_name=spec.name,
        policy_hash=policy_hash,
        log_dir=log_dir,
        log_args=spec.audit.log_args,
    )
    console.print(f"[dim]Audit log: {logger.log_file}[/dim]\n")

    run_proxy(policy_file, target_args, logger)
