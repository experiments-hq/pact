"""pact validate — lint and display a policy file."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import box

from pact.policy.compiler import ActionEffect, compile_policy
from pact.policy.parser import PolicyParseError, load_policy
from pact.policy.schema import ActionsPolicy

console = Console(legacy_windows=False)


def validate_command(policy_file: Path) -> None:
    """Parse, validate, and summarise a policy file."""
    try:
        spec, policy_hash = load_policy(policy_file)
    except PolicyParseError as exc:
        console.print(f"[red bold]✗ Parse error:[/red bold] {exc}")
        raise typer.Exit(1)

    # Count rules by effect
    rules = spec.actions.rules
    auto_allow = sum(1 for r in rules if r.effect == ActionEffect.ALLOW)
    auto_deny = sum(1 for r in rules if r.effect == ActionEffect.DENY)
    require_approval = sum(1 for r in rules if r.effect == ActionEffect.REQUIRE_APPROVAL)
    always_deny = len(spec.actions.always_deny)
    always_allow = len(spec.actions.always_allow)

    console.print(
        f"[green bold]✓ Policy[/green bold] [cyan]{spec.name!r}[/cyan] "
        f"v{spec.version} is valid"
    )
    console.print(f"  Hash: [dim]{policy_hash[:16]}...{policy_hash[-8:]}[/dim]")
    if spec.description:
        console.print(f"  Description: {spec.description}")

    table = Table(box=box.SIMPLE, show_header=True, pad_edge=False)
    table.add_column("Category", style="bold")
    table.add_column("Count", justify="right")

    table.add_row("Action rules (auto-allow)", str(auto_allow))
    table.add_row("Action rules (require-approval)", str(require_approval))
    table.add_row("Action rules (deny)", str(auto_deny))
    table.add_row("Always-deny tools", str(always_deny))
    table.add_row("Always-allow tools", str(always_allow))

    if spec.filesystem.allow_write:
        table.add_row("Filesystem allow-write globs", str(len(spec.filesystem.allow_write)))
    if spec.filesystem.sandbox_root:
        table.add_row("Sandbox root", spec.filesystem.sandbox_root)
    if spec.egress.allow_domains:
        table.add_row("Egress allow-domains", str(len(spec.egress.allow_domains)))
    if spec.egress.allow_all:
        table.add_row("Egress", "[yellow]allow_all[/yellow]")

    console.print(table)
