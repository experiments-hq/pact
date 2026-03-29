"""pact audit — pretty-print the audit log."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table
from rich import box

from pact.audit.logger import AuditRecord, get_records, verify_chain

console = Console(legacy_windows=False)

_VERDICT_STYLE = {
    "allow": "[green]ALLOW[/green]",
    "deny": "[red]DENY[/red]",
    "require_approval": "[yellow]APPROVAL[/yellow]",
}

_OUTCOME_STYLE = {
    "executed": "[green]executed[/green]",
    "approved": "[cyan]approved[/cyan]",
    "blocked": "[red]blocked[/red]",
    "rejected": "[yellow]rejected[/yellow]",
}


def _short_ts(ts: str) -> str:
    try:
        dt = datetime.fromisoformat(ts)
        return dt.strftime("%H:%M:%S")
    except Exception:
        return ts[:8]


def audit_command(
    log_file: Path | None,
    session_id: str | None,
    verify: bool,
) -> None:
    """Display the audit log for today (or a specific file/session)."""
    if log_file is None:
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        log_file = Path.home() / ".pact" / "logs" / f"{today}.jsonl"

    if not log_file.exists():
        console.print(f"[dim]No audit log found at {log_file}[/dim]")
        raise typer.Exit(0)

    records = get_records(log_file)
    if not records:
        console.print("[dim]Audit log is empty.[/dim]")
        raise typer.Exit(0)

    if session_id:
        records = [r for r in records if r.session_id == session_id]
        if not records:
            console.print(f"[yellow]No records found for session {session_id}[/yellow]")
            raise typer.Exit(0)

    if verify:
        broken = verify_chain(records)
        if broken:
            console.print(
                f"[red bold]Chain integrity FAILED at record(s): {broken}[/red bold]"
            )
        else:
            console.print("[green]Chain integrity OK[/green]")

    table = Table(
        box=box.SIMPLE,
        show_header=True,
        pad_edge=False,
        title=f"Audit log — {log_file.name}",
    )
    table.add_column("Time", style="dim", width=10)
    table.add_column("Session", style="cyan", width=10)
    table.add_column("Policy", width=20)
    table.add_column("Tool", width=22)
    table.add_column("Decision", width=12)
    table.add_column("Outcome", width=12)
    table.add_column("Reason")

    for rec in records:
        table.add_row(
            _short_ts(rec.timestamp),
            rec.session_id[:8],
            rec.policy_name,
            rec.tool,
            _VERDICT_STYLE.get(rec.decision, rec.decision),
            _OUTCOME_STYLE.get(rec.outcome, rec.outcome),
            rec.reason,
        )

    console.print(table)
    console.print(
        f"[dim]{len(records)} record(s)  |  "
        f"Hash: {records[-1].record_hash[:16]}...[/dim]"
    )
