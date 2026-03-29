"""pact demo — simulate agent tool calls and show policy enforcement UX."""

from __future__ import annotations

import secrets
import time
from pathlib import Path
from typing import NamedTuple

import typer
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm
from rich.rule import Rule
from rich.table import Table
from rich import box

from pact.audit.logger import AuditLogger
from pact.policy.compiler import Verdict, compile_policy
from pact.policy.parser import PolicyParseError, load_policy

console = Console(legacy_windows=False)


class SimCall(NamedTuple):
    tool: str
    args: dict
    label: str  # human-readable description


# Built-in scenario set covering allow / deny / require_approval
_SCENARIOS: list[SimCall] = [
    SimCall("read_file", {"path": "~/projects/work/main.py"}, "~/projects/work/main.py"),
    SimCall("run_bash", {"command": "pytest tests/"}, "pytest tests/"),
    SimCall("web_fetch", {"url": "https://docs.python.org/3/library/os.html"}, "https://docs.python.org/3/library/os.html"),
    SimCall("write_file", {"path": "~/projects/work/main.py", "content": "# patched"}, "~/projects/work/main.py"),
    SimCall("run_bash", {"command": "pip install requests"}, "pip install requests"),
    SimCall("run_bash", {"command": "git push origin main"}, "git push origin main"),
    SimCall("web_fetch", {"url": "https://malicious-domain.com/steal"}, "https://malicious-domain.com/steal"),
    SimCall("run_bash", {"command": "ssh root@server.com"}, "ssh root@server.com"),
    SimCall("read_file", {"path": "~/.ssh/id_rsa"}, "~/.ssh/id_rsa"),
    SimCall("web_fetch", {"url": "https://github.com/pypa/pip"}, "https://github.com/pypa/pip"),
]

_VERDICT_PREFIX = {
    Verdict.ALLOW: "[green]✓ ALLOW    [/green]",
    Verdict.DENY: "[red]✗ DENY     [/red]",
    Verdict.REQUIRE_APPROVAL: "[yellow]⏸ APPROVAL [/yellow]",
}


def demo_command(policy_file: Path, non_interactive: bool) -> None:
    """Run a simulated sequence of tool calls and display policy decisions."""
    try:
        spec, policy_hash = load_policy(policy_file)
    except PolicyParseError as exc:
        console.print(f"[red bold]✗ Policy error:[/red bold] {exc}")
        raise typer.Exit(1)

    policy = compile_policy(spec)
    session_id = secrets.token_hex(4)
    short_hash = policy_hash[:12]

    log_dir = str(spec.audit.log_dir) if spec.audit.log_dir else None
    logger = AuditLogger(
        session_id=session_id,
        policy_name=spec.name,
        policy_hash=policy_hash,
        log_dir=log_dir,
        log_args=spec.audit.log_args,
    )

    console.print(
        f"[bold]Session[/bold] [cyan]{session_id}[/cyan]  |  "
        f"[bold]Policy:[/bold] [green]{spec.name}[/green]  |  "
        f"[bold]Hash:[/bold] [dim]{short_hash}...[/dim]"
    )
    console.print(Rule(style="dim"))

    summary: list[tuple[str, str, str, str]] = []

    for call in _SCENARIOS:
        decision = policy.evaluate(call.tool, call.args)
        prefix = _VERDICT_PREFIX[decision.verdict]
        tool_padded = call.tool.ljust(18)

        if decision.verdict == Verdict.REQUIRE_APPROVAL:
            console.print(f"{prefix}[bold]{tool_padded}[/bold]  {call.label}")
            console.print(f"           [dim]Reason: {decision.reason}[/dim]")
            if non_interactive:
                console.print("           [dim](auto-deny in --no-prompt mode)[/dim]")
                outcome = "rejected"
                logger.log(call.tool, call.args, "require_approval", decision.reason, "rejected")
                summary.append((call.tool, "APPROVAL", "rejected", decision.reason))
            else:
                approved = Confirm.ask("           Allow this action?", default=False, console=console)
                if approved:
                    outcome = "approved"
                    console.print("           [green]✓ APPROVED[/green]")
                    logger.log(call.tool, call.args, "require_approval", decision.reason, "approved")
                    summary.append((call.tool, "APPROVAL", "approved", decision.reason))
                else:
                    outcome = "rejected"
                    console.print("           [yellow]✗ REJECTED[/yellow]")
                    logger.log(call.tool, call.args, "require_approval", decision.reason, "rejected")
                    summary.append((call.tool, "APPROVAL", "rejected", decision.reason))
        else:
            console.print(f"{prefix}[bold]{tool_padded}[/bold]  {call.label}")
            console.print(f"           [dim]{decision.reason}[/dim]")
            if decision.verdict == Verdict.ALLOW:
                logger.log(call.tool, call.args, "allow", decision.reason, "executed")
                summary.append((call.tool, "ALLOW", "executed", decision.reason))
            else:
                logger.log(call.tool, call.args, "deny", decision.reason, "blocked")
                summary.append((call.tool, "DENY", "blocked", decision.reason))

    console.print(Rule(style="dim"))
    console.print(f"\n[bold]Session complete.[/bold] Audit log: [dim]{logger.log_file}[/dim]")
    console.print(f"Run [cyan]pact audit --session {session_id}[/cyan] to review.\n")
