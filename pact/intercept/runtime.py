"""MCP stdio proxy — intercepts tool calls and enforces policy."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.prompt import Confirm

from pact.audit.logger import AuditLogger
from pact.policy.compiler import CompiledPolicy, Verdict
from pact.policy.parser import load_policy

console = Console(stderr=True, legacy_windows=False)


class PactMCPProxy:
    """Stdio MCP proxy that enforces a Pact policy on every tools/call.

    Architecture:
    - Claude Code (or any MCP client) talks to us via stdin/stdout
    - We forward all messages to the real target MCP server subprocess
    - On tools/call we intercept, evaluate, and either forward or block
    """

    def __init__(
        self,
        policy_path: str | Path,
        target_argv: list[str],
        logger: AuditLogger,
    ):
        self.logger = logger
        self.target_argv = target_argv
        self._spec, self._hash = load_policy(policy_path)
        from pact.policy.compiler import compile_policy
        self._policy: CompiledPolicy = compile_policy(self._spec)

    async def run(self) -> None:
        """Start the proxy: launch target subprocess and pipe messages."""
        proc = await asyncio.create_subprocess_exec(
            *self.target_argv,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=sys.stderr,
        )
        assert proc.stdin and proc.stdout

        async def client_to_target() -> None:
            """Read from our stdin (MCP client), forward to target."""
            reader = asyncio.StreamReader()
            protocol = asyncio.StreamReaderProtocol(reader)
            await asyncio.get_event_loop().connect_read_pipe(lambda: protocol, sys.stdin)

            while True:
                try:
                    line = await reader.readline()
                except Exception:
                    break
                if not line:
                    break
                try:
                    msg = json.loads(line)
                    intercepted = await self._intercept(msg)
                    if intercepted is not None:
                        # Blocked — send error response directly to client
                        resp = json.dumps(intercepted) + "\n"
                        sys.stdout.write(resp)
                        sys.stdout.flush()
                    else:
                        proc.stdin.write(line)
                        await proc.stdin.drain()
                except json.JSONDecodeError:
                    proc.stdin.write(line)
                    await proc.stdin.drain()

        async def target_to_client() -> None:
            """Read from target stdout, forward to our stdout (MCP client)."""
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                sys.stdout.buffer.write(line)
                sys.stdout.buffer.flush()

        await asyncio.gather(client_to_target(), target_to_client())

    async def _intercept(self, msg: dict) -> dict | None:
        """Intercept a tools/call message. Returns an error response if blocked, else None."""
        method = msg.get("method", "")
        if method != "tools/call":
            return None

        params = msg.get("params", {})
        tool_name = params.get("name", "")
        args = params.get("arguments") or params.get("args") or {}
        msg_id = msg.get("id")

        decision = self._policy.evaluate(tool_name, args)
        outcome = "executed"

        if decision.verdict == Verdict.ALLOW:
            self.logger.log(tool_name, args, "allow", decision.reason, "executed")
            return None

        if decision.verdict == Verdict.REQUIRE_APPROVAL:
            console.print(
                f"\n[yellow]⏸  APPROVAL REQUIRED[/yellow] "
                f"[bold]{tool_name}[/bold]  {json.dumps(args)}"
            )
            console.print(f"   Reason: {decision.reason}")
            approved = Confirm.ask("   Allow this action?", default=False, console=console)
            if approved:
                self.logger.log(tool_name, args, "require_approval", decision.reason, "approved")
                return None
            else:
                outcome = "rejected"
                self.logger.log(tool_name, args, "require_approval", decision.reason, "rejected")
        else:
            self.logger.log(tool_name, args, "deny", decision.reason, "blocked")

        # Return a JSON-RPC error response
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {
                "code": -32600,
                "message": f"Pact policy blocked tool '{tool_name}': {decision.reason}",
            },
        }


def run_proxy(policy_path: str | Path, target_argv: list[str], logger: AuditLogger) -> None:
    """Synchronous entry point for the proxy (called from CLI)."""
    proxy = PactMCPProxy(policy_path, target_argv, logger)
    asyncio.run(proxy.run())
