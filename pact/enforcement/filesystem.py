"""Filesystem enforcer — path glob matching and sandbox boundary checks."""

from __future__ import annotations

import fnmatch
import os
from pathlib import Path

from pact.policy.compiler import Decision, Verdict
from pact.policy.schema import DefaultMode, FilesystemPolicy


class FilesystemEnforcer:
    """Evaluates filesystem access decisions against a FilesystemPolicy."""

    def __init__(self, policy: FilesystemPolicy):
        self.policy = policy

    def check_path(self, path: str, operation: str = "read") -> Decision:
        """Check whether *path* is allowed for *operation* ('read' or 'write').

        Returns a Decision with verdict ALLOW or DENY.
        """
        expanded = os.path.expanduser(path)
        resolved = os.path.abspath(expanded)

        # Sandbox hard boundary
        if self.policy.sandbox_root:
            sandbox = os.path.abspath(os.path.expanduser(self.policy.sandbox_root))
            if not resolved.startswith(sandbox + os.sep) and resolved != sandbox:
                return Decision(
                    Verdict.DENY,
                    f"Path '{path}' is outside sandbox root '{self.policy.sandbox_root}'",
                )

        is_write = operation == "write"
        deny_globs = self.policy.deny_write if is_write else self.policy.deny_read
        allow_globs = self.policy.allow_write if is_write else self.policy.allow_read
        default = self.policy.default_write if is_write else self.policy.default_read

        norm_path = path.replace("\\", "/")

        if deny_globs and any(fnmatch.fnmatch(norm_path, g) for g in deny_globs):
            return Decision(Verdict.DENY, f"Path '{path}' matches deny_{operation} glob")

        if allow_globs and any(fnmatch.fnmatch(norm_path, g) for g in allow_globs):
            return Decision(Verdict.ALLOW, f"Path '{path}' matches allow_{operation} glob")

        if default == DefaultMode.ALLOW:
            return Decision(Verdict.ALLOW, f"Filesystem default allow ({operation})")
        return Decision(
            Verdict.DENY,
            f"Path '{path}' not in allow_{operation} list (default deny)",
        )
