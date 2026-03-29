"""Compile a PolicySpec into an executable decision engine."""

from __future__ import annotations

import fnmatch
from enum import Enum
from urllib.parse import urlparse

from .schema import (
    ActionCondition,
    ActionEffect,
    ActionRule,
    ActionsPolicy,
    DefaultMode,
    EgressPolicy,
    FilesystemPolicy,
    PolicySpec,
)


class Verdict(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


class Decision:
    """The result of evaluating a tool call against a policy."""

    def __init__(self, verdict: Verdict, reason: str):
        self.verdict = verdict
        self.reason = reason

    def __repr__(self) -> str:
        return f"Decision({self.verdict.value}, {self.reason!r})"


# ---------------------------------------------------------------------------
# Condition matchers
# ---------------------------------------------------------------------------

def _matches_glob(value: str, patterns: list[str]) -> bool:
    """Return True if *value* matches any of *patterns* (fnmatch-style)."""
    return any(fnmatch.fnmatch(value, p) for p in patterns)


def _extract_domain(url_or_host: str) -> str:
    """Extract the hostname from a URL or return the string as-is."""
    if "://" in url_or_host:
        return urlparse(url_or_host).hostname or url_or_host
    return url_or_host.split("/")[0].split(":")[0]


def _condition_matches(cond: ActionCondition, args: dict) -> bool:
    """Return True if all specified conditions in *cond* match *args*."""
    # command_matches / command_not_matches
    cmd = args.get("command") or args.get("cmd") or args.get("code") or ""
    if cond.command_matches:
        if not _matches_glob(cmd, cond.command_matches):
            return False
    if cond.command_not_matches:
        if _matches_glob(cmd, cond.command_not_matches):
            return False

    # domain_in / domain_not_in — check 'url' arg
    url_arg = args.get("url") or args.get("uri") or args.get("href") or ""
    domain = _extract_domain(url_arg) if url_arg else ""
    if cond.domain_in:
        if not domain or not _matches_glob(domain, cond.domain_in):
            return False
    if cond.domain_not_in:
        if domain and _matches_glob(domain, cond.domain_not_in):
            return False

    # path_matches / path_not_matches — check 'path' arg
    path_arg = (
        args.get("path")
        or args.get("file_path")
        or args.get("file")
        or args.get("src")
        or ""
    )
    if cond.path_matches:
        if not path_arg or not _matches_glob(path_arg, cond.path_matches):
            return False
    if cond.path_not_matches:
        if path_arg and _matches_glob(path_arg, cond.path_not_matches):
            return False

    # args_contain — any value in args must contain the substring
    if cond.args_contain:
        all_values = " ".join(str(v) for v in args.values())
        for token in cond.args_contain:
            if token not in all_values:
                return False

    return True


# ---------------------------------------------------------------------------
# Filesystem sub-evaluator (called from CompiledPolicy)
# ---------------------------------------------------------------------------

def _evaluate_filesystem(fs: FilesystemPolicy, tool: str, args: dict) -> Decision | None:
    """Return a Decision if the tool touches a filesystem path, else None."""
    path_arg = (
        args.get("path")
        or args.get("file_path")
        or args.get("file")
        or args.get("src")
        or args.get("destination")
        or args.get("dest")
    )
    if not path_arg:
        return None

    is_write = tool in {
        "write_file", "create_file", "edit_file", "delete_file",
        "move_file", "copy_file", "append_file", "patch_file",
    }
    is_read = tool in {
        "read_file", "list_dir", "list_directory", "stat_file",
    }

    if not is_write and not is_read:
        return None

    # Sandbox hard boundary
    if fs.sandbox_root:
        import os
        try:
            resolved = str(os.path.abspath(os.path.expanduser(path_arg)))
            sandbox = str(os.path.abspath(os.path.expanduser(fs.sandbox_root)))
            if not resolved.startswith(sandbox):
                return Decision(
                    Verdict.DENY,
                    f"Path '{path_arg}' is outside sandbox root '{fs.sandbox_root}'",
                )
        except Exception:
            pass

    if is_write:
        deny_globs = fs.deny_write
        allow_globs = fs.allow_write
        default = fs.default_write
    else:
        deny_globs = fs.deny_read
        allow_globs = fs.allow_read
        default = fs.default_read

    if deny_globs and _matches_glob(path_arg, deny_globs):
        op = "write" if is_write else "read"
        return Decision(Verdict.DENY, f"Path '{path_arg}' matches deny_{op} glob")

    if allow_globs and _matches_glob(path_arg, allow_globs):
        return Decision(Verdict.ALLOW, f"Path '{path_arg}' matches allow glob")

    if default == DefaultMode.ALLOW:
        return Decision(Verdict.ALLOW, "Filesystem default allow")
    return Decision(Verdict.DENY, "Filesystem default deny (path not in allow list)")


# ---------------------------------------------------------------------------
# Egress sub-evaluator
# ---------------------------------------------------------------------------

def _evaluate_egress(egress: EgressPolicy, tool: str, args: dict) -> Decision | None:
    """Return a Decision if the tool makes an outbound request, else None."""
    url_arg = args.get("url") or args.get("uri") or args.get("href") or ""
    if not url_arg:
        return None

    web_tools = {"web_fetch", "fetch_url", "http_request", "browse_web", "search_web"}
    if tool not in web_tools:
        return None

    if egress.allow_all:
        return Decision(Verdict.ALLOW, "Egress allow_all is set")

    domain = _extract_domain(url_arg)

    if egress.deny_domains and _matches_glob(domain, egress.deny_domains):
        return Decision(Verdict.DENY, f"Domain '{domain}' is in egress deny list")

    if egress.allow_domains and _matches_glob(domain, egress.allow_domains):
        return Decision(Verdict.ALLOW, f"Domain '{domain}' is in egress allow list")

    return Decision(Verdict.DENY, f"Domain '{domain}' not in egress allow list")


# ---------------------------------------------------------------------------
# Main compiled policy
# ---------------------------------------------------------------------------

class CompiledPolicy:
    """Executable decision engine built from a PolicySpec."""

    def __init__(self, spec: PolicySpec):
        self.spec = spec
        self._actions: ActionsPolicy = spec.actions
        self._fs: FilesystemPolicy = spec.filesystem
        self._egress: EgressPolicy = spec.egress

    def evaluate(self, tool: str, args: dict) -> Decision:
        """Evaluate a tool call and return a Decision.

        Evaluation order:
        1. always_deny list — unconditional block
        2. always_allow list — unconditional pass-through
        3. Filesystem policy (if path args present)
        4. Egress policy (if URL args present)
        5. Action rules (first match wins, in list order)
        6. Default mode
        """
        # 1. Always-deny
        if any(fnmatch.fnmatch(tool, p) for p in self._actions.always_deny):
            return Decision(Verdict.DENY, f"Tool '{tool}' is in always_deny list")

        # 2. Always-allow
        if any(fnmatch.fnmatch(tool, p) for p in self._actions.always_allow):
            return Decision(Verdict.ALLOW, f"Tool '{tool}' is in always_allow list")

        # 3. Filesystem policy
        fs_decision = _evaluate_filesystem(self._fs, tool, args)
        if fs_decision is not None:
            return fs_decision

        # 4. Egress policy
        egress_decision = _evaluate_egress(self._egress, tool, args)
        if egress_decision is not None:
            return egress_decision

        # 5. Action rules (first match wins)
        for rule in self._actions.rules:
            if not fnmatch.fnmatch(tool, rule.tool):
                continue
            if rule.when and not _condition_matches(rule.when, args):
                continue
            reason = rule.reason or f"Matched rule for tool '{rule.tool}'"
            return Decision(_effect_to_verdict(rule.effect), reason)

        # 6. Default
        if self._actions.default == DefaultMode.ALLOW:
            return Decision(Verdict.ALLOW, "Default allow (no matching rule)")
        return Decision(Verdict.DENY, "Default deny (no matching rule)")


def _effect_to_verdict(effect: ActionEffect) -> Verdict:
    return {
        ActionEffect.ALLOW: Verdict.ALLOW,
        ActionEffect.DENY: Verdict.DENY,
        ActionEffect.REQUIRE_APPROVAL: Verdict.REQUIRE_APPROVAL,
    }[effect]


def compile_policy(spec: PolicySpec) -> CompiledPolicy:
    """Build a CompiledPolicy from a validated PolicySpec."""
    return CompiledPolicy(spec)
