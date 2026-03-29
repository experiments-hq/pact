"""Pydantic models for Pact policy specification."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class DefaultMode(str, Enum):
    DENY = "deny"
    ALLOW = "allow"


class ActionCondition(BaseModel):
    """Conditions that gate when a rule applies."""

    command_matches: list[str] | None = None
    command_not_matches: list[str] | None = None
    domain_in: list[str] | None = None
    domain_not_in: list[str] | None = None
    path_matches: list[str] | None = None
    path_not_matches: list[str] | None = None
    args_contain: list[str] | None = None


class ActionEffect(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


class ActionRule(BaseModel):
    """A single rule binding a tool name to an effect (+ optional conditions)."""

    tool: str
    effect: ActionEffect = ActionEffect.ALLOW
    when: ActionCondition | None = None
    reason: str | None = None


class FilesystemPolicy(BaseModel):
    """Controls read/write access to the local filesystem."""

    allow_read: list[str] = Field(default_factory=list)
    deny_read: list[str] = Field(default_factory=list)
    allow_write: list[str] = Field(default_factory=list)
    deny_write: list[str] = Field(default_factory=list)
    sandbox_root: str | None = None  # hard boundary — nothing outside is writable
    default_read: DefaultMode = DefaultMode.DENY
    default_write: DefaultMode = DefaultMode.DENY


class EgressPolicy(BaseModel):
    """Controls outbound network access."""

    allow_domains: list[str] = Field(default_factory=list)
    deny_domains: list[str] = Field(default_factory=list)
    allow_all: bool = False


class IdentityPolicy(BaseModel):
    """Agent identity constraints."""

    agent_id: str | None = None
    allowed_models: list[str] = Field(default_factory=list)
    max_budget_usd: float | None = None


class ActionsPolicy(BaseModel):
    """Named rules for tool call evaluation."""

    default: DefaultMode = DefaultMode.DENY
    always_deny: list[str] = Field(default_factory=list)
    always_allow: list[str] = Field(default_factory=list)
    rules: list[ActionRule] = Field(default_factory=list)


class AuditConfig(BaseModel):
    """Audit logging configuration."""

    enabled: bool = True
    log_dir: str | None = None  # defaults to ~/.pact/logs/
    log_args: bool = True  # whether to include full args in log


class ContextPolicy(BaseModel):
    """Optional metadata about the policy use-case context."""

    description: str | None = None
    tags: list[str] = Field(default_factory=list)
    owner: str | None = None


class PolicySpec(BaseModel):
    """Top-level policy specification — the root model parsed from YAML."""

    name: str
    version: str = "1.0"
    description: str | None = None

    identity: IdentityPolicy = Field(default_factory=IdentityPolicy)
    filesystem: FilesystemPolicy = Field(default_factory=FilesystemPolicy)
    egress: EgressPolicy = Field(default_factory=EgressPolicy)
    actions: ActionsPolicy = Field(default_factory=ActionsPolicy)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    context: ContextPolicy = Field(default_factory=ContextPolicy)

    model_config = {"extra": "forbid"}
