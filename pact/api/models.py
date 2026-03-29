"""Pydantic models for the Pact control-plane API."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel


class PolicySummary(BaseModel):
    id: int
    name: str
    path: str
    hash: str
    description: str | None
    version: str
    rules_count: int
    always_deny_count: int
    always_allow_count: int
    has_filesystem: bool
    has_egress: bool
    sandbox_root: str | None
    tags: list[str]
    loaded_at: str


class PolicyLoadRequest(BaseModel):
    path: str  # absolute or relative path to .yaml policy file


class AuditEvent(BaseModel):
    timestamp: str
    session_id: str
    policy_name: str
    policy_hash: str
    tool: str
    args: dict[str, Any]
    decision: str
    outcome: str
    reason: str
    prev_hash: str
    record_hash: str


class SessionSummary(BaseModel):
    session_id: str
    policy_name: str
    start_time: str
    end_time: str
    events: int
    allowed: int
    denied: int
    approvals: int
    blocked: int


class StatsResponse(BaseModel):
    policies_loaded: int
    total_events: int
    allowed: int
    denied: int
    approvals_required: int
    sessions_today: int
    chain_ok: bool | None  # None = not yet verified


class DemoSeedResponse(BaseModel):
    message: str
    policies_loaded: int
    events_generated: int
    log_file: str


class ChainVerifyResponse(BaseModel):
    log_file: str
    total_records: int
    broken_indices: list[int]
    ok: bool
