"""Append-only, hash-chained JSONL audit logger."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class AuditRecord:
    """A single audit log entry."""

    __slots__ = (
        "timestamp", "session_id", "policy_name", "policy_hash",
        "tool", "args", "decision", "reason", "outcome", "prev_hash", "record_hash",
    )

    def __init__(self, **kwargs: Any):
        for k, v in kwargs.items():
            setattr(self, k, v)

    def to_dict(self) -> dict:
        return {s: getattr(self, s) for s in self.__slots__}


class AuditLogger:
    """Writes append-only, hash-chained audit records to a JSONL file.

    Chain: record_hash = SHA256(prev_hash + record_json)
    """

    def __init__(
        self,
        session_id: str,
        policy_name: str,
        policy_hash: str,
        log_dir: str | None = None,
        log_args: bool = True,
    ):
        self.session_id = session_id
        self.policy_name = policy_name
        self.policy_hash = policy_hash
        self.log_args = log_args
        self._prev_hash = "0" * 64  # genesis sentinel

        if log_dir:
            log_path = Path(log_dir)
        else:
            log_path = Path.home() / ".pact" / "logs"

        log_path.mkdir(parents=True, exist_ok=True)
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        self._log_file = log_path / f"{today}.jsonl"

    @property
    def log_file(self) -> Path:
        return self._log_file

    def log(
        self,
        tool: str,
        args: dict,
        decision: str,
        reason: str,
        outcome: str = "executed",
    ) -> AuditRecord:
        """Append a single audit record and return it."""
        record_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "session_id": self.session_id,
            "policy_name": self.policy_name,
            "policy_hash": self.policy_hash,
            "tool": tool,
            "args": args if self.log_args else {},
            "decision": decision,
            "reason": reason,
            "outcome": outcome,
            "prev_hash": self._prev_hash,
        }

        # Chain hash — covers everything including prev_hash
        record_json = json.dumps(record_data, sort_keys=True)
        record_hash = hashlib.sha256(
            (self._prev_hash + record_json).encode()
        ).hexdigest()

        record_data["record_hash"] = record_hash
        self._prev_hash = record_hash

        with self._log_file.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record_data) + "\n")

        record = AuditRecord(**record_data)
        return record


def get_records(log_file: str | Path) -> list[AuditRecord]:
    """Read all audit records from a JSONL file."""
    log_file = Path(log_file)
    if not log_file.exists():
        return []
    records = []
    with log_file.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                records.append(AuditRecord(**data))
            except (json.JSONDecodeError, TypeError):
                continue
    return records


def verify_chain(records: list[AuditRecord]) -> list[int]:
    """Verify the hash chain. Returns indices of broken links (empty = valid)."""
    broken = []
    prev_hash = "0" * 64
    for i, rec in enumerate(records):
        if rec.prev_hash != prev_hash:
            broken.append(i)
        # Recompute expected hash
        record_data = {s: getattr(rec, s) for s in rec.__slots__ if s != "record_hash"}
        record_json = json.dumps(record_data, sort_keys=True)
        expected = hashlib.sha256((prev_hash + record_json).encode()).hexdigest()
        if rec.record_hash != expected:
            if i not in broken:
                broken.append(i)
        prev_hash = rec.record_hash
    return broken
