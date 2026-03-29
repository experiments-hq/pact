"""SQLite persistence for the Pact control-plane server."""

from __future__ import annotations

from pathlib import Path

import aiosqlite

DB_PATH = Path.home() / ".pact" / "pact.db"

_CREATE_TABLES = """
CREATE TABLE IF NOT EXISTS policies (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL UNIQUE,
    path        TEXT    NOT NULL,
    hash        TEXT    NOT NULL,
    description TEXT,
    version     TEXT    NOT NULL DEFAULT '1.0',
    rules_count INTEGER NOT NULL DEFAULT 0,
    always_deny_count INTEGER NOT NULL DEFAULT 0,
    always_allow_count INTEGER NOT NULL DEFAULT 0,
    has_filesystem  INTEGER NOT NULL DEFAULT 0,
    has_egress      INTEGER NOT NULL DEFAULT 0,
    sandbox_root    TEXT,
    tags        TEXT    NOT NULL DEFAULT '',
    loaded_at   TEXT    NOT NULL DEFAULT (datetime('now'))
);
"""


async def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    async with aiosqlite.connect(DB_PATH) as db:
        await db.executescript(_CREATE_TABLES)
        await db.commit()


async def get_db() -> aiosqlite.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = await aiosqlite.connect(DB_PATH)
    db.row_factory = aiosqlite.Row
    return db
