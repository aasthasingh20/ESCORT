"""SQLite persistence. Plain sqlite3 keeps the footprint small; swap for PostgreSQL later."""
from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS ingestion_runs (
    run_id        TEXT PRIMARY KEY,
    file_name     TEXT NOT NULL,
    file_sha256   TEXT NOT NULL,
    source        TEXT NOT NULL,
    started_at    TEXT NOT NULL,
    total_records INTEGER NOT NULL DEFAULT 0,
    accepted      INTEGER NOT NULL DEFAULT 0,
    rejected      INTEGER NOT NULL DEFAULT 0,
    status        TEXT NOT NULL            -- completed | failed | duplicate
);
CREATE INDEX IF NOT EXISTS idx_runs_file ON ingestion_runs(file_sha256);

CREATE TABLE IF NOT EXISTS events (
    event_id    TEXT PRIMARY KEY,
    run_id      TEXT NOT NULL REFERENCES ingestion_runs(run_id),
    timestamp   TEXT NOT NULL,
    source      TEXT NOT NULL,
    event_type  TEXT NOT NULL,
    hostname    TEXT,
    username    TEXT,
    severity    TEXT NOT NULL,
    raw_ref     TEXT NOT NULL,
    raw_hash    TEXT NOT NULL,
    body        TEXT NOT NULL              -- full normalized Event as JSON
);
CREATE INDEX IF NOT EXISTS idx_events_ts   ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_user ON events(username);
CREATE INDEX IF NOT EXISTS idx_events_host ON events(hostname);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);

-- Malformed records are reported, never silently dropped.
CREATE TABLE IF NOT EXISTS rejected_records (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id    TEXT NOT NULL REFERENCES ingestion_runs(run_id),
    raw_ref   TEXT NOT NULL,
    reason    TEXT NOT NULL
);
"""


def connect(path: Path | str) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    conn.commit()
