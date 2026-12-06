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

-- Detections are derived data: they reference events, never modify them.
CREATE TABLE IF NOT EXISTS detections (
    detection_id TEXT PRIMARY KEY,         -- deterministic: hash(rule_id + sorted event ids)
    rule_id      TEXT NOT NULL,
    title        TEXT NOT NULL,
    severity     TEXT NOT NULL,
    explanation  TEXT NOT NULL,
    mitre        TEXT NOT NULL,            -- JSON list of technique refs
    entities     TEXT NOT NULL,            -- JSON
    details      TEXT NOT NULL,            -- JSON
    rule_params  TEXT NOT NULL,            -- JSON: parameters in force when it fired
    first_seen   TEXT NOT NULL,
    last_seen    TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'open'
                 CHECK (status IN ('open', 'confirmed', 'false_positive')),
    review_note  TEXT,
    reviewed_at  TEXT,
    created_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_det_rule ON detections(rule_id);
CREATE INDEX IF NOT EXISTS idx_det_first ON detections(first_seen);

CREATE TABLE IF NOT EXISTS detection_events (
    detection_id TEXT NOT NULL REFERENCES detections(detection_id),
    event_id     TEXT NOT NULL REFERENCES events(event_id),
    PRIMARY KEY (detection_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_detev_event ON detection_events(event_id);

-- Incident candidates are derived data (rebuilt by the correlation run). Analyst fields
-- (status, notes) survive rebuilds.
CREATE TABLE IF NOT EXISTS incidents (
    incident_id  TEXT PRIMARY KEY,         -- hash of the earliest detected event
    title        TEXT NOT NULL,
    severity     TEXT NOT NULL,
    first_seen   TEXT NOT NULL,
    last_seen    TEXT NOT NULL,
    entities     TEXT NOT NULL,            -- JSON: users, hosts, ips
    event_count  INTEGER NOT NULL,
    status       TEXT NOT NULL DEFAULT 'new'
                 CHECK (status IN ('new', 'investigating', 'confirmed', 'dismissed')),
    notes        TEXT,
    params       TEXT NOT NULL,            -- JSON: correlation parameters in force
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inc_first ON incidents(first_seen);

CREATE TABLE IF NOT EXISTS incident_events (
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
    event_id    TEXT NOT NULL REFERENCES events(event_id),
    role        TEXT NOT NULL CHECK (role IN ('detected', 'context')),
    PRIMARY KEY (incident_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_incev_event ON incident_events(event_id);

CREATE TABLE IF NOT EXISTS incident_detections (
    incident_id  TEXT NOT NULL REFERENCES incidents(incident_id),
    detection_id TEXT NOT NULL REFERENCES detections(detection_id),
    PRIMARY KEY (incident_id, detection_id)
);

CREATE TABLE IF NOT EXISTS incident_edges (
    incident_id  TEXT NOT NULL REFERENCES incidents(incident_id),
    src_event_id TEXT NOT NULL REFERENCES events(event_id),
    dst_event_id TEXT NOT NULL REFERENCES events(event_id),
    score        REAL NOT NULL,
    reasons      TEXT NOT NULL,            -- JSON list: {type, weight, explanation}
    PRIMARY KEY (incident_id, src_event_id, dst_event_id)
);

-- Malformed records are reported, never silently dropped.
CREATE TABLE IF NOT EXISTS rejected_records (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id    TEXT NOT NULL REFERENCES ingestion_runs(run_id),
    raw_ref   TEXT NOT NULL,
    reason    TEXT NOT NULL
);
"""


def connect(path: Path | str) -> sqlite3.Connection:
    # FastAPI may run a request's dependency and its endpoint on different worker threads.
    # Each request owns its connection and uses it sequentially, so cross-thread use is safe.
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    conn.commit()
