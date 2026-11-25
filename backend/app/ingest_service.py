"""Ingestion orchestration: raw store -> parser -> normalized events -> SQLite."""
from __future__ import annotations

import sqlite3
import uuid
from dataclasses import asdict, dataclass
from datetime import UTC, datetime

from app.ingest import ParseError, get_parser
from app.raw_store import RawStore, sha256_bytes
from app.schema import Event, Source

BATCH_SIZE = 1000


@dataclass
class IngestSummary:
    run_id: str
    file_name: str
    file_sha256: str
    source: str
    status: str  # completed | duplicate | failed
    total_records: int = 0
    accepted: int = 0
    rejected: int = 0
    duplicate_of_run: str | None = None
    error: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def make_event_id(raw_ref: str) -> str:
    """Deterministic: the same raw record always yields the same event id."""
    return "ev_" + sha256_bytes(raw_ref.encode())[:16]


def _insert_run(conn: sqlite3.Connection, s: IngestSummary) -> None:
    conn.execute(
        "INSERT INTO ingestion_runs(run_id,file_name,file_sha256,source,started_at,"
        "total_records,accepted,rejected,status) VALUES (?,?,?,?,?,?,?,?,?)",
        (s.run_id, s.file_name, s.file_sha256, s.source, datetime.now(UTC).isoformat(),
         s.total_records, s.accepted, s.rejected, s.status),
    )


def ingest_file(
    conn: sqlite3.Connection,
    store: RawStore,
    file_name: str,
    content: bytes,
    source: Source,
    **parser_options,
) -> IngestSummary:
    """Ingest one file. Re-ingesting identical bytes is a safe no-op recorded as 'duplicate'.
    Invalid options raise ValueError before anything is stored."""
    parser = get_parser(source, **parser_options)
    stored = store.put_file(content)
    summary = IngestSummary(str(uuid.uuid4()), file_name, stored.file_sha256, source.value,
                            "completed")

    prior = conn.execute(
        "SELECT run_id FROM ingestion_runs WHERE file_sha256=? AND source=? AND status='completed'",
        (stored.file_sha256, source.value),
    ).fetchone()
    if prior:
        summary.status, summary.duplicate_of_run = "duplicate", prior["run_id"]
        _insert_run(conn, summary)
        conn.commit()
        return summary

    _insert_run(conn, summary)  # parent row first (FK); counts are updated at the end
    try:
        lines = ((i, ln) for i, ln in enumerate(content.splitlines(), start=1) if ln.strip())
        batch: list[tuple] = []
        for line_no, result in parser.parse(lines):
            summary.total_records += 1
            raw_ref = f"{stored.file_sha256}:{line_no}"
            if isinstance(result, ParseError):
                summary.rejected += 1
                conn.execute(
                    "INSERT INTO rejected_records(run_id,raw_ref,reason) VALUES (?,?,?)",
                    (summary.run_id, raw_ref, str(result)),
                )
                continue
            event = Event(
                event_id=make_event_id(raw_ref),
                timestamp=result.timestamp,
                timestamp_original=result.timestamp_original,
                source=source,
                event_type=result.event_type,
                hostname=result.hostname,
                username=result.username,
                process=result.process,
                network=result.network,
                file=result.file,
                raw_ref=raw_ref,
                raw_hash=sha256_bytes(store.get_record(raw_ref)),
                extra=result.extra,
            )
            summary.accepted += 1
            batch.append((
                event.event_id, summary.run_id, event.timestamp.isoformat(), source.value,
                event.event_type, event.hostname, event.username, event.severity.value,
                event.raw_ref, event.raw_hash, event.model_dump_json(),
            ))
            if len(batch) >= BATCH_SIZE:
                _flush(conn, batch)
        _flush(conn, batch)
    except Exception as exc:  # noqa: BLE001 - any failure must be recorded, not crash; parser-level failure (e.g. unreadable CSV header)
        conn.rollback()
        summary.status, summary.error = "failed", f"{type(exc).__name__}: {exc}"
        summary.accepted = summary.rejected = summary.total_records = 0
        _insert_run(conn, summary)  # the rollback removed the provisional row; record the failure
        conn.commit()
        return summary

    conn.execute(
        "UPDATE ingestion_runs SET total_records=?, accepted=?, rejected=? WHERE run_id=?",
        (summary.total_records, summary.accepted, summary.rejected, summary.run_id),
    )
    conn.commit()
    return summary


def _flush(conn: sqlite3.Connection, batch: list[tuple]) -> None:
    if batch:
        conn.executemany(
            "INSERT OR IGNORE INTO events(event_id,run_id,timestamp,source,event_type,hostname,"
            "username,severity,raw_ref,raw_hash,body) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            batch,
        )
        batch.clear()
