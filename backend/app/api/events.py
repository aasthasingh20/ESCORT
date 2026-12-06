"""Event endpoints: ingest, list (filter + paginate), detail with raw-evidence verification."""
from __future__ import annotations

import json
import ntpath
import sqlite3
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile

from app.api.deps import get_conn, get_store
from app.api.errors import ApiError
from app.ingest_service import ingest_file
from app.raw_store import RawStore
from app.schema import Severity, Source

router = APIRouter(prefix="/api/v1/events", tags=["events"])

MAX_UPLOAD_BYTES = 25 * 1024 * 1024

# Event severity is derived from the (non-false-positive) detections that cite the event.
SEVERITY_NAMES = ["info", "low", "medium", "high", "critical"]
_CITING = ("FROM detection_events x JOIN detections d ON d.detection_id = x.detection_id "
           "WHERE x.event_id = events.event_id AND d.status != 'false_positive'")
DETECTION_RANK_SQL = (
    "COALESCE((SELECT MAX(CASE d.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
    f"WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) {_CITING}), 0)")
DETECTION_COUNT_SQL = f"(SELECT COUNT(*) {_CITING})"


def _utc_iso(dt: datetime) -> str:
    return (dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)).isoformat()


@router.post("/ingest", status_code=201)
def ingest(
    request: Request,
    file: Annotated[UploadFile, File(description="Log file to import")],
    source: Annotated[Source, Form()],
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    store: Annotated[RawStore, Depends(get_store)],
    default_year: Annotated[int | None, Form(ge=1970, le=2100)] = None,
):
    """Upload content is untrusted data: it is stored and parsed, never executed."""
    content = file.file.read(MAX_UPLOAD_BYTES + 1)
    if len(content) > MAX_UPLOAD_BYTES:
        raise ApiError(413, "file_too_large", f"Upload exceeds {MAX_UPLOAD_BYTES} bytes")
    if not content.strip():
        raise ApiError(422, "empty_file", "Uploaded file is empty")
    if source == Source.LINUX_AUTH and default_year is None:
        raise ApiError(422, "missing_default_year",
                       "linux_auth requires default_year (syslog timestamps carry no year)")
    options = {"default_year": default_year} if default_year is not None else {}
    name = ntpath.basename((file.filename or "upload").replace("/", "\\")) or "upload"
    try:
        summary = ingest_file(conn, store, name, content, source, **options)
    except ValueError as exc:
        raise ApiError(422, "invalid_ingest_options", str(exc)) from exc
    return summary.to_dict()


@router.get("")
def list_events(
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    source: Source | None = None,
    severity: Severity | None = None,
    event_type: str | None = None,
    hostname: str | None = None,
    username: str | None = None,
    run_id: str | None = None,
    q: Annotated[str | None, Query(max_length=200, description="Substring search")] = None,
    start: datetime | None = None,
    end: datetime | None = None,
):
    where, params = [], []
    for column, value in (("source", source and source.value), ("event_type", event_type),
                          ("hostname", hostname), ("username", username), ("run_id", run_id)):
        if value is not None:
            where.append(f"{column} = ?")
            params.append(value)
    if severity is not None:  # derived from detections; stored events stay immutable
        where.append(f"{DETECTION_RANK_SQL} = ?")
        params.append(SEVERITY_NAMES.index(severity.value))
    if start is not None:
        where.append("timestamp >= ?")
        params.append(_utc_iso(start))
    if end is not None:
        where.append("timestamp <= ?")
        params.append(_utc_iso(end))
    if q:
        escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        where.append("body LIKE ? ESCAPE '\\'")
        params.append(f"%{escaped}%")
    clause = f"WHERE {' AND '.join(where)}" if where else ""
    total = conn.execute(f"SELECT COUNT(*) FROM events {clause}", params).fetchone()[0]
    rows = conn.execute(
        f"SELECT body, {DETECTION_RANK_SQL} AS sev_rank, {DETECTION_COUNT_SQL} AS det_count "
        f"FROM events {clause} ORDER BY timestamp, event_id LIMIT ? OFFSET ?",
        [*params, limit, offset],
    ).fetchall()
    items = [{**json.loads(r["body"]), "detection_severity": SEVERITY_NAMES[r["sev_rank"]],
              "detection_count": r["det_count"]} for r in rows]
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/{event_id}")
def get_event(
    event_id: str,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    store: Annotated[RawStore, Depends(get_store)],
):
    row = conn.execute("SELECT body, raw_ref, raw_hash FROM events WHERE event_id = ?",
                       (event_id,)).fetchone()
    if row is None:
        raise ApiError(404, "event_not_found", f"No event with id {event_id!r}")
    try:
        raw = store.get_record(row["raw_ref"]).decode("utf-8", errors="replace")
    except (FileNotFoundError, IndexError, ValueError):
        raw = None  # raw evidence missing: reported explicitly, never invented
    cited_by = conn.execute(
        "SELECT d.detection_id, d.rule_id, d.title, d.severity, d.status FROM detections d "
        "JOIN detection_events x ON x.detection_id = d.detection_id WHERE x.event_id = ? "
        "ORDER BY d.first_seen, d.detection_id", (event_id,)).fetchall()
    return {
        "event": json.loads(row["body"]),
        "detections": [dict(d) for d in cited_by],
        "raw_record": raw,
        "integrity_verified": store.verify_record(row["raw_ref"], row["raw_hash"]),
    }
