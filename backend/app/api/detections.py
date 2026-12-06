"""Detection endpoints: run engine, list/filter, detail with evidence, analyst review."""
from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from app.api.deps import get_conn
from app.api.errors import ApiError
from app.detect.engine import rule_catalog, run_detection
from app.schema import Severity

router = APIRouter(prefix="/api/v1/detections", tags=["detections"])
rules_router = APIRouter(prefix="/api/v1/detection-rules", tags=["detections"])

SEVERITY_RANK = ("CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
                 "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END")


def _row(r: sqlite3.Row) -> dict:
    d = dict(r)
    for key in ("mitre", "entities", "details", "rule_params"):
        if key in d:
            d[key] = json.loads(d[key])
    return d


class ReviewRequest(BaseModel):
    status: Literal["open", "confirmed", "false_positive"]
    note: str | None = Field(default=None, max_length=2000)


@rules_router.get("")
def list_rules():
    return {"items": rule_catalog()}


@router.post("/run")
def run(conn: Annotated[sqlite3.Connection, Depends(get_conn)]):
    return run_detection(conn)


@router.get("")
def list_detections(
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    rule_id: str | None = None,
    severity: Severity | None = None,
    status: Literal["open", "confirmed", "false_positive"] | None = None,
    event_id: Annotated[str | None, Query(description="Detections citing this event")] = None,
):
    where, params = [], []
    for col, val in (("rule_id", rule_id), ("severity", severity and severity.value),
                     ("status", status)):
        if val is not None:
            where.append(f"d.{col} = ?")
            params.append(val)
    if event_id is not None:
        where.append("EXISTS (SELECT 1 FROM detection_events x WHERE x.detection_id = "
                     "d.detection_id AND x.event_id = ?)")
        params.append(event_id)
    clause = f"WHERE {' AND '.join(where)}" if where else ""
    total = conn.execute(f"SELECT COUNT(*) FROM detections d {clause}", params).fetchone()[0]
    rows = conn.execute(
        f"SELECT d.*, (SELECT COUNT(*) FROM detection_events x WHERE x.detection_id = "
        f"d.detection_id) AS event_count FROM detections d {clause} "
        f"ORDER BY {SEVERITY_RANK} DESC, first_seen, detection_id LIMIT ? OFFSET ?",
        [*params, limit, offset]).fetchall()
    return {"items": [_row(r) for r in rows], "total": total, "limit": limit, "offset": offset}


def _fetch(conn: sqlite3.Connection, detection_id: str) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM detections WHERE detection_id = ?",
                       (detection_id,)).fetchone()
    if row is None:
        raise ApiError(404, "detection_not_found", f"No detection with id {detection_id!r}")
    return row


@router.get("/{detection_id}")
def get_detection(detection_id: str, conn: Annotated[sqlite3.Connection, Depends(get_conn)]):
    detection = _row(_fetch(conn, detection_id))
    events = conn.execute(
        "SELECT e.body FROM detection_events x JOIN events e ON e.event_id = x.event_id "
        "WHERE x.detection_id = ? ORDER BY e.timestamp, e.event_id", (detection_id,)).fetchall()
    detection["events"] = [json.loads(e["body"]) for e in events]
    return detection


@router.patch("/{detection_id}/review")
def review(detection_id: str, body: ReviewRequest,
           conn: Annotated[sqlite3.Connection, Depends(get_conn)]):
    """Analyst verdict (false positives stay stored and reviewable; nothing is deleted)."""
    _fetch(conn, detection_id)
    conn.execute("UPDATE detections SET status=?, review_note=?, reviewed_at=? WHERE detection_id=?",
                 (body.status, body.note, datetime.now(UTC).isoformat(), detection_id))
    conn.commit()
    return _row(_fetch(conn, detection_id))
