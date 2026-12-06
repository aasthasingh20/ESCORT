"""Incident, correlation, graph and overview endpoints."""
from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, Field

from app.api.deps import get_conn
from app.api.errors import ApiError
from app.correlate.engine import run_correlation
from app.graph.builder import build_graph, graph_to_dict
from app.investigate.engine import investigate
from app.reports.builder import build_report, render_html, render_markdown
from app.schema import Severity

router = APIRouter(prefix="/api/v1", tags=["incidents"])

SEVERITY_RANK = ("CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
                 "WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END")
Status = Literal["new", "investigating", "confirmed", "dismissed"]


class IncidentUpdate(BaseModel):
    status: Status
    notes: str | None = Field(default=None, max_length=5000)


def _inc(r: sqlite3.Row) -> dict:
    d = dict(r)
    d["entities"] = json.loads(d["entities"])
    d["params"] = json.loads(d["params"]) if "params" in d else None
    return d


def _fetch(conn: sqlite3.Connection, incident_id: str) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
    if row is None:
        raise ApiError(404, "incident_not_found", f"No incident with id {incident_id!r}")
    return row


@router.post("/correlation/run")
def run(conn: Annotated[sqlite3.Connection, Depends(get_conn)]):
    return run_correlation(conn)


@router.get("/incidents")
def list_incidents(
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    status: Status | None = None,
    severity: Severity | None = None,
):
    where, params = [], []
    for col, val in (("status", status), ("severity", severity and severity.value)):
        if val is not None:
            where.append(f"{col} = ?")
            params.append(val)
    clause = f"WHERE {' AND '.join(where)}" if where else ""
    total = conn.execute(f"SELECT COUNT(*) FROM incidents {clause}", params).fetchone()[0]
    rows = conn.execute(
        f"SELECT i.*, (SELECT COUNT(*) FROM incident_detections d WHERE d.incident_id = "
        f"i.incident_id) AS detection_count FROM incidents i {clause} "
        f"ORDER BY {SEVERITY_RANK} DESC, first_seen, incident_id LIMIT ? OFFSET ?",
        [*params, limit, offset]).fetchall()
    items = []
    for r in rows:
        d = dict(r)
        d["entities"] = json.loads(d["entities"])
        d.pop("params", None)
        items.append(d)
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: str, conn: Annotated[sqlite3.Connection, Depends(get_conn)]):
    inc = _inc(_fetch(conn, incident_id))
    events = conn.execute(
        "SELECT e.body, ie.role FROM incident_events ie JOIN events e ON e.event_id = ie.event_id "
        "WHERE ie.incident_id = ? ORDER BY e.timestamp, e.event_id", (incident_id,)).fetchall()
    cited: dict[str, list[str]] = {}
    for r in conn.execute(
            "SELECT x.event_id, x.detection_id FROM detection_events x JOIN incident_detections i "
            "ON i.detection_id = x.detection_id WHERE i.incident_id = ?", (incident_id,)):
        cited.setdefault(r["event_id"], []).append(r["detection_id"])
    inc["events"] = [
        {**json.loads(e["body"]), "role": e["role"],
         "detection_ids": sorted(cited.get(json.loads(e["body"])["event_id"], []))}
        for e in events]
    inc["detections"] = [dict(d) | {"mitre": json.loads(d["mitre"])} for d in conn.execute(
        "SELECT d.detection_id, d.rule_id, d.title, d.severity, d.explanation, d.mitre, d.status, "
        "d.first_seen, d.last_seen FROM detections d JOIN incident_detections i "
        "ON i.detection_id = d.detection_id WHERE i.incident_id = ? "
        f"ORDER BY {SEVERITY_RANK} DESC, d.first_seen", (incident_id,))]
    inc["relationships"] = [
        {"src": r["src_event_id"], "dst": r["dst_event_id"], "score": r["score"],
         "reasons": json.loads(r["reasons"])}
        for r in conn.execute("SELECT * FROM incident_edges WHERE incident_id = ? "
                              "ORDER BY src_event_id, dst_event_id", (incident_id,))]
    return inc


@router.patch("/incidents/{incident_id}")
def update_incident(incident_id: str, body: IncidentUpdate,
                    conn: Annotated[sqlite3.Connection, Depends(get_conn)]):
    """Analyst status/notes. Survives correlation re-runs."""
    _fetch(conn, incident_id)
    conn.execute("UPDATE incidents SET status=?, notes=?, updated_at=? WHERE incident_id=?",
                 (body.status, body.notes, datetime.now(UTC).isoformat(), incident_id))
    conn.commit()
    return _inc(_fetch(conn, incident_id))


@router.get("/incidents/{incident_id}/graph")
def get_graph(incident_id: str, conn: Annotated[sqlite3.Connection, Depends(get_conn)]):
    graph = build_graph(conn, incident_id)
    if graph is None:
        raise ApiError(404, "incident_not_found", f"No incident with id {incident_id!r}")
    return graph_to_dict(graph, incident_id)


@router.get("/incidents/{incident_id}/investigation")
def get_investigation(incident_id: str, conn: Annotated[sqlite3.Connection, Depends(get_conn)]):
    """Competing hypotheses with cited supporting/contradicting evidence and gaps. Computed
    on demand from stored data, so it always reflects current detections and analyst reviews."""
    result = investigate(conn, incident_id)
    if result is None:
        raise ApiError(404, "incident_not_found", f"No incident with id {incident_id!r}")
    return result


@router.get("/incidents/{incident_id}/report")
def get_report(incident_id: str, conn: Annotated[sqlite3.Connection, Depends(get_conn)],
               format: Literal["md", "html", "json"] = "md", download: bool = False):
    """Incident report as Markdown, standalone HTML (print to PDF from a browser) or JSON."""
    report = build_report(conn, incident_id)
    if report is None:
        raise ApiError(404, "incident_not_found", f"No incident with id {incident_id!r}")
    if format == "json":
        return report
    body, media = ((render_markdown(report), "text/markdown; charset=utf-8") if format == "md"
                   else (render_html(report), "text/html; charset=utf-8"))
    headers = {"X-Content-Type-Options": "nosniff"}
    if format == "html":  # logs are untrusted: forbid scripts even if escaping were ever bypassed
        headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'"
    if download:
        headers["Content-Disposition"] = f'attachment; filename="report-{incident_id}.{format}"'
    return Response(body, media_type=media, headers=headers)


@router.get("/overview")
def overview(conn: Annotated[sqlite3.Connection, Depends(get_conn)]):
    one = lambda sql, *a: conn.execute(sql, a).fetchone()[0]
    by_source = {r["source"]: r["n"] for r in conn.execute(
        "SELECT source, COUNT(*) n FROM events GROUP BY source")}
    return {
        "total_events": one("SELECT COUNT(*) FROM events"),
        "events_by_source": by_source,
        "total_detections": one("SELECT COUNT(*) FROM detections"),
        "critical_detections": one("SELECT COUNT(*) FROM detections WHERE severity='critical' "
                                   "AND status != 'false_positive'"),
        "open_detections": one("SELECT COUNT(*) FROM detections WHERE status='open'"),
        "active_incidents": one("SELECT COUNT(*) FROM incidents "
                                "WHERE status IN ('new','investigating')"),
        "incidents_by_status": {r["status"]: r["n"] for r in conn.execute(
            "SELECT status, COUNT(*) n FROM incidents GROUP BY status")},
        "recent_ingestions": [dict(r) for r in conn.execute(
            "SELECT run_id, file_name, source, started_at, total_records, accepted, rejected, "
            "status FROM ingestion_runs ORDER BY started_at DESC LIMIT 5")],
        "recent_incidents": [{**dict(r), "entities": json.loads(r["entities"])}
                             for r in conn.execute(
            "SELECT incident_id, title, severity, status, first_seen, event_count, entities "
            f"FROM incidents ORDER BY {SEVERITY_RANK} DESC, first_seen DESC LIMIT 5")],
    }
