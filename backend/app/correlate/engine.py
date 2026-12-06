"""Groups events into incident candidates and persists them (FR-04).

Seeds are events cited by detections that an analyst has not marked as false positives.
Context events (same host, near a seed) are pulled in only when a scored relationship links
them to a seed. Candidates are the connected components of the edges scoring >= min_score.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from bisect import bisect_left
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import networkx as nx

from app.correlate.relations import Relations, combine, merge_params, time_key
from app.schema import Event, Severity

SEVERITY_ORDER = [s.value for s in (Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH,
                                    Severity.CRITICAL)]


@dataclass
class IncidentCandidate:
    incident_id: str
    title: str
    severity: str
    first_seen: datetime
    last_seen: datetime
    entities: dict
    events: dict[str, str]  # event_id -> 'detected' | 'context'
    detection_ids: list[str]
    edges: list[dict] = field(default_factory=list)


def _chunks(items: list[str], size: int = 500):
    for i in range(0, len(items), size):
        yield items[i:i + size]


def _load_events_by_id(conn: sqlite3.Connection, ids: list[str]) -> list[Event]:
    out = []
    for chunk in _chunks(ids):
        marks = ",".join("?" * len(chunk))
        rows = conn.execute(f"SELECT body FROM events WHERE event_id IN ({marks})", chunk)
        out += [Event.model_validate_json(r["body"]) for r in rows]
    return out


def _load_context(conn: sqlite3.Connection, seeds: list[Event], window: float) -> list[Event]:
    """Same-host events within `window` seconds of any seed (bounded, SQL-filtered)."""
    stamps_by_host: dict[str, list[datetime]] = {}
    for s in seeds:
        if s.hostname:
            stamps_by_host.setdefault(s.hostname, []).append(s.timestamp)
    delta, out = timedelta(seconds=window), []
    for host, stamps in sorted(stamps_by_host.items()):
        stamps.sort()
        rows = conn.execute(
            "SELECT body FROM events WHERE hostname = ? AND timestamp BETWEEN ? AND ?",
            (host, (stamps[0] - delta).isoformat(), (stamps[-1] + delta).isoformat()))
        for r in rows:
            e = Event.model_validate_json(r["body"])
            i = bisect_left(stamps, e.timestamp)
            if any(abs((e.timestamp - s).total_seconds()) <= window for s in stamps[max(0, i - 1):i + 1]):
                out.append(e)
    return out


def _entities(events: list[Event]) -> dict:
    users = sorted({e.username for e in events if e.username})
    hosts = sorted({e.hostname for e in events if e.hostname})
    ips = sorted({ip for e in events if e.network for ip in (e.network.src_ip, e.network.dst_ip) if ip})
    return {"users": users[:25], "hosts": hosts[:25], "ips": ips[:25]}


def correlate(conn: sqlite3.Connection, overrides: dict | None = None) -> list[IncidentCandidate]:
    params = merge_params(overrides)
    dets = conn.execute(
        "SELECT detection_id, severity, title, first_seen FROM detections "
        "WHERE status != 'false_positive' ORDER BY first_seen, detection_id").fetchall()
    if not dets:
        return []
    det_events: dict[str, list[str]] = {d["detection_id"]: [] for d in dets}
    for r in conn.execute("SELECT detection_id, event_id FROM detection_events"):
        if r["detection_id"] in det_events:
            det_events[r["detection_id"]].append(r["event_id"])
    seed_ids = sorted({eid for ids in det_events.values() for eid in ids})
    seeds = _load_events_by_id(conn, seed_ids)
    context = _load_context(conn, seeds, float(params["context_window_seconds"]))
    rel = Relations(seeds + context, set(seed_ids), list(det_events.values()), params)
    edges = rel.compute()

    graph = nx.Graph()
    graph.add_nodes_from(seed_ids)
    scored = {}
    for (a, b), reasons in edges.items():
        score = combine([r["weight"] for r in reasons])
        if score >= float(params["min_score"]):
            graph.add_edge(a, b)
            scored[(a, b)] = {"score": score, "reasons": reasons}

    seed_set = set(seed_ids)
    out = []
    for component in nx.connected_components(graph):
        members = sorted((rel.by_id[i] for i in component), key=time_key)
        roles = {e.event_id: ("detected" if e.event_id in seed_set else "context") for e in members}
        cdets = sorted((d for d in dets if set(det_events[d["detection_id"]]) & component),
                       key=lambda d: (-SEVERITY_ORDER.index(d["severity"]), d["first_seen"],
                                      d["detection_id"]))
        top = cdets[0]
        hosts = sorted({e.hostname for e in members if e.hostname})
        title = top["title"] + (f" on {hosts[0]}" if hosts else "")
        extra = len({d["title"] for d in cdets}) - 1
        if extra:
            title += f" (+{extra} more detection type{'s' if extra > 1 else ''})"
        first_detected = next(e for e in members if roles[e.event_id] == "detected")
        out.append(IncidentCandidate(
            incident_id="inc_" + hashlib.sha256(first_detected.event_id.encode()).hexdigest()[:12],
            title=title, severity=top["severity"], first_seen=members[0].timestamp,
            last_seen=members[-1].timestamp, entities=_entities(members), events=roles,
            detection_ids=sorted(d["detection_id"] for d in cdets),
            edges=[{"src": a, "dst": b, **v} for (a, b), v in sorted(scored.items())
                   if a in component and b in component]))
    out.sort(key=lambda c: (c.first_seen, c.incident_id))
    return out


def run_correlation(conn: sqlite3.Connection, overrides: dict | None = None) -> dict:
    """Rebuild incident candidates. Analyst status/notes on an incident survive a rebuild;
    stale candidates nobody has touched are removed (they are derived data, not evidence)."""
    params = merge_params(overrides)
    candidates = correlate(conn, overrides)
    now = datetime.now(UTC).isoformat()
    existing = {r["incident_id"]: r for r in conn.execute("SELECT * FROM incidents")}
    new = updated = 0
    for c in candidates:
        if c.incident_id in existing:
            updated += 1
            conn.execute(
                "UPDATE incidents SET title=?, severity=?, first_seen=?, last_seen=?, entities=?, "
                "event_count=?, params=?, updated_at=? WHERE incident_id=?",
                (c.title, c.severity, c.first_seen.isoformat(), c.last_seen.isoformat(),
                 json.dumps(c.entities), len(c.events), json.dumps(params), now, c.incident_id))
            for table in ("incident_events", "incident_detections", "incident_edges"):
                conn.execute(f"DELETE FROM {table} WHERE incident_id = ?", (c.incident_id,))
        else:
            new += 1
            conn.execute(
                "INSERT INTO incidents(incident_id,title,severity,first_seen,last_seen,entities,"
                "event_count,params,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (c.incident_id, c.title, c.severity, c.first_seen.isoformat(),
                 c.last_seen.isoformat(), json.dumps(c.entities), len(c.events),
                 json.dumps(params), now, now))
        conn.executemany("INSERT INTO incident_events VALUES (?,?,?)",
                         [(c.incident_id, eid, role) for eid, role in c.events.items()])
        conn.executemany("INSERT INTO incident_detections VALUES (?,?)",
                         [(c.incident_id, d) for d in c.detection_ids])
        conn.executemany(
            "INSERT INTO incident_edges VALUES (?,?,?,?,?)",
            [(c.incident_id, e["src"], e["dst"], e["score"], json.dumps(e["reasons"]))
             for e in c.edges])
    keep = {c.incident_id for c in candidates}
    removed = 0
    for iid, row in existing.items():
        if iid not in keep and row["status"] == "new" and not row["notes"]:
            for table in ("incident_events", "incident_detections", "incident_edges"):
                conn.execute(f"DELETE FROM {table} WHERE incident_id = ?", (iid,))
            conn.execute("DELETE FROM incidents WHERE incident_id = ?", (iid,))
            removed += 1
    conn.commit()
    return {"incidents": len(candidates), "new": new, "updated": updated, "removed_stale": removed}
