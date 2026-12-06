"""Baseline for H1: simple time-window correlation with no entity reasoning.

Detection-cited events are clustered when consecutive ones are at most `window` seconds apart;
an incident is then every event (any host, any user) inside the cluster's span widened by
`window` on each side. This is what an analyst gets from "show me everything around that alert".
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta


def time_window_incidents(conn: sqlite3.Connection, window: float = 300.0) -> list[set[str]]:
    rows = conn.execute(
        "SELECT DISTINCT e.event_id, e.timestamp FROM events e JOIN detection_events x "
        "ON x.event_id = e.event_id JOIN detections d ON d.detection_id = x.detection_id "
        "WHERE d.status != 'false_positive' ORDER BY e.timestamp, e.event_id").fetchall()
    stamps = [datetime.fromisoformat(r["timestamp"]) for r in rows]
    clusters: list[list[datetime]] = []
    for ts in stamps:
        if clusters and (ts - clusters[-1][-1]).total_seconds() <= window:
            clusters[-1].append(ts)
        else:
            clusters.append([ts])
    pad = timedelta(seconds=window)
    return [
        {r["event_id"] for r in conn.execute(
            "SELECT event_id FROM events WHERE timestamp BETWEEN ? AND ?",
            ((c[0] - pad).isoformat(), (c[-1] + pad).isoformat()))}
        for c in clusters
    ]
