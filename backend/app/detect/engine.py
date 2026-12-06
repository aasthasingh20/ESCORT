"""Runs rules over stored events and persists detections idempotently."""
from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime

from app.detect.models import Detection
from app.detect.rules import ALL_RULES, Rule
from app.schema import Event


def build_rules(config: dict[str, dict] | None = None) -> list[Rule]:
    """Instantiate every rule; `config` maps rule_id -> parameter overrides."""
    config = dict(config or {})
    rules = [cls(**config.pop(cls.rule_id, {})) for cls in ALL_RULES]
    if config:
        raise ValueError(f"config for unknown rule(s): {sorted(config)}")
    return rules


def rule_catalog() -> list[dict]:
    return [r.metadata() for r in build_rules()]


def load_events(conn: sqlite3.Connection, event_types: tuple[str, ...]) -> list[Event]:
    marks = ",".join("?" * len(event_types))
    rows = conn.execute(
        f"SELECT body FROM events WHERE event_type IN ({marks}) ORDER BY timestamp, event_id",
        event_types)
    return [Event.model_validate_json(r["body"]) for r in rows]


def run_rules(conn: sqlite3.Connection, rules: list[Rule]) -> list[tuple[Rule, Detection]]:
    """Evaluate without persisting (used by tests and the evaluation harness)."""
    found = []
    for rule in rules:
        found += [(rule, d) for d in rule.evaluate(load_events(conn, rule.event_types))]
    return found


def run_detection(conn: sqlite3.Connection, rules: list[Rule] | None = None) -> dict:
    """Idempotent: a detection already stored keeps its id and its analyst review status."""
    rules = rules if rules is not None else build_rules()
    now = datetime.now(UTC).isoformat()
    new = existing = 0
    per_rule: dict[str, int] = {}
    current: set[str] = set()
    for rule, d in run_rules(conn, rules):
        current.add(d.detection_id)
        per_rule[rule.rule_id] = per_rule.get(rule.rule_id, 0) + 1
        cur = conn.execute(
            "INSERT OR IGNORE INTO detections(detection_id,rule_id,title,severity,explanation,"
            "mitre,entities,details,rule_params,first_seen,last_seen,created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (d.detection_id, d.rule_id, d.title, d.severity.value, d.explanation,
             json.dumps(list(d.mitre)), json.dumps(d.entities, default=str),
             json.dumps(d.details, default=str), json.dumps(rule.params, default=list),
             d.first_seen.isoformat(), d.last_seen.isoformat(), now))
        if cur.rowcount:
            new += 1
            conn.executemany("INSERT OR IGNORE INTO detection_events VALUES (?,?)",
                             [(d.detection_id, eid) for eid in d.event_ids])
        else:
            existing += 1
    removed = _prune_superseded(conn, [r.rule_id for r in rules], current)
    conn.commit()
    return {"rules_run": len(rules), "detections_found": new + existing, "new": new,
            "already_existing": existing, "removed_superseded": removed, "by_rule": per_rule}


def _prune_superseded(conn: sqlite3.Connection, rule_ids: list[str], current: set[str]) -> int:
    """Detection ids derive from their events, so new data (e.g. a longer brute-force burst)
    yields a new detection and orphans the old one. Remove such orphans for the rules that just
    ran, but only if an analyst never touched them: reviewed detections are kept as history."""
    marks = ",".join("?" * len(rule_ids))
    stale = [r["detection_id"] for r in conn.execute(
        f"SELECT detection_id FROM detections WHERE status = 'open' AND review_note IS NULL "
        f"AND rule_id IN ({marks})", rule_ids) if r["detection_id"] not in current]
    for i in range(0, len(stale), 500):
        chunk = stale[i:i + 500]
        m = ",".join("?" * len(chunk))
        for table in ("incident_detections", "detection_events", "detections"):
            conn.execute(f"DELETE FROM {table} WHERE detection_id IN ({m})", chunk)
    return len(stale)
