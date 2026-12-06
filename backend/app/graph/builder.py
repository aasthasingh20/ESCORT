"""Evidence graph for one incident (FR-05), built deterministically from stored data.

Node types: user, host, ip, process, file, event, incident.
Every edge says how it was derived and which events support it:
  kind "observed" - read directly from fields of the cited events
  kind "inferred" - produced by correlation; carries a score and the reasons for it
Nothing here is invented: if no event supports a relationship, the edge does not exist.
"""
from __future__ import annotations

import json
import sqlite3

import networkx as nx

from app.schema import Event

SEV = ["info", "low", "medium", "high", "critical"]


class GraphBuilder:
    def __init__(self, incident_id: str):
        self.incident_id = incident_id
        self.g = nx.MultiDiGraph()
        self.inc = f"incident:{incident_id}"

    def entity(self, ntype: str, key: str, label: str, e: Event, **attrs) -> str:
        nid = f"{ntype}:{key}"
        if nid not in self.g:
            self.g.add_node(nid, id=nid, type=ntype, label=label, evidence_event_ids=[],
                            first_seen=e.timestamp.isoformat(), last_seen=e.timestamp.isoformat(),
                            **attrs)
        node = self.g.nodes[nid]
        if e.event_id not in node["evidence_event_ids"]:
            node["evidence_event_ids"].append(e.event_id)
        node["first_seen"] = min(node["first_seen"], e.timestamp.isoformat())
        node["last_seen"] = max(node["last_seen"], e.timestamp.isoformat())
        return nid

    def rel(self, src: str, dst: str, rtype: str, e: Event, derivation: str, explanation: str,
            detail: str | None = None) -> None:
        key = f"{rtype}|{derivation}"
        if not self.g.has_edge(src, dst, key):
            self.g.add_edge(src, dst, key=key, id=f"{src}->{dst}:{key}", source=src, target=dst,
                            type=rtype, kind="observed", derivation=derivation,
                            explanation=explanation, detail=detail, evidence_event_ids=[],
                            score=None, reasons=None)
        ev_ids = self.g.edges[src, dst, key]["evidence_event_ids"]
        if e.event_id not in ev_ids:
            ev_ids.append(e.event_id)

    # ---- per-event entity extraction ----------------------------------------
    def process_node(self, e: Event, pid, name, host) -> str | None:
        if pid is None and not name:
            return None
        key = f"{host}:{pid}:{name}" if pid is not None else f"{host}:{name}"
        label = f"{name or '?'}" + (f" ({pid})" if pid is not None else "")
        return self.entity("process", key, label, e, host=host, pid=pid, name=name)

    def add_event_entities(self, e: Event) -> None:
        host = e.hostname
        user = self.entity("user", e.username, e.username, e) if e.username else None
        host_n = self.entity("host", host, host, e) if host else None
        t = e.event_type
        if t == "auth.success" and user and host_n:
            self.rel(user, host_n, "logged into", e, "auth.success: username + hostname",
                     f"{e.username} authenticated successfully on {host}.")
        if t in ("auth.success", "auth.failure", "auth.invalid_user") and e.network \
                and e.network.src_ip and user:
            ip = self.entity("ip", e.network.src_ip, e.network.src_ip, e)
            detail = "successful login" if t == "auth.success" else "failed login attempt"
            self.rel(ip, user, "associated with", e, f"{t}: src_ip + username",
                     f"{detail} for {e.username} from {e.network.src_ip}.", detail)
        if t in ("process.create", "network.connect", "file.create", "privilege.sudo") and e.process:
            proc = self.process_node(e, e.process.pid, e.process.name, host)
            if proc and t == "process.create":
                if user:
                    self.rel(user, proc, "executed", e, "process.create: username + process",
                             f"{e.username} started {e.process.name} on {host}.")
                parent = self.process_node(e, e.process.ppid, e.process.parent_name, host)
                if parent:
                    self.rel(parent, proc, "executed", e, "process.create: parent -> child",
                             f"{e.process.parent_name or 'parent'} started {e.process.name}.")
            if proc and t == "privilege.sudo" and user:
                self.rel(user, proc, "executed", e, "privilege.sudo: username + command",
                         f"{e.username} ran '{e.process.command_line}' via sudo.")
            if proc and t == "network.connect" and e.network and e.network.dst_ip:
                dst = self.entity("ip", e.network.dst_ip, e.network.dst_ip, e)
                self.rel(proc, dst, "connected to", e, "network.connect: process -> dst_ip",
                         f"{e.process.name} connected to {e.network.dst_ip}:{e.network.dst_port}.")
            if proc and t == "file.create" and e.file and e.file.path:
                f = self.entity("file", e.file.path, e.file.path.rsplit("\\", 1)[-1], e,
                                path=e.file.path)
                self.rel(proc, f, "created", e, "file.create: process -> file",
                         f"{e.process.name} created {e.file.path}.")


def build_graph(conn: sqlite3.Connection, incident_id: str) -> nx.MultiDiGraph | None:
    inc = conn.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
    if inc is None:
        return None
    b = GraphBuilder(incident_id)
    b.g.add_node(b.inc, id=b.inc, type="incident", label=inc["title"], severity=inc["severity"],
                 status=inc["status"], evidence_event_ids=[], first_seen=inc["first_seen"],
                 last_seen=inc["last_seen"])

    rows = conn.execute(
        "SELECT e.body, e.raw_ref, e.raw_hash, ie.role FROM incident_events ie "
        "JOIN events e ON e.event_id = ie.event_id WHERE ie.incident_id = ? "
        "ORDER BY e.timestamp, e.event_id", (incident_id,)).fetchall()
    det_by_event: dict[str, list[dict]] = {}
    for d in conn.execute(
            "SELECT x.event_id, d.detection_id, d.rule_id, d.severity FROM detection_events x "
            "JOIN detections d ON d.detection_id = x.detection_id "
            "JOIN incident_detections idt ON idt.detection_id = d.detection_id "
            "WHERE idt.incident_id = ?", (incident_id,)):
        det_by_event.setdefault(d["event_id"], []).append(dict(d))

    for r in rows:
        e = Event.model_validate_json(r["body"])
        dets = det_by_event.get(e.event_id, [])
        sev = max((d["severity"] for d in dets), key=SEV.index, default="info")
        nid = f"event:{e.event_id}"
        b.g.add_node(nid, id=nid, type="event", label=e.event_type, event_id=e.event_id,
                     role=r["role"], severity=sev, raw_ref=r["raw_ref"], raw_hash=r["raw_hash"],
                     first_seen=e.timestamp.isoformat(), last_seen=e.timestamp.isoformat(),
                     evidence_event_ids=[e.event_id], detection_ids=sorted(d["detection_id"] for d in dets),
                     rule_ids=sorted({d["rule_id"] for d in dets}))
        b.rel(nid, b.inc, "observed during", e, "incident membership",
              f"Event is part of incident candidate {incident_id} ({r['role']}).")
        b.add_event_entities(e)

    for er in conn.execute("SELECT * FROM incident_edges WHERE incident_id = ? "
                           "ORDER BY src_event_id, dst_event_id", (incident_id,)):
        reasons = json.loads(er["reasons"])
        key = "correlation"
        src, dst = f"event:{er['src_event_id']}", f"event:{er['dst_event_id']}"
        b.g.add_edge(src, dst, key=key, id=f"{src}->{dst}:{key}", source=src, target=dst,
                     type="associated with", kind="inferred",
                     derivation="correlation: " + ", ".join(x["type"] for x in reasons),
                     explanation=" ".join(x["explanation"] for x in reasons), detail=None,
                     evidence_event_ids=[er["src_event_id"], er["dst_event_id"]],
                     score=er["score"], reasons=reasons)
    return b.g


def graph_to_dict(g: nx.MultiDiGraph, incident_id: str) -> dict:
    nodes = sorted((dict(d) for _, d in g.nodes(data=True)), key=lambda n: (n["type"], n["id"]))
    for n in nodes:
        n["evidence_event_ids"] = sorted(n["evidence_event_ids"])
    edges = sorted((dict(d) for _, _, d in g.edges(data=True)), key=lambda x: x["id"])
    for x in edges:
        x["evidence_event_ids"] = sorted(set(x["evidence_event_ids"]))
    counts: dict[str, int] = {}
    for n in nodes:
        counts[n["type"]] = counts.get(n["type"], 0) + 1
    return {"incident_id": incident_id, "nodes": nodes, "edges": edges,
            "stats": {"nodes": len(nodes), "edges": len(edges), "node_types": counts}}
