"""Incident report (FR-08): a self-contained Markdown or HTML document built only from stored
data. Every claim carries the event ids behind it, and the evidence appendix lists each cited
event's raw log reference and SHA-256 so a reader can check it against the original file.

Log content is attacker-influenced, so it is escaped for the target format and never
interpreted. The report is deterministic apart from the `generated_at` stamp.
"""
from __future__ import annotations

import html
import json
import re
import sqlite3
from datetime import UTC, datetime

from app.investigate.engine import investigate

_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]<>()#+!|~])")


def _trunc(s: str, n: int) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


def summarize(e: dict) -> str:
    p, n, f = e.get("process") or {}, e.get("network") or {}, e.get("file") or {}
    t = e["event_type"]
    if t.startswith("auth."):
        verb = "Login" if t == "auth.success" else "Failed login"
        return (f"{verb} for {e.get('username') or '?'} from {n.get('src_ip') or 'unknown source'} "
                f"on {e.get('hostname') or '?'}")
    if t == "privilege.sudo":
        return f"{e.get('username') or '?'} ran sudo: {p.get('command_line') or '?'}"
    if t == "process.create":
        cmd = f": {_trunc(p['command_line'], 90)}" if p.get("command_line") else ""
        return f"{p.get('parent_name') or '?'} -> {p.get('name') or '?'}{cmd}"
    if t == "network.connect":
        return f"{p.get('name') or 'process'} -> {n.get('dst_ip') or '?'}:{n.get('dst_port') or '?'}"
    if t == "file.create":
        return f"{p.get('name') or 'process'} created {f.get('path') or '?'}"
    return t


def build_report(conn: sqlite3.Connection, incident_id: str) -> dict | None:
    from app.api.incidents import get_incident  # reuse the incident assembly, one source of truth

    if conn.execute("SELECT 1 FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone() is None:
        return None
    inc = get_incident(incident_id, conn)
    inv = investigate(conn, incident_id)
    events = {e["event_id"]: e for e in inc["events"]}

    cited: set[str] = set(events)  # the appendix covers the whole incident plus collected evidence
    for h in inv["hypotheses"]:
        for f in (*h["supporting"], *h["contradicting"], *h["gaps"]):
            cited.update(f["event_ids"])
    missing = [i for i in cited if i not in events]
    for i in range(0, len(missing), 500):
        chunk = missing[i:i + 500]
        for r in conn.execute(
                f"SELECT body FROM events WHERE event_id IN ({','.join('?' * len(chunk))})", chunk):
            e = json.loads(r["body"])
            e["role"] = "collected"
            events[e["event_id"]] = e
    refs, ordered = {}, sorted(cited)
    for i in range(0, len(ordered), 500):
        chunk = ordered[i:i + 500]
        for r in conn.execute(
                f"SELECT event_id, raw_ref, raw_hash FROM events WHERE event_id IN "
                f"({','.join('?' * len(chunk))})", chunk):
            refs[r["event_id"]] = dict(r)

    top = next((h for h in inv["hypotheses"] if h["kind"] == "malicious"), None)
    return {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "incident": {k: inc[k] for k in ("incident_id", "title", "severity", "status", "notes",
                                          "first_seen", "last_seen", "entities", "event_count")},
        "leading_hypothesis": ({"title": top["title"], "verdict": top["verdict"],
                                "confidence": top["confidence"]} if top else None),
        "detections": inc["detections"],
        "hypotheses": inv["hypotheses"],
        "unexplained_detections": inv["unexplained_detections"],
        "timeline": [{"event_id": e["event_id"], "timestamp": e["timestamp"], "role": e["role"],
                      "event_type": e["event_type"], "summary": summarize(e),
                      "detection_ids": e.get("detection_ids", [])} for e in inc["events"]],
        "relationships": [{**r, "summary_src": summarize(events[r["src"]]),
                           "summary_dst": summarize(events[r["dst"]])}
                          for r in inc["relationships"] if r["src"] in events and r["dst"] in events],
        "evidence": [{"event_id": i, "role": events[i]["role"], "timestamp": events[i]["timestamp"],
                      "summary": summarize(events[i]), **{k: refs[i][k] for k in ("raw_ref", "raw_hash")}}
                     for i in sorted(cited, key=lambda x: (events[x]["timestamp"], x)) if i in refs],
        "method": inv["method"],
    }


# ---- Markdown -----------------------------------------------------------------------------
def md(text: object) -> str:
    """Escape untrusted text so it renders literally; newlines become spaces."""
    return _MD_SPECIAL.sub(r"\\\1", " ".join(str(text if text is not None else "").split()))


def _sid(i: str) -> str:
    return i[:8]


def render_markdown(r: dict) -> str:
    inc, out = r["incident"], []
    w = out.append
    w(f"# Incident report: {md(inc['title'])}\n")
    w(f"- **Incident:** `{inc['incident_id']}`  \n- **Severity:** {inc['severity']} · "
      f"**Status:** {inc['status']}  \n- **Window:** {inc['first_seen']} to {inc['last_seen']} (UTC)  "
      f"\n- **Events:** {inc['event_count']} · **Generated:** {r['generated_at']}\n")
    ents = inc["entities"]
    for label, key in (("Hosts", "hosts"), ("Users", "users"), ("IPs", "ips")):
        if ents.get(key):
            w(f"- **{label}:** " + ", ".join(f"`{md(x)}`" for x in ents[key]))
    w("")
    if inc.get("notes"):
        w("## Analyst notes\n")
        w("\n".join("> " + md(line) for line in inc["notes"].splitlines() if line.strip()) + "\n")

    w("## Summary\n")
    lead = r["leading_hypothesis"]
    w(f"This candidate contains {len(r['detections'])} detection(s) across {inc['event_count']} "
      "events." + (f" The leading malicious explanation is **{md(lead['title'])}** "
                    f"({lead['verdict']}, score {lead['confidence']:.2f}). " if lead else " ")
      + "Scores rank explanations by the evidence found; they are not probabilities, and the "
      "conclusion rests with the analyst.\n")

    w("## Detections and ATT&CK\n")
    for d in r["detections"]:
        w(f"### {md(d['title'])} ({d['severity']})\n")
        w(md(d["explanation"]) + "\n")
        if d["mitre"]:
            w("ATT&CK: " + ", ".join(f"[{m['id']}]({m['url']}) {md(m['name'])} ({m['basis']})"
                                      for m in d["mitre"]) + "\n")

    w("## Hypotheses\n")
    for h in r["hypotheses"]:
        w(f"### {md(h['title'])}\n")
        w(f"*{h['kind']} explanation, {h['verdict']}, score {h['confidence']:.2f}.* "
          f"{md(h['description'])}\n")
        for label, key in (("Supporting", "supporting"), ("Contradicting", "contradicting"),
                           ("Not found in stored logs", "gaps")):
            for f in h[key]:
                tag = " *(collected)*" if f["collected"] else ""
                ids = ", ".join(f"`{_sid(i)}`" for i in f["event_ids"])
                w(f"- **{label}:** {md(f['statement'])}{tag} Events: {ids}")
        w("")
    if r["unexplained_detections"]:
        w("No hypothesis template exists for: "
          + ", ".join(md(d["title"]) for d in r["unexplained_detections"]) + ".\n")

    w("## Timeline\n")
    w("| Time (UTC) | Role | Event | Detections | Id |\n|---|---|---|---|---|")
    for e in r["timeline"]:
        w(f"| {e['timestamp']} | {e['role']} | {md(e['summary'])} | {len(e['detection_ids']) or ''} "
          f"| `{_sid(e['event_id'])}` |")
    w("")

    if r["relationships"]:
        w("## Why events are linked\n")
        for rel in r["relationships"]:
            why = "; ".join(md(x["explanation"]) for x in rel["reasons"])
            w(f"- `{_sid(rel['src'])}` -> `{_sid(rel['dst'])}` (score {rel['score']:.2f}): {why}")
        w("")

    w("## Evidence appendix\n")
    w("Raw reference and SHA-256 of the original log record for every event cited above.\n")
    w("| Id | Role | Source record | SHA-256 | Event |\n|---|---|---|---|---|")
    for x in r["evidence"]:
        w(f"| `{_sid(x['event_id'])}` | {x['role']} | `{md(x['raw_ref'])}` | `{x['raw_hash'][:16]}…` "
          f"| {md(x['summary'])} |")
    w("\n## Method and limits\n")
    w(md(r["method"]) + "\n")
    w("ATT&CK mappings are context, not proof. Detections and links are derived by rules and can "
      "be wrong; verify against the raw records before acting. Synthetic or small data sets say "
      "nothing about real-world accuracy.")
    return "\n".join(out) + "\n"


# ---- HTML (standalone, printable to PDF from any browser) -------------------------------
_CSS = """body{font:15px/1.55 system-ui,sans-serif;max-width:920px;margin:2rem auto;padding:0 1rem;color:#1a1a1a}
h1{font-size:1.6rem}h2{margin-top:2rem;border-bottom:1px solid #ddd;padding-bottom:.2rem}h3{font-size:1.05rem}
table{border-collapse:collapse;width:100%;font-size:.85rem}td,th{border:1px solid #ddd;padding:.25rem .5rem;text-align:left;vertical-align:top}
code{font:12px ui-monospace,monospace;background:#f2f2f2;padding:0 .25rem}li{margin:.2rem 0}.meta{color:#555}
.tag{font-size:.75rem;border:1px solid #bbb;border-radius:4px;padding:0 .3rem;margin-left:.3rem}
@media print{body{max-width:none;margin:0}tr{break-inside:avoid}}"""


def render_html(r: dict) -> str:
    e = html.escape
    inc, out = r["incident"], []
    w = out.append
    w(f"<h1>Incident report: {e(inc['title'])}</h1>")
    w(f"<p class=meta>Incident <code>{e(inc['incident_id'])}</code> · severity {e(inc['severity'])} · "
      f"status {e(inc['status'])}<br>{e(inc['first_seen'])} to {e(inc['last_seen'])} (UTC) · "
      f"{inc['event_count']} events · generated {e(r['generated_at'])}</p>")
    ents = inc["entities"]
    for label, key in (("Hosts", "hosts"), ("Users", "users"), ("IPs", "ips")):
        if ents.get(key):
            w(f"<p><b>{label}:</b> " + " ".join(f"<code>{e(x)}</code>" for x in ents[key]) + "</p>")
    if inc.get("notes"):
        w(f"<h2>Analyst notes</h2><blockquote>{e(inc['notes'])}</blockquote>")
    lead = r["leading_hypothesis"]
    w("<h2>Summary</h2><p>"
      + e(f"{len(r['detections'])} detection(s) across {inc['event_count']} events. ")
      + (f"Leading malicious explanation: <b>{e(lead['title'])}</b> ({e(lead['verdict'])}, score "
         f"{lead['confidence']:.2f}). " if lead else "")
      + "Scores rank explanations by the evidence found; they are not probabilities.</p>")
    w("<h2>Detections and ATT&amp;CK</h2>")
    for d in r["detections"]:
        w(f"<h3>{e(d['title'])} ({e(d['severity'])})</h3><p>{e(d['explanation'])}</p>")
        if d["mitre"]:
            w("<p>ATT&amp;CK: " + ", ".join(
                f"<a href=\"{e(m['url'])}\">{e(m['id'])}</a> {e(m['name'])} ({e(m['basis'])})"
                for m in d["mitre"]) + "</p>")
    w("<h2>Hypotheses</h2>")
    for h in r["hypotheses"]:
        w(f"<h3>{e(h['title'])}<span class=tag>{e(h['kind'])}</span><span class=tag>{e(h['verdict'])}"
          f" · {h['confidence']:.2f}</span></h3><p>{e(h['description'])}</p><ul>")
        for label, key in (("Supporting", "supporting"), ("Contradicting", "contradicting"),
                           ("Not found in stored logs", "gaps")):
            for f in h[key]:
                ids = " ".join(f"<code>{e(_sid(i))}</code>" for i in f["event_ids"])
                tag = "<span class=tag>collected</span>" if f["collected"] else ""
                w(f"<li><b>{label}:</b> {e(f['statement'])}{tag} {ids}</li>")
        w("</ul>")
    w("<h2>Timeline</h2><table><tr><th>Time (UTC)</th><th>Role</th><th>Event</th><th>Id</th></tr>")
    for x in r["timeline"]:
        w(f"<tr><td>{e(x['timestamp'])}</td><td>{e(x['role'])}</td><td>{e(x['summary'])}</td>"
          f"<td><code>{e(_sid(x['event_id']))}</code></td></tr>")
    w("</table>")
    if r["relationships"]:
        w("<h2>Why events are linked</h2><ul>")
        for rel in r["relationships"]:
            why = "; ".join(x["explanation"] for x in rel["reasons"])
            w(f"<li><code>{e(_sid(rel['src']))}</code> → <code>{e(_sid(rel['dst']))}</code> "
              f"(score {rel['score']:.2f}): {e(why)}</li>")
        w("</ul>")
    w("<h2>Evidence appendix</h2><table><tr><th>Id</th><th>Role</th><th>Source record</th>"
      "<th>SHA-256</th><th>Event</th></tr>")
    for x in r["evidence"]:
        w(f"<tr><td><code>{e(_sid(x['event_id']))}</code></td><td>{e(x['role'])}</td>"
          f"<td><code>{e(x['raw_ref'])}</code></td><td><code>{e(x['raw_hash'][:16])}…</code></td>"
          f"<td>{e(x['summary'])}</td></tr>")
    w(f"</table><h2>Method and limits</h2><p>{e(r['method'])}</p><p>ATT&amp;CK mappings are context, "
      "not proof. Detections and links are rule-derived and can be wrong; verify against the raw "
      "records before acting.</p>")
    title = e(f"Incident report {inc['incident_id']}")
    return (f"<!doctype html><html lang=en><head><meta charset=utf-8><title>{title}</title>"
            f"<meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<style>{_CSS}</style></head><body>{''.join(out)}</body></html>")
