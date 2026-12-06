"""Hypothesis generation and adaptive evidence collection for one incident (FR-06/FR-07).

For every detection in an incident we propose competing explanations (e.g. "credential
compromise" vs "user forgot their password"). Each hypothesis then runs *checks*: targeted
queries against the whole event store, going beyond the events the correlator grouped.
Every finding cites the events it rests on, and says whether those events were already in the
incident or were collected by the check. A check that finds nothing is reported as a gap, not
as proof of absence: the store only contains what was ingested.

Everything is deterministic and rule-based; no event content is executed or sent anywhere.
The confidence number is a transparent heuristic (prior + signed check weights), not a
probability. This is the layer an LLM could later narrate, never replace.
"""
from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict, dataclass, field
from datetime import timedelta

from app.detect.rules import OFFICE_APPS, SCRIPT_HOSTS, is_external_ip, pname
from app.schema import Event

MAX_IDS = 20
MAX_HYPOTHESES = 12
BASE_PRIOR = 0.35
LIKELY, UNLIKELY = 0.65, 0.30


@dataclass
class Finding:
    check_id: str
    outcome: str  # supports | contradicts | inconclusive
    statement: str
    event_ids: list[str]
    weight: float
    collected: bool  # True when the evidence came from outside the incident's own events


@dataclass
class Hypothesis:
    hypothesis_id: str
    kind: str  # malicious | benign
    title: str
    description: str
    detection_ids: list[str]
    confidence: float = 0.0
    verdict: str = "possible"  # likely | possible | unlikely
    supporting: list[Finding] = field(default_factory=list)
    contradicting: list[Finding] = field(default_factory=list)
    gaps: list[Finding] = field(default_factory=list)
    mitre: list[dict] = field(default_factory=list)


class Ctx:
    """Read-only access to one incident and to the wider event store."""

    def __init__(self, conn: sqlite3.Connection, incident_id: str):
        self.conn = conn
        self.incident_id = incident_id
        self.member_ids = {r["event_id"] for r in conn.execute(
            "SELECT event_id FROM incident_events WHERE incident_id = ?", (incident_id,))}
        self.dets = []
        for d in conn.execute(
                "SELECT d.* FROM detections d JOIN incident_detections i ON i.detection_id = "
                "d.detection_id WHERE i.incident_id = ? ORDER BY d.first_seen, d.detection_id",
                (incident_id,)):
            row = dict(d)
            for k in ("mitre", "entities", "details"):
                row[k] = json.loads(row[k])
            ids = [r["event_id"] for r in conn.execute(
                "SELECT x.event_id FROM detection_events x JOIN events e ON e.event_id = x.event_id "
                "WHERE x.detection_id = ? ORDER BY e.timestamp, e.event_id", (d["detection_id"],))]
            row["event_ids"] = ids
            row["events"] = self.load(ids)
            self.dets.append(row)

    def load(self, ids: list[str]) -> list[Event]:
        out = []
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            rows = self.conn.execute(
                f"SELECT body FROM events WHERE event_id IN ({','.join('?' * len(chunk))}) "
                "ORDER BY timestamp, event_id", chunk)
            out += [Event.model_validate_json(r["body"]) for r in rows]
        return out

    def query(self, where: str, params: tuple, limit: int = 500) -> list[Event]:
        rows = self.conn.execute(
            f"SELECT body FROM events WHERE {where} ORDER BY timestamp, event_id LIMIT ?",
            (*params, limit))
        return [Event.model_validate_json(r["body"]) for r in rows]

    def finding(self, check_id, outcome, statement, events, weight) -> Finding:
        ids = []
        for e in events:
            eid = e if isinstance(e, str) else e.event_id
            if eid not in ids:
                ids.append(eid)
        return Finding(check_id, outcome, statement, ids[:MAX_IDS], weight,
                       collected=any(i not in self.member_ids for i in ids))


def _span(e: Event, before: float = 0, after: float = 0) -> tuple[str, str]:
    return ((e.timestamp - timedelta(seconds=before)).isoformat(),
            (e.timestamp + timedelta(seconds=after)).isoformat())


def _src_ip(e: Event) -> str | None:
    return e.network.src_ip if e.network else None


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


# ---- shared facts (one query each, used by both sides of a hypothesis pair) ------------
def prior_success_from_source(ctx: Ctx, success: Event, first_failure: Event) -> list[Event]:
    rows = ctx.query(
        "event_type = 'auth.success' AND username = ? AND hostname IS ? AND timestamp < ? "
        "AND json_extract(body, '$.network.src_ip') = ?",
        (success.username, success.hostname, first_failure.timestamp.isoformat(), _src_ip(success)))
    return rows


def post_login_activity(ctx: Ctx, success: Event, seconds: float = 3600) -> list[Event]:
    lo, hi = _span(success, 0, seconds)
    return [e for e in ctx.query(
        "username = ? AND hostname IS ? AND timestamp > ? AND timestamp <= ? AND event_type IN "
        "('privilege.sudo','process.create','file.create','network.connect')",
        (success.username, success.hostname, lo, hi))]


# ---- credential compromise vs forgotten password --------------------------------------
def login_hypotheses(ctx: Ctx, det: dict) -> list[Hypothesis]:
    events = det["events"]
    success = next((e for e in reversed(events) if e.event_type == "auth.success"), None)
    failures = [e for e in events if e.event_type == "auth.failure"]
    if not success or not failures:
        return []
    ip, user, host = _src_ip(success), success.username, success.hostname
    d = det["details"]
    same, total = d.get("failures_same_account", 0), d.get("prior_failures", len(failures))
    history = prior_success_from_source(ctx, success, failures[0])
    after = post_login_activity(ctx, success)
    sensitive = [e for e in after if e.event_type == "privilege.sudo"]

    mal = Hypothesis(
        f"hyp_{det['detection_id']}_cred", "malicious", "Account compromised by credential guessing",
        f"{ip} guessed or obtained the password for '{user}' on {host} and then logged in.",
        [det["detection_id"]], mitre=det["mitre"])
    ben = Hypothesis(
        f"hyp_{det['detection_id']}_typo", "benign", "Legitimate user mistyped their password",
        f"'{user}' (or a script using their credentials) failed several times from {ip} before "
        "getting it right.", [det["detection_id"]])

    # -- malicious side
    mal.supporting.append(ctx.finding(
        "failure_volume", "supports", f"{_plural(total, 'failed login')} from {ip} preceded the "
        "success, more than a few typos would explain." if total > 8 else
        f"{_plural(total, 'failed login')} from {ip} preceded the success.", [*failures, success],
        0.15 if total > 8 else 0.05))
    if total and same < total:
        mal.supporting.append(ctx.finding(
            "multiple_accounts", "supports",
            f"Only {same} of {total} failures targeted '{user}'; the rest tried other accounts, "
            "which suggests guessing rather than a user retrying.", [*failures, success], 0.15))
    if history:
        mal.contradicting.append(ctx.finding(
            "known_source", "contradicts",
            f"'{user}' had {_plural(len(history), 'successful login')} from {ip} earlier, so this "
            "is a known source.", history, 0.25))
    else:
        mal.supporting.append(ctx.finding(
            "new_source", "supports", f"No earlier successful login by '{user}' from {ip} exists "
            "in the stored events.", [success], 0.15))
    if sensitive:
        mal.supporting.append(ctx.finding(
            "privileged_followup", "supports",
            f"Within an hour of logging in, '{user}' ran privileged commands "
            f"({_plural(len(sensitive), 'sudo event')}).", sensitive, 0.2))
    elif after:
        mal.supporting.append(ctx.finding(
            "followup_activity", "supports",
            f"{_plural(len(after), 'follow-on event')} by '{user}' on {host} within an hour.",
            after, 0.1))
    else:
        mal.gaps.append(ctx.finding(
            "no_followup", "inconclusive",
            f"No activity by '{user}' on {host} within an hour of the login was found in the "
            "stored events (it may not have been logged).", [success], 0.0))
    others = ctx.query(
        "event_type IN ('auth.failure','auth.invalid_user') AND json_extract(body, "
        "'$.network.src_ip') = ? AND timestamp BETWEEN ? AND ?", (ip, *_span(success, 3600, 3600)))
    names = {e.username for e in others if e.username}
    hosts = {e.hostname for e in others if e.hostname}
    if len(names) >= 3 or len(hosts) > 1:
        mal.supporting.append(ctx.finding(
            "source_breadth", "supports",
            f"{ip} also failed against {_plural(len(names), 'account')} on "
            f"{_plural(len(hosts), 'host')} within an hour, which is typical of scanning.",
            others, 0.15))

    # -- benign side
    if total <= 8 and same == total:
        ben.supporting.append(ctx.finding(
            "few_same_account", "supports",
            f"All {_plural(total, 'failure')} targeted '{user}', the account that then succeeded.",
            [*failures, success], 0.2))
    else:
        ben.contradicting.append(ctx.finding(
            "scattered_failures", "contradicts",
            f"{total} failures, of which only {same} targeted '{user}'; a user retrying their own "
            "password would not hit other accounts.", [*failures, success], 0.2))
    if history:
        ben.supporting.append(ctx.finding(
            "known_source", "supports", f"'{user}' has logged in from {ip} before.", history, 0.25))
    else:
        ben.contradicting.append(ctx.finding(
            "new_source", "contradicts", f"{ip} has no earlier successful login for '{user}'.",
            [success], 0.15))
    if is_external_ip(ip):
        ben.contradicting.append(ctx.finding(
            "external_source", "contradicts", f"{ip} is a public address, unusual for a user "
            "working on an internal host.", [success], 0.1))
    if sensitive:
        ben.contradicting.append(ctx.finding(
            "privileged_followup", "contradicts",
            f"Immediately after login the account ran {_plural(len(sensitive), 'privileged command')}.",
            sensitive, 0.15))
    return [mal, ben]


# ---- Office/PowerShell execution chain --------------------------------------------------
def execution_hypotheses(ctx: Ctx, det: dict) -> list[Hypothesis]:
    if not det["events"]:
        return []
    e = det["events"][0]
    proc, host = e.process, e.hostname
    if proc is None:
        return []
    hyp = Hypothesis(
        f"hyp_{det['detection_id']}_exec", "malicious",
        "Malicious document or script launched code on the host",
        f"{proc.parent_name or 'A parent process'} started {proc.name} on {host} as part of an "
        "attack rather than normal use.", [det["detection_id"]], mitre=det["mitre"])
    ben = Hypothesis(
        f"hyp_{det['detection_id']}_admin", "benign", "Routine administration or automation",
        f"{proc.name} was started by {proc.parent_name or 'its parent'} as part of normal, "
        "repeated work on this host.", [det["detection_id"]])
    t_lo, t_hi = e.timestamp.isoformat(), (e.timestamp + timedelta(minutes=15)).isoformat()

    if (proc.parent_name or "").lower() in OFFICE_APPS:
        hyp.supporting.append(ctx.finding(
            "office_parent", "supports",
            f"The parent is {proc.parent_name}; Office applications rarely launch interpreters.",
            [e], 0.25))
    indicators = det["details"].get("indicators") or []
    if indicators:
        hyp.supporting.append(ctx.finding(
            "command_indicators", "supports",
            f"The command line carries indicators: {', '.join(indicators)}."
            + (" The decoded payload is shown in the detection." if det["details"].get("decoded_command") else ""),
            [e], 0.2))
    # adaptive collection: did the same process go on to talk to the internet?
    conns = [c for c in ctx.query(
        "event_type = 'network.connect' AND hostname IS ? AND timestamp BETWEEN ? AND ?",
        (host, t_lo, t_hi)) if c.process and c.process.pid == proc.pid
        and is_external_ip(c.network.dst_ip if c.network else None)]
    if conns:
        dests = sorted({f"{c.network.dst_ip}:{c.network.dst_port}" for c in conns})
        hyp.supporting.append(ctx.finding(
            "external_beacon", "supports",
            f"The same process (pid {proc.pid}) connected to {', '.join(dests[:3])} within 15 "
            "minutes.", conns, 0.25))
    else:
        hyp.gaps.append(ctx.finding(
            "no_beacon", "inconclusive", "No external connection by this process was found within "
            "15 minutes; network logging may be incomplete.", [e], 0.0))
    kids = [c for c in ctx.query(
        "event_type = 'process.create' AND hostname IS ? AND timestamp > ? AND timestamp <= ?",
        (host, t_lo, (e.timestamp + timedelta(minutes=30)).isoformat()))
        if c.process and c.process.ppid == proc.pid and c.process.parent_name
        and c.process.parent_name.lower() == (proc.name or "").lower()]
    if kids:
        hyp.supporting.append(ctx.finding(
            "child_processes", "supports",
            f"It spawned {', '.join(sorted({k.process.name or '?' for k in kids})[:4])} within 30 "
            "minutes.", kids, 0.15))
    drops = [c for c in ctx.query(
        "event_type = 'file.create' AND hostname IS ? AND timestamp BETWEEN ? AND ?",
        (host, t_lo, t_hi)) if c.process and c.process.pid == proc.pid]
    if drops:
        hyp.supporting.append(ctx.finding(
            "file_drop", "supports",
            f"It wrote {_plural(len(drops), 'file')} (e.g. {drops[0].file.path}).", drops, 0.15))
    earlier = [c for c in ctx.query(
        "event_type = 'process.create' AND hostname IS ? AND timestamp < ?", (host, t_lo))
        if pname(c) == pname(e) and (c.process.parent_name or "").lower()
        == (proc.parent_name or "").lower()]
    if earlier:
        hyp.contradicting.append(ctx.finding(
            "seen_before", "contradicts",
            f"The same parent/child pair ({proc.parent_name} -> {proc.name}) ran "
            f"{_plural(len(earlier), 'time')} earlier on {host}, so it may be routine.", earlier, 0.2))
        ben.supporting.append(ctx.finding(
            "seen_before", "supports", "The same parent/child pair occurred earlier on this host.",
            earlier, 0.25))
    else:
        ben.contradicting.append(ctx.finding(
            "first_occurrence", "contradicts",
            "This parent/child pair has not been seen earlier on this host.", [e], 0.2))
    if conns or kids or drops:
        ben.contradicting.append(ctx.finding(
            "attack_followup", "contradicts",
            "Network, child-process or file activity followed immediately; routine automation "
            "rarely behaves like this.", [*conns, *kids, *drops], 0.15))
    return [hyp, ben]


# ---- persistence / privilege ------------------------------------------------------------
def persistence_hypothesis(ctx: Ctx, det: dict) -> list[Hypothesis]:
    if not det["events"]:
        return []
    e = det["events"][0]
    d = det["details"]
    task, action = d.get("task_name"), d.get("task_action")
    hyp = Hypothesis(
        f"hyp_{det['detection_id']}_persist", "malicious", "Attacker established persistence",
        f"Scheduled task {task or '(unnamed)'} was created on {e.hostname} so malicious code "
        "survives a reboot or logoff.", [det["detection_id"]], mitre=det["mitre"])
    if d.get("elevation_reasons"):
        hyp.supporting.append(ctx.finding(
            "risky_task", "supports", "Task is risky because " + "; ".join(d["elevation_reasons"]) + ".",
            [e], 0.25))
    if action:
        drops = [c for c in ctx.query(
            "event_type = 'file.create' AND hostname IS ? AND timestamp BETWEEN ? AND ?",
            (e.hostname, *_span(e, 3600, 0))) if c.file and c.file.path
            and c.file.path.lower() in action.lower()]
        if drops:
            hyp.supporting.append(ctx.finding(
                "dropped_target", "supports",
                f"The task runs {drops[0].file.path}, which was written to disk shortly before.",
                drops, 0.3))
        else:
            hyp.gaps.append(ctx.finding(
                "no_dropper", "inconclusive", f"No file creation matching {action} was found in the "
                "preceding hour.", [e], 0.0))
    if task:
        earlier = [c for c in ctx.query(
            "event_type = 'process.create' AND hostname IS ? AND timestamp < ?",
            (e.hostname, e.timestamp.isoformat()))
            if pname(c) == "schtasks.exe" and f"/tn {task}".lower() in (c.process.command_line or "").lower()]
        if earlier:
            hyp.contradicting.append(ctx.finding(
                "recurring_task", "contradicts",
                f"Task {task} was created before on this host, which points to maintenance.",
                earlier, 0.25))
    parent_name = (e.process.parent_name or "").lower() if e.process else ""
    if parent_name in SCRIPT_HOSTS:
        chain = [c for c in ctx.query("event_type = 'process.create' AND hostname IS ? AND timestamp "
                                      "BETWEEN ? AND ?", (e.hostname, *_span(e, 3600, 0)))
                 if c.process and c.process.pid == e.process.ppid]
        if chain:
            hyp.supporting.append(ctx.finding(
                "scripted_parent", "supports",
                f"It was started by {e.process.parent_name}, itself launched earlier (see events).",
                chain, 0.1))
    return [hyp]


def privilege_hypotheses(ctx: Ctx, det: dict) -> list[Hypothesis]:
    if not det["events"]:
        return []
    e = det["events"][0]
    user, host, cmd = e.username, e.hostname, det["details"].get("command", "")
    hyp = Hypothesis(
        f"hyp_{det['detection_id']}_priv", "malicious", "Privilege escalation by a compromised account",
        f"'{user}' gained administrative rights on {host}, possibly after the account was taken over.",
        [det["detection_id"]], mitre=det["mitre"])
    ben = Hypothesis(
        f"hyp_{det['detection_id']}_sudo", "benign", "Routine administrator activity",
        f"'{user}' is an administrator who regularly does this on {host}.", [det["detection_id"]])
    logins = ctx.query(
        "event_type = 'auth.success' AND username = ? AND hostname IS ? AND timestamp BETWEEN ? AND ?",
        (user, host, *_span(e, 7200, 0)))
    external = [x for x in logins if is_external_ip(_src_ip(x))]
    if external:
        hyp.supporting.append(ctx.finding(
            "external_login", "supports",
            f"'{user}' logged in from public address {_src_ip(external[-1])} shortly before.", external, 0.25))
        ben.contradicting.append(ctx.finding(
            "external_login", "contradicts", "The session came from a public address.", external, 0.15))
    earlier = [x for x in ctx.query(
        "event_type = ? AND username = ? AND hostname IS ? AND timestamp < ?",
        (e.event_type, user, host, e.timestamp.isoformat())) if x.event_id != e.event_id]
    earlier = [x for x in earlier if x.process and x.process.command_line == cmd]
    if earlier:
        hyp.contradicting.append(ctx.finding(
            "routine_command", "contradicts",
            f"'{user}' ran the same command {_plural(len(earlier), 'time')} before.", earlier, 0.25))
        ben.supporting.append(ctx.finding(
            "routine_command", "supports", "The same command was run earlier by this account.",
            earlier, 0.25))
    else:
        hyp.supporting.append(ctx.finding(
            "first_time", "supports", f"No earlier use of this command by '{user}' on {host}.", [e], 0.1))
        ben.contradicting.append(ctx.finding(
            "first_time", "contradicts", "No earlier use of this command by this account.", [e], 0.1))
    return [hyp, ben]


BUILDERS = {
    "success_after_failures": login_hypotheses,
    "suspicious_powershell": execution_hypotheses,
    "unusual_process_execution": execution_hypotheses,
    "scheduled_task_creation": persistence_hypothesis,
    "privilege_change": privilege_hypotheses,
}


def score(h: Hypothesis, severity: str) -> None:
    prior = BASE_PRIOR + (0.1 if severity in ("high", "critical") and h.kind == "malicious" else 0)
    total = prior + sum(f.weight for f in h.supporting) - sum(f.weight for f in h.contradicting)
    h.confidence = round(min(0.95, max(0.05, total)), 2)
    h.verdict = ("likely" if h.confidence >= LIKELY else
                 "unlikely" if h.confidence <= UNLIKELY else "possible")


def investigate(conn: sqlite3.Connection, incident_id: str) -> dict | None:
    row = conn.execute("SELECT incident_id, title, severity FROM incidents WHERE incident_id = ?",
                       (incident_id,)).fetchone()
    if row is None:
        return None
    ctx = Ctx(conn, incident_id)
    hyps: list[Hypothesis] = []
    covered, uncovered = set(), []
    for det in ctx.dets:
        builder = BUILDERS.get(det["rule_id"])
        made = builder(ctx, det) if builder else []
        if made:
            covered.add(det["detection_id"])
        for h in made:
            score(h, det["severity"])
        hyps += made
    for det in ctx.dets:
        if det["detection_id"] not in covered:
            uncovered.append({"detection_id": det["detection_id"], "rule_id": det["rule_id"],
                              "title": det["title"]})
    hyps.sort(key=lambda h: (-h.confidence, h.hypothesis_id))
    collected = sum(1 for h in hyps for f in (*h.supporting, *h.contradicting, *h.gaps) if f.collected)
    return {
        "incident_id": incident_id, "title": row["title"], "severity": row["severity"],
        "hypotheses": [asdict(h) for h in hyps[:MAX_HYPOTHESES]],
        "unexplained_detections": uncovered,
        "summary": {"hypotheses": len(hyps), "likely": sum(h.verdict == "likely" for h in hyps),
                    "findings_from_collected_evidence": collected},
        "method": ("Rule-based. Confidence = 0.35 prior (+0.10 for high/critical malicious "
                   "hypotheses) + supporting check weights - contradicting check weights, "
                   "clamped to 0.05-0.95. It is a heuristic ranking, not a probability; "
                   "absence of evidence means the stored logs do not show it, not that it did "
                   "not happen."),
    }
