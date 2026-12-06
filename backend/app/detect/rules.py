"""Detection rules. Each rule is a pure function of its input events (reproducible),
declares its metadata and thresholds, and every detection cites the events that triggered it.
Rules only read event fields; nothing from the logs is ever executed.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import ntpath
import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import timedelta

from app.detect.mitre import technique_ref
from app.detect.models import Detection, make_detection_id
from app.schema import Event, Severity

INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10")]
OFFICE_APPS = ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe",
               "msaccess.exe", "mspub.exe")
SCRIPT_HOSTS = ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe")
LOLBINS = ("rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msbuild.exe",
           "installutil.exe")
POWERSHELL = ("powershell.exe", "pwsh.exe", "powershell", "pwsh")
UNIX_SHELLS = ("bash", "sh", "zsh", "dash", "ksh", "su")
WRITABLE_DIRS = ("\\users\\public\\", "\\appdata\\", "\\temp\\", "\\programdata\\")


def is_external_ip(value: str | None) -> bool:
    """True only for a parseable, publicly routable-looking address. Unparseable -> False
    (we don't flag what we can't interpret). Documentation ranges count as external on purpose,
    so synthetic scenarios behave like real internet traffic."""
    if not value:
        return False
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    if addr.is_multicast or addr.is_unspecified:
        return False
    return not any(addr in net for net in INTERNAL_NETS if net.version == addr.version)


def pname(e: Event) -> str:
    return (e.process.name or "").lower() if e.process else ""


def parent(e: Event) -> str:
    return (e.process.parent_name or "").lower() if e.process else ""


def cmdline(e: Event) -> str:
    return (e.process.command_line or "") if e.process else ""


def _time_key(e: Event):
    return (e.timestamp, e.event_id)


class Rule:
    rule_id = ""
    title = ""
    description = ""
    severity = Severity.MEDIUM  # base severity; a rule may raise it per detection
    event_types: tuple[str, ...] = ()
    default_params: dict = {}
    techniques: tuple[tuple[str, str], ...] = ()  # (technique id, basis)

    def __init__(self, **params):
        unknown = set(params) - set(self.default_params)
        if unknown:
            raise ValueError(f"unknown parameter(s) for {self.rule_id}: {sorted(unknown)}")
        self.params = {**self.default_params, **params}

    def metadata(self) -> dict:
        return {
            "rule_id": self.rule_id, "title": self.title, "description": self.description,
            "base_severity": self.severity.value, "event_types": list(self.event_types),
            "parameters": self.params,
            "mitre": [technique_ref(t, b) for t, b in self.techniques],
        }

    def evaluate(self, events: list[Event]) -> list[Detection]:
        raise NotImplementedError

    def _make(self, evs: list[Event], severity: Severity, explanation: str, entities: dict,
              details: dict | None = None, techniques=None) -> Detection:
        evs = sorted(evs, key=_time_key)
        ids = [e.event_id for e in evs]
        return Detection(
            detection_id=make_detection_id(self.rule_id, ids), rule_id=self.rule_id,
            title=self.title, severity=severity, explanation=explanation,
            event_ids=tuple(ids), first_seen=evs[0].timestamp, last_seen=evs[-1].timestamp,
            mitre=tuple(technique_ref(t, b) for t, b in (techniques or self.techniques)),
            entities={k: v for k, v in entities.items() if v not in (None, [], "")},
            details=details or {},
        )


def _src_ip(e: Event) -> str | None:
    return e.network.src_ip if e.network else None


class MultipleFailedLogins(Rule):
    rule_id = "multiple_failed_logins"
    title = "Multiple failed logins"
    description = ("At least `threshold` failed logins from one source (or one host/user when no "
                   "source address exists) within `window_seconds`.")
    severity = Severity.MEDIUM
    event_types = ("auth.failure",)
    default_params = {"threshold": 10, "window_seconds": 300, "high_count": 20}
    techniques = (("T1110", "observed"),)

    def evaluate(self, events):
        threshold, window = int(self.params["threshold"]), float(self.params["window_seconds"])
        groups: dict[str, list[Event]] = defaultdict(list)
        for e in events:
            if e.event_type == "auth.failure":
                groups[_src_ip(e) or f"{e.hostname}/{e.username}"].append(e)
        out = []
        for key, evs in sorted(groups.items()):
            evs.sort(key=_time_key)
            n, marked, j = len(evs), [False] * len(evs), 0
            for i in range(n):  # mark events belonging to any qualifying sliding window
                j = max(j, i)
                while j + 1 < n and (evs[j + 1].timestamp - evs[i].timestamp).total_seconds() <= window:
                    j += 1
                if j - i + 1 >= threshold:
                    marked[i:j + 1] = [True] * (j - i + 1)
            i = 0
            while i < n:
                if not marked[i]:
                    i += 1
                    continue
                k = i + 1  # a run ends at an unmarked event or a gap wider than the window
                while (k < n and marked[k]
                       and (evs[k].timestamp - evs[k - 1].timestamp).total_seconds() <= window):
                    k += 1
                run, i = evs[i:k], k
                users = sorted({e.username for e in run if e.username})
                sev = Severity.HIGH if len(run) >= int(self.params["high_count"]) else self.severity
                out.append(self._make(
                    run, sev,
                    f"{len(run)} failed logins from {key} between {run[0].timestamp.isoformat()} "
                    f"and {run[-1].timestamp.isoformat()} against {len(users)} account(s); "
                    f"threshold is {threshold} within {window:g}s.",
                    {"source": key, "hostname": run[0].hostname, "usernames": users[:10]},
                    {"failure_count": len(run), "distinct_usernames": len(users)}))
        return out


class SuccessAfterFailures(Rule):
    rule_id = "success_after_failures"
    title = "Successful login after repeated failures"
    description = ("A successful login from a source that produced at least `min_failures` failed "
                   "logins in the preceding `window_seconds`. Legitimate users who forget a "
                   "password can trigger this; review before acting.")
    severity = Severity.HIGH
    event_types = ("auth.failure", "auth.success")
    default_params = {"min_failures": 5, "window_seconds": 900}
    techniques = (("T1110", "observed"), ("T1078", "inferred"))

    def evaluate(self, events):
        failures: dict[str, list[Event]] = defaultdict(list)
        for e in sorted(events, key=_time_key):
            if e.event_type == "auth.failure" and _src_ip(e):
                failures[_src_ip(e)].append(e)
        stamps = {ip: [e.timestamp for e in evs] for ip, evs in failures.items()}
        window, minimum = float(self.params["window_seconds"]), int(self.params["min_failures"])
        out = []
        for s in sorted((e for e in events if e.event_type == "auth.success"), key=_time_key):
            ip = _src_ip(s)
            if ip not in failures:
                continue
            ts = stamps[ip]
            lo = bisect_left(ts, s.timestamp - timedelta(seconds=window))
            hi = bisect_right(ts, s.timestamp)
            prior = failures[ip][lo:hi]
            if len(prior) < minimum:
                continue
            same_account = sum(1 for e in prior if e.username == s.username)
            out.append(self._make(
                [*prior, s], self.severity,
                f"Successful login for '{s.username}' from {ip} at {s.timestamp.isoformat()} "
                f"followed {len(prior)} failed logins from the same address within {window:g}s "
                f"({same_account} against the same account).",
                {"source": ip, "username": s.username, "hostname": s.hostname},
                {"prior_failures": len(prior), "failures_same_account": same_account}))
        return out


def _decode_powershell(token: str) -> str | None:
    try:
        text = base64.b64decode(token, validate=True).decode("utf-16-le")
    except (binascii.Error, ValueError):
        return None
    return text if all(c.isprintable() or c in "\r\n\t" for c in text) else None


_ENC_FLAGS = "|".join("encodedcommand"[:k] for k in range(1, 15))
_ENCODED = re.compile(rf"(?:^|\s)[-/](?:{_ENC_FLAGS})\s+(\S{{16,}})", re.IGNORECASE)
_STRONG = {
    "download_cradle": re.compile(
        r"downloadstring|downloadfile|net\.webclient|invoke-webrequest|invoke-restmethod|"
        r"start-bitstransfer", re.IGNORECASE),
    "invoke_expression": re.compile(r"\biex\b|invoke-expression", re.IGNORECASE),
    "base64_decode": re.compile(r"frombase64string", re.IGNORECASE),
}
_WEAK = {
    "hidden_window": re.compile(r"[-/]w(?:indowstyle)?\s+hidden", re.IGNORECASE),
    "no_profile": re.compile(r"[-/]nop(?:rofile)?\b", re.IGNORECASE),
    "execution_policy_bypass": re.compile(r"[-/](?:ep|executionpolicy)\s+bypass", re.IGNORECASE),
    "non_interactive": re.compile(r"[-/]noni(?:nteractive)?\b", re.IGNORECASE),
}


class SuspiciousPowerShell(Rule):
    rule_id = "suspicious_powershell"
    title = "Suspicious PowerShell activity"
    description = ("PowerShell started with an encoded command, download cradle, Invoke-Expression "
                   "or Base64 decoding (any one), or with at least `weak_min` evasive flags. "
                   "Encoded payloads are decoded for display only, never run.")
    severity = Severity.HIGH
    event_types = ("process.create",)
    default_params = {"weak_min": 3}
    techniques = (("T1059.001", "observed"),)

    def evaluate(self, events):
        out = []
        for e in sorted(events, key=_time_key):
            if e.event_type != "process.create" or pname(e) not in POWERSHELL:
                continue
            cmd = cmdline(e)
            strong, weak, decoded = [], [], None
            if m := _ENCODED.search(cmd):
                strong.append("encoded_command")
                decoded = _decode_powershell(m.group(1))
            haystack = cmd + "\n" + (decoded or "")
            strong += [n for n, rx in _STRONG.items() if rx.search(haystack)]
            weak = [n for n, rx in _WEAK.items() if rx.search(cmd)]
            if not strong and len(weak) < int(self.params["weak_min"]):
                continue
            office_parent = parent(e) in OFFICE_APPS
            sev = (Severity.CRITICAL if office_parent
                   else Severity.HIGH if strong else Severity.MEDIUM)
            indicators = strong + weak
            out.append(self._make(
                [e], sev,
                f"PowerShell on {e.hostname} (user {e.username}) started with indicators: "
                f"{', '.join(indicators)}; parent process: {e.process.parent_name or 'unknown'}."
                + (" Indicators in the decoded payload were included." if decoded else ""),
                {"hostname": e.hostname, "username": e.username,
                 "parent_process": e.process.parent_name},
                {"indicators": indicators, "decoded_command": (decoded or "")[:300] or None}))
        return out


class UnusualProcessExecution(Rule):
    rule_id = "unusual_process_execution"
    title = "Office application spawned a script host or LOLBin"
    description = ("A process-create event whose parent is an Office application and whose child "
                   "is a command/script interpreter or living-off-the-land binary.")
    severity = Severity.HIGH
    event_types = ("process.create",)
    default_params = {"parents": OFFICE_APPS, "children": (*SCRIPT_HOSTS, *LOLBINS)}
    techniques = (("T1204.002", "inferred"), ("T1059", "observed"))

    def evaluate(self, events):
        parents = {p.lower() for p in self.params["parents"]}
        children = {c.lower() for c in self.params["children"]}
        return [
            self._make(
                [e], self.severity,
                f"{e.process.parent_name} spawned {e.process.name} on {e.hostname} "
                f"(user {e.username}); Office applications rarely launch interpreters directly.",
                {"hostname": e.hostname, "username": e.username},
                {"parent": e.process.parent_name, "child": e.process.name,
                 "command_line": e.process.command_line})
            for e in sorted(events, key=_time_key)
            if e.event_type == "process.create" and parent(e) in parents and pname(e) in children
        ]


_TN = re.compile(r'/tn\s+("[^"]+"|\S+)', re.IGNORECASE)
_TR = re.compile(r'/tr\s+("[^"]+"|\S+)', re.IGNORECASE)


class ScheduledTaskCreation(Rule):
    rule_id = "scheduled_task_creation"
    title = "Scheduled task created"
    description = ("schtasks.exe /create (or Register-ScheduledTask). Severity rises when the task "
                   "runs from a user-writable path or was created by a script host or Office app.")
    severity = Severity.MEDIUM
    event_types = ("process.create",)
    default_params = {}
    techniques = (("T1053.005", "observed"),)

    def evaluate(self, events):
        out = []
        for e in sorted(events, key=_time_key):
            if e.event_type != "process.create":
                continue
            cmd = cmdline(e)
            is_schtasks = pname(e) == "schtasks.exe" and "/create" in cmd.lower()
            if not (is_schtasks or "register-scheduledtask" in cmd.lower()):
                continue
            task = (_TN.search(cmd).group(1).strip('"') if _TN.search(cmd) else None)
            action = (_TR.search(cmd).group(1).strip('"') if _TR.search(cmd) else None)
            reasons = []
            if action and any(d in action.lower() for d in WRITABLE_DIRS):
                reasons.append("action runs from a user-writable path")
            if parent(e) in (*SCRIPT_HOSTS, *OFFICE_APPS):
                reasons.append(f"created by {e.process.parent_name}")
            sev = Severity.HIGH if reasons else self.severity
            out.append(self._make(
                [e], sev,
                f"Scheduled task {task or '(unnamed)'} created on {e.hostname} by {e.username}"
                + (f" running {action}" if action else "")
                + (f"; elevated because: {'; '.join(reasons)}." if reasons else "."),
                {"hostname": e.hostname, "username": e.username},
                {"task_name": task, "task_action": action, "elevation_reasons": reasons}))
        return out


class UnusualOutboundConnection(Rule):
    rule_id = "unusual_outbound_connection"
    title = "Script host or LOLBin connected to an external address"
    description = ("A network connection from a process that normally does not talk to the "
                   "internet (script hosts, LOLBins) to a non-internal address.")
    severity = Severity.HIGH
    event_types = ("network.connect",)
    default_params = {"initiators": (*SCRIPT_HOSTS, *LOLBINS)}
    techniques = (("T1071", "inferred"),)

    def evaluate(self, events):
        initiators = {i.lower() for i in self.params["initiators"]}
        out = []
        for e in sorted(events, key=_time_key):
            if (e.event_type != "network.connect" or pname(e) not in initiators
                    or not e.network or not is_external_ip(e.network.dst_ip)):
                continue
            out.append(self._make(
                [e], self.severity,
                f"{e.process.name} on {e.hostname} connected to external address "
                f"{e.network.dst_ip}:{e.network.dst_port}; this process is not expected to make "
                f"outbound connections.",
                {"hostname": e.hostname, "username": e.username, "dst_ip": e.network.dst_ip},
                {"dst_port": e.network.dst_port, "process": e.process.name}))
        return out


_NET_ADMIN = re.compile(r"\bnet1?(?:\.exe)?\s+localgroup\s+administrators\s+\S+\s+/add", re.IGNORECASE)
_NET_USER_ADD = re.compile(r"\bnet1?(?:\.exe)?\s+user\s+\S+\s+\S*\s*/add", re.IGNORECASE)


class PrivilegeChange(Rule):
    rule_id = "privilege_change"
    title = "Suspicious privilege change"
    description = ("A sudo invocation that opens a root shell, or a Windows command that adds a "
                   "local account or adds a user to the Administrators group.")
    severity = Severity.HIGH
    event_types = ("privilege.sudo", "process.create")
    default_params = {}
    techniques = (("T1548.003", "observed"),)

    def evaluate(self, events):
        out = []
        for e in sorted(events, key=_time_key):
            if e.event_type == "privilege.sudo":
                command = cmdline(e)
                first = ntpath.basename(command.split()[0]) if command.split() else ""
                if e.extra.get("target_user") == "root" and first in UNIX_SHELLS:
                    out.append(self._make(
                        [e], self.severity,
                        f"'{e.username}' ran '{command}' as root via sudo on {e.hostname}, "
                        f"opening a privileged shell.",
                        {"hostname": e.hostname, "username": e.username},
                        {"command": command}))
            elif e.event_type == "process.create":
                cmd = cmdline(e)
                if _NET_ADMIN.search(cmd):
                    tech = (("T1098", "observed"),)
                elif _NET_USER_ADD.search(cmd):
                    tech = (("T1136.001", "observed"),)
                else:
                    continue
                out.append(self._make(
                    [e], self.severity,
                    f"Account change command on {e.hostname} by {e.username}: {cmd}",
                    {"hostname": e.hostname, "username": e.username}, {"command": cmd},
                    techniques=tech))
        return out


ALL_RULES: tuple[type[Rule], ...] = (
    MultipleFailedLogins, SuccessAfterFailures, SuspiciousPowerShell, UnusualProcessExecution,
    ScheduledTaskCreation, UnusualOutboundConnection, PrivilegeChange,
)
