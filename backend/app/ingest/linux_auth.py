"""Linux auth.log (syslog format) parser. Unrecognised lines are rejected, never skipped."""
from __future__ import annotations

import re
from datetime import UTC, datetime

from app.ingest.base import ParsedRecord, ParseError, Parser
from app.schema import NetworkInfo, ProcessInfo

HEADER = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<prog>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
FAILED = re.compile(
    r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
ACCEPTED = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
INVALID = re.compile(r"^Invalid user (?P<user>\S+) from (?P<ip>\S+)(?: port (?P<port>\d+))?")
SUDO = re.compile(r"^\s*(?P<user>\S+) : .*?USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.*)$")


class LinuxAuthParser(Parser):
    """Syslog timestamps carry no year or timezone, so `default_year` is required and the
    UTC assumption is recorded on every event (reproducible, never silently guessed)."""

    def __init__(self, default_year: int):
        self.default_year = default_year

    def _timestamp(self, m: re.Match) -> tuple[datetime, str]:
        original = f"{m['mon']} {m['day']} {m['time']}"
        try:
            dt = datetime.strptime(f"{self.default_year} {original}", "%Y %b %d %H:%M:%S")
        except ValueError as exc:
            raise ParseError(f"unparseable syslog timestamp: {original!r}") from exc
        return dt.replace(tzinfo=UTC), original

    def parse_line(self, text: str, line_no: int) -> ParsedRecord:
        m = HEADER.match(text)
        if not m:
            raise ParseError("not a syslog-formatted line")
        ts, ts_original = self._timestamp(m)
        prog, msg = m["prog"], m["msg"]
        extra: dict = {"service": prog, "timestamp_tz_assumed_utc": True,
                       "timestamp_year_assumed": self.default_year}
        process = ProcessInfo(pid=int(m["pid"]) if m["pid"] else None, name=prog)

        def record(event_type, user, ip=None, port=None, **more):
            extra.update(more)
            net = NetworkInfo(src_ip=ip, src_port=int(port) if port else None) if ip else None
            return ParsedRecord(ts, ts_original, event_type, hostname=m["host"], username=user,
                                process=process, network=net, extra=extra)

        if f := FAILED.match(msg):
            return record("auth.failure", f["user"], f["ip"], f["port"],
                          auth_method=f["method"], invalid_user=bool(f["invalid"]))
        if a := ACCEPTED.match(msg):
            return record("auth.success", a["user"], a["ip"], a["port"], auth_method=a["method"])
        if i := INVALID.match(msg):
            return record("auth.invalid_user", i["user"], i["ip"], i["port"])
        if s := SUDO.match(msg):
            process = ProcessInfo(name="sudo", command_line=s["cmd"].strip())
            return record("privilege.sudo", s["user"], target_user=s["target"])
        raise ParseError(f"unrecognised auth.log message from {prog!r}")
