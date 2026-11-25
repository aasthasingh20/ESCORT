"""Sysmon JSON Lines parser (EventID 1 process, 3 network, 11 file; others kept generically)."""
from __future__ import annotations

import json
import ntpath

from app.ingest.base import ParsedRecord, ParseError, Parser, clean, parse_timestamp, to_int
from app.schema import FileInfo, NetworkInfo, ProcessInfo

EVENT_TYPES = {1: "process.create", 3: "network.connect", 11: "file.create"}


def _basename(path: object) -> str | None:
    text = clean(path)
    return ntpath.basename(text) if text else None


class SysmonParser(Parser):
    def parse_line(self, text: str, line_no: int) -> ParsedRecord:
        try:
            d = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ParseError(f"invalid JSON: {exc.msg}") from exc
        if not isinstance(d, dict):
            raise ParseError("JSON record is not an object")
        event_id = to_int(d.get("EventID"), "EventID")
        if event_id is None:
            raise ParseError("missing EventID")
        ts, ts_original, assumed = parse_timestamp(d.get("UtcTime") or d.get("TimeCreated"))

        process = network = file = None
        if event_id in (1, 3, 11):
            process = ProcessInfo(
                pid=to_int(d.get("ProcessId"), "ProcessId"),
                ppid=to_int(d.get("ParentProcessId"), "ParentProcessId"),
                name=_basename(d.get("Image")),
                command_line=clean(d.get("CommandLine")),
                parent_name=_basename(d.get("ParentImage")),
            )
        if event_id == 3:
            network = NetworkInfo(
                src_ip=clean(d.get("SourceIp")),
                src_port=to_int(d.get("SourcePort"), "SourcePort"),
                dst_ip=clean(d.get("DestinationIp")),
                dst_port=to_int(d.get("DestinationPort"), "DestinationPort"),
                protocol=clean(d.get("Protocol")),
            )
        if event_id == 11:
            file = FileInfo(path=clean(d.get("TargetFilename")))

        extra: dict = {"sysmon_event_id": event_id}
        if clean(d.get("Image")):
            extra["image_path"] = clean(d["Image"])
        if assumed:
            extra["timestamp_tz_assumed_utc"] = True
        return ParsedRecord(
            ts, ts_original, EVENT_TYPES.get(event_id, f"sysmon.event_{event_id}"),
            hostname=clean(d.get("Computer")), username=clean(d.get("User")),
            process=process, network=network, file=file, extra=extra,
        )
