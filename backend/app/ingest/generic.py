"""Generic JSON (JSON Lines) and CSV parsers sharing one alias-based field mapper."""
from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable, Iterator

from app.ingest.base import ParsedRecord, ParseError, Parser, clean, parse_timestamp, to_int
from app.schema import FileInfo, NetworkInfo, ProcessInfo

ALIASES = {
    "timestamp": ("timestamp", "time", "@timestamp", "datetime", "ts", "event_time"),
    "event_type": ("event_type", "type", "action", "event", "category"),
    "hostname": ("hostname", "host", "computer", "device"),
    "username": ("username", "user", "account", "user_name"),
    "pid": ("pid", "process_id"),
    "ppid": ("ppid", "parent_pid", "parent_process_id"),
    "process_name": ("process_name", "process", "image"),
    "command_line": ("command_line", "commandline", "cmdline", "cmd"),
    "parent_name": ("parent_name", "parent_process", "parent_image"),
    "src_ip": ("src_ip", "source_ip", "src", "client_ip"),
    "src_port": ("src_port", "source_port"),
    "dst_ip": ("dst_ip", "dest_ip", "destination_ip", "dst"),
    "dst_port": ("dst_port", "dest_port", "destination_port"),
    "protocol": ("protocol", "proto"),
    "file_path": ("file_path", "path", "target_filename", "filename"),
    "file_sha256": ("file_sha256", "sha256"),
}
_MAPPED = {alias for aliases in ALIASES.values() for alias in aliases}


def _lookup(record: dict, field: str):
    lowered = {str(k).lower(): v for k, v in record.items()}
    for alias in ALIASES[field]:
        if alias in lowered and clean(lowered[alias]) is not None:
            return lowered[alias]
    return None


def map_record(record: dict) -> ParsedRecord:
    ts, ts_original, assumed = parse_timestamp(_lookup(record, "timestamp"))
    event_type = clean(_lookup(record, "event_type"))
    if event_type is None:
        raise ParseError("missing event type")

    process = network = file = None
    if any(_lookup(record, f) is not None for f in ("pid", "process_name", "command_line")):
        process = ProcessInfo(
            pid=to_int(_lookup(record, "pid"), "pid"),
            ppid=to_int(_lookup(record, "ppid"), "ppid"),
            name=clean(_lookup(record, "process_name")),
            command_line=clean(_lookup(record, "command_line")),
            parent_name=clean(_lookup(record, "parent_name")),
        )
    if any(_lookup(record, f) is not None for f in ("src_ip", "dst_ip")):
        network = NetworkInfo(
            src_ip=clean(_lookup(record, "src_ip")),
            src_port=to_int(_lookup(record, "src_port"), "src_port"),
            dst_ip=clean(_lookup(record, "dst_ip")),
            dst_port=to_int(_lookup(record, "dst_port"), "dst_port"),
            protocol=clean(_lookup(record, "protocol")),
        )
    if _lookup(record, "file_path") is not None:
        file = FileInfo(
            path=clean(_lookup(record, "file_path")), sha256=clean(_lookup(record, "file_sha256"))
        )

    extra = {
        k: v
        for k, v in record.items()
        if str(k).lower() not in _MAPPED and isinstance(v, str | int | float | bool | type(None))
    }
    if assumed:
        extra["timestamp_tz_assumed_utc"] = True
    return ParsedRecord(
        timestamp=ts,
        timestamp_original=ts_original,
        event_type=event_type,
        hostname=clean(_lookup(record, "hostname")),
        username=clean(_lookup(record, "username")),
        process=process,
        network=network,
        file=file,
        extra=extra,
    )


class GenericJsonParser(Parser):
    """One JSON object per line (JSON Lines)."""

    def parse_line(self, text: str, line_no: int) -> ParsedRecord:
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ParseError(f"invalid JSON: {exc.msg}") from exc
        if not isinstance(obj, dict):
            raise ParseError("JSON record is not an object")
        return map_record(obj)


class CsvParser(Parser):
    """CSV with a header row. Each data row must fit on one physical line."""

    def parse(self, lines: Iterable[tuple[int, bytes]]) -> Iterator[tuple[int, ParsedRecord | ParseError]]:
        header: list[str] | None = None
        for line_no, raw in lines:
            try:
                text = raw.decode("utf-8-sig" if header is None else "utf-8")
                row = next(csv.reader(io.StringIO(text)))
            except (UnicodeDecodeError, StopIteration, csv.Error) as exc:
                if header is None:
                    raise ParseError(f"unreadable CSV header: {exc}") from exc
                yield line_no, ParseError(f"unreadable CSV row: {exc}")
                continue
            if header is None:
                header = [h.strip() for h in row]
                continue
            if len(row) != len(header):
                yield line_no, ParseError(f"expected {len(header)} columns, got {len(row)}")
                continue
            try:
                yield line_no, map_record(dict(zip(header, row, strict=True)))
            except ParseError as err:
                yield line_no, err
