"""Parser contract shared by every source-specific parser."""
from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime

from app.schema import FileInfo, NetworkInfo, ProcessInfo


class ParseError(Exception):
    """Raised for one malformed record. The ingest service records it as rejected."""


@dataclass
class ParsedRecord:
    """Source-specific fields mapped into the common schema (ids/provenance added later)."""

    timestamp: datetime
    timestamp_original: str
    event_type: str
    hostname: str | None = None
    username: str | None = None
    process: ProcessInfo | None = None
    network: NetworkInfo | None = None
    file: FileInfo | None = None
    extra: dict[str, str | int | float | bool | None] = field(default_factory=dict)


def parse_timestamp(value: object) -> tuple[datetime, str, bool]:
    """Return (utc_datetime, original_string, tz_assumed).

    Naive timestamps are assumed UTC and flagged so the assumption stays visible.
    """
    if value is None or str(value).strip() == "":
        raise ParseError("missing timestamp")
    original = str(value).strip()
    try:
        number = float(original)
    except ValueError:
        number = None
    if number is not None:
        if number > 1e11:  # milliseconds
            number /= 1000
        try:
            return datetime.fromtimestamp(number, UTC), original, False
        except (OverflowError, OSError, ValueError) as exc:
            raise ParseError(f"invalid epoch timestamp: {original!r}") from exc
    try:
        dt = datetime.fromisoformat(original)
    except ValueError as exc:
        raise ParseError(f"unparseable timestamp: {original!r}") from exc
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC), original, True
    return dt.astimezone(UTC), original, False


def to_int(value: object, name: str) -> int | None:
    if value is None or str(value).strip() == "":
        return None
    try:
        return int(str(value).strip())
    except ValueError as exc:
        raise ParseError(f"{name} is not an integer: {value!r}") from exc


def clean(value: object) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


class Parser:
    """Line-oriented parser. `lines` are (1-based line number, raw bytes) pairs."""

    def parse_line(self, text: str, line_no: int) -> ParsedRecord:
        raise NotImplementedError

    def parse(self, lines: Iterable[tuple[int, bytes]]) -> Iterator[tuple[int, ParsedRecord | ParseError]]:
        for line_no, raw in lines:
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                yield line_no, ParseError("record is not valid UTF-8")
                continue
            try:
                yield line_no, self.parse_line(text, line_no)
            except ParseError as err:
                yield line_no, err
