"""Common event schema (FR-02). Missing fields are explicit None, never silently dropped."""
from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Source(StrEnum):
    WINDOWS_EVENT = "windows_event"
    SYSMON = "sysmon"
    LINUX_AUTH = "linux_auth"
    GENERIC_JSON = "generic_json"
    CSV = "csv"
    SYNTHETIC = "synthetic"


class ProcessInfo(BaseModel):
    model_config = ConfigDict(frozen=True)
    pid: int | None = None
    ppid: int | None = None
    name: str | None = None
    command_line: str | None = None
    parent_name: str | None = None


class NetworkInfo(BaseModel):
    model_config = ConfigDict(frozen=True)
    src_ip: str | None = None
    src_port: int | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    protocol: str | None = None


class FileInfo(BaseModel):
    model_config = ConfigDict(frozen=True)
    path: str | None = None
    sha256: str | None = None


class Event(BaseModel):
    """Normalized event. `raw_ref` + `raw_hash` link back to immutable evidence."""

    model_config = ConfigDict(frozen=True)

    event_id: str
    timestamp: datetime  # timezone-aware, UTC-normalised
    timestamp_original: str  # exactly as it appeared in the source
    source: Source
    event_type: str  # e.g. "auth.failure", "auth.success", "process.create"
    hostname: str | None = None
    username: str | None = None
    process: ProcessInfo | None = None
    network: NetworkInfo | None = None
    file: FileInfo | None = None
    severity: Severity = Severity.INFO
    raw_ref: str  # "<raw file name>:<line number>"
    raw_hash: str  # sha256 of the raw record bytes
    extra: dict[str, str | int | float | bool | None] = Field(default_factory=dict)
