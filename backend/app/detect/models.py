from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime

from app.schema import Severity


def make_detection_id(rule_id: str, event_ids: list[str]) -> str:
    """Deterministic: same rule + same triggering events always yield the same id."""
    digest = hashlib.sha256(f"{rule_id}|{','.join(sorted(event_ids))}".encode()).hexdigest()
    return "det_" + digest[:16]


@dataclass(frozen=True)
class Detection:
    detection_id: str
    rule_id: str
    title: str
    severity: Severity
    explanation: str
    event_ids: tuple[str, ...]  # ordered by time; every detection must reference its evidence
    first_seen: datetime
    last_seen: datetime
    mitre: tuple[dict, ...] = ()
    entities: dict = field(default_factory=dict)
    details: dict = field(default_factory=dict)
