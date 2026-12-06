"""Event-to-event relationships for correlation (FR-04).

Every relationship has a type, a weight and a human-readable explanation. Time proximity alone
never creates a link: each relationship needs a concrete shared entity (process, file, address,
account on a host, or a common detection), and time only bounds how far apart events may be.
Edges are only created when at least one endpoint is a "seed" (an event cited by a detection),
so unrelated benign events are never connected to each other.
"""
from __future__ import annotations

from bisect import bisect_left
from collections import defaultdict
from itertools import pairwise

from app.detect.rules import is_external_ip
from app.schema import Event

DEFAULT_PARAMS: dict = {
    "min_score": 0.5,
    "context_window_seconds": 900,   # how far around a seed we look for context events
    "process_window_seconds": 600,
    "file_window_seconds": 3600,
    "shared_ip_window_seconds": 3600,
    "user_host_window_seconds": 900,
    "weights": {
        "same_detection": 0.95,
        "same_process": 0.9,
        "parent_child": 0.9,
        "file_reference": 0.8,
        "shared_src_ip": 0.7,
        "shared_dst_ip": 0.6,
        "same_user_host_seeds": 0.5,    # two independently suspicious events
        "same_user_host_context": 0.3,  # suspicious event + ordinary event: too weak alone
    },
}


def merge_params(overrides: dict | None) -> dict:
    overrides = dict(overrides or {})
    weights = {**DEFAULT_PARAMS["weights"], **overrides.pop("weights", {})}
    unknown = set(overrides) - set(DEFAULT_PARAMS)
    unknown |= set(weights) - set(DEFAULT_PARAMS["weights"])
    if unknown:
        raise ValueError(f"unknown correlation parameter(s): {sorted(unknown)}")
    return {**DEFAULT_PARAMS, **overrides, "weights": weights}


def time_key(e: Event):
    return (e.timestamp, e.event_id)


def combine(weights: list[float]) -> float:
    """Noisy-OR of independent reasons. A heuristic ranking score, NOT a calibrated probability."""
    miss = 1.0
    for w in weights:
        miss *= 1.0 - w
    return round(1.0 - miss, 4)


def _pid(e: Event) -> int | None:
    return e.process.pid if e.process else None


def _name(e: Event) -> str | None:
    return e.process.name.lower() if e.process and e.process.name else None


class Relations:
    def __init__(self, events: list[Event], seed_ids: set[str],
                 detections: list[list[str]], params: dict):
        self.events = sorted({e.event_id: e for e in events}.values(), key=time_key)
        self.by_id = {e.event_id: e for e in self.events}
        self.seeds = seed_ids
        self.detections = detections
        self.p = params
        self.w = params["weights"]
        self.edges: dict[tuple[str, str], list[dict]] = {}

    # ---- helpers -------------------------------------------------------------
    def _link(self, a: Event, b: Event, rtype: str, weight: float, explanation: str) -> None:
        if a.event_id == b.event_id:
            return
        if a.event_id not in self.seeds and b.event_id not in self.seeds:
            return
        first, second = sorted((a, b), key=time_key)
        reasons = self.edges.setdefault((first.event_id, second.event_id), [])
        if all(r["type"] != rtype for r in reasons):
            reasons.append({"type": rtype, "weight": weight, "explanation": explanation})

    def _group_link(self, groups: dict, window: float, rtype: str, w_seed: float, w_ctx: float,
                    explain) -> None:
        """Seeds in a group are chained in time order; every context event attaches to its
        nearest earlier and later seed. Linear in group size, keeps seeds connected."""
        for key, evs in sorted(groups.items(), key=lambda kv: str(kv[0])):
            seeds = [e for e in evs if e.event_id in self.seeds]
            for a, b in pairwise(seeds):
                if (b.timestamp - a.timestamp).total_seconds() <= window:
                    self._link(a, b, rtype, w_seed, explain(key, a, b))
            if not seeds:
                continue
            stamps = [s.timestamp for s in seeds]
            for c in evs:
                if c.event_id in self.seeds:
                    continue
                i = bisect_left(stamps, c.timestamp)
                for s in seeds[max(0, i - 1):i + 1]:
                    if abs((c.timestamp - s.timestamp).total_seconds()) <= window:
                        self._link(s, c, rtype, w_ctx, explain(key, s, c))

    # ---- relationship generators --------------------------------------------
    def compute(self) -> dict[tuple[str, str], list[dict]]:
        self._same_detection()
        self._same_process()
        self._parent_child()
        self._file_reference()
        self._shared_ips()
        self._same_user_host()
        return self.edges

    def _same_detection(self) -> None:
        for ids in self.detections:
            evs = sorted((self.by_id[i] for i in ids if i in self.by_id), key=time_key)
            for a, b in pairwise(evs):
                self._link(a, b, "same_detection", self.w["same_detection"],
                           "Both events are cited as evidence by the same detection.")

    def _same_process(self) -> None:
        groups = defaultdict(list)
        for e in self.events:
            if _pid(e) is not None and e.hostname and _name(e):
                groups[(e.hostname, _pid(e), _name(e))].append(e)
        self._group_link(
            groups, float(self.p["process_window_seconds"]), "same_process",
            self.w["same_process"], self.w["same_process"],
            lambda k, a, b: f"Both events belong to process {k[2]} (pid {k[1]}) on {k[0]}.")

    def _parent_child(self) -> None:
        by_pid = defaultdict(list)
        for e in self.events:
            if _pid(e) is not None and e.hostname:
                by_pid[(e.hostname, _pid(e))].append(e)
        window = float(self.p["process_window_seconds"])
        for b in self.events:
            if not (b.process and b.process.ppid is not None and b.hostname):
                continue
            for a in by_pid.get((b.hostname, b.process.ppid), []):
                same_name = (not b.process.parent_name or not _name(a)
                             or b.process.parent_name.lower() == _name(a))
                dt = (b.timestamp - a.timestamp).total_seconds()
                if same_name and 0 <= dt <= window:
                    self._link(a, b, "parent_child", self.w["parent_child"],
                               f"{b.process.name or 'process'} (pid {b.process.pid}) was started "
                               f"by pid {b.process.ppid} ({a.process.name or '?'}) on {b.hostname}.")

    def _file_reference(self) -> None:
        window = float(self.p["file_window_seconds"])
        for a in self.events:
            path = a.file.path if a.file else None
            if not path or len(path) < 6:
                continue
            needle = path.lower()
            for b in self.events:
                cmd = b.process.command_line if b.process else None
                dt = (b.timestamp - a.timestamp).total_seconds()
                if (cmd and b.hostname == a.hostname and 0 <= dt <= window
                        and b.event_id != a.event_id and needle in cmd.lower()):
                    self._link(a, b, "file_reference", self.w["file_reference"],
                               f"Command line of {b.process.name} references {path}, "
                               f"which an earlier event created or wrote.")

    def _shared_ips(self) -> None:
        window = float(self.p["shared_ip_window_seconds"])
        src, dst = defaultdict(list), defaultdict(list)
        for e in self.events:
            if e.network and is_external_ip(e.network.src_ip):
                src[e.network.src_ip].append(e)
            if e.network and is_external_ip(e.network.dst_ip):
                dst[e.network.dst_ip].append(e)
        self._group_link(src, window, "shared_src_ip", self.w["shared_src_ip"],
                         self.w["shared_src_ip"],
                         lambda k, a, b: f"Both events originate from external address {k}.")
        self._group_link(dst, window, "shared_dst_ip", self.w["shared_dst_ip"],
                         self.w["shared_dst_ip"],
                         lambda k, a, b: f"Both events involve external destination {k}.")

    def _same_user_host(self) -> None:
        groups = defaultdict(list)
        for e in self.events:
            if e.username and e.hostname:
                groups[(e.hostname, e.username)].append(e)
        self._group_link(
            groups, float(self.p["user_host_window_seconds"]), "same_user_host",
            self.w["same_user_host_seeds"], self.w["same_user_host_context"],
            lambda k, a, b: f"Both events involve account {k[1]} on {k[0]} within "
                            f"{int(self.p['user_host_window_seconds'])}s.")
