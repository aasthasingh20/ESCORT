"""H1 experiment: entity/evidence-graph correlation vs simple time-window correlation.

Per scenario we score the incident that best overlaps the ground-truth attack events
(precision / recall / F1 over events) plus fragmentation (how many incidents the attack was
split into) and total coverage. Run: python -m app.correlate.evaluate
"""
from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path

from app.correlate.baseline import time_window_incidents
from app.correlate.engine import correlate
from app.db import connect, init_db
from app.detect.engine import run_detection
from app.detect.evaluate import prf
from app.ingest_service import ingest_file, make_event_id
from app.raw_store import RawStore
from app.schema import Source
from app.synthetic.scenarios import SCENARIOS


def score_incidents(attack: set[str], incidents: list[set[str]]) -> dict:
    touching = [i for i in incidents if i & attack]
    best = max(incidents, key=lambda i: (len(i & attack), -len(i)), default=set())
    covered = set().union(*touching) & attack if touching else set()
    m = prf(len(best & attack), len(best - attack), len(attack - best))
    return {**m, "incidents_total": len(incidents), "incidents_touching_attack": len(touching),
            "attack_coverage": round(len(covered) / len(attack), 4) if attack else 1.0}


def evaluate_correlation(seeds: range, busy_levels=(0, 25), window: float = 300.0) -> dict:
    rows = []
    for name, (gen, _ext) in SCENARIOS.items():
        for busy in busy_levels:
            for seed in seeds:
                content, truth = gen(seed, busy=busy)
                with tempfile.TemporaryDirectory() as tmp:
                    conn = connect(Path(tmp) / "c.db")
                    init_db(conn)
                    source = Source(truth["source"])
                    opts = {"default_year": 2026} if source == Source.LINUX_AUTH else {}
                    s = ingest_file(conn, RawStore(Path(tmp) / "raw"), f"{name}.log", content,
                                    source, **opts)
                    run_detection(conn)
                    attack = {make_event_id(f"{s.file_sha256}:{a['line']}")
                              for a in truth["attack_lines"]}
                    efai = [set(c.events) for c in correlate(conn)]
                    base = time_window_incidents(conn, window)
                    conn.close()
                rows.append({"scenario": truth["scenario_id"], "family": name, "busy": busy,
                             "time_window": score_incidents(attack, base),
                             "entity_graph": score_incidents(attack, efai)})
    summary = {}
    for busy in busy_levels:
        for method in ("time_window", "entity_graph"):
            sel = [r[method] for r in rows if r["busy"] == busy]
            summary[f"busy={busy}/{method}"] = {
                **prf(sum(r["tp"] for r in sel), sum(r["fp"] for r in sel),
                      sum(r["fn"] for r in sel)),
                "mean_incidents_touching_attack": round(
                    sum(r["incidents_touching_attack"] for r in sel) / len(sel), 2)}
    return {"rows": rows, "summary": summary}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--json")
    args = ap.parse_args()
    out = evaluate_correlation(range(1, args.seeds + 1))
    print(f"{'condition / method':<30}{'P':>6}{'R':>6}{'F1':>6}  incidents-touching-attack")
    for k, v in out["summary"].items():
        print(f"{k:<30}{v['precision']:>6.2f}{v['recall']:>6.2f}{v['f1']:>6.2f}  "
              f"{v['mean_incidents_touching_attack']}")
    if args.json:
        Path(args.json).write_text(json.dumps(out, indent=2))
