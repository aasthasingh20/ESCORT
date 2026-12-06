"""Score detections against scenario ground truth.

Event level: an event is a true positive if it is an attack event (per truth) that at least one
detection cites. Rule level: which expected rules fired. Run: python -m app.detect.evaluate
"""
from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path

from app.db import connect, init_db
from app.detect.engine import build_rules, run_rules
from app.ingest_service import ingest_file, make_event_id
from app.raw_store import RawStore
from app.schema import Source
from app.synthetic.scenarios import SCENARIOS


def prf(tp: int, fp: int, fn: int) -> dict:
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(precision, 4),
            "recall": round(recall, 4), "f1": round(f1, 4)}


def score(truth: dict, file_sha: str, detections: list) -> dict:
    """`detections` are (rule, Detection) pairs."""
    attack = {make_event_id(f"{file_sha}:{a['line']}") for a in truth["attack_lines"]}
    detected = {eid for _, d in detections for eid in d.event_ids}
    fired = {d.rule_id for _, d in detections}
    expected = set(truth["expected_detections"])
    return {
        "scenario": truth["scenario_id"],
        "events": prf(len(attack & detected), len(detected - attack), len(attack - detected)),
        "missed_roles": sorted(a["role"] for a in truth["attack_lines"]
                               if make_event_id(f"{file_sha}:{a['line']}") not in detected),
        "expected_rules_fired": sorted(expected & fired),
        "expected_rules_missed": sorted(expected - fired),
        "unexpected_rules_fired": sorted(fired - expected),
    }


def evaluate_scenarios(seeds: range, rules=None) -> dict:
    results = []
    for name, (gen, _ext) in SCENARIOS.items():
        for seed in seeds:
            content, truth = gen(seed)
            with tempfile.TemporaryDirectory() as tmp:
                conn = connect(Path(tmp) / "e.db")
                init_db(conn)
                source = Source(truth["source"])
                opts = {"default_year": 2026} if source == Source.LINUX_AUTH else {}
                s = ingest_file(conn, RawStore(Path(tmp) / "raw"), f"{name}.log", content,
                                source, **opts)
                results.append(score(truth, s.file_sha256,
                                     run_rules(conn, rules or build_rules())))
                conn.close()
    tp = sum(r["events"]["tp"] for r in results)
    fp = sum(r["events"]["fp"] for r in results)
    fn = sum(r["events"]["fn"] for r in results)
    return {"scenarios": results, "micro": prf(tp, fp, fn)}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--json", help="write full results to this path")
    args = ap.parse_args()
    report = evaluate_scenarios(range(1, args.seeds + 1))
    for r in report["scenarios"]:
        e = r["events"]
        print(f"{r['scenario']:<24} P={e['precision']:.2f} R={e['recall']:.2f} F1={e['f1']:.2f} "
              f"missed={r['missed_roles'] or '-'} rules_missed={r['expected_rules_missed'] or '-'}")
    m = report["micro"]
    print(f"{'MICRO':<24} P={m['precision']:.2f} R={m['recall']:.2f} F1={m['f1']:.2f}")
    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=2))
