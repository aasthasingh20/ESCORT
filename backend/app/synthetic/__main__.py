"""Write all scenarios: python -m app.synthetic [--out DIR] [--seeds N]"""
import argparse
import json
from pathlib import Path

from app.synthetic.scenarios import SCENARIOS

ap = argparse.ArgumentParser()
ap.add_argument("--out", default="../data/scenarios")
ap.add_argument("--seeds", type=int, default=3)
args = ap.parse_args()

out = Path(args.out)
out.mkdir(parents=True, exist_ok=True)
for name, (gen, ext) in SCENARIOS.items():
    for seed in range(1, args.seeds + 1):
        content, truth = gen(seed)
        (out / f"{name}_s{seed}.{ext}").write_bytes(content)
        (out / f"{name}_s{seed}.truth.json").write_text(json.dumps(truth, indent=2))
        print(f"{name}_s{seed}: {truth['total_lines']} lines, {len(truth['attack_lines'])} attack")
