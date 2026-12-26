#!/usr/bin/env python3
"""Reproducible Phase 3 benchmark: CATENA (rules-only, +AI assist) vs Schemathesis, matched seeds and budget.

  python benchmarks/run_benchmark.py                          # all targets in benchmarks/targets.yaml, all variants
  python benchmarks/run_benchmark.py --targets benchmark/targets.yaml --bug-id demo-1 --variants catena-rules schemathesis
  python benchmarks/run_benchmark.py --dry-run                # writes empty summaries; starts nothing

Outputs <out>/summary.json (manifest, rows, totals) and <out>/summary.csv with TP/FP/FN/Blocked per target and variant.
catena-ai needs CATENA_SLM_BASE_URL and CATENA_SLM_MODEL; without them that variant is reported as skipped.
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from catena.benchrun import VARIANTS, load_matrix_targets, run_matrix


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--targets", default=str(ROOT / "benchmarks" / "targets.yaml"))
    ap.add_argument("--bug-id", default=None, help="only this bug id")
    ap.add_argument("--variants", nargs="+", default=list(VARIANTS), choices=VARIANTS)
    ap.add_argument("--seeds", default="1,2,3", help="comma-separated; identical for every variant")
    ap.add_argument("--budget", type=float, default=60, help="seconds per variant and target; identical for every variant")
    ap.add_argument("--out", default=None, help="output dir (default benchmarks/results/<timestamp>)")
    ap.add_argument("--no-verify", action="store_true", help="skip buggy/patched replay: TP/FP/FN/Blocked stay empty")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    seeds = [int(x) for x in a.seeds.split(",") if x.strip()]
    targets = load_matrix_targets(a.targets, a.bug_id)
    if not targets:
        ap.error("no matching targets")
    out = Path(a.out) if a.out else ROOT / "benchmarks" / "results" / time.strftime("%Y%m%d-%H%M%S")
    s = run_matrix(targets, seeds, a.budget, out, a.variants, verify=not a.no_verify, dry_run=a.dry_run)
    for v, t in s["totals"].items():
        print(f"{v:14} tp={t['tp']} fp={t['fp']} fn={t['fn']} blocked={t['blocked']} requests={t['requests']}")
    print(f"-> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
