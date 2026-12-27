#!/usr/bin/env python3
"""Audit and ablation exporter over existing run directories (read-only).

  python benchmarks/audit_ablation.py                              # runs/ + benchmarks/results/ -> benchmarks/audit/<ts>/
  python benchmarks/audit_ablation.py --glob 'd4r-envirocar-45-*' --secret-env ENVIROCAR_TOKEN

Compares buggy/patched pairs per stage (v1 unprefixed, v1 /rest, v2 global headers, v3 op-level, v4 regex-gap, v5+ full /
AI-assisted): requests, findings, unique fingerprints, only_buggy / only_patched, reachability of the probe operation
(a non-zero, correlated id with a non-403 answer), and a secret-leakage scan of traces, reproducer scripts and pytest
reproducers. Pairs with unequal request counts or a timed-out run are flagged and also compared on the first N records.
Inputs are never modified; the output directory must be separate from them.
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from catena import audit


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs", default=str(ROOT / "runs"))
    ap.add_argument("--results", default=str(ROOT / "benchmarks" / "results"), help="benchmark matrices to include (read-only)")
    ap.add_argument("--glob", default="*", help="run directory name pattern")
    ap.add_argument("--probe-op", default="deleteUser")
    ap.add_argument("--create-op", default="createUser")
    ap.add_argument("--secret-env", nargs="*", default=list(audit.DEFAULT_SECRET_ENV), help="env vars whose values must not appear anywhere")
    ap.add_argument("--tests-dir", default=str(ROOT / "tests"), help="also scanned for the known secret values")
    ap.add_argument("--match", choices=("requests", "time"), default="requests", help="which comparison the printed table headlines")
    ap.add_argument("--out", default=None, help="output dir (default benchmarks/audit/<timestamp>); must not overlap the inputs")
    a = ap.parse_args(argv)
    runs, results = Path(a.runs), Path(a.results)
    out = Path(a.out) if a.out else ROOT / "benchmarks" / "audit" / time.strftime("%Y%m%d-%H%M%S")
    report = audit.build(runs, results if results.is_dir() else None, a.glob, a.probe_op, a.create_op, tuple(a.secret_env),
                         Path(a.tests_dir) if Path(a.tests_dir).is_dir() else None)
    try:
        audit.export(report, out, [runs, results])
    except ValueError as e:
        ap.error(str(e))
    print(f"{'stage':22} {'req b/p':>9} {'uniq b/p':>9} {'only b/p':>9} {'probe b':>10} {'probe p':>14}  flags")
    for p in report["pairs"]:
        mv = p["request_matched"]
        view = (mv["n"], len(mv["only_buggy"]), len(mv["only_patched"])) if a.match == "requests" else None
        onlyb, onlyp = (view[1], view[2]) if view else (p["only_buggy_n"], p["only_patched_n"])
        flags = ("ASYMMETRIC " if p["asymmetric_budget"] else "") + ("5xx-vs-2xx" if p["differential_5xx_vs_2xx"] else "")
        print(f"{p['stage_label']:22} {p['buggy_requests']:>4}/{p['patched_requests']:<4} {p['buggy_unique']:>4}/{p['patched_unique']:<4} "
              f"{onlyb:>4}/{onlyp:<4} {p['buggy_probe_status']!s:>10} {p['patched_probe_status']!s:>14}  {flags}")
        for n in p["notes"]:
            print("   note:", n)
    for u in report["unpaired"]:
        print(f"unpaired: {u['run']} ({u['stage_label']}) has no {u['missing']} run")
    bad = [r for r in report["secret_scan"]["runs"] if r["unmasked_not_by_design"] or r["known_value_hits"]]
    print(f"secret scan: {len(bad)}/{len(report['secret_scan']['runs'])} runs with unmasked secrets "
          f"({sum(r['known_value_hits'] for r in bad)} exact known-value hits)")
    print(f"-> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
