"""Phase 3 benchmark matrix: CATENA rules-only, CATENA +AI assist, and Schemathesis with matched seeds and budgets.

Every (target, variant) row is normalized to TP / FP / FN / Blocked so tools are comparable:
  TP       finding whose reproducer fails on the buggy build and passes on the patched build
  FP       any other finding (fails on both, or passes on buggy)
  Blocked  the known bug could not be evaluated: a precondition response (unregistered account, missing credentials)
           hit one of the target's bug operations (or any operation when none are listed) and no TP was found
  FN       no TP and not Blocked (the known bug was reachable but missed)
FN and Blocked are only defined when verification ran; skipped or failed runs report None.
"""
from __future__ import annotations

import csv
import hashlib
import importlib.metadata
import json
import os
import platform
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import yaml
from pydantic import Field, SecretStr

from .benchmark import (
    Target,
    har_entries,
    pytest_check,
    request_check,
    reset,
    run_checks,
    running,
    verdicts,
)
from .blocked import BlockedPolicy, classify
from .config import Settings
from .dependency_graph import DependencyGraph
from .fuzz_core import run_fuzz
from .spec_parser import parse_file

VARIANTS = ("catena-rules", "catena-ai", "schemathesis")
COLUMNS = ["target", "bug_id", "variant", "status", "seeds", "budget_s", "requests", "findings", "tp", "fp", "fn", "blocked",
           "blocked_requests", "valid_2xx_rate", "op_coverage", "time_to_first_bug_s", "advisor_calls", "note"]
_ENV = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:-|:\?)([^}]*))?\}")


class MatrixTarget(Target):
    """A benchmark target plus per-target CATENA settings and the ground truth used for TP/FN/Blocked."""
    settings: dict[str, Any] = Field(default_factory=dict)  # Settings overrides ("${ENV}" strings expand at run start)
    bug_ops: list[str] = Field(default_factory=list)  # operationIds that exercise the known bug (decides Blocked vs False Negative)
    ground_truth: str = ""  # one-line description of the defect, for the report


def _cfg(t: Target) -> dict[str, Any]:
    return dict(getattr(t, "settings", {}) or {})


def expand(value: Any) -> Any:
    """Expand ${ENV}, ${ENV:-default} and ${ENV:?message} in strings (recursively); an unset secret is an error."""
    if isinstance(value, str):
        def sub(m: re.Match) -> str:  # shell semantics: ${V}, ${V:-default}, ${V:?message} (unset or empty)
            name, op, arg = m.groups()
            if os.environ.get(name) or (op is None and name in os.environ):
                return os.environ[name]
            if op == ":-":
                return arg
            raise KeyError(arg or f"environment variable {name} is not set")
        return _ENV.sub(sub, value)
    if isinstance(value, dict):
        return {k: expand(v) for k, v in value.items()}
    if isinstance(value, list):
        return [expand(v) for v in value]
    return value


def load_matrix_targets(path: str | Path, bug_id: str | None = None) -> list[MatrixTarget]:
    """Targets file with ${ENV} / ${ENV:-default} and ~ expanded in paths and commands (settings expand at run time)."""
    data = yaml.safe_load(Path(path).read_text()) or {}
    out = []
    for raw in data.get("targets", []):
        t = dict(raw)
        for k in ("spec_path", "base_url", "buggy_cmd", "patched_cmd", "reset_cmd"):
            if isinstance(t.get(k), str):
                t[k] = os.path.expanduser(expand(t[k]))
        out.append(MatrixTarget(**t))
    return [t for t in out if bug_id in (None, t.bug_id)]


def target_settings(t: Target, seeds: list[int], out: Path, variant: str) -> Settings:
    """Settings for a CATENA variant; headers become SecretStr, the AI variant adds SLM repair and the advisor."""
    raw = expand(_cfg(t))
    for key in ("custom_headers", "custom_headers_b"):
        raw[key] = {k: SecretStr(v) for k, v in (raw.get(key) or {}).items()}
    base = {"target_url": t.base_url, "spec_path": t.spec_path, "seeds": seeds, "runs_dir": str(out / variant),
            "cache_dir": str(out / "cache" / variant / t.bug_id), "slm_enabled": False, "advisor_enabled": False}
    s = Settings(**{**base, **raw})
    if variant == "catena-ai":
        s.slm_enabled = s.advisor_enabled = True
    return s


def normalize(verdict: dict[str, str] | None, blocked_ops: set[str], n_blocked: int, bug_ops: list[str]) -> dict[str, Any]:
    """TP/FP/FN/Blocked for one run. verdict None = verification did not run."""
    if verdict is None:
        return {"tp": None, "fp": None, "fn": None, "blocked": None}
    tp, fp = sum(v == "TP" for v in verdict.values()), sum(v == "FP" for v in verdict.values())
    hit = bool(blocked_ops & set(bug_ops)) if bug_ops else n_blocked > 0
    blocked = int(tp == 0 and hit)
    return {"tp": tp, "fp": fp, "fn": int(tp == 0 and not blocked), "blocked": blocked}


def _row(t: Target, variant: str, status: str, seeds: list[int], budget_s: float, **kw: Any) -> dict[str, Any]:
    row: dict[str, Any] = {c: None for c in COLUMNS}
    row.update(target=t.name, bug_id=t.bug_id, variant=variant, status=status, seeds=" ".join(map(str, seeds)), budget_s=budget_s)
    row.update(kw)
    return row


def _catena(t: Target, variant: str, seeds: list[int], budget_s: float, out: Path, verify: bool) -> dict[str, Any]:
    if variant == "catena-ai" and not (os.environ.get("CATENA_SLM_BASE_URL") and os.environ.get("CATENA_SLM_MODEL")):
        return _row(t, variant, "skipped", seeds, budget_s, note="no LLM endpoint (CATENA_SLM_BASE_URL / CATENA_SLM_MODEL)")
    s = target_settings(t, seeds, out, variant)
    ops = {o.op_id: o for o in parse_file(t.spec_path)}
    g = DependencyGraph(list(ops.values()), use_semantic=False)
    reset(t)
    with running(t.buggy_cmd, t.base_url):
        run_dir, recs, findings = run_fuzz(s, g, budget_s=budget_s, run_id=t.bug_id)
    blocked = json.loads((run_dir / "blocked.json").read_text())
    summary = json.loads((run_dir / "summary.json").read_text())
    ok = [r for r in recs if r.status is not None and 200 <= r.status < 300]
    v = None
    if verify:
        checks = {p.stem.removeprefix("test_"): pytest_check(p) for p in sorted((run_dir / "reproducers").glob("test_*.py"))}
        v = verdicts(run_checks(t, checks)) if checks else {}
    norm = normalize(v, set(blocked["ops"]), blocked["count"], getattr(t, "bug_ops", []))
    return _row(t, variant, "ok", seeds, budget_s, requests=len(recs), findings=len(findings), blocked_requests=blocked["count"],
                valid_2xx_rate=round(len(ok) / len(recs), 4) if recs else None,
                op_coverage=round(len({r.op_id for r in ok}) / len(ops), 4) if ops else None,
                time_to_first_bug_s=round(min(recs[max(f.trace_indices)].t_s for f in findings), 3) if findings else None,
                advisor_calls=(summary.get("advisor") or {}).get("calls"), **norm)


def har_blocked(entries: list[dict], policy: BlockedPolicy, auth_headers: set[str] = frozenset()) -> list[dict]:
    """HAR entries that are blocked preconditions. A 401/403 is `auth_required` only if no credential header was sent."""
    names = {"authorization"} | set(auth_headers)
    return [e for e in entries
            if classify(e["status"], e.get("resp"), {h["name"]: h["value"] for h in e.get("req_headers", []) if h["name"].lower() in names}, policy)]


def _schemathesis(t: Target, seeds: list[int], budget_s: float, out: Path, verify: bool) -> dict[str, Any]:
    ops = {o.op_id: o for o in parse_file(t.spec_path)}
    rep = out / "schemathesis" / t.bug_id
    rep.mkdir(parents=True, exist_ok=True)
    raw = expand(_cfg(t))
    hdrs = [x for k, v in (raw.get("custom_headers") or {}).items() for x in ("-H", f"{k}: {v}")]  # same auth as CATENA
    reset(t)
    t_start, status = time.time(), "ok"
    with running(t.buggy_cmd, t.base_url):
        for seed in seeds:
            try:
                subprocess.run([sys.executable, "-m", "schemathesis.cli", "run", t.spec_path, "--url", t.base_url, "--seed", str(seed),
                                "--workers", "1", "--continue-on-failure", *hdrs, "--report", "har",
                                "--report-dir", str(rep / f"seed{seed}")], capture_output=True, timeout=budget_s / len(seeds), check=False)
            except subprocess.TimeoutExpired:
                status = "timeout"
    entries = sorted(har_entries(sorted(rep.glob("seed*/har-*.json")), ops, t.base_url, t_start), key=lambda e: e["t_s"])
    blocked = har_blocked(entries, BlockedPolicy.build(raw.get("blocked_patterns") or []), {k.lower() for k in raw.get("custom_headers") or {}})
    bugs: dict[str, dict] = {}
    for e in entries:
        if e["status"] >= 500 and e not in blocked:
            fp = "st-" + hashlib.sha1(f"{e['method']} {e['target']} {e['status']}".encode()).hexdigest()[:10]
            bugs.setdefault(fp, e)
    v = None
    if verify:
        v = verdicts(run_checks(t, {fp: request_check(e["method"], e["target"], e["body"], e["ctype"]) for fp, e in bugs.items()})) if bugs else {}
    norm = normalize(v, {e["op_id"] for e in blocked if e["op_id"]}, len(blocked), getattr(t, "bug_ops", []))
    ok = [e for e in entries if 200 <= e["status"] < 300]
    return _row(t, "schemathesis", status, seeds, budget_s, requests=len(entries), findings=len(bugs), blocked_requests=len(blocked),
                valid_2xx_rate=round(len(ok) / len(entries), 4) if entries else None,
                op_coverage=round(len({e["op_id"] for e in ok if e["op_id"]}) / len(ops), 4) if ops else None,
                time_to_first_bug_s=round(min(e["t_s"] for e in bugs.values()), 3) if bugs else None, **norm)


def _version(pkg: str) -> str | None:
    try:
        return importlib.metadata.version(pkg)
    except importlib.metadata.PackageNotFoundError:
        return None


def manifest(targets: list[Target], seeds: list[int], budget_s: float, variants: list[str], verify: bool) -> dict[str, Any]:
    def sha(p: str) -> str | None:
        try:
            return hashlib.sha256(Path(p).read_bytes()).hexdigest()
        except OSError:
            return None
    try:
        commit = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, timeout=10, check=False).stdout.strip() or None
    except (OSError, subprocess.TimeoutExpired):
        commit = None
    return {"seeds": seeds, "budget_s": budget_s, "variants": variants, "verify": verify, "python": platform.python_version(),
            "catena": _version("catena"), "schemathesis": _version("schemathesis"), "git_commit": commit,
            "llm_configured": bool(os.environ.get("CATENA_SLM_BASE_URL") and os.environ.get("CATENA_SLM_MODEL")),
            "slm_model": os.environ.get("CATENA_SLM_MODEL"),
            "targets": [{"name": t.name, "bug_id": t.bug_id, "spec_sha256": sha(t.spec_path), "bug_ops": getattr(t, "bug_ops", []),
                         "header_names": sorted(_cfg(t).get("custom_headers") or {}), "ground_truth": getattr(t, "ground_truth", "")}
                        for t in targets]}


def run_matrix(targets: list[Target], seeds: list[int], budget_s: float, out: Path, variants: list[str] | None = None,
               verify: bool = True, dry_run: bool = False) -> dict[str, Any]:
    variants = list(variants or VARIANTS)
    if bad := set(variants) - set(VARIANTS):
        raise ValueError(f"unknown variant(s): {sorted(bad)}")
    out.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    for t in targets:
        for v in variants:
            if dry_run:
                rows.append(_row(t, v, "dry_run", seeds, budget_s))
                continue
            try:
                rows.append(_schemathesis(t, seeds, budget_s, out, verify) if v == "schemathesis"
                            else _catena(t, v, seeds, budget_s, out, verify))
            except Exception as e:  # noqa: BLE001  one failing cell never aborts the matrix
                rows.append(_row(t, v, "error", seeds, budget_s, note=f"{type(e).__name__}: {e}"[:200]))
    totals: dict[str, dict[str, Any]] = {}
    for v in variants:
        mine = [r for r in rows if r["variant"] == v]
        totals[v] = {k: (sum(r[k] for r in mine if r[k] is not None) if any(r[k] is not None for r in mine) else None)
                     for k in ("tp", "fp", "fn", "blocked", "blocked_requests", "findings", "requests")}
    summary = {"manifest": manifest(targets, seeds, budget_s, variants, verify), "dry_run": dry_run, "columns": COLUMNS,
               "rows": rows, "totals": totals}
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    with open(out / "summary.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows({k: ("" if v is None else v) for k, v in r.items()} for r in rows)
    return summary
