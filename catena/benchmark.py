"""Benchmark harness: CATENA vs Schemathesis on Defects4REST-style targets, plus replay verification."""
from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import httpx
import yaml
from pydantic import BaseModel

from .config import Settings
from .dependency_graph import DependencyGraph
from .fuzz_core import run_fuzz
from .spec_parser import Operation, parse_file

COLUMNS = ["target", "bug_id", "tool", "status", "seeds", "budget_s", "requests", "valid_2xx_rate", "op_coverage",
           "findings", "verified_tp", "false_positives", "false_positive_rate", "time_to_first_bug_s", "repairs_cached"]
METRICS = ["valid_2xx_rate", "op_coverage", "verified_tp", "time_to_first_bug_s", "false_positive_rate", "repairs_cached"]
TOOLS = ("catena", "schemathesis")

Check = Callable[[str], str]  # base_url -> "fail" | "pass" | "error"


class Target(BaseModel):
    name: str
    bug_id: str
    spec_path: str
    base_url: str
    buggy_cmd: str
    patched_cmd: str
    reset_cmd: str = ""


def load_targets(path: str | Path, bug_id: str | None = None) -> list[Target]:
    data = yaml.safe_load(Path(path).read_text()) or {}
    ts = [Target(**t) for t in data.get("targets", [])]
    return [t for t in ts if bug_id in (None, t.bug_id)]


# ---- process control ----
def reset(t: Target) -> None:
    """Reset hook: run reset_cmd to restore clean service state."""
    if t.reset_cmd:
        r = subprocess.run(t.reset_cmd, shell=True, capture_output=True, timeout=120)
        if r.returncode != 0:
            raise RuntimeError(f"reset_cmd failed ({r.returncode}): {r.stderr.decode()[:200]}")


@contextmanager
def running(cmd: str, base_url: str, ready_timeout: float = 60):
    p = subprocess.Popen(cmd, shell=True, start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.time() + ready_timeout
        while True:
            if p.poll() is not None:
                raise RuntimeError(f"service exited early ({p.returncode}): {cmd}")
            try:
                httpx.get(base_url, timeout=2)
                break
            except httpx.HTTPError:
                if time.time() > deadline:
                    raise RuntimeError(f"service not ready after {ready_timeout}s: {base_url}")
                time.sleep(0.3)
        yield
    finally:
        try:
            os.killpg(p.pid, signal.SIGTERM)
            p.wait(10)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


# ---- verification ----
def classify(buggy: str, patched: str) -> str:
    """TP if the repro fails on the buggy build and passes on the patched build, else FP."""
    return "TP" if buggy == "fail" and patched == "pass" else "FP"


def pytest_check(path: Path) -> Check:
    def check(base_url: str) -> str:
        try:
            rc = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider",
                                 f"--rootdir={path.parent}", "-c", os.devnull, str(path)],
                                env={**os.environ, "BASE_URL": base_url}, capture_output=True, timeout=120).returncode
        except subprocess.TimeoutExpired:
            return "error"
        return {0: "pass", 1: "fail"}.get(rc, "error")
    return check


def request_check(method: str, path: str, body: str | None = None, content_type: str | None = None) -> Check:
    """Re-send one request; it 'fails' when the service answers 5xx."""
    def check(base_url: str) -> str:
        try:
            r = httpx.request(method, base_url.rstrip("/") + path, content=body,
                              headers={"Content-Type": content_type} if content_type else None, timeout=15)
        except httpx.HTTPError:
            return "error"
        return "fail" if r.status_code >= 500 else "pass"
    return check


def run_checks(t: Target, checks: dict[str, Check], modes: tuple[str, ...] = ("buggy", "patched")) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for mode in modes:
        out[mode] = {}
        with running(t.buggy_cmd if mode == "buggy" else t.patched_cmd, t.base_url):
            for fp, check in checks.items():
                reset(t)
                out[mode][fp] = check(t.base_url)
    return out


def verdicts(outcomes: dict[str, dict[str, str]]) -> dict[str, str]:
    if not {"buggy", "patched"} <= set(outcomes):
        return {}
    return {fp: classify(outcomes["buggy"][fp], outcomes["patched"][fp]) for fp in outcomes["buggy"]}


def replay(t: Target, run_dir: Path, mode: str = "both") -> dict[str, Any]:
    """Replay a run's pytest reproducers against the buggy and/or patched build."""
    checks = {p.stem.removeprefix("test_"): pytest_check(p) for p in sorted((run_dir / "reproducers").glob("test_*.py"))}
    modes = ("buggy", "patched") if mode == "both" else (mode,)
    outcomes = run_checks(t, checks, modes)
    res = {"bug_id": t.bug_id, "run": run_dir.name, "mode": mode, "outcomes": outcomes, "verdicts": verdicts(outcomes)}
    (run_dir / f"replay-{t.bug_id}.json").write_text(json.dumps(res, indent=2))
    return res


# ---- metrics ----
Call = tuple["str | None", "int | None", float]  # (op_id, status, t_s)


def call_metrics(calls: list[Call], n_ops: int) -> dict[str, Any]:
    n = len(calls)
    ok = [c for c in calls if c[1] is not None and 200 <= c[1] < 300]
    return {"requests": n, "valid_2xx_rate": round(len(ok) / n, 4) if n else None,
            "op_coverage": round(len({c[0] for c in ok if c[0]}) / n_ops, 4) if n_ops else None}


def make_row(t: Target, tool: str, status: str, seeds: list[int], budget_s: float, calls: list[Call], n_ops: int,
             first_bug_t: list[float], verdict: dict[str, str] | None, repairs_cached: int | None) -> dict[str, Any]:
    row: dict[str, Any] = {c: None for c in COLUMNS}
    row.update(target=t.name, bug_id=t.bug_id, tool=tool, status=status, seeds=" ".join(map(str, seeds)),
               budget_s=budget_s, findings=len(first_bug_t), **call_metrics(calls, n_ops))
    row["time_to_first_bug_s"] = round(min(first_bug_t), 3) if first_bug_t else None
    row["repairs_cached"] = repairs_cached
    if verdict is not None:
        tp = sum(v == "TP" for v in verdict.values())
        fp = sum(v == "FP" for v in verdict.values())
        row.update(verified_tp=tp, false_positives=fp, false_positive_rate=round(fp / (tp + fp), 4) if tp + fp else None)
    return row


def _op_matcher(ops: dict[str, Operation], base_url: str):
    prefix = urlparse(base_url).path.rstrip("/")
    pats = [(o.op_id, o.method, re.compile("^" + "/".join("[^/]+" if s.startswith("{") else re.escape(s)
                                                          for s in o.path.split("/")) + "$")) for o in ops.values()]

    def match(method: str, url: str) -> str | None:
        path = urlparse(url).path
        path = path[len(prefix):] if prefix and path.startswith(prefix) else path
        return next((i for i, m, rx in pats if m == method.upper() and rx.match(path)), None)
    return match


def har_entries(paths: list[Path], ops: dict[str, Operation], base_url: str, t_start: float) -> list[dict]:
    match, out = _op_matcher(ops, base_url), []
    for p in paths:
        for e in json.loads(p.read_text())["log"]["entries"]:
            req, u = e["request"], urlparse(e["request"]["url"])
            out.append({"op_id": match(req["method"], req["url"]), "status": e["response"]["status"],
                        "t_s": datetime.fromisoformat(e["startedDateTime"]).timestamp() - t_start,
                        "method": req["method"], "target": u.path + (f"?{u.query}" if u.query else ""),
                        "body": req.get("postData", {}).get("text"), "ctype": req.get("postData", {}).get("mimeType"),
                        "resp": (e["response"].get("content") or {}).get("text"), "req_headers": req.get("headers") or []})
    return out


# ---- tool runs ----
def _catena(t: Target, ops: dict, seeds: list[int], budget_s: float, out: Path, verify: bool) -> dict[str, Any]:
    s = Settings(target_url=t.base_url, spec_path=t.spec_path, seeds=seeds, runs_dir=str(out / "catena"),
                 cache_dir=str(out / "cache" / t.bug_id))
    g = DependencyGraph(list(ops.values()), use_semantic=False)
    reset(t)
    with running(t.buggy_cmd, t.base_url):
        run_dir, recs, findings = run_fuzz(s, g, budget_s=budget_s, run_id=t.bug_id)
    calls = [(r.op_id, r.status, r.t_s) for r in recs]
    first = [recs[max(f.trace_indices)].t_s for f in findings]
    v = None
    if verify and findings:
        checks = {p.stem.removeprefix("test_"): pytest_check(p) for p in sorted((run_dir / "reproducers").glob("test_*.py"))}
        v = verdicts(run_checks(t, checks))
    elif verify:
        v = {}
    cached = len(list((Path(s.cache_dir) / "repair").glob("*.json")))
    return make_row(t, "catena", "ok", seeds, budget_s, calls, len(ops), first, v, cached)


def _schemathesis(t: Target, ops: dict, seeds: list[int], budget_s: float, out: Path, verify: bool) -> dict[str, Any]:
    rep = out / "schemathesis" / t.bug_id
    rep.mkdir(parents=True, exist_ok=True)
    reset(t)
    t_start, status = time.time(), "ok"
    with running(t.buggy_cmd, t.base_url):
        for seed in seeds:
            try:
                subprocess.run([sys.executable, "-m", "schemathesis.cli", "run", t.spec_path, "--url", t.base_url,
                                "--seed", str(seed), "--workers", "1", "--continue-on-failure",
                                "--report", "har", "--report-dir", str(rep / f"seed{seed}")],
                               capture_output=True, timeout=budget_s / len(seeds))
            except subprocess.TimeoutExpired:
                status = "timeout"
    entries = sorted(har_entries(sorted(rep.glob("seed*/har-*.json")), ops, t.base_url, t_start), key=lambda e: e["t_s"])
    calls = [(e["op_id"], e["status"], e["t_s"]) for e in entries]
    bugs: dict[str, dict] = {}
    for e in entries:
        if e["status"] >= 500:
            fp = "st-" + hashlib.sha1(f"{e['method']} {e['target']} {e['status']}".encode()).hexdigest()[:10]
            bugs.setdefault(fp, e)
    v = None
    if verify:
        v = verdicts(run_checks(t, {fp: request_check(e["method"], e["target"], e["body"], e["ctype"]) for fp, e in bugs.items()})) if bugs else {}
    return make_row(t, "schemathesis", status, seeds, budget_s, calls, len(ops), [e["t_s"] for e in bugs.values()], v, None)


def run_bench(targets: list[Target], budget_s: float, seeds: list[int], out: Path, dry_run: bool = False,
              verify: bool = True) -> dict[str, Any]:
    out.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    for t in targets:
        ops = {} if dry_run else {o.op_id: o for o in parse_file(t.spec_path)}  # dry run never reads the spec
        for tool, fn in zip(TOOLS, (_catena, _schemathesis)):
            if dry_run:
                rows.append(make_row(t, tool, "dry_run", seeds, budget_s, [], len(ops), [], None, None))
                continue
            try:
                rows.append(fn(t, ops, seeds, budget_s, out, verify))
            except Exception as e:  # keep going; record failure
                rows.append(make_row(t, tool, f"error: {type(e).__name__}: {e}"[:200], seeds, budget_s, [], len(ops), [], None, None))
    with open(out / "metrics.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows({k: ("" if v is None else v) for k, v in r.items()} for r in rows)
    comp: dict[str, Any] = {"run_id": out.name, "budget_s": budget_s, "seeds": seeds, "dry_run": dry_run,
                            "metrics": METRICS, "targets": []}
    for t in targets:
        pair = {r["tool"]: {m: r[m] for m in METRICS} | {"status": r["status"]} for r in rows if r["bug_id"] == t.bug_id}
        c, s = pair.get("catena", {}), pair.get("schemathesis", {})
        delta = {m: round(c[m] - s[m], 4) for m in METRICS
                 if isinstance(c.get(m), (int, float)) and isinstance(s.get(m), (int, float))}
        comp["targets"].append({"target": t.name, "bug_id": t.bug_id, **pair, "delta_catena_minus_schemathesis": delta})
    (out / "comparison.json").write_text(json.dumps(comp, indent=2))
    return comp
