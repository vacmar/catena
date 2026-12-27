"""Read-only audit and ablation over existing run directories (runs/) and benchmark matrices (benchmarks/results/).

Never writes inside the inputs: outputs go to a separate directory, and `export` refuses an output directory that is
inside, or contains, an input. Secret values are never printed or stored; leaks are reported by file, line, kind, key,
and a short hash of the value.
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .headers import BODY_SECRET_RE, REDACTED, is_sensitive
from .resource_pool import CREATE_KEYS

RUN_NAME = re.compile(r"^(?P<family>.+?)-(?P<mode>buggy|patched)(?:-(?P<stage>.+))?$")
STAGES = {"": "v1 unprefixed", "rest": "v1 /rest", "v2": "v2 global headers", "v3": "v3 op-level", "v4": "v4 regex-gap"}
STAGE_ORDER = {"": 0, "rest": 1, "v2": 2, "v3": 3, "v4": 4}
ASYMMETRY_RATIO = 1.25  # requests differing by more than this factor (or any timed-out run) make a time budget unfair
DEFAULT_SECRET_ENV = ("ENVIROCAR_TOKEN", "CATENA_SLM_API_KEY", "CATENA_TOKEN_A", "CATENA_TOKEN_B")
SECRET_HEADER = re.compile(r"authorization|api[-_]?key|cookie|session", re.IGNORECASE)


def stage_label(stage: str | None) -> str:
    s = stage or ""
    if s in STAGES:
        return STAGES[s]
    m = re.fullmatch(r"v(\d+)", s)
    if m and int(m.group(1)) >= 5:
        return "v5+ full/AI-assisted"
    return s


def stage_rank(stage: str | None) -> int:
    s = stage or ""
    if s in STAGE_ORDER:
        return STAGE_ORDER[s]
    m = re.fullmatch(r"v(\d+)", s)
    return int(m.group(1)) if m else 99


# ---- loading -------------------------------------------------------------------------
@dataclass
class Run:
    path: Path
    name: str
    family: str
    mode: str
    stage: str
    summary: dict[str, Any]
    traces: list[dict[str, Any]]
    findings: list[dict[str, Any]]
    files: list[Path] = field(default_factory=list)

    @property
    def label(self) -> str:
        return stage_label(self.stage)


def _jsonl(p: Path) -> list[dict[str, Any]]:
    out = []
    for line in p.read_text().splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except ValueError:
                continue  # a truncated last line of a live run
    return out


def load_run(path: Path) -> Run | None:
    m = RUN_NAME.match(path.name)
    if not m or not (path / "traces.jsonl").is_file():
        return None
    try:
        summary = json.loads((path / "summary.json").read_text()) if (path / "summary.json").is_file() else {}
        findings = json.loads((path / "findings.json").read_text()) if (path / "findings.json").is_file() else []
    except ValueError:
        summary, findings = {}, []
    files = sorted(p for p in path.rglob("*") if p.is_file())
    return Run(path, path.name, m["family"], m["mode"], m["stage"] or "", summary, _jsonl(path / "traces.jsonl"), findings, files)


def discover(runs_dir: Path, pattern: str = "*") -> list[Run]:
    return [r for p in sorted(runs_dir.glob(pattern)) if p.is_dir() and (r := load_run(p))]


# ---- metrics -------------------------------------------------------------------------
def _created(rec: dict[str, Any]) -> set[str]:
    vals: set[str] = set()
    if rec.get("location"):
        vals.add(str(rec["location"]).rstrip("/").rsplit("/", 1)[-1])
    if isinstance(rec.get("response"), dict) and rec["response"].get("id") is not None:
        vals.add(str(rec["response"]["id"]))
    body = (rec.get("request") or {}).get("body")
    if isinstance(body, dict):
        vals |= {str(v) for k, v in body.items() if k.lower() in CREATE_KEYS and isinstance(v, str) and v}
    return vals


def reachability(traces: list[dict[str, Any]], probe_op: str, create_op: str) -> dict[str, Any]:
    """Did the probe operation (e.g. deleteUser) reach a created resource, with a real (non-403) answer?"""
    created: set[str] = set()
    calls = nonzero = correlated = non403 = reached = 0
    status: Counter = Counter()
    for r in traces:
        st = r.get("status")
        if r.get("op_id") == create_op and st is not None and 200 <= st < 300 and not r.get("mutation"):
            created |= _created(r)
        if r.get("op_id") != probe_op:
            continue
        calls += 1
        status[str(st)] += 1
        vals = [str(v) for v in ((r.get("request") or {}).get("path_params") or {}).values()]
        nz = bool(vals) and all(v not in ("0", "") for v in vals)
        co = nz and any(v in created for v in vals)
        ok = st is not None and st not in (401, 403)
        nonzero += nz
        correlated += co
        non403 += ok
        reached += nz and co and ok
    return {"probe_calls": calls, "probe_nonzero": nonzero, "probe_correlated": correlated, "probe_non403": non403,
            "probe_reached": reached > 0, "probe_reached_count": reached, "probe_status": dict(status)}


def run_metrics(run: Run, probe_op: str = "deleteUser", create_op: str = "createUser") -> dict[str, Any]:
    s, t = run.summary, run.traces
    fps = {f.get("fingerprint") for f in run.findings if f.get("fingerprint")}
    elapsed: Counter = Counter()
    for r in t:
        elapsed[r.get("op_id")] += float(r.get("elapsed_ms") or 0)
    total_ms = sum(elapsed.values()) or 1.0
    top = elapsed.most_common(1)[0] if elapsed else (None, 0)
    return {
        "run": run.name, "family": run.family, "mode": run.mode, "stage": run.stage, "stage_label": run.label,
        "target": s.get("target"), "base_url": s.get("base_url"), "budget_s": s.get("budget_s"),
        "requests": s.get("requests", len(t)), "trace_records": len(t), "duration_s": s.get("duration_s"),
        "timed_out": bool(s.get("timed_out")), "stopped": bool(s.get("stopped")),
        "findings": len(run.findings), "unique_fingerprints": len(fps), "fingerprints": sorted(fps),
        "by_layer": s.get("by_layer") or dict(Counter(f.get("layer") for f in run.findings)),
        "any_request_headers": any((r.get("request") or {}).get("headers") for r in t),
        "adopt_created_auth": s.get("adopt_created_auth"), "advisor": s.get("advisor"),
        "learned_constraints": (run.path / "learned_constraints.json").is_file(),
        "slowest_op": top[0], "slowest_op_share": round(top[1] / total_ms, 3),
        **reachability(t, probe_op, create_op)}


def _frac(f: dict[str, Any]) -> int:
    return max(f.get("trace_indices") or [0])


def matched_view(b: Run, p: Run) -> dict[str, Any]:
    """Compare on the first N trace records of each run, N = the smaller request count (request-count matched)."""
    n = min(len(b.traces), len(p.traces))
    fb = {f["fingerprint"] for f in b.findings if _frac(f) < n}
    fp = {f["fingerprint"] for f in p.findings if _frac(f) < n}
    return {"n": n, "buggy_fingerprints": len(fb), "patched_fingerprints": len(fp), "only_buggy": sorted(fb - fp),
            "only_patched": sorted(fp - fb), "common": len(fb & fp)}


def pair_metrics(b: Run, p: Run, bm: dict[str, Any], pm: dict[str, Any], probe_op: str, create_op: str) -> dict[str, Any]:
    fb, fp = set(bm["fingerprints"]), set(pm["fingerprints"])
    rb, rp = bm["requests"] or 0, pm["requests"] or 0
    ratio = round(max(rb, rp) / min(rb, rp), 2) if min(rb, rp) else None
    asym = bool(ratio is None or ratio > ASYMMETRY_RATIO or bm["timed_out"] != pm["timed_out"] or bm["timed_out"] or pm["timed_out"])
    n = min(len(b.traces), len(p.traces))
    mv = matched_view(b, p)
    mv["buggy_probe"] = reachability(b.traces[:n], probe_op, create_op)["probe_status"]
    mv["patched_probe"] = reachability(p.traces[:n], probe_op, create_op)["probe_status"]
    notes = []
    if asym:
        why = []
        if bm["timed_out"] or pm["timed_out"]:
            who = "buggy" if bm["timed_out"] else "patched"
            why.append(f"{who} run hit its time budget")
        if ratio is None or ratio > ASYMMETRY_RATIO:
            why.append(f"request counts differ ({rb} vs {rp})")
        slow = bm if bm["slowest_op_share"] >= pm["slowest_op_share"] else pm
        if slow["slowest_op_share"] >= 0.5:
            why.append(f"{slow['mode']} spent {int(slow['slowest_op_share'] * 100)}% of its time in {slow['slowest_op']}")
        notes.append("asymmetric budget: " + "; ".join(why) + f". Compare request-matched (first {mv['n']} records) or rerun with equal request counts.")
    bs, ps = bm["probe_status"], pm["probe_status"]
    diff = any(int(k) >= 500 for k in bs if k.isdigit()) and any(k.isdigit() and 200 <= int(k) < 300 for k in ps)
    return {"family": b.family, "stage": b.stage, "stage_label": b.label, "buggy": b.name, "patched": p.name,
            "buggy_requests": rb, "patched_requests": rp, "request_ratio": ratio, "asymmetric_budget": asym,
            "buggy_timed_out": bm["timed_out"], "patched_timed_out": pm["timed_out"],
            "buggy_findings": bm["findings"], "patched_findings": pm["findings"],
            "buggy_unique": len(fb), "patched_unique": len(fp), "only_buggy": sorted(fb - fp), "only_patched": sorted(fp - fb),
            "common": len(fb & fp), "only_buggy_n": len(fb - fp), "only_patched_n": len(fp - fb),
            "buggy_probe_status": bs, "patched_probe_status": ps, "buggy_probe_reached": bm["probe_reached"],
            "patched_probe_reached": pm["probe_reached"], "differential_5xx_vs_2xx": diff,
            "request_matched": mv, "notes": notes}


# ---- secret scan -----------------------------------------------------------------------
def _h(v: str) -> str:
    return hashlib.sha256(v.encode()).hexdigest()[:8]


def _safe(v: Any) -> bool:
    """Value that is a placeholder or an environment reference, i.e. not a literal secret."""
    return not isinstance(v, str) or not v or REDACTED in v or v.startswith("$") or "os.environ" in v


def _leak(file: Path, base: Path, kind: str, key: str, value: str, line: int | None = None, **extra: Any) -> dict[str, Any]:
    return {"file": str(file.relative_to(base)) if file.is_relative_to(base) else str(file), "class": file_class(file), "line": line, "kind": kind,
            "key": key, "value_hash": _h(value), "value_len": len(value), **extra}


def _walk(obj: Any, path: str = ""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk(v, f"{path}.{k}" if path else k)
        yield from ((f"{path}.{k}" if path else k, k, v) for k, v in obj.items() if isinstance(v, str))
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:500]):
            yield from _walk(v, f"{path}[{i}]")


def scan_traces(path: Path, base: Path) -> list[dict[str, Any]]:
    out = []
    for n, line in enumerate(path.read_text().splitlines(), 1):
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        for k, v in ((rec.get("request") or {}).get("headers") or {}).items():
            if isinstance(v, str) and (is_sensitive(k) or SECRET_HEADER.search(k)) and not _safe(v) and v != f"Bearer {REDACTED}":
                out.append(_leak(path, base, "header", k, v, n, by_design=k.lower() == "authorization"))
        for where in ("request", "response"):
            part = (rec.get("request") or {}).get("body") if where == "request" else rec.get("response")
            for _, k, v in _walk(part):
                if BODY_SECRET_RE.search(k) and not _safe(v):
                    out.append(_leak(path, base, f"{where}_body_field", k, v, n))
    return out


_SH_HDR = re.compile(r"-H\s+(?:'([^']*)'|\"([^\"]*)\")")
_KV = re.compile(r"""["']([A-Za-z0-9_.-]+)["']\s*:\s*["']([^"']*)["']""")


def scan_script(path: Path, base: Path) -> list[dict[str, Any]]:
    """Reproducer (.sh or pytest .py): literal credential headers and body fields."""
    out = []
    for n, line in enumerate(path.read_text().splitlines(), 1):
        for m in _SH_HDR.finditer(line):
            name, _, val = (m.group(1) or m.group(2)).partition(":")
            val = val.strip()
            if (is_sensitive(name.strip()) or SECRET_HEADER.search(name)) and not _safe(val) and val != f"Bearer {REDACTED}" \
                    and "${" not in val:
                out.append(_leak(path, base, "header", name.strip(), val, n, by_design=name.strip().lower() == "authorization"))
        for m in _KV.finditer(line):
            k, v = m.group(1), m.group(2)
            if (BODY_SECRET_RE.search(k) or (is_sensitive(k) and "-" in k)) and not _safe(v) and "${" not in v:
                out.append(_leak(path, base, "script_field", k, v, n, by_design=k.lower() == "authorization" and v.startswith("Bearer ")))
    return out


def scan_known(path: Path, base: Path, secrets: dict[str, str]) -> list[dict[str, Any]]:
    """Exact match of values taken from the environment (never printed)."""
    try:
        text = path.read_text()
    except (OSError, UnicodeDecodeError):
        return []
    out = []
    for name, val in secrets.items():
        if val in text:
            line = next((i for i, ln in enumerate(text.splitlines(), 1) if val in ln), None)
            out.append(_leak(path, base, "known_value", name, val, line, count=text.count(val)))
    return out


def file_class(p: Path) -> str:
    if p.name == "traces.jsonl":
        return "traces"
    if p.suffix == ".sh" and "reproducers" in p.parts:
        return "reproducers"
    if p.name.startswith("test_") and p.suffix == ".py":
        return "tests"
    return "other"


def known_secrets(env_names: tuple[str, ...] = DEFAULT_SECRET_ENV, environ: dict[str, str] | None = None) -> tuple[dict[str, str], list[str]]:
    env = os.environ if environ is None else environ
    use, short = {}, []
    for n in env_names:
        v = env.get(n, "")
        if len(v) >= 4:
            use[n] = v
        elif v:
            short.append(n)  # too short to search for without noise
    return use, short


def scan_run(run: Run, base: Path, secrets: dict[str, str]) -> dict[str, Any]:
    leaks: list[dict[str, Any]] = []
    for p in run.files:
        if p.name == "traces.jsonl":
            leaks += scan_traces(p, base)
        elif p.suffix in (".sh", ".py"):
            leaks += scan_script(p, base)
        leaks += scan_known(p, base, secrets)
    return {"run": run.name, "total": len(leaks), "by_class": dict(Counter(lk["class"] for lk in leaks)),
            "by_kind": dict(Counter(lk["kind"] for lk in leaks)), "unmasked_not_by_design": sum(not lk.get("by_design") for lk in leaks),
            "known_value_hits": sum(lk["kind"] == "known_value" for lk in leaks), "leaks": leaks[:200]}


# ---- benchmark matrices ----------------------------------------------------------------------
def load_matrices(results_dir: Path) -> list[dict[str, Any]]:
    out = []
    for p in sorted(results_dir.glob("*/summary.json")):
        try:
            s = json.loads(p.read_text())
        except ValueError:
            continue
        if "rows" in s and "manifest" in s:
            out.append({"id": p.parent.name, "dry_run": bool(s.get("dry_run")), "seeds": s["manifest"].get("seeds"),
                        "budget_s": s["manifest"].get("budget_s"), "variants": s["manifest"].get("variants"), "totals": s.get("totals"),
                        "statuses": dict(Counter(r.get("status") for r in s["rows"]))})
    return out


# ---- export ----------------------------------------------------------------------------------
def tree_digest(root: Path) -> str:
    """Digest of every file path, size and content under root; used to prove the exporter left inputs untouched."""
    h = hashlib.sha256()
    for p in sorted(x for x in root.rglob("*") if x.is_file()):
        h.update(str(p.relative_to(root)).encode())
        h.update(hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def _overlaps(a: Path, b: Path) -> bool:
    a, b = a.resolve(), b.resolve()
    return a == b or a.is_relative_to(b) or b.is_relative_to(a)


def build(runs_dir: Path, results_dir: Path | None = None, pattern: str = "*", probe_op: str = "deleteUser",
          create_op: str = "createUser", secret_env: tuple[str, ...] = DEFAULT_SECRET_ENV, tests_dir: Path | None = None,
          environ: dict[str, str] | None = None) -> dict[str, Any]:
    runs = discover(runs_dir, pattern)
    metrics = {r.name: run_metrics(r, probe_op, create_op) for r in runs}
    secrets, short = known_secrets(secret_env, environ)
    leaks = [scan_run(r, runs_dir, secrets) for r in runs]
    if results_dir and results_dir.is_dir():
        for sub in sorted(p for p in results_dir.iterdir() if p.is_dir()):
            files = [p for p in sorted(sub.rglob("*")) if p.is_file()]
            hits = [lk for p in files for lk in scan_known(p, results_dir, secrets)]
            leaks.append({"run": f"results/{sub.name}", "total": len(hits), "by_class": {"other": len(hits)} if hits else {},
                          "by_kind": {"known_value": len(hits)} if hits else {}, "unmasked_not_by_design": len(hits),
                          "known_value_hits": len(hits), "leaks": hits[:200]})
    if tests_dir and tests_dir.is_dir():
        hits = [lk for p in sorted(tests_dir.rglob("*.py")) for lk in scan_known(p, tests_dir, secrets)]
        leaks.append({"run": "tests-dir", "total": len(hits), "by_class": {"tests": len(hits)} if hits else {},
                      "by_kind": {"known_value": len(hits)} if hits else {}, "unmasked_not_by_design": len(hits),
                      "known_value_hits": len(hits), "leaks": hits[:200]})
    by_key: dict[tuple[str, str], dict[str, Run]] = {}
    for r in runs:
        by_key.setdefault((r.family, r.stage), {})[r.mode] = r
    pairs, unpaired = [], []
    for (fam, stage), modes in sorted(by_key.items(), key=lambda kv: (kv[0][0], stage_rank(kv[0][1]))):
        if {"buggy", "patched"} <= set(modes):
            b, p = modes["buggy"], modes["patched"]
            pairs.append(pair_metrics(b, p, metrics[b.name], metrics[p.name], probe_op, create_op))
        else:
            only = next(iter(modes.values()))
            unpaired.append({"run": only.name, "stage_label": only.label, "missing": "patched" if "buggy" in modes else "buggy",
                             "note": "no counterpart run: only_buggy/only_patched are undefined"})
    ordered = sorted(metrics.values(), key=lambda m: (m["family"], stage_rank(m["stage"]), m["mode"]))
    return {"generated": time.strftime("%Y-%m-%d %H:%M:%S"), "runs_dir": str(runs_dir), "probe_op": probe_op, "create_op": create_op,
            "budget_note": BUDGET_NOTE, "secret_scan": {"known_secret_env": sorted(secrets), "too_short_to_scan": short,
                                                         "runs": leaks},
            "runs": ordered, "pairs": pairs, "unpaired": unpaired, "benchmark_matrices": load_matrices(results_dir) if results_dir else []}


BUDGET_NOTE = ("A time budget is not a request budget: a run whose operations are slow (e.g. a delete that takes ~9s on the buggy "
               "build) completes fewer requests than its patched twin inside the same seconds, and its findings are then not "
               "comparable. `request_matched` re-reads both runs on their first N trace records (N = the smaller count) using "
               "the stored findings; pairs flagged `asymmetric_budget` should be compared that way or rerun with equal request counts.")

RUN_COLS = ["run", "stage_label", "mode", "target", "requests", "duration_s", "timed_out", "budget_s", "findings", "unique_fingerprints",
            "probe_calls", "probe_nonzero", "probe_correlated", "probe_non403", "probe_reached", "probe_status", "any_request_headers",
            "adopt_created_auth", "learned_constraints", "slowest_op", "slowest_op_share"]
PAIR_COLS = ["family", "stage_label", "buggy", "patched", "buggy_requests", "patched_requests", "request_ratio", "asymmetric_budget",
             "buggy_unique", "patched_unique", "only_buggy_n", "only_patched_n", "common", "buggy_probe_status", "patched_probe_status",
             "differential_5xx_vs_2xx", "matched_n", "matched_only_buggy_n", "matched_only_patched_n"]


def export(report: dict[str, Any], out: Path, inputs: list[Path]) -> None:
    for i in inputs:
        if i.exists() and _overlaps(out, i):
            raise ValueError(f"output {out} overlaps input {i}; audit outputs must go to a separate directory")
    out.mkdir(parents=True, exist_ok=True)
    (out / "ablation.json").write_text(json.dumps(report, indent=2, default=str))

    def write(name: str, cols: list[str], rows: list[dict[str, Any]]) -> None:
        with open(out / name, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
            w.writeheader()
            for r in rows:
                w.writerow({c: ("" if r.get(c) is None else json.dumps(r[c]) if isinstance(r.get(c), (dict, list)) else r[c]) for c in cols})
    write("ablation_runs.csv", RUN_COLS, report["runs"])
    write("ablation_pairs.csv", PAIR_COLS, [{**p, "matched_n": p["request_matched"]["n"], "matched_only_buggy_n": len(p["request_matched"]["only_buggy"]),
                                             "matched_only_patched_n": len(p["request_matched"]["only_patched"])} for p in report["pairs"]])
    write("secret_scan.csv", ["run", "total", "unmasked_not_by_design", "known_value_hits", "by_class", "by_kind"], report["secret_scan"]["runs"])
