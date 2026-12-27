"""Shared fuzz pipeline used by `catena fuzz` and `catena bench`."""
from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

import httpx

from .advisor import LLM, Advisor
from .base_path import resolve_base_url, server_base_paths
from .blocked import BlockedPolicy, blocked_report
from .config import Settings
from .dependency_graph import DependencyGraph
from .error_repair import RepairEngine, http_slm
from .minimizer import export_reproducer
from .mutators import out_of_order
from .oracles import Finding, run_oracles
from .resource_pool import ResourcePool
from .sequence_runner import SequenceRunner, TraceRecord, plan_sequences
from .spec_parser import load_spec

MAX_REPROS = 25


def graph_dict(g: DependencyGraph) -> dict:
    return {"nodes": [{"op_id": o.op_id, "method": o.method, "path": o.path} for o in g.ops.values()],
            "edges": [{"source": a, "target": b, "kind": d["kind"], "params": sorted(d["params"]),
                       "score": round(d.get("score", 1.0), 3)} for a, b, d in g.graph.edges(data=True)]}


def run_fuzz(s: Settings, g: DependencyGraph, mutate: bool = True, budget_s: float | None = None,
             run_id: str | None = None, tokens: dict[str, str] | None = None,
             transport: httpx.AsyncBaseTransport | None = None, advisor_llm: LLM | None = None) -> tuple[Path, list[TraceRecord], list[Finding]]:
    """Run sequences against s.target_url. traces.jsonl is written live; summary.json marks completion.

    tokens: {"a": ..., "b": ...} seeds the pool; requests run as the first user and, when two users
    exist, the last op is also sent with the other user's token (cross-user swap)."""
    base_url = s.target_url
    if s.base_path:
        try:
            sp = server_base_paths(load_spec(s.spec_path))
        except (OSError, ValueError, AttributeError):  # spec unreadable here: only an explicit prefix can apply
            sp = []
        base_url = resolve_base_url(s.target_url, s.base_path, sp, [o.path for o in g.ops.values()])
    pool = ResourcePool(correlate=s.correlate)
    pool.fixed_params = dict(s.fixed_params)
    pool.adopt_auth, pool.adopt_map = s.adopt_created_auth, dict(s.adopt_map)
    advisor = None
    if s.advisor_enabled:
        llm = advisor_llm
        if llm is None and s.slm_base_url and s.slm_model:
            llm = http_slm(s.slm_base_url, s.slm_model, s.slm_api_key.get_secret_value() if s.slm_api_key else None)
        try:
            raw_spec = load_spec(s.spec_path)
        except (OSError, ValueError):
            raw_spec = None
        if llm is not None:
            advisor = Advisor(llm, raw_spec if isinstance(raw_spec, dict) else None, s.advisor_budget,
                              context_chars=s.advisor_context_chars)
    pool.header_scope, pool.header_skip_ops = s.header_scope, set(s.header_skip_ops)
    pool.spec_api_keys = {h.lower() for o in g.ops.values() for h in o.api_key_headers}
    for u, hs in (("a", s.custom_headers), ("b", s.custom_headers_b)):
        if hs:
            pool.user_headers[u] = {k: v.get_secret_value() for k, v in hs.items()}
    for u, tok in (tokens or {}).items():
        pool.set_token(u, tok)
    user = next(iter(tokens or {}), "a" if s.custom_headers else "default")
    run_id = run_id or time.strftime("%Y%m%d-%H%M%S")
    out = Path(s.runs_dir) / run_id
    out.mkdir(parents=True, exist_ok=True)
    recs: list[TraceRecord] = []
    repair = RepairEngine(s)
    (out / "graph.json").write_text(json.dumps(graph_dict(g), indent=2))  # static graph for live views
    fh = open(out / "traces.jsonl", "w", buffering=1)

    def sink(r: TraceRecord) -> None:
        recs.append(r)
        fh.write(r.model_dump_json() + "\n")
        fh.flush()

    async def go() -> None:
        async with httpx.AsyncClient(base_url=base_url, timeout=s.timeout_s, transport=transport) as client:
            runner = SequenceRunner(client, g, pool, repair, sink=sink, advisor=advisor)
            seqs = plan_sequences(g, s.seeds)
            for seq in seqs:
                await runner.run_sequence(seq, user)
            await runner.run_filters(user)
            if mutate:
                await runner.run_mutations(seqs[0], user)
                for alt in out_of_order(seqs[0]):
                    await runner.run_sequence(alt, user)

    async def main() -> None:
        await asyncio.wait_for(go(), budget_s)

    t0, timed_out, stopped = time.time(), False, False
    try:
        asyncio.run(main())
    except asyncio.TimeoutError:
        timed_out = True
    except KeyboardInterrupt:  # SIGINT from `stop`: keep partial results
        stopped = True
    finally:
        fh.close()
    if repair.learned:  # constraints learned from 400/422 errors, shared by every sequence and seed of this run
        (out / "learned_constraints.json").write_text(json.dumps(repair.learned, indent=2, default=str))
    findings = run_oracles(recs, g.ops, extra=s.extra_oracles, slow_ms=s.lifecycle_slow_ms)
    blocked = blocked_report(recs, BlockedPolicy.build(s.blocked_patterns))
    excluded = 0
    if s.blocked_policy == "exclude":  # a finding about a blocked response is a missing prerequisite, not a bug
        keep = [f for f in findings if f.trace_indices[-1] not in set(blocked["trace_indices"])]
        excluded, findings = len(findings) - len(keep), keep
    (out / "blocked.json").write_text(json.dumps({**blocked, "policy": s.blocked_policy, "excluded_findings": excluded}, indent=2))
    (out / "graph.json").write_text(json.dumps(graph_dict(g), indent=2))
    (out / "findings.json").write_text(json.dumps([f.model_dump() for f in findings], indent=2, default=str))
    repros = [export_reproducer(out / "reproducers", f, recs, g.ops, base_url) for f in findings[:MAX_REPROS]]
    by = lambda k: {v: sum(1 for f in findings if getattr(f, k) == v) for v in sorted({getattr(f, k) for f in findings})}
    (out / "summary.json").write_text(json.dumps({
        "run_id": run_id, "target": s.target_url, "base_url": base_url, "spec": s.spec_path, "seeds": s.seeds, "requests": len(recs),
        "errors": sum(1 for r in recs if r.status is None), "findings": len(findings),
        "by_layer": by("layer"), "by_severity": by("severity"), "reproducers": repros,
        "blocked": {"count": blocked["count"], "by_reason": blocked["by_reason"], "policy": s.blocked_policy,
                    "excluded_findings": excluded}, "adopt_created_auth": s.adopt_created_auth, "advisor": advisor.stats if advisor else None,
        "budget_s": budget_s, "timed_out": timed_out, "stopped": stopped, "duration_s": round(time.time() - t0, 3),
        "note": "trace_indices are 0-based line numbers in traces.jsonl"}, indent=2))
    return out, recs, findings
