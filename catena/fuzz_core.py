"""Shared fuzz pipeline used by `catena fuzz` and `catena bench`."""
from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

import httpx

from .config import Settings
from .dependency_graph import DependencyGraph
from .error_repair import RepairEngine
from .minimizer import export_reproducer
from .mutators import out_of_order
from .oracles import Finding, run_oracles
from .resource_pool import ResourcePool
from .sequence_runner import SequenceRunner, TraceRecord, plan_sequences

MAX_REPROS = 25


def graph_dict(g: DependencyGraph) -> dict:
    return {"nodes": [{"op_id": o.op_id, "method": o.method, "path": o.path} for o in g.ops.values()],
            "edges": [{"source": a, "target": b, "kind": d["kind"], "params": sorted(d["params"]),
                       "score": round(d.get("score", 1.0), 3)} for a, b, d in g.graph.edges(data=True)]}


def run_fuzz(s: Settings, g: DependencyGraph, mutate: bool = True, budget_s: float | None = None,
             run_id: str | None = None, tokens: dict[str, str] | None = None,
             transport: httpx.AsyncBaseTransport | None = None) -> tuple[Path, list[TraceRecord], list[Finding]]:
    """Run sequences against s.target_url. traces.jsonl is written live; summary.json marks completion.

    tokens: {"a": ..., "b": ...} seeds the pool; requests run as the first user and, when two users
    exist, the last op is also sent with the other user's token (cross-user swap)."""
    pool = ResourcePool()
    for u, tok in (tokens or {}).items():
        pool.set_token(u, tok)
    user = next(iter(tokens or {}), "default")
    run_id = run_id or time.strftime("%Y%m%d-%H%M%S")
    out = Path(s.runs_dir) / run_id
    out.mkdir(parents=True, exist_ok=True)
    recs: list[TraceRecord] = []
    (out / "graph.json").write_text(json.dumps(graph_dict(g), indent=2))  # static graph for live views
    fh = open(out / "traces.jsonl", "w", buffering=1)

    def sink(r: TraceRecord) -> None:
        recs.append(r)
        fh.write(r.model_dump_json() + "\n")
        fh.flush()

    async def go() -> None:
        async with httpx.AsyncClient(base_url=s.target_url, timeout=s.timeout_s, transport=transport) as client:
            runner = SequenceRunner(client, g, pool, RepairEngine(s), sink=sink)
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
    findings = run_oracles(recs, g.ops)
    (out / "graph.json").write_text(json.dumps(graph_dict(g), indent=2))
    (out / "findings.json").write_text(json.dumps([f.model_dump() for f in findings], indent=2, default=str))
    repros = [export_reproducer(out / "reproducers", f, recs, g.ops, s.target_url) for f in findings[:MAX_REPROS]]
    by = lambda k: {v: sum(1 for f in findings if getattr(f, k) == v) for v in sorted({getattr(f, k) for f in findings})}
    (out / "summary.json").write_text(json.dumps({
        "run_id": run_id, "target": s.target_url, "spec": s.spec_path, "seeds": s.seeds, "requests": len(recs),
        "errors": sum(1 for r in recs if r.status is None), "findings": len(findings),
        "by_layer": by("layer"), "by_severity": by("severity"), "reproducers": repros,
        "budget_s": budget_s, "timed_out": timed_out, "stopped": stopped, "duration_s": round(time.time() - t0, 3),
        "note": "trace_indices are 0-based line numbers in traces.jsonl"}, indent=2))
    return out, recs, findings
