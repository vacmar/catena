from __future__ import annotations

import typer

from .config import Settings
from .dependency_graph import DependencyGraph
from .spec_parser import parse_file

app = typer.Typer(help="CATENA: dependency-aware stateful API fuzzing.", no_args_is_help=True)


def _settings(spec: str | None, target: str | None) -> Settings:
    s = Settings()
    if spec:
        s.spec_path = spec
    if target:
        s.target_url = target
    return s


@app.command()
def fuzz(spec: str = typer.Option(None), target: str = typer.Option(None),
         semantic: bool = typer.Option(True, help="Use MiniLM semantic edges"),
         dry_run: bool = typer.Option(False, help="Only print the graph"),
         mutate: bool = typer.Option(True, help="Run mutation and out-of-order variants")):
    """Build the dependency graph, then run ordered sequences against the target."""
    import asyncio
    import time
    from pathlib import Path

    import httpx

    from .error_repair import RepairEngine
    from .mutators import out_of_order
    from .resource_pool import ResourcePool
    from .sequence_runner import SequenceRunner, plan_sequences

    s = _settings(spec, target)
    g = DependencyGraph(parse_file(s.spec_path), use_semantic=semantic)
    for a, b, d in g.graph.edges(data=True):
        typer.echo(f"{a} -> {b} [{d['kind']}]")
    typer.echo("order: " + ", ".join(g.order()))
    if dry_run:
        return

    async def go():
        async with httpx.AsyncClient(base_url=s.target_url, timeout=s.timeout_s) as client:
            runner = SequenceRunner(client, g, ResourcePool(), RepairEngine(s))
            recs = []
            seqs = plan_sequences(g, s.seeds)
            for seq in seqs:
                recs += await runner.run_sequence(seq)
            if mutate:
                recs += await runner.run_mutations(seqs[0])
                for alt in out_of_order(seqs[0]):
                    recs += await runner.run_sequence(alt)
            return recs

    recs = asyncio.run(go())
    out = Path(s.runs_dir)
    out.mkdir(parents=True, exist_ok=True)
    f = out / f"run-{int(time.time())}.jsonl"
    f.write_text("".join(r.model_dump_json() + "\n" for r in recs))
    bad = [r for r in recs if r.status is None or r.status >= 500]
    typer.echo(f"{len(recs)} requests, {len(bad)} 5xx/errors, trace: {f}")


@app.command()
def bench(spec: str = typer.Option(None), target: str = typer.Option(None)):
    """Run benchmark across configured seeds."""
    s = _settings(spec, target)
    typer.echo(f"bench: target={s.target_url} seeds={s.seeds} (not implemented)")


@app.command()
def replay(run: str = typer.Argument(..., help="Run id or path in runs/")):
    """Replay a recorded run."""
    typer.echo(f"replay: {run} (not implemented)")


@app.command()
def serve(host: str = "127.0.0.1", port: int = 8080):
    """Start the API/WebSocket server."""
    import uvicorn
    from fastapi import FastAPI

    api = FastAPI(title="CATENA")

    @api.get("/health")
    def health():
        return {"status": "ok"}

    uvicorn.run(api, host=host, port=port)


@app.command()
def hook(spec: str = typer.Option(None)):
    """Hook entry point (CI / pre-commit)."""
    s = _settings(spec, None)
    parse_file(s.spec_path)
    typer.echo("hook: spec ok")
