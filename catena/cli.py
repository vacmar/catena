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
    from .fuzz_core import run_fuzz

    s = _settings(spec, target)
    g = DependencyGraph(parse_file(s.spec_path), use_semantic=semantic)
    for a, b, d in g.graph.edges(data=True):
        typer.echo(f"{a} -> {b} [{d['kind']}]")
    typer.echo("order: " + ", ".join(g.order()))
    if dry_run:
        return
    out, recs, findings = run_fuzz(s, g, mutate=mutate)
    typer.echo(f"{len(recs)} requests, {len(findings)} findings -> {out}")


@app.command()
def bench(targets: str = typer.Option("benchmark/targets.yaml", help="Defects4REST targets file"),
          bug_id: str = typer.Option(None, help="Only this bug id"),
          budget: float = typer.Option(60, help="Seconds per tool per target (same for CATENA and Schemathesis)"),
          dry_run: bool = typer.Option(False, help="Write empty metrics.csv/comparison.json; start nothing"),
          verify: bool = typer.Option(True, help="Replay findings on buggy+patched to label TP/FP")):
    """Compare CATENA with Schemathesis; writes runs/bench-<ts>/{metrics.csv,comparison.json}."""
    import time
    from pathlib import Path

    from .benchmark import load_targets, run_bench

    s = Settings()
    ts = load_targets(targets, bug_id)
    if not ts:
        raise typer.BadParameter("no matching targets")
    out = Path(s.runs_dir) / f"bench-{time.strftime('%Y%m%d-%H%M%S')}"
    run_bench(ts, budget, s.seeds, out, dry_run=dry_run, verify=verify)
    typer.echo(f"bench -> {out}")


@app.command()
def replay(bug_id: str = typer.Option(..., "--bug-id"),
           mode: str = typer.Option("both", help="buggy | patched | both"),
           run: str = typer.Option(None, help="Run id under runs/ (default: latest non-bench run)"),
           targets: str = typer.Option("benchmark/targets.yaml")):
    """Replay a run's reproducers. TP = fails on buggy and passes on patched, else FP."""
    from pathlib import Path

    from .benchmark import load_targets
    from .benchmark import replay as do_replay

    if mode not in ("buggy", "patched", "both"):
        raise typer.BadParameter("mode must be buggy, patched or both")
    s = Settings()
    ts = load_targets(targets, bug_id)
    if not ts:
        raise typer.BadParameter(f"bug id not in {targets}")
    if run is None:
        cands = sorted(d for d in Path(s.runs_dir).glob("*") if d.is_dir() and (d / "reproducers").is_dir())
        if not cands:
            raise typer.BadParameter("no runs with reproducers")
        run_dir = cands[-1]
    else:
        run_dir = Path(s.runs_dir) / run
    res = do_replay(ts[0], run_dir, mode)
    for fp in res["outcomes"].get("buggy", res["outcomes"].get(mode, {})):
        o = {m: res["outcomes"][m].get(fp) for m in res["outcomes"]}
        typer.echo(f"{fp}  {o}  {res['verdicts'].get(fp, '-')}")


@app.command()
def serve(host: str = "127.0.0.1", port: int = 8080, runs_dir: str = typer.Option(None)):
    """Start the API/WebSocket server over runs/."""
    import uvicorn

    from .server import create_app

    uvicorn.run(create_app(runs_dir or Settings().runs_dir), host=host, port=port)


@app.command()
def hook(spec: str = typer.Option(None)):
    """Hook entry point (CI / pre-commit)."""
    s = _settings(spec, None)
    parse_file(s.spec_path)
    typer.echo("hook: spec ok")
