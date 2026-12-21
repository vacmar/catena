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
         mutate: bool = typer.Option(True, help="Run mutation and out-of-order variants"),
         seeds: str = typer.Option(None, help="Comma-separated seeds, e.g. 1,2,3"),
         budget: float = typer.Option(None, help="Time budget in seconds"),
         run_id: str = typer.Option(None, "--run-id", help="Output dir name under runs/"),
         token_a: str = typer.Option(None, "--token-a", envvar="CATENA_TOKEN_A", help="Bearer token, user A"),
         token_b: str = typer.Option(None, "--token-b", envvar="CATENA_TOKEN_B", help="Bearer token, user B (enables cross-user swap)")):
    """Build the dependency graph, then run ordered sequences against the target."""
    from .fuzz_core import run_fuzz

    s = _settings(spec, target)
    if seeds:
        try:
            s.seeds = [int(x) for x in seeds.split(",") if x.strip()]
        except ValueError:
            raise typer.BadParameter("seeds must be comma-separated integers")
    g = DependencyGraph(parse_file(s.spec_path), use_semantic=semantic)
    for a, b, d in g.graph.edges(data=True):
        typer.echo(f"{a} -> {b} [{d['kind']}]")
    typer.echo("order: " + ", ".join(g.order()))
    if dry_run:
        return
    tokens = {k: v for k, v in (("a", token_a), ("b", token_b)) if v}
    out, recs, findings = run_fuzz(s, g, mutate=mutate, budget_s=budget, run_id=run_id, tokens=tokens or None)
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


hook_app = typer.Typer(help="Git hook and CI integration.", no_args_is_help=True)
app.add_typer(hook_app, name="hook")


@hook_app.command("install")
def hook_install(kind: str = typer.Option("pre-push", "--type", help="pre-push | pre-commit"),
                 repo: str = typer.Option(".", help="Repository path"),
                 force: bool = typer.Option(False, help="Back up and replace an existing non-catena hook")):
    """Install an opt-in git hook that runs `catena hook run`."""
    from pathlib import Path

    from .githook import install_hook

    try:
        path = install_hook(Path(repo).resolve(), kind, force)
    except (ValueError, RuntimeError, FileExistsError) as e:
        typer.echo(f"error: {e}", err=True)
        raise typer.Exit(1)
    typer.echo(f"installed {path}")


@hook_app.command("run")
def hook_run(spec: list[str] = typer.Option(None, help="Spec(s) to check (default: changed specs)"),
             repo: str = typer.Option("."), base: str = typer.Option(None, help="Base ref for change detection"),
             staged: bool = typer.Option(False, help="Use staged files (pre-commit)"),
             target: str = typer.Option(None, envvar="CATENA_TARGET_URL", help="Running service to fuzz"),
             budget: float = typer.Option(30, help="Fuzz time budget in seconds"),
             fail_on: str = typer.Option("high", help="high | any | never")):
    """Smoke check: validate changed specs, build the graph, optionally fuzz a target."""
    from pathlib import Path

    from .githook import smoke

    s = Settings()
    ok, log = smoke(Path(repo).resolve(), spec or [], base, staged, target, budget, fail_on, s.runs_dir, s.spec_path)
    typer.echo("\n".join(log))
    raise typer.Exit(0 if ok else 1)
