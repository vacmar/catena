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
         semantic: bool = typer.Option(True, help="Use MiniLM semantic edges")):
    """Build the dependency graph and print the operation order."""
    s = _settings(spec, target)
    g = DependencyGraph(parse_file(s.spec_path), use_semantic=semantic)
    for a, b, d in g.graph.edges(data=True):
        typer.echo(f"{a} -> {b} [{d['kind']}]")
    typer.echo("order: " + ", ".join(g.order()))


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
