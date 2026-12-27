from __future__ import annotations

from typing import Annotated

import typer
from pydantic import SecretStr

from .config import Settings
from .dependency_graph import DependencyGraph
from .headers import parse_header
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
         token_b: str = typer.Option(None, "--token-b", envvar="CATENA_TOKEN_B", help="Bearer token, user B (enables cross-user swap)"),
         correlate: Annotated[bool, typer.Option("--correlate/--no-correlate", envvar="CATENA_CORRELATE", help="Feed ids/usernames from 2xx bodies, Location headers and created request bodies into later path params")] = False,
         header: Annotated[list[str] | None, typer.Option("--header", "--header-a", "-H", help="Custom header for user A, 'Name: value' (repeatable), e.g. 'X-Token: s3cret'")] = None,
         header_b: Annotated[list[str] | None, typer.Option("--header-b", help="Custom header for user B (enables cross-user swap)")] = None,
         header_scope: Annotated[str, typer.Option("--header-scope", help="Which operations get custom headers: all | secured (effective security non-empty) | op-level (security set on the operation itself)")] = "all",
         base_path: Annotated[str, typer.Option("--base-path", help="'' = use --target as given (default); 'auto' = reconcile with the spec's servers/basePath (adds or de-duplicates e.g. /rest); or an explicit prefix such as /rest")] = "",
         adopt_created_auth: Annotated[bool, typer.Option("--adopt-created-auth/--no-adopt-created-auth", envvar="CATENA_ADOPT_CREATED_AUTH", help="After a 2xx POST creation, authenticate later secured operations (per --header-scope) with the credentials in its request body")] = False,
         adopt_map: Annotated[list[str] | None, typer.Option("--adopt-map", help="Header=body-field override for adoption (repeatable), e.g. X-User=name")] = None,
         advisor: Annotated[bool, typer.Option("--advisor/--no-advisor", envvar="CATENA_ADVISOR_ENABLED", help="Opt-in schema-validated LLM advice on 400/422/403 (uses CATENA_SLM_BASE_URL / CATENA_SLM_MODEL)")] = False,
         oracle: Annotated[list[str] | None, typer.Option("--oracle", help="Opt-in oracle (repeatable): lifecycle | consistency")] = None,
         slow_ms: Annotated[int, typer.Option("--slow-ms", help="Lifecycle oracle: flag a successful delete slower than this (0 = off)")] = 0,
         blocked_policy: Annotated[str, typer.Option("--blocked-policy", help="report (default): list blocked responses; exclude: also drop findings on them")] = "report",
         blocked_pattern: Annotated[list[str] | None, typer.Option("--blocked-pattern", help="Extra regex marking a response as a missing external prerequisite")] = None,
         param: Annotated[list[str] | None, typer.Option("--param", help="Fixed path parameter NAME=VALUE (repeatable), e.g. number=+4912345")] = None,
         no_header_op: Annotated[list[str] | None, typer.Option("--no-header-op", help="operationId that never gets custom headers (repeatable), e.g. createUser")] = None):
    """Build the dependency graph, then run ordered sequences against the target."""
    from .fuzz_core import run_fuzz

    s = _settings(spec, target)
    if seeds:
        try:
            s.seeds = [int(x) for x in seeds.split(",") if x.strip()]
        except ValueError:
            raise typer.BadParameter("seeds must be comma-separated integers")
    for opt, attr in ((header, "custom_headers"), (header_b, "custom_headers_b")):
        try:
            setattr(s, attr, {**getattr(s, attr), **{k: SecretStr(v) for k, v in map(parse_header, opt or [])}})
        except ValueError as e:
            raise typer.BadParameter(str(e))
    if correlate:
        s.correlate = True
    if header_scope not in ("all", "secured", "op-level"):
        raise typer.BadParameter("header-scope must be all, secured or op-level")
    s.header_scope = header_scope  # type: ignore[assignment]
    if adopt_created_auth:
        s.adopt_created_auth = True
    if adopt_map:
        pairs = [m.partition("=") for m in adopt_map]
        if any(sep != "=" or not a.strip() or not b.strip() for a, sep, b in pairs):
            raise typer.BadParameter("--adopt-map expects Header=field")
        s.adopt_map = {**s.adopt_map, **{a.strip(): b.strip() for a, _, b in pairs}}
    if advisor:
        s.advisor_enabled = True
    if bad := [o for o in oracle or [] if o not in ("lifecycle", "consistency")]:
        raise typer.BadParameter(f"unknown oracle(s): {bad}")
    if oracle:
        s.extra_oracles = list(dict.fromkeys(oracle))
    if slow_ms:
        s.lifecycle_slow_ms = slow_ms
    if blocked_policy not in ("report", "exclude"):
        raise typer.BadParameter("blocked-policy must be report or exclude")
    s.blocked_policy = blocked_policy  # type: ignore[assignment]
    s.blocked_patterns = [*s.blocked_patterns, *(blocked_pattern or [])]
    pairs = [p.partition("=") for p in param or []]
    if any(sep != "=" or not a.strip() for a, sep, _ in pairs):
        raise typer.BadParameter("--param expects NAME=VALUE")
    s.fixed_params = {**s.fixed_params, **{a.strip(): b for a, _, b in pairs}}
    if base_path:
        s.base_path = base_path
    s.header_skip_ops = list(no_header_op or [])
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
