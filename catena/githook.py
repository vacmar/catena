"""Git integration: change detection, opt-in hook install, smoke check."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import yaml

MARKER = "catena-hook"
SPEC_EXT = {".yaml", ".yml", ".json"}
CODE_EXT = {".py", ".js", ".ts", ".java", ".kt", ".go", ".rb", ".php", ".cs"}
ROUTE_NAME = re.compile(r"(^|/)(routes?|routers?|controllers?|endpoints?)(/|\.|_|$)|(^|/)api/", re.I)
ROUTE_CODE = re.compile(r"@(app|router|bp|blueprint|api)\.(get|post|put|patch|delete|route)\b"
                        r"|@(Get|Post|Put|Patch|Delete|Request)Mapping|\b(app|router)\.(get|post|put|patch|delete)\(")


def _git(repo: Path, *args: str) -> str | None:
    r = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else None


def changed_files(repo: Path, base: str | None = None, staged: bool = False) -> list[str]:
    if staged:
        out = _git(repo, "diff", "--cached", "--name-only", "--relative", "--diff-filter=ACMR")
    else:
        ref = next((c for c in (base, "@{upstream}", "HEAD~1")
                    if c and _git(repo, "rev-parse", "--verify", "-q", f"{c}^{{commit}}") is not None), None)
        out = (_git(repo, "diff", "--name-only", "--relative", "--diff-filter=ACMR", f"{ref}...HEAD")
               if ref else _git(repo, "ls-files"))
    return [l for l in (out or "").splitlines() if l]


def is_openapi(path: Path) -> bool:
    if path.suffix.lower() not in SPEC_EXT or not path.is_file():
        return False
    try:
        d = yaml.safe_load(path.read_text())
    except (yaml.YAMLError, UnicodeDecodeError, OSError):
        return False
    return isinstance(d, dict) and ("openapi" in d or "swagger" in d)


def is_route_file(path: Path, rel: str) -> bool:
    if path.suffix.lower() not in CODE_EXT or not path.is_file():
        return False
    if ROUTE_NAME.search(rel):
        return True
    try:
        return bool(ROUTE_CODE.search(path.read_text(errors="ignore")[:1_000_000]))
    except OSError:
        return False


def detect_changes(repo: Path, files: list[str]) -> dict[str, list[str]]:
    return {"specs": [f for f in files if is_openapi(repo / f)],
            "routes": [f for f in files if is_route_file(repo / f, f)]}


# ---- hook install ----
SCRIPT = """#!/bin/sh
# {marker}: managed by `catena hook install`. Remove this file to uninstall.
# Skip once with CATENA_SKIP=1. Set CATENA_TARGET_URL to also fuzz a running service.
[ "${{CATENA_SKIP:-0}}" = "1" ] && exit 0
command -v catena >/dev/null 2>&1 || {{ echo "catena not on PATH; skipping check" >&2; exit 0; }}
exec catena hook run{extra}
"""


def install_hook(repo: Path, kind: str = "pre-push", force: bool = False) -> Path:
    if kind not in ("pre-push", "pre-commit"):
        raise ValueError("type must be pre-push or pre-commit")
    hooks = _git(repo, "rev-parse", "--git-path", "hooks")
    if hooks is None:
        raise RuntimeError(f"not a git repository: {repo}")
    d = (repo / hooks.strip()).resolve()
    d.mkdir(parents=True, exist_ok=True)
    path = d / kind
    if path.exists() and MARKER not in path.read_text(errors="ignore"):
        if not force:
            raise FileExistsError(f"{path} exists and is not managed by catena (use --force to back it up)")
        path.rename(path.with_name(kind + ".bak"))
    path.write_text(SCRIPT.format(marker=MARKER, extra=" --staged" if kind == "pre-commit" else ""))
    path.chmod(0o755)
    return path


# ---- smoke check ----
def smoke(repo: Path, specs: list[str], base: str | None, staged: bool, target: str | None, budget: float,
          fail_on: str, runs_dir: str, default_spec: str) -> tuple[bool, list[str]]:
    from .config import Settings
    from .dependency_graph import DependencyGraph
    from .fuzz_core import run_fuzz
    from .spec_parser import parse_file

    log: list[str] = []
    if not specs:
        ch = detect_changes(repo, changed_files(repo, base, staged))
        specs = ch["specs"]
        if not specs and ch["routes"] and (repo / default_spec).is_file():
            specs = [default_spec]
            log.append(f"routes changed ({len(ch['routes'])} files); using {default_spec}")
        if not specs:
            return True, ["CATENA: PASS (no API spec or route changes)"]
    ok = True
    for sp in specs:
        try:
            g = DependencyGraph(parse_file(repo / sp), use_semantic=False)
            log.append(f"spec {sp}: {len(g.ops)} ops, {g.graph.number_of_edges()} dependency edges")
        except Exception as e:
            ok = False
            log.append(f"spec {sp}: INVALID ({type(e).__name__}: {e})")
            continue
        if not target:
            continue
        s = Settings(target_url=target, spec_path=str(repo / sp), seeds=[1], runs_dir=runs_dir)
        out, recs, findings = run_fuzz(s, g, budget_s=budget)
        hi = sum(f.severity == "high" for f in findings)
        log.append(f"fuzz {sp}: {len(recs)} requests, {len(findings)} findings ({hi} high) -> {out}")
        if recs and all(r.status is None for r in recs):
            ok = False
            log.append(f"fuzz {sp}: target unreachable at {target}")
        if findings and (fail_on == "any" or (fail_on == "high" and hi)):
            ok = False
            log.append(f"reproducers: {out / 'reproducers'}")
    if not target:
        log.append("no target URL: static checks only (set --target or CATENA_TARGET_URL to fuzz)")
    log.insert(0, f"CATENA: {'PASS' if ok else 'FAIL'}")
    if (summ := os.environ.get("GITHUB_STEP_SUMMARY")):
        with open(summ, "a") as f:
            f.write("### CATENA check\n\n" + "\n".join(f"- {l}" for l in log) + "\n")
    return ok, log
