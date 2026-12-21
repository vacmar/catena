"""API over runs/: list/start/stop runs, findings, graph, reproducers, replay results, bench, live trace tail."""
from __future__ import annotations

import asyncio
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

_ID = re.compile(r"^[\w.\-]+$")


class StartRun(BaseModel):
    target_url: str
    spec_path: str
    seeds: list[int] = Field(default=[1, 2, 3], min_length=1, max_length=10)
    budget_s: float = Field(30, gt=0, le=3600)
    semantic: bool = False

    @field_validator("target_url")
    @classmethod
    def _url(cls, v: str) -> str:
        if not re.match(r"^https?://\S+$", v):
            raise ValueError("target_url must be an http(s) URL")
        return v

    @field_validator("seeds")
    @classmethod
    def _seeds(cls, v: list[int]) -> list[int]:
        if any(not 0 <= s < 2**31 for s in v):
            raise ValueError("seeds must be in [0, 2^31)")
        return v


def _terminate(p: subprocess.Popen) -> None:
    """SIGINT first (CATENA saves partial results), then SIGTERM, then SIGKILL."""
    for sig, wait in ((signal.SIGINT, 10), (signal.SIGTERM, 3), (signal.SIGKILL, 3)):
        try:
            os.kill(p.pid, sig)
        except ProcessLookupError:
            return
        try:
            p.wait(wait)
            return
        except subprocess.TimeoutExpired:
            continue


def create_app(runs_dir: str | Path = "runs", cors_origins: list[str] | None = None) -> FastAPI:
    root = Path(runs_dir)
    api = FastAPI(title="CATENA")
    procs: dict[str, subprocess.Popen] = {}
    origins = cors_origins or os.environ.get("CATENA_CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",")
    api.add_middleware(CORSMiddleware, allow_origins=origins, allow_methods=["GET", "POST"], allow_headers=["Content-Type"])

    def run_path(run_id: str) -> Path:
        if not _ID.match(run_id) or not (root / run_id).is_dir():
            raise HTTPException(404, "run not found")
        return root / run_id

    def read_json(run_id: str, name: str, default=None):
        """Parsed JSON file. A missing file is 404 unless `default` is given (run exists, file not written yet)."""
        f = run_path(run_id) / name
        if not f.exists():
            if default is None:
                raise HTTPException(404, f"{name} not found")
            return default
        return json.loads(f.read_text())

    def running(run_id: str) -> bool:
        p = procs.get(run_id)
        return p is not None and p.poll() is None

    @api.get("/health")
    def health():
        return {"status": "ok"}

    @api.get("/runs")
    def runs():
        out = []
        for d in sorted((p for p in root.glob("*") if p.is_dir() and not p.name.startswith("bench-")),
                        key=lambda p: p.name, reverse=True):
            s = d / "summary.json"
            out.append({"run_id": d.name, "summary": json.loads(s.read_text()) if s.exists() else None,
                        "complete": s.exists(), "running": running(d.name)})
        return out

    @api.post("/runs", status_code=201)
    def start(req: StartRun):
        spec = Path(req.spec_path)
        if not spec.is_file():
            raise HTTPException(422, f"spec_path not found: {req.spec_path}")
        run_id = f"{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}"
        d = root / run_id
        d.mkdir(parents=True)
        cmd = [sys.executable, "-m", "catena", "fuzz", "--spec", str(spec), "--target", req.target_url,
               "--seeds", ",".join(map(str, req.seeds)), "--budget", str(req.budget_s), "--run-id", run_id,
               "--semantic" if req.semantic else "--no-semantic"]
        log = open(d / "run.log", "wb")
        procs[run_id] = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
                                         env={**os.environ, "CATENA_RUNS_DIR": str(root)})
        return {"run_id": run_id}

    @api.post("/runs/{run_id}/stop")
    def stop(run_id: str):
        d = run_path(run_id)
        p = procs.get(run_id)
        if p is not None and p.poll() is None:
            _terminate(p)
        if not (d / "summary.json").exists() and (p is not None):
            n = sum(1 for _ in open(d / "traces.jsonl")) if (d / "traces.jsonl").exists() else 0
            (d / "summary.json").write_text(json.dumps({"run_id": run_id, "stopped": True, "requests": n,
                                                        "findings": None, "note": "stopped before results were written"}))
        return {"run_id": run_id, "running": running(run_id)}

    @api.get("/runs/{run_id}/findings")
    def findings(run_id: str):
        return read_json(run_id, "findings.json", [])  # [] until the run writes results

    @api.get("/runs/{run_id}/graph")
    def graph(run_id: str):
        return read_json(run_id, "graph.json", {"nodes": [], "edges": []})  # empty until the run starts

    @api.get("/runs/{run_id}/findings/{fingerprint}/repro")
    def repro(run_id: str, fingerprint: str):
        d = run_path(run_id) / "reproducers"
        if not _ID.match(fingerprint):
            raise HTTPException(404, "not found")
        sh, py = d / f"repro_{fingerprint}.sh", d / f"test_{fingerprint}.py"
        if not sh.exists() or not py.exists():
            raise HTTPException(404, "reproducer not found")
        return {"curl": sh.read_text(), "pytest": py.read_text()}

    @api.get("/runs/{run_id}/replay")
    def replay(run_id: str):
        """fingerprint -> {buggy, patched, verdict}, merged from replay-*.json (`catena replay`)."""
        out: dict[str, dict] = {}
        for f in sorted(run_path(run_id).glob("replay-*.json")):
            r = json.loads(f.read_text())
            for mode, res in r.get("outcomes", {}).items():
                for fp, o in res.items():
                    out.setdefault(fp, {})[mode] = o
            for fp, v in r.get("verdicts", {}).items():
                out.setdefault(fp, {})["verdict"] = v
        return out

    @api.get("/bench")
    def bench():
        out = []
        for d in sorted(root.glob("bench-*"), key=lambda p: p.name, reverse=True):
            if (d / "comparison.json").exists():
                out.append({"bench_id": d.name, "comparison": json.loads((d / "comparison.json").read_text())})
        return out

    @api.websocket("/ws/runs/{run_id}")
    async def tail(ws: WebSocket, run_id: str):
        await ws.accept()
        if not _ID.match(run_id) or not (root / run_id).is_dir():
            await ws.close(code=4404)
            return
        d, buf = root / run_id, ""
        pos = 0
        while True:
            f = d / "traces.jsonl"
            sent = False
            if f.exists():
                with open(f) as fh:
                    fh.seek(pos)
                    chunk = fh.read()
                    pos = fh.tell()
                buf += chunk
                *lines, buf = buf.split("\n")
                for line in lines:
                    if line:
                        await ws.send_text(line)
                        sent = True
            if not sent and (d / "summary.json").exists() and not buf:
                await ws.close()
                return
            if not sent:
                await asyncio.sleep(0.25)

    return api
