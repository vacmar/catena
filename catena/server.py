"""Read-only API over runs/: list runs, findings, graph, and a live trace tail."""
from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

from fastapi import FastAPI, HTTPException, WebSocket

_ID = re.compile(r"^[\w.\-]+$")


def create_app(runs_dir: str | Path = "runs") -> FastAPI:
    root = Path(runs_dir)
    api = FastAPI(title="CATENA")

    def run_path(run_id: str) -> Path:
        if not _ID.match(run_id) or not (root / run_id).is_dir():
            raise HTTPException(404, "run not found")
        return root / run_id

    def read_json(run_id: str, name: str):
        f = run_path(run_id) / name
        if not f.exists():
            raise HTTPException(404, f"{name} not found")
        return json.loads(f.read_text())

    @api.get("/health")
    def health():
        return {"status": "ok"}

    @api.get("/runs")
    def runs():
        out = []
        for d in sorted((p for p in root.glob("*") if p.is_dir()), key=lambda p: p.name, reverse=True):
            s = d / "summary.json"
            out.append({"run_id": d.name, "summary": json.loads(s.read_text()) if s.exists() else None,
                        "complete": s.exists()})
        return out

    @api.get("/runs/{run_id}/findings")
    def findings(run_id: str):
        return read_json(run_id, "findings.json")

    @api.get("/runs/{run_id}/graph")
    def graph(run_id: str):
        return read_json(run_id, "graph.json")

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
