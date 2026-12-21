"""Demo CRUD /items service with an injected bug.

  python benchmark/demo_buggy_api.py --mode buggy|patched [--host 127.0.0.1] [--port 8000]

buggy:   PUT /items/{id} returns 200 with the new value but does not persist it (silent stale read).
patched: PUT persists the update.
"""
import argparse

from fastapi import FastAPI, HTTPException, Response
from pydantic import BaseModel


class ItemIn(BaseModel):
    name: str


def create_app(mode: str = "buggy") -> FastAPI:
    if mode not in ("buggy", "patched"):
        raise ValueError("mode must be buggy or patched")
    app = FastAPI(title=f"demo-items-{mode}")
    db: dict[int, dict] = {}

    def get_or_404(item_id: int) -> dict:
        if item_id not in db:
            raise HTTPException(404, "not found")
        return db[item_id]

    @app.post("/items", status_code=201)
    def create_item(body: ItemIn):
        item = {"id": len(db) + 1, "name": body.name}
        db[item["id"]] = item
        return item

    @app.get("/items/{item_id}")
    def get_item(item_id: int):
        return get_or_404(item_id)

    @app.put("/items/{item_id}")
    def update_item(item_id: int, body: ItemIn):
        item = get_or_404(item_id)
        updated = {"id": item_id, "name": body.name}
        if mode == "patched":
            db[item_id] = updated
        return updated  # buggy: 200 OK, change silently dropped

    @app.delete("/items/{item_id}", status_code=204)
    def delete_item(item_id: int):
        get_or_404(item_id)
        del db[item_id]
        return Response(status_code=204)

    return app


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["buggy", "patched"], default="buggy")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    a = ap.parse_args()
    import uvicorn

    uvicorn.run(create_app(a.mode), host=a.host, port=a.port, log_level="warning")
