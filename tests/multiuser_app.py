"""Multi-user /items fixture. Bearer ta -> alice, tb -> bob.

enforce_owner=False: any valid user can read/change/delete anyone's item (broken access control).
enforce_owner=True : only the owner can; others get 403.
Run as a server: python tests/multiuser_app.py [--enforce] --port N
"""
import argparse

from fastapi import FastAPI, Header, HTTPException, Response
from pydantic import BaseModel

TOKENS = {"ta": "alice", "tb": "bob"}


class ItemIn(BaseModel):
    name: str


def create_app(enforce_owner: bool) -> FastAPI:
    app = FastAPI()
    db: dict[int, dict] = {}

    def user_of(authorization: str | None) -> str:
        user = TOKENS.get((authorization or "").removeprefix("Bearer "))
        if user is None:
            raise HTTPException(401, "invalid token")
        return user

    def item_for(item_id: int, authorization: str | None) -> dict:
        user = user_of(authorization)
        if item_id not in db:
            raise HTTPException(404, "not found")
        if enforce_owner and db[item_id]["owner"] != user:
            raise HTTPException(403, "not your item")
        return db[item_id]

    @app.post("/items", status_code=201)
    def create(body: ItemIn, authorization: str | None = Header(None)):
        user = user_of(authorization)
        item = {"id": len(db) + 1, "name": body.name, "owner": user}
        db[item["id"]] = item
        return item

    @app.get("/items/{item_id}")
    def read(item_id: int, authorization: str | None = Header(None)):
        return item_for(item_id, authorization)

    @app.put("/items/{item_id}")
    def update(item_id: int, body: ItemIn, authorization: str | None = Header(None)):
        item_for(item_id, authorization)["name"] = body.name
        return db[item_id]

    @app.delete("/items/{item_id}", status_code=204)
    def delete(item_id: int, authorization: str | None = Header(None)):
        item_for(item_id, authorization)
        del db[item_id]
        return Response(status_code=204)

    return app


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--enforce", action="store_true")
    ap.add_argument("--port", type=int, default=8000)
    a = ap.parse_args()
    import uvicorn

    uvicorn.run(create_app(a.enforce), host="127.0.0.1", port=a.port, log_level="warning")
