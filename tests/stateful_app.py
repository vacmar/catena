"""Stateful users/groups fixture. Created users are addressed by username (Location header),
groups by a camelCase body id. /users/* needs X-User and the apiKey header X-Token; /health is public."""
from fastapi import FastAPI, Header, HTTPException, Response
from pydantic import BaseModel

API_KEY = "s3cret-key"

SPEC = """
openapi: 3.0.3
info: {title: stateful, version: "1"}
security: [{ApiKey: []}]
components:
  securitySchemes:
    ApiKey: {type: apiKey, in: header, name: X-Token}
  schemas:
    UserIn: {type: object, required: [username], properties: {username: {type: string}}}
    GroupIn: {type: object, required: [title], properties: {title: {type: string}}}
paths:
  /health:
    get:
      operationId: health
      security: []
      responses: {"200": {description: ok}}
  /users:
    post:
      operationId: create_user
      requestBody: {required: true, content: {application/json: {schema: {$ref: "#/components/schemas/UserIn"}}}}
      responses: {"201": {description: created}, "401": {description: no auth}}
  /users/{username}:
    parameters: [{name: username, in: path, required: true, schema: {type: string}}]
    get:
      operationId: get_user
      responses: {"200": {description: ok}, "404": {description: nf}, "401": {description: no auth}}
  /groups:
    post:
      operationId: create_group
      requestBody: {required: true, content: {application/json: {schema: {$ref: "#/components/schemas/GroupIn"}}}}
      responses: {"201": {description: created}, "401": {description: no auth}}
  /groups/{groupid}:
    parameters: [{name: groupid, in: path, required: true, schema: {type: integer}}]
    get:
      operationId: get_group
      responses: {"200": {description: ok}, "404": {description: nf}, "401": {description: no auth}}
"""


class UserIn(BaseModel):
    username: str


class GroupIn(BaseModel):
    title: str


def create_app() -> FastAPI:
    app = FastAPI()
    users: dict[str, dict] = {}
    groups: dict[int, dict] = {}
    seen: list[dict] = []  # headers received per request, for assertions

    def auth(path: str, x_user: str | None, x_token: str | None) -> None:
        seen.append({"path": path, "x_user": x_user, "x_token": x_token})
        if x_user != "alice" or x_token != API_KEY:
            raise HTTPException(401, "bad credentials")

    app.state.seen = seen

    @app.get("/health")
    def health(x_token: str | None = Header(None)):
        seen.append({"path": "/health", "x_token": x_token})
        return {"ok": True}

    @app.post("/users", status_code=201)
    def create_user(body: UserIn, response: Response, x_user: str | None = Header(None), x_token: str | None = Header(None)):
        auth("/users", x_user, x_token)
        users[body.username] = {"username": body.username}
        response.headers["Location"] = f"/users/{body.username}"
        return {"ok": True}  # the id is only in the Location header

    @app.get("/users/{username}")
    def get_user(username: str, x_user: str | None = Header(None), x_token: str | None = Header(None)):
        auth("/users/{username}", x_user, x_token)
        if username not in users:
            raise HTTPException(404, "no such user")
        return users[username]

    @app.post("/groups", status_code=201)
    def create_group(body: GroupIn, x_user: str | None = Header(None), x_token: str | None = Header(None)):
        auth("/groups", x_user, x_token)
        gid = len(groups) + 100
        groups[gid] = {"groupId": gid, "title": body.title}
        return groups[gid]

    @app.get("/groups/{groupid}")
    def get_group(groupid: int, x_user: str | None = Header(None), x_token: str | None = Header(None)):
        auth("/groups/{groupid}", x_user, x_token)
        if groupid not in groups:
            raise HTTPException(404, "no such group")
        return groups[groupid]

    return app
