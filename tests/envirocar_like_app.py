"""enviroCar-like fixture (Defects4REST enviroCar#45): the spec declares a global X-User apiKey, but
POST /users is unauthenticated creation and answers 403 when credentials that do not match the new user are sent.
Users are addressed by `name` (username). PUT/DELETE need X-User/X-Token of the admin."""
import re

from fastapi import FastAPI, Header, HTTPException, Request, Response
from pydantic import BaseModel

SPEC = """
openapi: 3.0.3
info: {title: envirocar-like, version: "1"}
security: [{enviroCar: []}]
components:
  securitySchemes:
    enviroCar: {type: apiKey, in: header, name: X-User}
  schemas:
    User: {type: object, required: [name, mail, token], properties: {name: {type: string}, mail: {type: string}, token: {type: string}}}
paths:
  /users:
    post:
      operationId: createUser
      requestBody: {required: true, content: {application/json: {schema: {$ref: "#/components/schemas/User"}}}}
      responses: {"201": {description: created}, "400": {description: bad}}
  /users/{username}:
    parameters: [{name: username, in: path, required: true, schema: {type: string}}]
    get:
      operationId: getUser
      responses: {"200": {description: ok}, "404": {description: nf}}
    put:
      operationId: updateUser
      security: [{enviroCar: []}]
      requestBody: {required: true, content: {application/json: {schema: {$ref: "#/components/schemas/User"}}}}
      responses: {"204": {description: ok}, "403": {description: forbidden}, "404": {description: nf}}
    delete:
      operationId: deleteUser
      security: [{enviroCar: []}]
      responses: {"204": {description: ok}, "403": {description: forbidden}, "404": {description: nf}}
"""

PATTERN = "^[_A-Za-z0-9-]{6,}$"
# the same spec, but the schema exposes the constraint
SPEC_WITH_PATTERN = SPEC.replace("properties: {name: {type: string},", f'properties: {{name: {{type: string, pattern: "{PATTERN}"}},', 1)


class User(BaseModel):
    name: str
    mail: str
    token: str


def create_app(send_location: bool = True, name_pattern: str | None = None) -> FastAPI:
    app = FastAPI()
    users: dict[str, dict] = {}
    app.state.users = users

    def admin(x_user: str | None, x_token: str | None) -> None:
        if (x_user, x_token) != ("admin", "adm-token"):
            raise HTTPException(403, "Forbidden")

    @app.post("/users", status_code=201)
    def create(body: User, response: Response, x_user: str | None = Header(None)):
        if name_pattern and not re.fullmatch(name_pattern, body.name):  # enviroCar-style: constraint only in the error
            raise HTTPException(400, f'name must match "{name_pattern}"')
        if x_user is not None and x_user != body.name:  # credentials of another user on a creation call
            raise HTTPException(403, "Forbidden")
        users[body.name] = body.model_dump()
        if send_location:
            response.headers["Location"] = f"/users/{body.name}"
        return Response(status_code=201, headers=dict(response.headers))

    @app.get("/users/{username}")
    def get(username: str):
        if username not in users:
            raise HTTPException(404, "nf")
        return {"name": username}

    @app.put("/users/{username}", status_code=204)
    def put(username: str, body: User, request: Request, x_user: str | None = Header(None), x_token: str | None = Header(None)):
        admin(x_user, x_token)
        if username not in users:
            raise HTTPException(404, "nf")
        users[username] = body.model_dump()

    @app.delete("/users/{username}", status_code=204)
    def delete(username: str, x_user: str | None = Header(None), x_token: str | None = Header(None)):
        admin(x_user, x_token)
        if username not in users:
            raise HTTPException(404, "nf")
        del users[username]

    return app


def structured_error(name: str, pattern: str = PATTERN) -> dict:
    """enviroCar/fge-style validation report: pointer + keyword + regex."""
    return {"errors": [{"level": "error", "instance": {"pointer": "/name"}, "domain": "validation",
                        "keyword": "pattern", "message": f'ECMA 262 regex "{pattern}" does not match input string "{name}"',
                        "regex": pattern, "string": name}]}


def create_structured_app(prefix: str = "", pattern: str = PATTERN, min_length: int | None = None) -> FastAPI:
    """Users API mounted under `prefix` (e.g. /rest) whose 400 body is a structured errors[] array.
    Same behavior as create_app otherwise: POST /users -> 201 + Location, PUT/DELETE need the admin headers."""
    from fastapi.responses import JSONResponse

    inner = create_app(send_location=True)
    root = FastAPI()
    seen: list[tuple[str, str]] = []
    root.state.users, root.state.seen = inner.state.users, seen

    @inner.middleware("http")
    async def validate(request, call_next):
        seen.append((request.method, request.url.path))
        if request.method == "POST" and request.url.path.endswith("/users"):
            import json

            body = json.loads(await request.body() or b"{}")
            name = str(body.get("name", ""))
            errs = []
            if min_length and len(name) < min_length:
                errs.append({"instance": {"pointer": "/name"}, "keyword": "minLength", "minLength": min_length,
                             "found": len(name)})
            if not re.fullmatch(pattern, name):
                errs += structured_error(name, pattern)["errors"]
            if errs:
                return JSONResponse({"errors": errs}, status_code=400)
        return await call_next(request)

    if prefix:
        root.mount(prefix, inner)
    else:
        root = inner
        root.state.seen = seen
    return root
