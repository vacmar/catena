"""Users API where only the created user can delete themselves (enviroCar-style X-User/X-Token).

POST /users is unauthenticated creation; name must match NAME_PATTERN and token TOKEN_PATTERN (400 otherwise, as a
structured errors[] array, or as prose when prose_errors=True). DELETE /users/{name} needs the created user's own
identity header and X-Token, else 403 (with a prose hint). delete_status=500 models the buggy build of bug #45.
"""
import re

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel

NAME_PATTERN = "^[_A-Za-z0-9-]{6,}$"
TOKEN_PATTERN = "^tok-[a-z]{8}$"
GENERATED_TOKEN = "tok-aaaaaaaa"  # what regex synthesis produces for TOKEN_PATTERN

SPEC = f"""
openapi: 3.0.3
info: {{title: owner-auth, version: "1"}}
security: [{{enviroCar: []}}]
components:
  securitySchemes:
    enviroCar:
      type: apiKey
      in: header
      name: X-User
      description: "Custom authentication: X-User is the username, X-Token the plain text token chosen at creation."
  schemas:
    User:
      type: object
      required: [name, mail, token]
      properties:
        name: {{type: string, description: Unique username}}
        mail: {{type: string, format: email}}
        token: {{type: string, pattern: "{TOKEN_PATTERN}", description: Authentication token}}
paths:
  /users:
    post:
      operationId: createUser
      requestBody: {{required: true, content: {{application/json: {{schema: {{$ref: "#/components/schemas/User"}}}}}}}}
      responses: {{"201": {{description: created}}, "400": {{description: bad}}}}
  /users/{{username}}:
    parameters: [{{name: username, in: path, required: true, schema: {{type: string}}}}]
    get:
      operationId: getUser
      responses: {{"200": {{description: ok}}, "404": {{description: nf}}}}
    delete:
      operationId: deleteUser
      security: [{{enviroCar: []}}]
      responses: {{"204": {{description: ok}}, "403": {{description: forbidden}}, "404": {{description: nf}}, "500": {{description: bug}}}}
"""


class User(BaseModel):
    name: str
    mail: str
    token: str


def create_app(delete_status: int = 204, send_location: bool = True, echo_token: bool = False,
               prose_errors: bool = False, identity_header: str = "X-User") -> FastAPI:
    app = FastAPI()
    users: dict[str, dict] = {}
    app.state.users = users
    app.state.calls = []

    @app.post("/users", status_code=201)
    async def create(request: Request):
        raw = await request.json()
        app.state.calls.append(("POST", "/users"))
        errs = []
        if not re.fullmatch(NAME_PATTERN, str(raw.get("name", ""))):
            errs.append({"instance": {"pointer": "/name"}, "keyword": "pattern", "regex": NAME_PATTERN})
        if errs and prose_errors:
            return JSONResponse({"message": "user name is not acceptable"}, status_code=400)
        if errs:
            return JSONResponse({"errors": errs}, status_code=400)
        body = User(**raw)
        users[body.name] = {"token": body.token}
        headers = {"Location": f"/users/{body.name}"} if send_location else {}
        return JSONResponse({"name": body.name, "token": body.token} if echo_token else {}, status_code=201, headers=headers)

    @app.get("/users/{username}")
    def get(username: str):
        if username not in users:
            raise HTTPException(404, "nf")
        return {"name": username}

    @app.delete("/users/{username}")
    def delete(username: str, request: Request):
        app.state.calls.append(("DELETE", f"/users/{username}"))
        who, tok = request.headers.get(identity_header), request.headers.get("x-token")
        if username not in users:
            raise HTTPException(404, "nf")
        if who != username or tok != users[username]["token"]:
            return JSONResponse({"message": f"forbidden: send {identity_header} (your user name) and X-Token (your token)"},
                                status_code=403)
        if delete_status == 204:
            del users[username]
        return Response(status_code=delete_status)

    return app
