"""signal-cli-rest-api-like fixture: every call needs a number registered out of band (the external prerequisite).

An unregistered number makes the server fail with a 400/500 whose body says so; that is a blocked precondition,
not an API bug. With a registered number, group create works and group delete is buggy (500, bug #387).
"""
import re

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel

REGISTERED = "+491700000001"
SPEC = """
openapi: 3.0.3
info: {title: signal-like, version: "1"}
paths:
  /v1/groups/{number}:
    parameters: [{name: number, in: path, required: true, schema: {type: string}}]
    post:
      operationId: createGroup
      requestBody: {required: true, content: {application/json: {schema: {$ref: "#/components/schemas/GroupIn"}}}}
      responses: {"201": {description: created}, "400": {description: bad}}
  /v1/groups/{number}/{groupid}:
    parameters:
      - {name: number, in: path, required: true, schema: {type: string}}
      - {name: groupid, in: path, required: true, schema: {type: string}}
    delete:
      operationId: deleteGroup
      responses: {"200": {description: ok}, "404": {description: nf}, "500": {description: bug}}
components:
  schemas:
    GroupIn: {type: object, required: [name], properties: {name: {type: string}}}
"""


class GroupIn(BaseModel):
    name: str


def create_app(registered: str = REGISTERED, delete_fixed: bool = False) -> FastAPI:
    app = FastAPI()
    groups: dict[str, str] = {}

    def unregistered(number: str):
        return JSONResponse({"error": f"User {number} is not registered."}, status_code=400)

    @app.post("/v1/groups/{number}", status_code=201)
    def create(number: str, body: GroupIn):
        if number != registered:
            return unregistered(number)
        gid = "group." + re.sub(r"\W", "", body.name or "x") + str(len(groups))
        groups[gid] = number
        return {"id": gid}

    @app.delete("/v1/groups/{number}/{groupid}")
    def delete(number: str, groupid: str):
        if number != registered:
            return JSONResponse({"error": f"Failed to delete group: {number} is not registered"}, status_code=500)
        if groupid not in groups:
            return JSONResponse({"error": "nf"}, status_code=404)
        if not delete_fixed:
            return JSONResponse({"error": "internal error"}, status_code=500)
        del groups[groupid]
        return {}

    return app
